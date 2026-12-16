--------------------------- MODULE rln_lifecycle ---------------------------
(*
 * Formal TLA+ specification of the logos-rln-module core state machines:
 *   1. Membership lifecycle & terminal-state monotonicity (rust-lib/src/lifecycle.rs)
 *   2. Rate-limit slot allocation, release, pruning & restart (rust-lib/src/rate_limit.rs)
 *   3. Merkle path cache generation claiming & out-of-order publish (rust-lib/src/path_cache.rs)
 *   4. Coupled proof-issuance boundary (rust-lib/src/proof_api.rs, rust-lib/src/select.rs)
 *)

EXTENDS Integers, FiniteSets

CONSTANTS
    MAX_EPOCH,      \* Upper bound of modeled epoch indices (0..MAX_EPOCH)
    RATE_LIMIT,     \* Per-epoch message_id quota (0..RATE_LIMIT-1)
    MAX_VERSION     \* Upper bound of path cache generation claims (1..MAX_VERSION)

ASSUME MAX_EPOCH \in Nat /\ RATE_LIMIT \in Nat /\ RATE_LIMIT >= 1 /\ MAX_VERSION \in Nat /\ MAX_VERSION >= 1

Epochs == 0..MAX_EPOCH
SlotIds == 0..(RATE_LIMIT - 1)
Versions == 1..MAX_VERSION

AllStates == {
    "Unknown",
    "Prepared",
    "Pending",
    "Failed",
    "Active",
    "GracePeriod",
    "Expired",
    "ErasedAwaitsWithdrawal",
    "Erased",
    "Slashed"
}

RegistryStates == AllStates \cup {"None"}

\* lifecycle.rs:23-25 — MembershipState::is_usable
IsUsable(s) == s \in {"Active", "GracePeriod"}

\* lifecycle.rs:31-41 — MembershipState::is_active_like
IsActiveLike(s) == s \in {
    "Active",
    "GracePeriod",
    "Expired",
    "ErasedAwaitsWithdrawal",
    "Erased",
    "Slashed"
}

\* lifecycle.rs:124-157 — merge_state(Some(local), registry_state, now)
MergeState(cur_state, cur_ever_active, is_past_deadline, reg_state) ==
    IF cur_state = "Slashed" THEN "Slashed"
    ELSE IF cur_state = "Erased" /\ reg_state = "Slashed" THEN "Slashed"
    ELSE IF cur_state = "Erased" THEN "Erased"
    ELSE IF reg_state # "None" THEN reg_state
    ELSE IF cur_state = "Pending" THEN
        IF is_past_deadline THEN "Failed" ELSE "Pending"
    ELSE IF cur_ever_active \/ IsActiveLike(cur_state) THEN "Erased"
    ELSE cur_state

Max(a, b) == IF a >= b THEN a ELSE b
Min(a, b) == IF a <= b THEN a ELSE b
SetMax(S) == CHOOSE x \in S : \A y \in S : x >= y
SetMin(S) == CHOOSE x \in S : \A y \in S : x <= y

VARIABLES
    \* --- Membership lifecycle (lifecycle.rs) ---
    state,
    ever_active,
    past_deadline,
    terminal_regression,

    \* --- Rate-limit allocator (rate_limit.rs) ---
    alloc_present,
    alloc_used,
    alloc_freed,
    prune_floor,
    live_slots,
    sealed_slots,
    slot_double_issued,
    floor_regressed,

    \* --- Merkle path cache (path_cache.rs) ---
    path_slot_exists,
    next_version,
    published_version,
    in_flight,
    path_version_regressed,
    unclaimed_publish_accepted,

    \* --- Coupled proof issuance (proof_api.rs / select.rs) ---
    last_proof_state

lifecycle_vars == <<state, ever_active, past_deadline, terminal_regression>>
alloc_vars     == <<alloc_present, alloc_used, alloc_freed, prune_floor,
                    live_slots, sealed_slots, slot_double_issued, floor_regressed>>
path_vars      == <<path_slot_exists, next_version, published_version, in_flight,
                    path_version_regressed, unclaimed_publish_accepted>>
proof_vars     == <<last_proof_state>>
vars           == <<lifecycle_vars, alloc_vars, path_vars, proof_vars>>

\* rate_limit.rs:54-63 — threshold calculation in reserve_slot
ReserveThreshold(retain_cand) ==
    LET eligible == { e \in Epochs : alloc_present[e] /\ e <= retain_cand }
    IN IF eligible = {} THEN prune_floor
       ELSE LET highest == SetMax({ e + 1 : e \in eligible })
            IN Max(prune_floor, Min(retain_cand, highest))

Init ==
    \* Lifecycle starts Unknown, never active
    /\ state = "Unknown"
    /\ ever_active = FALSE
    /\ past_deadline = FALSE
    /\ terminal_regression = FALSE
    \* Rate-limit allocator starts empty with prune_floor = 0
    /\ alloc_present = [e \in Epochs |-> FALSE]
    /\ alloc_used = [e \in Epochs |-> 0]
    /\ alloc_freed = [e \in Epochs |-> {}]
    /\ prune_floor = 0
    /\ live_slots = {}
    /\ sealed_slots = {}
    /\ slot_double_issued = FALSE
    /\ floor_regressed = FALSE
    \* Path cache starts cold (unclaimed)
    /\ path_slot_exists = FALSE
    /\ next_version = 0
    /\ published_version = 0
    /\ in_flight = {}
    /\ path_version_regressed = FALSE
    /\ unclaimed_publish_accepted = FALSE
    \* No proof issued yet
    /\ last_proof_state = "None"

-----------------------------------------------------------------------------
(* Membership lifecycle actions (lifecycle.rs) *)

\* Begin a registration before the membership has ever become active.
SubmitRegistration ==
    /\ state \in {"Unknown", "Prepared", "Failed"}
    /\ ~ever_active
    /\ state' = "Pending"
    /\ past_deadline' = FALSE
    /\ UNCHANGED <<ever_active, terminal_regression, alloc_vars, path_vars, proof_vars>>

\* Confirmation window elapses while Pending (now > confirmation_deadline).
ConfirmationWindowElapses ==
    /\ state = "Pending"
    /\ ~past_deadline
    /\ past_deadline' = TRUE
    /\ UNCHANGED <<state, ever_active, terminal_regression, alloc_vars, path_vars, proof_vars>>

\* lifecycle.rs:94-99 — record_async_submit_error (fatal non-retryable error while Pending)
AsyncSubmitFatalError ==
    /\ state = "Pending"
    /\ state' = "Failed"
    /\ UNCHANGED <<ever_active, past_deadline, terminal_regression, alloc_vars, path_vars, proof_vars>>

\* lifecycle.rs:124-157 — merge_state with any registry observation (including None)
MergeRegistryState(reg) ==
    LET next_s == MergeState(state, ever_active, past_deadline, reg)
        regressed ==
            \/ (state = "Slashed" /\ next_s # "Slashed")
            \/ (state = "Erased" /\ next_s \notin {"Erased", "Slashed"})
    IN
    /\ state' = next_s
    /\ ever_active' = (ever_active \/ IsActiveLike(next_s))
    /\ terminal_regression' = (terminal_regression \/ regressed)
    /\ UNCHANGED <<past_deadline, alloc_vars, path_vars, proof_vars>>

-----------------------------------------------------------------------------
(* Merkle path cache actions (path_cache.rs) *)

\* path_cache.rs:55-64 — claim_version
ClaimPathVersion ==
    /\ next_version < MAX_VERSION
    /\ path_slot_exists' = TRUE
    /\ next_version' = next_version + 1
    /\ in_flight' = in_flight \cup {next_version + 1}
    /\ UNCHANGED <<published_version, path_version_regressed, unclaimed_publish_accepted,
                   lifecycle_vars, alloc_vars, proof_vars>>

\* path_cache.rs:99-119 — publish_path for an in-flight claimed version (arbitrary order)
PublishClaimedPath(v) ==
    /\ v \in in_flight
    /\ LET accepted == path_slot_exists /\ (published_version = 0 \/ v >= published_version)
           next_pub == IF accepted THEN v ELSE published_version
       IN
       /\ in_flight' = in_flight \ {v}
       /\ published_version' = next_pub
       /\ path_version_regressed' = (path_version_regressed \/ (next_pub < published_version))
       /\ UNCHANGED <<path_slot_exists, next_version, unclaimed_publish_accepted,
                      lifecycle_vars, alloc_vars, proof_vars>>

\* path_cache.rs:101-103 — publish_path when slot has not been claimed must be rejected
AttemptUnclaimedPublish(v) ==
    /\ ~path_slot_exists
    /\ v \in Versions
    /\ LET accepted == path_slot_exists \* always FALSE per path_cache.rs:101-103
       IN
       /\ unclaimed_publish_accepted' = (unclaimed_publish_accepted \/ accepted)
       /\ UNCHANGED <<path_slot_exists, next_version, published_version, in_flight,
                      path_version_regressed, lifecycle_vars, alloc_vars, proof_vars>>

-----------------------------------------------------------------------------
(* Coupled proof issuance & rate-limit allocator actions (proof_api.rs, rate_limit.rs) *)

\* proof_api.rs:82-145 + select.rs:52 + rate_limit.rs:47-98
\* Issues a proof ONLY when membership is usable (Active or GracePeriod),
\* a checked Merkle path is published, and reserve_slot succeeds.
IssueProof(e, retain_cand) ==
    /\ IsUsable(state)
    /\ published_version > 0
    /\ LET threshold == ReserveThreshold(retain_cand)
       IN
       /\ e >= threshold
       /\ IF alloc_present[e] THEN
              IF alloc_freed[e] # {} THEN
                  LET slot == SetMin(alloc_freed[e])
                  IN
                  /\ alloc_present' = [k \in Epochs |-> IF k < threshold THEN FALSE ELSE alloc_present[k]]
                  /\ alloc_used'    = [k \in Epochs |-> IF k < threshold THEN 0 ELSE alloc_used[k]]
                  /\ alloc_freed'   = [k \in Epochs |->
                                          IF k < threshold THEN {}
                                          ELSE IF k = e THEN alloc_freed[e] \ {slot}
                                          ELSE alloc_freed[k]]
                  /\ prune_floor'   = threshold
                  /\ floor_regressed' = (floor_regressed \/ (threshold < prune_floor))
                  /\ slot_double_issued' = (slot_double_issued \/ (<<e, slot>> \in (live_slots \cup sealed_slots)))
                  /\ live_slots'    = live_slots \cup {<<e, slot>>}
                  /\ last_proof_state' = state
                  /\ UNCHANGED <<sealed_slots, lifecycle_vars, path_vars>>
              ELSE
                  /\ alloc_used[e] < RATE_LIMIT
                  /\ LET slot == alloc_used[e]
                     IN
                     /\ alloc_present' = [k \in Epochs |-> IF k < threshold THEN FALSE ELSE alloc_present[k]]
                     /\ alloc_used'    = [k \in Epochs |->
                                             IF k < threshold THEN 0
                                             ELSE IF k = e THEN alloc_used[e] + 1
                                             ELSE alloc_used[k]]
                     /\ alloc_freed'   = [k \in Epochs |-> IF k < threshold THEN {} ELSE alloc_freed[k]]
                     /\ prune_floor'   = threshold
                     /\ floor_regressed' = (floor_regressed \/ (threshold < prune_floor))
                     /\ slot_double_issued' = (slot_double_issued \/ (<<e, slot>> \in (live_slots \cup sealed_slots)))
                     /\ live_slots'    = live_slots \cup {<<e, slot>>}
                     /\ last_proof_state' = state
                     /\ UNCHANGED <<sealed_slots, lifecycle_vars, path_vars>>
          ELSE
              LET slot == 0
              IN
              /\ alloc_present' = [k \in Epochs |->
                                      IF k < threshold THEN FALSE
                                      ELSE IF k = e THEN TRUE
                                      ELSE alloc_present[k]]
              /\ alloc_used'    = [k \in Epochs |->
                                      IF k < threshold THEN 0
                                      ELSE IF k = e THEN 1
                                      ELSE alloc_used[k]]
              /\ alloc_freed'   = [k \in Epochs |->
                                      IF k < threshold THEN {}
                                      ELSE IF k = e THEN {}
                                      ELSE alloc_freed[k]]
              /\ prune_floor'   = threshold
              /\ floor_regressed' = (floor_regressed \/ (threshold < prune_floor))
              /\ slot_double_issued' = (slot_double_issued \/ (<<e, slot>> \in (live_slots \cup sealed_slots)))
              /\ live_slots'    = live_slots \cup {<<e, slot>>}
              /\ last_proof_state' = state
              /\ UNCHANGED <<sealed_slots, lifecycle_vars, path_vars>>

\* rate_limit.rs:100-125 — release_slot for a live slot reserved in the current process
ReleaseSlot(e, id) ==
    /\ <<e, id>> \in live_slots
    /\ e >= prune_floor
    /\ alloc_present[e]
    /\ id < alloc_used[e]
    /\ id \notin alloc_freed[e]
    /\ alloc_freed' = [alloc_freed EXCEPT ![e] = @ \cup {id}]
    /\ live_slots' = live_slots \ {<<e, id>>}
    /\ UNCHANGED <<alloc_present, alloc_used, prune_floor, sealed_slots,
                   slot_double_issued, floor_regressed,
                   lifecycle_vars, path_vars, proof_vars>>

\* rate_limit.rs:8-9, 381-396, 657-661 — process restart drops #[serde(skip)] freed sets
\* and seals all slots issued by the prior process so they can never be reissued.
RestartProcess ==
    /\ live_slots # {} \/ (\E e \in Epochs : alloc_freed[e] # {})
    /\ alloc_freed' = [e \in Epochs |-> {}]
    /\ sealed_slots' = sealed_slots \cup live_slots
    /\ live_slots' = {}
    /\ UNCHANGED <<alloc_present, alloc_used, prune_floor,
                   slot_double_issued, floor_regressed,
                   lifecycle_vars, path_vars, proof_vars>>

-----------------------------------------------------------------------------
Next ==
    \/ SubmitRegistration
    \/ ConfirmationWindowElapses
    \/ AsyncSubmitFatalError
    \/ \E reg \in RegistryStates : MergeRegistryState(reg)
    \/ ClaimPathVersion
    \/ \E v \in in_flight : PublishClaimedPath(v)
    \/ \E v \in Versions : AttemptUnclaimedPublish(v)
    \/ \E e \in Epochs, retain_cand \in Epochs : IssueProof(e, retain_cand)
    \/ \E pair \in live_slots : ReleaseSlot(pair[1], pair[2])
    \/ RestartProcess

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants *)

TypeOK ==
    /\ state \in AllStates
    /\ ever_active \in BOOLEAN
    /\ past_deadline \in BOOLEAN
    /\ terminal_regression \in BOOLEAN
    /\ alloc_present \in [Epochs -> BOOLEAN]
    /\ alloc_used \in [Epochs -> 0..RATE_LIMIT]
    /\ alloc_freed \in [Epochs -> SUBSET SlotIds]
    /\ prune_floor \in 0..(MAX_EPOCH + 1)
    /\ live_slots \subseteq (Epochs \X SlotIds)
    /\ sealed_slots \subseteq (Epochs \X SlotIds)
    /\ slot_double_issued \in BOOLEAN
    /\ floor_regressed \in BOOLEAN
    /\ path_slot_exists \in BOOLEAN
    /\ next_version \in 0..MAX_VERSION
    /\ published_version \in 0..MAX_VERSION
    /\ in_flight \subseteq Versions
    /\ path_version_regressed \in BOOLEAN
    /\ unclaimed_publish_accepted \in BOOLEAN
    /\ last_proof_state \in (AllStates \cup {"None"})

\* 1. Membership lifecycle: Slashed never leaves Slashed; Erased only stays Erased or refines to Slashed.
TerminalStateMonotonicity ==
    ~terminal_regression

\* 2. Rate-limit allocator: no (epoch, message_id) is ever double-issued without an intervening
\*    valid release, and no slot from a prior process is ever reissued after restart.
NoDoubleSlotIssuance ==
    /\ ~slot_double_issued
    /\ (live_slots \cap sealed_slots = {})

\* 3. Rate-limit allocator: prune_floor never decreases, and all retained rows are >= prune_floor.
PruneFloorMonotonic ==
    /\ ~floor_regressed
    /\ \A e \in Epochs : alloc_present[e] => e >= prune_floor
    /\ \A e \in Epochs : ~alloc_present[e] => (alloc_used[e] = 0 /\ alloc_freed[e] = {})
    /\ \A e \in Epochs : \A id \in alloc_freed[e] : id < alloc_used[e]

\* 4. Merkle path cache: newer published generation is never overwritten by a stale out-of-order
\*    publish, and unclaimed publishes are always rejected.
PathCacheSafety ==
    /\ ~path_version_regressed
    /\ ~unclaimed_publish_accepted
    /\ (published_version > 0 => (path_slot_exists /\ published_version <= next_version))
    /\ (\A v \in in_flight : v <= next_version)

\* 5. Coupled cross-invariant: proofs are only ever issued in Active or GracePeriod,
\*    never in Slashed, Erased, Expired, Pending, Failed, Unknown, Prepared, or ErasedAwaitsWithdrawal.
ProofOnlyWhenUsable ==
    last_proof_state \in {"None", "Active", "GracePeriod"}

=============================================================================
