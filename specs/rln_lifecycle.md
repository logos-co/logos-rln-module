# RLN Module Formal Specification (`rln_lifecycle`)

This directory contains the TLA+ formal model ([`rln_lifecycle.tla`](rln_lifecycle.tla)) and TLC model-checker configuration ([`rln_lifecycle.cfg`](rln_lifecycle.cfg)) for the core safety-critical state machines in `logos-rln-module`:

1. **Membership lifecycle & terminal-state monotonicity** (`rust-lib/src/lifecycle.rs`)
2. **Rate-limit slot reservation, release, pruning, and restart persistence** (`rust-lib/src/rate_limit.rs`)
3. **Merkle path cache generation claiming & out-of-order publication** (`rust-lib/src/path_cache.rs`)
4. **Coupled proof-issuance boundary** (`rust-lib/src/proof_api.rs`, `rust-lib/src/select.rs`)

---

## Membership Lifecycle & Proof-Issuance Boundary

Proofs (`generate_proof_with`) are **only** issued when a non-quarantined membership is in a usable state (`Active` or `GracePeriod`), a checked Merkle path is published in `path_cache`, and `rate_limit::reserve_slot` succeeds. Leaving the usable boundary evicts the cached partial proof (`lifecycle.rs:187-189`).

```mermaid
stateDiagram-v2
    [*] --> Unknown

    Unknown --> Prepared : prepare local record
    Unknown --> Pending : submit registration
    Prepared --> Pending : submit registration
    Failed --> Pending : retry (never active)

    Pending --> Failed : fatal submit error / confirmation window elapsed
    Pending --> Active : registry confirms membership

    state "Proof-Issuance Boundary (is_usable)" as Usable {
        Active --> GracePeriod : epoch/duration enters grace
        GracePeriod --> Active : renewed on registry
    }

    Active --> Expired : registry reports expired
    GracePeriod --> Expired : registry reports expired
    Expired --> ErasedAwaitsWithdrawal : registry reports erasure pending
    Expired --> Active : renewed on registry

    Active --> Erased : registry omits once-active member
    GracePeriod --> Erased : registry omits once-active member
    Expired --> Erased : registry omits once-active member
    ErasedAwaitsWithdrawal --> Erased : withdrawal complete / omitted

    Active --> Slashed : registry reports slashed
    GracePeriod --> Slashed : registry reports slashed
    Expired --> Slashed : registry reports slashed
    ErasedAwaitsWithdrawal --> Slashed : registry reports slashed
    Erased --> Slashed : registry refines erased to slashed

    Erased --> Erased : terminal (never regresses)
    Slashed --> Slashed : absorbing terminal (never leaves)
```

---

## TLA+ to Rust Implementation Mapping

### Actions & Operators

| TLA+ Symbol (`rln_lifecycle.tla`) | Rust File | Lines | Behavior Modeled |
| --- | --- | --- | --- |
| `IsUsable(s)` | `rust-lib/src/lifecycle.rs` | `23-25` | `MembershipState::is_usable` (`Active \| GracePeriod`) |
| `IsActiveLike(s)` | `rust-lib/src/lifecycle.rs` | `31-41` | `MembershipState::is_active_like` |
| `MergeState(...)` / `MergeRegistryState(reg)` | `rust-lib/src/lifecycle.rs` | `124-157` | `merge_state(Some(local), registry_state, now)` including terminal `Slashed`/`Erased` guards, `Pending` deadline expiry, and `has_been_active -> Erased` |
| `AsyncSubmitFatalError` | `rust-lib/src/lifecycle.rs` | `94-99` | `CacheState::record_async_submit_error` (fatal non-retryable error while `Pending`) |
| `ClaimPathVersion` | `rust-lib/src/path_cache.rs` | `55-64` | `claim_version` monotonically allocating generation counters |
| `PublishClaimedPath(v)` | `rust-lib/src/path_cache.rs` | `99-119` | `publish_path` accepting `v >= published_version` and rejecting stale out-of-order publishes |
| `AttemptUnclaimedPublish(v)` | `rust-lib/src/path_cache.rs` | `101-103` | `publish_path` rejecting publishes when no slot has been claimed |
| `ReserveThreshold(retain_cand)` | `rust-lib/src/rate_limit.rs` | `54-63` | Bounded `prune_floor` threshold calculation resistant to forward clock spikes |
| `IssueProof(e, retain_cand)` | `rust-lib/src/proof_api.rs`, `rust-lib/src/select.rs`, `rust-lib/src/rate_limit.rs` | `proof_api.rs:82-145`, `select.rs:52`, `rate_limit.rs:47-98` | Coupled proof-issuance guard (`is_usable` + published path) + `reserve_slot` allocation and epoch pruning |
| `ReleaseSlot(e, id)` | `rust-lib/src/rate_limit.rs` | `100-125` | `release_slot` returning an unused in-process slot to `freed` |
| `RestartProcess` | `rust-lib/src/rate_limit.rs` | `8-9`, `381-396`, `657-661` | Process restart dropping `#[serde(skip)]` `freed` sets while persisting `used` and `prune_floor` |

### Safety Invariants

| TLA+ Invariant | Safety Property Proved | Rust Verification Counterpart |
| --- | --- | --- |
| `TerminalStateMonotonicity` | `Slashed` never transitions to any other state; `Erased` never regresses and only refines to `Slashed`. | `lifecycle.rs:485-570` (`prop_merge_state_never_regresses_terminal_states`) |
| `NoDoubleSlotIssuance` | No `(epoch, message_id)` is ever issued twice without an intervening valid `release_slot`, and no slot issued before a restart is ever reissued after restart. | `rate_limit.rs:399-667` (`prop_reserve_and_release_never_double_issue_message_id`, `prop_restart_never_reissues_previously_issued_slot`) |
| `PruneFloorMonotonic` | `prune_floor` never decreases, all retained allocation rows satisfy `epoch >= prune_floor`, and `freed` is always a subset of `0..used`. | `rate_limit.rs:468-475` |
| `PathCacheSafety` | A newer published path generation is never overwritten by a stale out-of-order publish, and publishes to an unclaimed slot are always rejected. | `path_cache.rs:322-428` (`prop_out_of_order_publish_never_overwrites_newer_version`) |
| `ProofOnlyWhenUsable` | Proofs are only ever issued in `Active` or `GracePeriod`, never in `Slashed`, `Erased`, `Expired`, `Pending`, `Failed`, `Unknown`, `Prepared`, or `ErasedAwaitsWithdrawal`. | `select.rs:52`, `proof_api.rs:82-100` |

---

## Running TLC Locally

With Java 11+ on `PATH` (or using the bundled JRE at `~/.local/share/tla/jre/Contents/Home/bin/java`):

```sh
java -XX:+UseParallelGC -cp ~/.local/share/tla/tla2tools.jar tlc2.TLC -workers auto -cleanup -config rln_lifecycle.cfg rln_lifecycle.tla
```

### Reference Model-Checking Result (`MAX_EPOCH = 2`, `RATE_LIMIT = 2`, `MAX_VERSION = 2`)

- **States generated:** `19,011,657`
- **Distinct states verified:** `1,241,796`
- **State-graph diameter:** `23`
- **Invariant violations:** `0`
- **Deadlock violations:** `0`
- **Wall time:** `11s` (12 workers, Apple Silicon)
