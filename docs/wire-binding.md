# RLN Module — logos-core wire binding

The contract for a consumer-side shim that implements the RLN-API spec surface
(e.g. Nim procs in logos-delivery) by calling `rln_module`
over logos-core. The layering:

```
consumer (e.g. WAKU2-RLN-RELAY relay code)
    │  spec functions: Membership register(scope, …), validate_proof(scope, signal, timestamp, proof), …
shim (implements the spec API in the consumer's language)
    │  logos-core wire: the methods below (string args → QString-JSON reply)
rln_module
```

The shim is intended to be **stateless**: every piece of state the spec
functions need (epoch derivation, allocations, root windows, credentials)
lives in the module. What the shim MUST still supply is the scope — every call
passes its `(registry_id, rln_identifier_hex)` explicitly (spec: the Module
holds no default) — and, on the rate-limiting calls, the message's
`timestamp` (Unix seconds): the module derives every epoch from that value,
never from consumer-side epoch math.

## Call conventions

- Every method takes positional string/int args. Replies come in two dialects,
  split by the method's declared return type:
  - **`result` methods** — the RLN-API surface (`start`, `stop`,
    `generate_proof`, `validate_proof`, `get_epoch_quota`,
    `get_registry_parameters`) — return a
    real `LogosResult`. On the consumer (lp) wire that is the envelope
    `{"success": bool, "value": <reply>, "error": <string>}`; on failure
    `error` is the JSON-encoded typed object `{"class":…,"kind":…,
    "message":…}`. Parse defensively: envelopes may arrive double-encoded
    (a JSON string containing the envelope), a known SDK wire quirk. These
    methods are **not** QML-bridge-safe (`LogosResult` nulls through the UI
    bridge) — they are for module/shim consumers, and the GUI never calls
    them.
  - **`tstr` methods** — the membership-management surface — return a QString
    carrying compact JSON; failures are the in-band envelope
    `{"error": {"class":…,"kind":…,"message":…}}` (QML-bridge-safe).
- JSON replies use serde_json ⇒ **alphabetical keys** in both dialects.
- Binary values are lowercase hex, **32-byte little-endian** for field
  elements. Hex inputs tolerate a `0x` prefix.
- A `MembershipScope` is the arg pair `(registry_id, rln_identifier_hex)`:
  the CAIP-10 registry id and the application's 32-byte identifier.
  **Every call passes its scope explicitly — the Module holds no default**;
  an empty `registry_id` or `rln_identifier_hex` fails `invalid_argument`.
- `signal` (spec `Bytes`) travels as `signal_hex` — the raw bytes hex-encoded.
  The `_prehashed` methods take `signal_hash_hex` instead: the circuit's
  `x = hash_to_field_le(signal)` as its canonical 32-byte LE hex (see
  "Pre-hashing the signal" below).

## Error envelope

The typed error object is identical in both dialects:

```json
{"class": "<class>", "kind": "<kind>", "message": "<detail>"}
```

For `result` methods it arrives JSON-encoded in `LogosResult.error` (with
`success: false`); for `tstr` methods it arrives in-band under a reserved
top-level `error` key. `class` is the spec's `RlnErrorKind`, carried
explicitly so the shim switches on it with no mapping table of its own:

| `class` | Spec value | Meaning | Underlying `kind`s |
|---|---|---|---|
| `not_ready` | `RLN_ERR_NOT_READY` | retry once ready | `not_ready`, `locked` |
| `transient` | `RLN_ERR_TRANSIENT` | MAY retry | `transient`, `provider_failure` |
| `budget_exhausted` | `RLN_ERR_BUDGET_EXHAUSTED` | retry next epoch | `budget_exhausted` |
| `permanent` | `RLN_ERR_PERMANENT` | retrying as-is cannot succeed | everything else |

`kind` refines the class for diagnostics; new kinds may appear over time —
switch on `class`, log `kind`.

## Methods

| Spec function | Method (args) | Dialect | Success reply (the `value` for result methods) |
|---|---|---|---|
| `start(config)` | `start(config_json)` | result | `{"started":true,"epoch_size_sec":N,"max_epoch_gap":N,"registries":[…]}` + `"overrides":{registry:{"epoch_size_sec","max_epoch_gap"}}`, the per-registry table in force, once any call named a registry. config: `{"epoch_size_sec":N (required default), "max_epoch_gap"?:N, "rate_limit"?:N, "provision"?:bool, "allocator"?:{…}\|null, "registries"?:[caip10 \| {"registry_id","epoch_size_sec"?,"max_epoch_gap"?,"rate_limit"?,"allocator"?:{…}\|null,"zone"?:{"peer_id","multiaddrs"}\|null}]}` — spec: epoch size and max gap are per-REGISTRY configuration; a call sets the registries it names and leaves the others in force (see start() config) |
| `stop()` | `stop()` | result | `{"stopped":true}` |
| `register(scope, options)` | `register_membership(registry_id, rln_identifier_hex, options_json)` | tstr | public Membership view (below), `"state":"pending"` on a fresh submit; `options_json` is the RegistryOptions ARRAY (below), the common `rate_limit` key defaulted when absent |
| `get_membership_state(scope)` | `get_membership_state(registry_id, rln_identifier_hex)` | tstr | `{"state":…}` + `membership_hash`/`leaf_index`/`rate_limit` when known; `"pending"` also for a registered membership whose leaf the RLN zone serves no path for yet (since 0.21.0); `"unknown"` + `"provisioning":{…}` (below) while provisioning works on the registry |
| provisioning, one registry (helper) | `ensure_membership(registry_id, options_json)` | tstr | the registry's one live membership as a MembershipState view (from the local cache; any scope counts), else `{"state":"unknown","provisioning":{…}}` after spawning the same pass `start()` runs — registry-wide scope, `options_json` carries only `rate_limit`; delegated keys are `invalid_argument` (a delegated registration is `register_membership`'s). Exists because `start()` is a `result` method (unreachable from QML) and the scope-taking methods refuse the empty scope |
| `generate_proof(scope, signal, timestamp)` | `generate_proof(registry_id, rln_identifier_hex, signal_hex, timestamp)` | result | RateLimitProof (below) + `"message_id"`, `"epoch_index"`, `"membership_hash"`; epoch derives from `timestamp` (Unix s), must be within now ± `max_epoch_gap`. Fails `permanent` (kind `permanent`) for an epoch below the membership's persisted allocation floor (backwards clock / widened `max_epoch_gap`) or an `epoch_size_sec` its allocations are not bound to — re-register to recover |
| `generate_proof(scope, signal, timestamp)`, pre-hashed (extension) | `generate_proof_prehashed(registry_id, rln_identifier_hex, signal_hash_hex, timestamp)` | result | As `generate_proof`; `signal_hash_hex` is `hash_to_field_le(signal)` as 32-byte LE hex, decoded strictly (`invalid_argument` unless 32 bytes AND a canonical field element — a value at or above the modulus is refused, never reduced) |
| `validate_proof(scope, signal, timestamp, proof)`, pre-hashed (extension) | `validate_proof_prehashed(registry_id, rln_identifier_hex, signal_hash_hex, timestamp, proof_json)` | result | As `validate_proof` with the verifier's own `hash_to_field_le(signal)`; interchangeable with `validate_proof` over the same proof (one nullifier log) |
| `validate_proof(scope, signal, timestamp, proof)` | `validate_proof(registry_id, rln_identifier_hex, signal_hex, timestamp, proof_json)` | result | `{"verdict":str}` (see the verdict table); a cryptographically valid decomposed proof that omitted `external_nullifier` also carries the reconstructed value, and `rate_limit_violation` carries `"recovered_secret":hex`. `timestamp` is the value stamped on the message under validation: the proof's epoch must EQUAL its epoch and be within now ± `max_epoch_gap`, else `"invalid"` |
| `get_epoch_quota(scope, timestamp)` | `get_epoch_quota(registry_id, rln_identifier_hex, timestamp)` | result | `{"epoch_index":N,"rate_limit":N,"remaining":N}` — one observation of `timestamp`'s epoch, purely local; `epoch_index` is a NUMBER (`floor(timestamp/epoch_size)`, what a QuotaProvider's `epochIndex` consumes); no usable membership → `rate_limit`/`remaining` both 0 (the wall-clock-fallback cue — never an exhausted budget); a timestamp whose epoch is outside now ± `max_epoch_gap`, below the membership's persisted allocation floor, or denominated in an `epoch_size_sec` its allocations aren't bound to fails `permanent` — the same refusals `generate_proof` would answer (spec: test a timestamp before committing to it), so `{rate_limit>0, remaining:0}` always means spendable-next-epoch |
| registry parameters read (optional ext.) | `get_registry_parameters(registry_id, rln_identifier_hex)` | result | `{"epoch_size_sec","max_rate_limit","min_rate_limit","max_total_rate_limit","price_per_unit"}` |
| select (multiple-membership ext.) | `select_membership(registry_id, rln_identifier_hex, selector_json)` | tstr | public Membership view |
| list (helper) | `get_memberships(registry_id)` | tstr | `{"memberships":[…]}` |

The public **Membership view** (spec `Membership` + status):
`{"credential":{"identity_commitment":hex},"leaf_index":N,"membership_hash":hex,
"rate_limit":N,"registry_id":caip10,"rln_identifier":hex,"state":str,…}` — no
secret ever appears. A `"failed"` state carries `"failed_reason":str` and
`"retryable":bool` (spec: a failed submission SHALL report whether it is
retryable).

The **provisioning object** on an `"unknown"` state (`start()` and
`ensure_membership` both drive it):
`{"step":"delegating"|"waiting_for_wallet"|"awaiting_funding"|"registering"|"done"|"refused",
"detail":str, "fallback_reason"?:str}` — `detail` is a human sentence,
omitted when empty; `delegating` is the registry's allocator (`start()`'s
`allocator` block, or the default) being looked for and asked first, and
`fallback_reason` says why it did not deliver on every step of the funded
fallback that follows. On
`awaiting_funding` only, the numbers behind the sentence travel as fields,
decimal strings like every balance on this wire: `"payer"` (hex64 account to
fund), `"required"` (price + fee reserve), `"price"`, `"fee_reserve"`, and
`"balance"` once the first balance read happened. A UI renders "send
`required` to `payer`" — or hands that pair to a wallet app — from the
fields, never by parsing `detail`. A `done`/`refused` step carries no numbers.

**Scope semantics.** `register` is idempotent **per scope** (spec): the scope's
live membership short-circuits; a different application registering on the
same registry mints its own membership (isolated slashing blast radius).
`get_membership_state` answers with the record resolved by rank: the scope's
own records (its live one, else its latest terminal one — a refused
registration reads back `failed` by its scope whatever else the registry
holds), then the registry-wide records (no `rln_identifier`, as
`start()` provisions them), then any usable membership on the
registry, per the spec's "a membership MAY back any application whose scope
names its registry"; more than one live record at the winning rank is
`ambiguous_selection`. While a provisioning pass works the registry, a
scope whose answer would be a terminal record reads `unknown` with the
pass's provisioning object instead (the verdict the pass is acting on). `generate_proof` / `get_epoch_quota` resolve the
membership *backing* the scope among usable records only: the scope's own
or registry-wide ones first, else any of the registry's — more than one is
`ambiguous_selection`, use `select_membership`.

### Time budgets

Most calls answer in milliseconds. The exceptions a shim must pass explicit
lp timeouts for (the logos-core default is ~20 s):

| Method | Budget | Why |
|---|---|---|
| `register` | 90 s | a fresh registration first does a synchronous registry-bounds pre-check (one registry read, ≤70 s worst case) before it mints, durably persists, and returns; only the on-chain submission is background. The idempotent short-circuit (a live local membership for the scope) returns in milliseconds |
| `generate_proof` | 90 s | warm: served from the background-maintained Merkle-path cache, no zone query; cold miss: one zone path query and at most one roots query (the allocation client answers each within 8 s) + proving at depth 20 (~0.25 s in a release build on Apple silicon; a cached partial proof leaves ~0.09 s) |
| `get_registry_parameters` | 90 s | one registry read (≤70 s worst case) |
| `get_membership_state` | 90 s | one registry read |
| `get_merkle_proof` / `get_valid_roots` | 30 s | one zone path query and at most one roots query / one roots query (≤8 s each) |
| `validate_proof` | 5 s | pure local computation |
| `get_epoch_quota` | 5 s | pure local state |

## Events

A third channel, pushed over the lp event stream rather than returned by any
method call — no `result`/`tstr` envelope, no class/kind, just positional
args.

| Event | Args (positional order) | Fires when |
|---|---|---|
| `membership_state_changed` | `registry_id, rln_identifier, membership_hash, state, previous` | a membership's registry-observed state actually CHANGES — `pending`→`active` (since 0.21.0 once the RLN zone serves a checked path for the leaf, the path already cached), `pending`→`failed`, `active`→`grace_period`/`expired`, observed→`erased` — never for a mere re-observation of the same state |

- `rln_identifier` is the registering scope's `rln_identifier_hex`, empty for
  a registry-wide record; consumers filter on `(registry_id,
  membership_hash)`.
- `previous` is the state the record held immediately before this
  transition — one of the `MembershipStatus` wire strings below.
- Emitted from the confirmation poller's background tick (module docs point
  1/2) and from `get_membership_state`'s self-healing merge write, for
  whichever side observes the transition first.

**Consumer surface**: the module's proxy exposes the standard logos-core
event mechanism — `logos.<module>.on("membership_state_changed", [](const
QVariantList& args) { … })` in C++ (backed by the `eventResponse(QString,
QVariantList)` Qt signal every provider forwards through), `args` positional
in the table order above. From QML (`LogosQmlBridge`,
logos-view-module-runtime): arm with
`logos.onModuleEvent("<module>", "membership_state_changed")`, receive via
the `moduleEventReceived(moduleName, eventName, data)` signal — `data` is
the positional args as a native JS array, and unlike the call-reply path it
does NOT pass through the LogosResult-nulling serializer.
This implements the spec's optional "membership state subscriptions"
extension (RLN-MEMBERSHIP-MANAGEMENT) — **additive, not required**: a
consumer MUST NOT depend on it being wired up. Polling `get_membership_state`
remains the portable path every consumer can rely on.

## MembershipStatus wire strings

| Wire string | Spec enum |
|---|---|
| `unknown` | `MEMBERSHIP_UNKNOWN` |
| `pending` | `MEMBERSHIP_PENDING` |
| `failed` | `MEMBERSHIP_FAILED` |
| `active` | `MEMBERSHIP_ACTIVE` |
| `grace_period` | `MEMBERSHIP_GRACE_PERIOD` |
| `expired` | `MEMBERSHIP_EXPIRED` |
| `erased_awaits_withdrawal` | `MEMBERSHIP_ERASED_AWAITS_WITHDRAWAL` |
| `erased` | `MEMBERSHIP_ERASED` |
| `slashed` | `MEMBERSHIP_SLASHED` |

`erased_awaits_withdrawal` and `slashed` are in the vocabulary for spec
completeness but are never reported by the `logos` namespace: its registry
keeps no recoverable deposit and does not expose slashing as a removal
cause, so every removal surfaces as `erased` (spec-sanctioned).

## RateLimitProof

`generate_proof` returns the spec's DECOMPOSED `RateLimitProof` plus three
extras:

```json
{
  "proof": "<128B hex — the compressed Groth16 proof, spec proof[128]>",
  "root": "<32B hex>", "external_nullifier": "<32B hex>",
  "share_x": "<32B hex>", "share_y": "<32B hex>", "nullifier": "<32B hex>",
  "epoch": "<32B LE hex — spec epoch[32]>",
  "message_id": N, "epoch_index": N, "membership_hash": "<hex>",
  "proof_canonical": "<289B hex — the full zerokit serialization>"
}
```

- `share_x` is the circuit's signal hash `x`, `share_y` is `y`; `epoch` is
  the spec's `epoch[32]` (the u64 `epoch_index` alongside is a convenience,
  as is the spent `message_id` and the local `membership_hash` — from_json
  tolerates and ignores the extras).
- `proof_canonical` (0.6.1) is the message-wire transport shortcut: a
  consumer that carries ONE opaque blob on its own wire ships these bytes
  and validates with `{"proof": "<that hex>"}` alone — the canonical path
  below recovers every public value from the blob.
- `validate_proof` accepts this shape AND the canonical-blob form
  (`proof` = zerokit's full `RLNProof` LE serialization: proof[128] ‖ mode
  tag ‖ y ‖ root ‖ nullifier ‖ x ‖ external_nullifier — 289 bytes; canonical
  bytes trusted, decoded fields ignored). A decomposed proof is rebuilt and
  re-serialized, so both shapes land in the identical verified
  representation. `epoch` may cross as the 32-byte LE hex or the u64 index.
- A decomposed Mix proof may omit `external_nullifier`: the module derives it
  from the scope and timestamp, then verifies the proof against that binding.
  A cryptographically valid response includes the derived
  `external_nullifier` for Mix coordination; an `invalid` response omits it.
  This preserves Mix's existing proof wire format without putting Poseidon
  computation in the consumer. A wrong scope or signal still fails validation.
- Frozen byte-exact vectors (identity derivation, external nullifier, signal
  hash, public values, layout): `rust-lib/src/proof.rs`,
  `proof::tests::frozen_interop_vectors`.

## Pre-hashing the signal

`generate_proof` / `validate_proof` take the whole message as `signal_hex`,
which a consumer in another process copies (at twice its size) across every
hop to the module, where the only thing done with it is

```text
x = Fr::from_le_bytes_mod_order(keccak256(signal))        // zerokit hash_to_field_le
```

`generate_proof_prehashed` / `validate_proof_prehashed` take that `x`
instead, as `signal_hash_hex`: its canonical 32-byte little-endian encoding
(arkworks `serialize_compressed`), i.e. the exact string the reply's
`share_x` carries. Sources of the value:

- the [`rln-signal`](../rust-lib/rln-signal) crate — `signal_hash(&[u8]) ->
  [u8; 32]` in Rust, or the one C symbol `rln_signal_hash(ptr, len, out[32])`
  from its `staticlib`/`cdylib` + `include/rln_signal.h` (`nix build
  .#rln-signal`); it is the definition the module itself links;
- zerokit's `librln`, for a consumer that already links it:
  `ffi_hash_to_field_le` followed by `ffi_fr_to_bytes_le`.

Rules: the module decodes `signal_hash_hex` strictly — not 32 bytes, or at
or above the field modulus, is `invalid_argument` (never re-reduced), so one
`x` has exactly one wire spelling. The two dialects are interchangeable over
the same proof: either validate method accepts a proof either generate
method produced, and both feed the same nullifier log (`duplicate` across
dialects is a retransmission). These two methods are a wire extension beyond
the LIP's `generate_proof(scope, Bytes signal, …)`.

## Epoch semantics

- `epoch = floor(unix_seconds / epoch_size_sec)`, a `u64` index on this wire
  (the `"epoch_index"` reply fields). Inside
  the crypto it is the spec's `epoch[32]`: the index as a 32-byte
  little-endian integer (logos-delivery's `toEpoch`), and
  `external_nullifier = poseidon(hash_to_field_le(epoch[32]),
  hash_to_field_le(rln_identifier))` — byte-identical to logos-delivery's
  `generateExternalNullifier`. (Note: NOT nwaku's keccak-based construction.)
- `epoch_size_sec` is a **required `start()` parameter** with no default:
  until `start()` configures it, `generate_proof` / `validate_proof` /
  `get_epoch_quota` (and the `get_registry_parameters` echo) fail
  `not_ready` rather than improvise an epoch base. It is an
  **application parameter** — every
  proof generator and verifier of a deployment must configure the same value.
  Both it and `max_epoch_gap` are per-REGISTRY (spec): a `registries` entry
  sets them for its registry, and every epoch-dependent call resolves the
  values by the scope's registry. Two registries on one instance can run
  different epochs (a 10 s mix registry beside a 600 s delivery one).
- `validate_proof` enforces application binding + epoch agreement + freshness:
  the expected epoch derives from the supplied message `timestamp`; the
  proof's carried epoch, when present, must equal it; the proof's external
  nullifier must match the scope's expected value recomputed from it; and it
  must fall within the current epoch ± `max_epoch_gap`. Anything else is
  `{"verdict":"invalid"}`. Consumers implement no epoch math of their own —
  they relay the message's timestamp on both `generate_proof` and
  `validate_proof`, and the two ends agree on the epoch by construction.
  **Double-signal detection across
  messages is now the Module's job, not the consumer's** (a spec change): the
  Module keeps an in-memory nullifier log (per registry and epoch, retained
  at least that registry's `max_epoch_gap` epochs, never on disk — epoch
  indices of registries with different `epoch_size_sec` are incomparable, so
  one registry's pruning never touches another's) and, when a proof reuses a nullifier
  under a different `share_x`, reconstructs the offender's identity secret from
  the two colliding shares and returns it as `recovered_secret`.

### validate_proof verdicts

A proof that fails any validity check (zk-invalid, root not in window, stale,
epoch not matching the message timestamp, or cross-application binding) is
`invalid`. A proof passing every check is then judged against the nullifier
log:

| `verdict` | Meaning | Suggested consumer action |
|---|---|---|
| `valid` | First valid proof for this nullifier | Accept the message |
| `invalid` | Failed a validity check (bad zk / root / binding) | Reject the message |
| `duplicate` | Nullifier already seen under the SAME `share_x` — a retransmission of an already-accepted message | Drop as already-seen (not a violation) |
| `rate_limit_violation` | Nullifier reused under a DIFFERENT `share_x` — a double-signal; `recovered_secret` (hex) is the offender's own identity secret, reconstructed from the two shares | Reject the message; `recovered_secret` is the slashing evidence |

## RegistryOptions (`options_json`)

The spec's `RegistryOptions` pair list crosses the wire verbatim as a JSON
ARRAY of `{"key": "<tstr>", "value": "<tstr>"}` entries — every value a
string (`char*` pairs), a non-string value, a non-array `options_json`, or a
duplicate key is `invalid_argument`. The common key `rate_limit` (decimal
string) requests the per-epoch rate; ABSENT, the module applies
`DEFAULT_RATE_LIMIT` (= 100) — the lez registry declares no default. The remaining
keys are registry-specific:

- **`logos` namespace, direct**: no key. The registry takes the native asset
  and `rln_lez_module` pays from its own account, so nothing here
  selects a payer — this module is registry-agnostic and holds no account ids.

  A caller that needs to pay from a specific account names it on
  `rln_lez_module.register_member`'s `payer_account_id`.
- **`logos` namespace, delegated** (RLN Membership Allocation Protocol):
  `delegated`=`"true"` plus the optional `discover` (`"true"` unless given),
  `allocator_peer_id` and `allocator_multiaddr` (together, or neither) and
  `auth_type`/`auth_payload`/`auth_provider`/`auth_args` pairs. register
  drives `membership_allocation_client_module.request` with the
  module-generated commitment and the scope's registry, sending
  `allocatorPeerId`/`allocatorMultiaddr` for the configured pair.

  The auth surface is fully vector-agnostic — this module knows **no vector
  by name**. `auth_type` names the auth vector verbatim in the wire's
  **open** `authentication_type` vocabulary (any type the allocator's
  verifiers accept, e.g. `"keycard-attestation"`); its payload comes from at
  most ONE of `auth_payload` (raw hex, sent verbatim) or `auth_provider` — a
  module implementing the `auth_vector` producer contract, which the
  allocation client calls for this request (`auth_args` forwarded verbatim).
  Omitting `auth_type` entirely makes an unauthenticated request for an open
  allocator. An application shipping its own allocation-auth strategy as
  `auth_vector` plugin modules therefore needs **zero changes** here or in
  the allocator — configuration only. Example (keycard):
  `{"auth_type": "keycard-attestation", "auth_provider":
  "keycard_capture_module"}`.

  Rejected as `invalid_argument` **before a credential is minted** (the
  allocation client's own rules, checked early): `allocator_peer_id` and
  `allocator_multiaddr` not given together (`allocator_peer_id and
  allocator_multiaddr go together`); `discover`=`"false"` with no pair
  (`delegated registration needs discover or allocator_peer_id and
  allocator_multiaddr`); payload material without `auth_type`; both
  `auth_payload` and `auth_provider`; a non-hex `auth_payload`; auth options
  on the funded (non-delegated) path. Non-string values never coerce — they
  are rejected at the array binding ("value for '<key>' must be a string").

  The allocation client's reply settles the record: a grant leaves it
  `pending` for the registry read-back (a grant on another registry fails
  it); a failure of kind `unconfirmed` leaves it `pending` under its
  confirmation deadline; every other kind fails it with `failed_reason`
  `allocation_failed: <the client's error text>`.

## start() config

```json
{
  "epoch_size_sec": 600,
  "max_epoch_gap": 1,
  "registries": [
    "logos:testnet:<64-hex>",
    { "registry_id": "logos:local:<64-hex>", "epoch_size_sec": 120, "max_epoch_gap": 2 }
  ]
}
```

Listed registries get their valid-root windows warmed immediately
(`epoch_size_sec` is required — see Epoch semantics). A `registries` entry
is either a CAIP-10 string or an object setting `epoch_size_sec` /
`max_epoch_gap` / `rate_limit` (the rate provisioning registers at) /
`zone` for that registry; the reply echoes the per-registry table in force
under an `overrides` key and every registry any call named under
`registries`.

### Roots and Merkle paths (since 0.21.0)

A `logos` registry keeps no Merkle tree. Its RLN zone builds the depth-20
tree (leaf `poseidon(id_commitment, rate_limit)`) from the registry's events
and posts batches on Bedrock; a zone service answers
`/logos/rln/zone-query/1.0.0`. The module asks it through
`membership_allocation_client_module` ≥ 0.4.0 (`zone_roots`,
`zone_merkle_proof`), over that module's own libp2p node, sending the
registry's config account, the bootstrap peers its allocation requests carry
(below) and the entry's `"zone": {"peer_id": "<PeerId>", "multiaddrs":
["<multiaddr>", …]}` when one is given — a service asked before those
advertising the registry through service discovery.

- **Window.** The zone's newest 5 valid roots (batches adopted or finalized
  on Bedrock), cut after the newest root whose batch removed a leaf: that
  root stays valid, older ones are invalid. Refreshed every 10 s; a root a
  validator does not hold asks for one refresh, at most once per 2 s. Older
  than 60 s, or the zone answered `not_ready` or served no valid root: cold,
  and `validate_proof` answers `not_ready`.
- **Paths.** A path is used or cached only when it has 20 levels, its bits
  spell the leaf index, its leaf is the membership's own rate commitment, it
  hashes (zerokit Poseidon) to its root, and that root is in the window
  (after one refresh). The zone and the allocation client check shape only.
- **Pending.** A membership the registry reports registered stays `pending`
  until the zone serves such a path for its leaf (the leaf index from
  `rln_lez_module.get_membership`, or the allocation grant); meanwhile
  `generate_proof` answers `not_ready`. The zone serves a fresh
  registration once its batch is adopted.
- **Refusals.** The client's `not_ready` and `unknown_membership` are
  `not_ready` here; `no_provider` (no service answered within its 8 s) is
  `provider_failure`.
- **Depth.** The circuit is zerokit's built-in depth-20 circuit; proofs of a
  0.20.x node (depth 10) do not verify here, nor the reverse. RLN 0.5 runs on
  new registries.

A call sets the registries it names and leaves every other registry's
configuration in force: an object entry sets its registry's values (absent
fields take this call's defaults); a plain string pins this call's defaults
for a registry nothing has configured yet and leaves a configured one
alone; the instance defaults (`epoch_size_sec` / `max_epoch_gap` at the top
level) apply to registries no call has named. Consumers sharing one
instance therefore compose: delivery's `{"epoch_size_sec":600,"registries":["D"]}`
after a host's `{"epoch_size_sec":600,"registries":["D",{"registry_id":"M","epoch_size_sec":10,"max_epoch_gap":3}]}`
leaves M at 10 s. To move a configured registry, name it with an object.
Provisioning (on unless `"provision":false`) covers every registry in force,
each at its own rate; a registry that already holds a membership stands the
pass down at once.

The pass asks a membership allocator before it pays (the RLN Membership
Allocation Protocol through `membership_allocation_client_module`, over that
module's own libp2p node) and falls back to the funded registration when
nothing was granted, recording why as `provisioning.fallback_reason`. Which
allocator is the registry's `allocator` setting, top level for every
registry the call names or on an entry:

- **No key: the default.** Discovery with `auth_type` `peer-any`: the
  allocators advertising the (registry, `peer-any`) pair through libp2p
  service discovery. A host only names its registries. The default looks
  first (one `discover`) and sends a request only when an allocator is
  listed, so a miss mints no record and no credential. An allocator has to
  verify `peer-any` to be found; an open one is not.
- **A block:**
  `{"discover"?,"peer_id"?,"multiaddr"?,"auth_type"?,"auth_payload"?|"auth_provider"?,"auth_args"?,"bootstrap_peers"?}`,
  the delegated vocabulary of `register_membership`: discovered allocators
  first (`discover`, default true; `{}` is discovery alone, for an open
  allocator), then the configured `peer_id`+`multiaddr` pair. The request
  names the registry, so one allocator covers several.
- **`null`:** the funded registration alone.

The host arranges nothing for discovery. Each `logos` network (the registry
id's reference) has built-in bootstrap peers in
`rust-lib/allocator-networks.json`, and a block's own `bootstrap_peers`
replace them. They travel with every `discover` and `request`: the
allocation client (`membership_allocation_client_module` ≥ 0.3.0) brings a
libp2p node of its own up on them; since 0.3.3 it stays up for the life of the
process. It does not use `libp2p_module` and does not read `LIBP2P_MODULE_CONFIG`, so a
host's own libp2p node and the order of start do not matter. A network with
no listed peer answers "discovery unavailable", and the funded registration
starts at once.

A deployment on a network the built-in table does not list (a local chain,
a test fleet) names its peers in the environment variable
`RLN_ALLOCATOR_NETWORKS`: a table in the format of
`allocator-networks.json`, inline JSON or a file path. Its entries replace
the built-in ones by `reference`, and an entry with no peer turns discovery
off for that network. The variable is read each time a registry's allocator
is resolved: at every `start()` that names the registry, and at
`ensure_membership` or `register_membership` for a registry no start named.
A table written after the module loaded counts from the next such call, and
a registry keeps the peers its last `start()` resolved.

A discovery miss — the allocation client's failure of kind `no_provider`
with `discovery` `none_advertising` or `not_joined` — does not end the
asking when `discover` is on. The pass probes the allocation client's
`discover` (a lookup: no credential, no request) every 60 s
(`DISCOVERY_RETRY_SECS`) while the payer account is unfunded and, when
funds are already there, once at the 60 s mark before paying; the allocator
is asked only when a probe lists a candidate, and a grant ends the pass and
clears `fallback_reason`. Until then `fallback_reason` is the failed
request's `allocation_failed: <text>` or the probe's `discovery not joined
(N peers)` / `discovery: no allocator yet (N peers)`, prefixed with the
allocator's description. A probe answered `no_provider`, or a request that
fails with anything but a discovery miss, ends the probing for the pass; a
probe that could not be made is repeated at the next interval. A pinned
pair with `discover:false` is never probed. Registrations go out one
registry at a time: the pass holds until each has left `pending` before
submitting the next, because two submits from one payer in flight together
share a nonce and the second is dropped silently. There is no default-scope
key: every other method takes its `(registry_id, rln_identifier_hex)` scope
explicitly. `stop()` tears the maintenance workers down: sleeping workers
join within a ~200 ms grace; a worker blocked in one in-flight registry
read (≤80 s) is detached and self-exits after that single read without
scheduling further work — the one bounded deviation from the spec's
"cancelled cleanly". `start()` respawns and reconfigures — both idempotent.
