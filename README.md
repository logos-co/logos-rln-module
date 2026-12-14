# logos-rln-module — the RLN Module (Rust)

`rln_module`, built on logos-rust-sdk /
logos-module-builder. Implements the RLN Module API (RLN-API) and the
RLN-MEMBERSHIP-MANAGEMENT spec (logos-lips `docs/anoncomms/raw/`): a
registry-agnostic API that manages RLN memberships — registration,
persistence, lifecycle — **and** generates and verifies RLN rate-limit
proofs on behalf of consuming services. Every call is scoped by a
`MembershipScope` (CAIP-10 `registry_id` + 32-byte `rln_identifier`).

Identity credentials are generated inside the module at `register`,
persisted encrypted, and used only inside `generate_proof` — the identity
secret never crosses the module boundary. Proof crypto is zerokit `rln`
(stateless, its built-in depth-20 circuit) in-crate; the lez-rln registry
provider (the `logos` CAIP-10 namespace) stays a wire client of the lez module
[`logos-rln-lez-module`](https://github.com/logos-co/logos-rln-lez-module) for chain access (PDA
derivation, chain time, tx submission, membership state). The registry keeps no
Merkle tree (RLN 0.5): its RLN zone builds the depth-20 tree from the registry's
events, and the module reads the valid roots and its own Merkle path from a zone
service (`/logos/rln/zone-query/1.0.0`) through `membership_allocation_client_module`,
which also carries delegated registration with the module's own commitment. No
rln-layouts / risc0 dependencies.

A host names registries and nothing else: provisioning asks the registry network's membership
allocators first (discovery, auth vector `peer-any`) and pays for the registration itself when none
grants. `rust-lib/allocator-networks.json` lists each network's bootstrap peers; `"allocator": null`
in `start()` turns the asking off, a block replaces the default.

## Spec surface → wire methods

The RLN-API C surface maps 1:1 onto module methods (single-string args,
JSON replies; `scope` = the `registry_id` + `rln_identifier_hex` arg pair):

| Spec | Method |
|---|---|
| `start(config)` / `stop()` | `start(config_json)` / `stop()` |
| `register(scope, options)` | `register(registry_id, rln_identifier_hex, options_json)` — `options_json` is the spec `RegistryOptions` array of `{"key","value"}` string pairs (`rate_limit` rides there; default 100) |
| `get_membership_state(scope)` | `get_membership_state(registry_id, rln_identifier_hex)` — `"unknown"` carries a `provisioning` object (structured funding fields on `awaiting_funding`) while provisioning runs |
| provisioning, one registry (helper) | `ensure_membership(registry_id, options_json)` — `start()`'s registry-wide provisioning for a ui_qml caller (`start` is a `result` method and nulls through the QML bridge); `options_json` carries only `rate_limit`. See `docs/intents.md` |
| `generate_proof(scope, signal, timestamp)` | `generate_proof(registry_id, rln_identifier_hex, signal_hex, timestamp)` |
| `validate_proof(scope, signal, timestamp, proof)` | `validate_proof(registry_id, rln_identifier_hex, signal_hex, timestamp, proof_json)` |
| pre-hashed signal (wire extension) | `generate_proof_prehashed(registry_id, rln_identifier_hex, signal_hash_hex, timestamp)` / `validate_proof_prehashed(…, signal_hash_hex, timestamp, proof_json)` — `signal_hash_hex` = `hash_to_field_le(signal)` as 32-byte LE hex (the reply's `share_x`), so a consumer ships 32 bytes instead of the payload; computed by [`rust-lib/rln-signal`](rust-lib/rln-signal) or librln's `ffi_hash_to_field_le` |
| `get_epoch_quota(scope, timestamp)` | `get_epoch_quota(registry_id, rln_identifier_hex, timestamp)` |
| registry parameters read (optional ext.) | `get_registry_parameters(registry_id, rln_identifier_hex)` |
| membership state subscriptions (optional ext.) | `event membership_state_changed(registry_id, rln_identifier, membership_hash, state, previous)` — see `docs/wire-binding.md` |
| `RlnErrorKind` | the `class` field of every typed error object: `not_ready` \| `transient` \| `budget_exhausted` \| `permanent` |

A validator that only checks messages calls `start` + `validate_proof` and
never registers or unlocks anything. The pinned wire constructions
(`external_nullifier = poseidon(hash_to_field_le(epoch[32]),
hash_to_field_le(rln_identifier))`, where `epoch[32]` is the epoch index as
a 32-byte little-endian integer matching logos-delivery's `toEpoch`;
`x = hash_to_field_le(signal)`, whose one definition is the
[`rln-signal`](rust-lib/rln-signal) crate; and the
zerokit-canonical `RateLimitProof` bytes) are frozen by
`proof::tests::frozen_interop_vectors`.

The full contract for a consumer-side shim — reply shapes, the error `class`
quartet, state-string mapping, both accepted proof shapes, per-method time
budgets, option keys — is [`docs/wire-binding.md`](docs/wire-binding.md).

## Layout

- `metadata.json` — module manifest: `codegen.rust` drives
  logos-module-builder (lidl scaffold + typed `rln_lez_module` client
  + Qt cdylib glue).
- `rust-lib/rln_module.lidl` — the module contract
  (19 methods; reply/error conventions documented in the header).
- `rust-lib/rln-signal/` — the signal binding `x = hash_to_field_le(signal)`
  as a standalone crate (own lock, excluded from the rust-lib workspace):
  the module links it, and a C/Nim consumer links its `staticlib` + header
  to pre-hash for the `_prehashed` methods. `nix build .#rln-signal`.
- `rust-lib/deps/rln_lez_module.lidl` — hand-maintained dependency
  contract (the consumed subset of the lez module's wire, 7.0.0), wired via
  `dependency_overrides`; `tools/check-dep-lidl.sh` compares it with the
  lez module's own contract. `rust-lib/deps/membership_allocation_client_module.lidl`
  is a verbatim copy of the allocation client's generated contract (0.4.0),
  which the same script diffs.
- `rust-lib/src/lib.rs` — module impl: dispatch glue, error envelope,
  register/proof orchestration, start/stop lifecycle.
- `rust-lib/src/proof.rs` — the RLN proof engine over zerokit (stateless,
  zerokit's built-in depth-20 graph and zkey): in-module identity generation,
  witness assembly, generate/verify, the canonical `RateLimitProof`
  serialization, the frozen interop vectors, and the Poseidon helpers a zone
  path is checked with (`rate_commitment`, `merkle_root`).
  It keeps one in-memory partial proof per membership so a repeat proof only
  runs `finish_proof`. Proving at depth 20 takes about 0.25 s in a release
  build on an Apple-silicon Mac (0.17 s partial + 0.09 s finish; a cached
  partial leaves the finish); `proof::tests::proving_time_at_depth_20`
  measures it.
- `rust-lib/src/zone.rs` — the `logos` namespace's tree source: the
  allocation client's `zone_roots` and `zone_merkle_proof`, sent the
  registry's config account, its bootstrap peers and the zone service
  `start()` named for it, and their refusals (`not_ready`,
  `unknown_membership` → `not_ready`; `no_provider` → `provider_failure`).
- `rust-lib/src/tree.rs` — the zone's roots and paths, and the path check:
  20 levels, bits spelling the leaf index, the membership's own leaf, the
  Poseidon hash to the root.
- `rust-lib/src/rate_limit.rs` — epoch derivation + per-(rln_identifier,
  epoch) `message_id` allocation. The store fsync-durably persists an
  allocation BEFORE the proof is returned, and keeps a persisted MONOTONE
  floor + epoch-size binding, so neither a crash, a backwards wall clock,
  nor a reconfigured `max_epoch_gap`/`epoch_size_sec` can reissue a spent
  slot (reuse would leak the identity secret via the Shamir shares) — the
  allocator answers `permanent` instead.
- `rust-lib/src/roots.rs` — the valid-root window: the zone's newest 5
  valid roots, cut after the newest root whose batch removed a leaf (that
  root stays, older ones are invalid). A background-refreshed per-registry
  cache (10s tick; >60s-stale, a zone answering `not_ready` or one with no
  valid root = cold) that `validate_proof` serves from with no zone access on
  the hot path; cold = `not_ready`, never a false reject. A path's root must
  be in it (after one refresh) before the path is cached or used.
- `rust-lib/src/registry_id.rs` — CAIP-10 parse/canonicalize +
  `membership_hash` (the spec's SHA256 construction; frozen test vector).
- `rust-lib/src/sealed_store/` — the keystore: Argon2id → HKDF sub-keys →
  XChaCha20-Poly1305-sealed credentials with identity-binding AAD, an O(1)
  password verifier, per-membership + root-MAC'd allocation counters, and
  fsync-atomic 0600 file I/O. One file per trust class; the format and its
  frozen canonical encodings are documented in `docs/keystore-format.md`.
- `rust-lib/src/lifecycle.rs` — the storage-agnostic membership state
  machine: the frozen wire-state enum, merged-state view (pending→failed
  confirmation window, erased inference), change-gated transition events,
  submit-error recording policy.
- `rust-lib/src/provider.rs` — the spec's Registry Provider Interface as a
  trait + namespace routing; the lez-rln provider drives the lez module through
  the SDK's generated typed client (`modules().rln_lez_module`,
  `*_async_with_timeout` twins with explicit per-call timeouts; fire-and-record
  async submission), plus the generated allocation client
  for delegated registration (`membership_allocation_client_module.request` driven with the
  module-generated commitment and the caller's auth-vector selection; the
  vector's producer module binds the auth payload to that commitment) and for
  zone queries (`zone_query`, which `zone.rs` drives).
  Every registry call first passes the network gate (`ensure_network`): the
  `logos` id's reference goes to the lez module's `use_network`,
  which binds an unconfigured wallet to that network from its
  built-in table; `start()` puts the configured networks to it in order
  (`select_networks`), and a registry on another network is refused
  `unknown_registry`.
- `rust-lib/src/poller.rs` — confirmation + lifecycle poller: 15s-tick
  detached thread; pending→active with authoritative leaf/rate re-read once
  the zone serves a checked path for that leaf (until then the record stays
  pending with the leaf recorded), or pending→failed past the 300s window
  when the registry does not hold it; 60s non-terminal state refresh with
  erased inference. That same 60s pass also refreshes each usable
  membership's Merkle proof path into `path_cache.rs`, so `generate_proof`
  normally serves it with zero zone I/O. Before publishing a refreshed
  path it rebuilds that membership's cached partial proof.
- `rust-lib/src/select.rs` — spec `select()`: active/grace_period
  candidates only, by_hash / highest_rate_limit / round_robin (rotation
  state per (registry_id, rln_identifier) scope). Returns the PUBLIC view
  only — no method releases the plaintext credential.
- `rust-lib/src/wallet_home.rs` — `provision_wallet_home()`: stakes out
  `<instance_persistence_path>/wallet-home/` with a write-once
  wallet_config.json so sandboxed UIs get wallet files without touching the
  filesystem; storage.json creation stays the wallet module's job.
- `rust-lib/src/keychain.rs` — `unlock_keystore_auto()` /
  `remember_keystore_password()`: macOS-Keychain-backed silent unlock via
  the `security` CLI (stdin batch writes — the secret never hits argv; no
  secret is ever invented over a provisioned store; the reply releases the
  secret only on the fresh provision that created it).
  Injectable backend seam; cargo tests never touch the live keychain.
- `rust-lib/generated/provider_gen.rs` — gitignored scaffold the nix build
  regenerates; for local `cargo check`/tests, materialise it (plus the
  staged SDK source) with:
  `nix run .#generate`

## Design constraints

- **Persistence path is mandatory.** The keystore lives in
  `<instance_persistence_path>/` as three files — `rln_sealed.json`
  (encrypted credentials + header), `rln_allocations.json` (authenticated
  counters), `rln_cache.json` (registry-healed cache) — one per trust
  class (`docs/keystore-format.md`). If the host provides no path, keystore
  ops fail with an `internal` error — there is deliberately no cwd
  fallback (a keystore in an unknown directory is worse than a hard error).
  A pre-0.6.0 `rln_keystore.json` is refused with guidance, never read or
  migrated.
- **Unlock model.** Reads, lifecycle polling, selection, `get_epoch_quota`,
  and `validate_proof` never need the password (identity/cache/counter
  plaintext is locked-readable; verification uses no credential at all).
  An unlocked keystore is required to `register` a fresh scope (seals the
  freshly generated credential) and to `generate_proof` (unseals it
  in-module for the witness); a live-scope re-register short-circuits and
  works locked. The first unlock on an unprovisioned directory provisions the
  header (trust-on-first-use) and freezes the stored verifier; from then on
  (even with zero credentials) unlock is exactly one Argon2id run checked
  in constant time against that verifier, independent of entry count.
  **Custody default is module-owned (full-lazy)**: at init the module
  resumes or self-provisions its own random password
  (`rln_autounlock.secret`, 0600, in the store dir — see
  `docs/keystore-format.md`), so a headless host needs ZERO unlock calls;
  `LOGOS_RLN_DISABLE_AUTO_UNLOCK=1` opts a deployment back into
  user-password custody — it gates module init AND refuses
  `unlock_keystore_auto()` — and an already provisioned store with no
  stored secret is never adopted (stays locked until manual unlock),
  whether or not it holds credentials yet.
  File-mode custody trades at-rest confidentiality down to filesystem
  ACLs; the OS keychain (macOS) and a manual password are the stronger
  modes.
- **Slot allocation is persist-before-issue, and the allocator is
  monotonic.** `generate_proof` durably records the `(rln_identifier, epoch,
  message_id)` allocation before the proof leaves the module (fsync'd write —
  power-loss-safe, not merely crash-safe, on filesystems that support fsync;
  mounts that cannot sync warn loudly and degrade to crash-safe); two proofs
  on one slot reconstruct the identity secret, so a crash may waste a slot
  but never double-spends one. A persisted, monotonically non-decreasing floor (plus an epoch-size
  binding) refuses — `permanent` — any epoch a backwards clock step, a
  widened `max_epoch_gap`, or a changed `epoch_size_sec` would otherwise
  re-admit after its rows were pruned; recovery from a deliberate epoch-size
  change is a fresh registration. The epoch-size binding is adopted per
  membership at its first reservation. The allocation counters are
  authenticated from birth: attributable tamper quarantines that
  membership, unattributable tamper fails closed and quarantines every
  membership (`docs/keystore-format.md` specifies the format, the tamper
  taxonomy, and the accepted limits). One process per persistence path is
  enforced with an exclusive lock on `rln_keystore.lock`, failing closed;
  the lock is advisory, so network/shared-volume filesystems that don't
  honor OS file locks must enforce single-process at the deployment layer.
  The no-reissue guarantee is likewise per keystore INSTANCE: copying the
  keystore files to a second device forks the allocation counters, and
  concurrent use of both copies discloses the identity secret; migrate a
  keystore by moving it, never by copying. `budget_exhausted` when the
  epoch's `rate_limit` slots are gone.
- **Verification is hot-path-only.** `validate_proof` reads the locally
  maintained valid-root window and performs zero registry or zone calls; a
  cold or stale window answers `not_ready` rather than serving a false reject.
  `start` warms the windows of its configured registries. A warm window
  missing the proof's root answers `invalid` and nudges the background
  refresher (at most once per 2 s) for one immediate refresh, so a
  just-published root resolves on the caller's retry.
- **A zone path is checked before use.** The zone service and the allocation
  client check a path's shape only. This module uses or caches it only when
  it has 20 levels, its bits spell the leaf index, its leaf is the
  membership's own `poseidon(id_commitment, rate_limit)`, it hashes to its
  root, and that root is in the window.
- **Depth 20, new registries.** A proof from a 0.20.x node (depth 10 lifted to
  20 through a padded path) does not verify here, nor the reverse; RLN 0.5
  runs on new registries, so the two populations do not meet.
- **Wire conventions.** Every reply is a compact JSON object (alphabetical
  keys); failures are `{"error":{"class":…,"kind":…,"message":…}}` —
  switch on `class`, log `kind`. The lez module's `""`-on-error
  convention is NOT used here.
- **Provisional leaf_index.** `register` returns the provider's pre-submit
  estimate (or the allocation grant's); the authoritative value is
  `rln_lez_module.get_membership`'s, the membership's own leaf, re-read at
  the pending→active transition (spec MUST). That transition waits until the
  zone serves a checked path for the leaf, so a membership reports `pending`
  and `generate_proof` answers `not_ready` until its batch is adopted.
  Consumers needing the leaf for proofs should read it after the membership
  reports `active`.

## Staged sources (not committed)

mkLogosModule's `rustCrateSrc` stages only the crate dir plus
`logos-rust-sdk-src` into the nix sandbox:

- `logos-rust-sdk-src/` — logos-co/logos-rust-sdk at the rev this flake's
  `logos-module-builder` input pins (`flake.lock`), not a local variable.
  Bare `cargo build/test/clippy` in `rust-lib/` need it materialised too —
  see below.

Refresh (also regenerates `rust-lib/generated/provider_gen.rs`) with:

```sh
nix run .#generate
```

## Build

```sh
nix build 'path:.#default'   # plugin: result/lib/rln_module_plugin.dylib
nix build 'path:.#lgx'       # .lgx bundle
```

## Tests

```sh
cd rust-lib && cargo test
```

Covers: CAIP-10 canonicalization vectors, the frozen membership_hash
vector, the sealed-store adversarial matrix (seal/unseal + AAD tamper,
counter tamper/splice/deletion, crash-window and concurrency storms,
persist-failure waste-not-reissue), the canonical-encoding golden vectors,
the merged-state matrix, the empty-store verifier flow, and the zone path:
the window cut at a removal, the path checks, pending until the zone serves
the leaf, and depth-20 proofs against a tree built in the test
(`test_support::TestTree`; the zone is faked as the allocation client's
replies). Tests derive keys with reduced Argon2id parameters, so the suite
runs in under two minutes.

### End-to-end registration

The chain-facing e2e — the real module stack (wallet → rln → membership) in
a logoscore daemon, a PAID registration and a full proof loop against a
live chain, plus the R2/R4 architecture diagnostics — lives in
[logos-rln-e2e](https://github.com/logos-co/logos-rln-e2e) as the
`register` scenario. `./run.sh register --target local` there boots a local
sequencer and runs it with zero external infra; `--target testnet` drives
the deployed registry.

`get_registry_parameters` returns the effective `epoch_size_sec` and
`max_epoch_gap` for the requested registry, including per-registry overrides.
Consumers can check both before accepting traffic.
