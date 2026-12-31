use std::sync::Arc;

use crate::config::epoch_params_for;
use crate::error::{ApiError, ErrorKind};
use crate::lifecycle::MembershipState;
use crate::nullifier_log;
use crate::ok_json;
use crate::path_cache;
use crate::proof;
use crate::rate_limit;
use crate::registry_id;
use crate::roots;
use crate::scope::{backend_of, parse_scope, records_for_registry, scope_candidates};
use crate::sealed_store::store::Store;
use crate::select;
use crate::tree::TreeSource;
use crate::util::now_unix;
use crate::views;

pub(crate) fn proof_error(e: proof::ProofError) -> ApiError {
    match e {
        proof::ProofError::BadInput(m) => ApiError::new(ErrorKind::InvalidArgument, m),
        proof::ProofError::Engine(m) => ApiError::new(ErrorKind::Transient, m),
    }
}

pub(crate) fn generate_proof_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    signal_hex: &str,
    timestamp: &str,
) -> Result<serde_json::Value, ApiError> {
    generate_proof_with(
        store,
        registry_id_raw,
        rln_identifier_hex,
        SignalArg::Raw(signal_hex),
        timestamp,
    )
}

#[derive(Clone, Copy)]
pub(crate) enum SignalArg<'a> {
    Raw(&'a str),
    Prehashed(&'a str),
}

impl SignalArg<'_> {
    pub(crate) fn resolve(self) -> Result<rln_signal::Fr, ApiError> {
        match self {
            SignalArg::Raw(hex) => registry_id::hex_to_vec(hex)
                .map(|bytes| proof::signal_to_x(&bytes))
                .ok_or_else(|| ApiError::new(ErrorKind::InvalidArgument, "signal must be hex")),
            SignalArg::Prehashed(hex) => proof::x_from_hash_hex(hex).map_err(|_| {
                ApiError::new(
                    ErrorKind::InvalidArgument,
                    "signal_hash must be the 32-byte LE hex of a canonical field element",
                )
            }),
        }
    }
}

pub(crate) fn generate_proof_with(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    signal: SignalArg<'_>,
    timestamp: &str,
) -> Result<serde_json::Value, ApiError> {
    let (registry, rln_identifier, rln_id_hex) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let backend = backend_of(&registry)?;
    let (epoch, size, gap, now_epoch) = fresh_epoch_for(&registry.canonical, timestamp)?;
    let x = signal.resolve()?;

    roots::track(&registry);

    let store = store?;
    let records = records_for_registry(&store, &registry);
    let candidates = scope_candidates(&records, &rln_id_hex);
    let selected = match select::select(
        &candidates,
        (&registry.canonical, &rln_id_hex),
        &select::Selector::None,
    ) {
        Err(e)
            if e.kind == ErrorKind::NoUsableMembership
                && candidates
                    .iter()
                    .any(|r| !r.quarantined && r.cache.state == MembershipState::Pending) =>
        {
            return Err(ApiError::new(
                ErrorKind::NotReady,
                "the membership is pending: its registration is not confirmed yet, or the RLN \
                 zone does not serve its leaf yet; retry",
            ))
        }
        selected => selected?,
    };
    let hash = selected.hash.as_str();
    let record = store.membership(hash).ok_or_else(|| {
        ApiError::new(ErrorKind::UnknownMembership, "selected membership vanished")
    })?;
    let leaf_index = record.cache.leaf_index.ok_or_else(|| {
        ApiError::new(
            ErrorKind::UnknownMembership,
            "the selected membership carries no leaf_index",
        )
    })?;
    let rate_limit = record.cache.rate_limit.unwrap_or(0);

    let eviction_mark = proof::eviction_mark(hash);
    let mut credential = store.unseal_credential(hash)?;

    let member = Member {
        registry: &registry,
        hash,
        leaf_index,
        id_commitment_hex: &record.identity.identity_commitment,
        rate_limit,
    };
    let served = match path_cache::hit(hash, leaf_index) {
        Some(path) => path,
        None => member.fill(backend.tree)?,
    };
    // Before a message id is reserved: a cached root that has left the
    // accepted window is refreshed once, and still-stale is not_ready.
    let served = refresh_if_root_left_window(&member, backend.tree, served)?;

    let retain_floor = now_epoch.saturating_sub(gap);
    let message_id =
        store.reserve_message_id(hash, &rln_id_hex, epoch, retain_floor, rate_limit, size)?;

    let material = proof::WitnessMaterial {
        membership_hash: hash.to_string(),
        identity_secret_hash_hex: std::mem::take(&mut credential.identity_secret_hash),
        rate_limit,
        message_id,
        path_elements_hex: served.path_elements_hex,
        path_indices: served.path_indices,
        path_version: served.version,
        eviction_mark,
    };
    let rlp = proof::generate(&material, x, epoch, &rln_identifier).map_err(proof_error)?;

    let mut out = rlp.to_json();
    if let Some(obj) = out.as_object_mut() {
        obj.insert("message_id".to_string(), message_id.into());
        obj.insert("epoch_index".to_string(), epoch.into());
        obj.insert("membership_hash".to_string(), hash.into());
        obj.insert("proof_canonical".to_string(), rlp.canonical_hex().into());
        obj.insert(
            "reservation".to_string(),
            serde_json::json!({
                "registry_id": registry.canonical,
                "rln_identifier": rln_id_hex,
                "membership_hash": hash,
                "epoch": epoch,
                "message_id": message_id,
            }),
        );
    }
    Ok(out)
}

/// True when a warm window is known and does not contain `root`. No stored
/// root, or no window yet, keeps today's behaviour: prove with the path.
fn root_left_window(canonical: &str, root: Option<[u8; 32]>) -> bool {
    match root {
        Some(root) => roots::window(canonical).is_some_and(|window| !window.contains(&root)),
        None => false,
    }
}

/// The membership a proof is generated for, as its path is fetched.
struct Member<'a> {
    registry: &'a registry_id::CanonicalRegistryId,
    hash: &'a str,
    leaf_index: u64,
    id_commitment_hex: &'a str,
    rate_limit: u64,
}

impl Member<'_> {
    /// Fetch, check and publish the zone's path for this membership's leaf.
    fn fill(&self, tree: &dyn TreeSource) -> Result<path_cache::ServedPath, ApiError> {
        let leaf = path_cache::member_leaf(self.id_commitment_hex, self.rate_limit)?;
        path_cache::fill_path_cache(self.registry, self.hash, self.leaf_index, &leaf, tree)?;
        path_cache::hit(self.hash, self.leaf_index)
            .ok_or_else(|| ApiError::internal("path cache: fetched path vanished before use"))
    }
}

/// Refill once when the cached root has left the accepted-root window, then
/// re-check the window. Still outside: a retryable error, and the caller has
/// not reserved a message id.
fn refresh_if_root_left_window(
    member: &Member<'_>,
    tree: &dyn TreeSource,
    mut served: path_cache::ServedPath,
) -> Result<path_cache::ServedPath, ApiError> {
    let canonical = &member.registry.canonical;
    if !root_left_window(canonical, served.root) {
        return Ok(served);
    }
    served = member.fill(tree)?;
    if root_left_window(canonical, served.root) {
        return Err(ApiError::new(
            ErrorKind::NotReady,
            "membership root is outside the accepted-root window; retry",
        ));
    }
    Ok(served)
}

/// Rebuild a membership's cached partial proof for `path` when its fingerprint
/// changed, so the next `generate_proof` only finishes it. The fingerprint is
/// hashed once and passed through. A locked keystore is not an error (nothing
/// to warm). Returns whether a new partial was stored.
pub(crate) fn warm_prepared(
    store: &Store,
    hash: &str,
    rate_limit: u64,
    path: &path_cache::PreparedPath,
) -> Result<bool, ApiError> {
    if rate_limit == 0 {
        return Ok(false);
    }
    let fingerprint =
        proof::partial_fingerprint(rate_limit, &path.path_elements_hex, &path.path_indices);
    if proof::partial_matches(hash, &fingerprint) {
        // Already current: only advance the slot's generation. No unseal.
        proof::adopt_path_version(hash, &fingerprint, path.version);
        return Ok(false);
    }
    let eviction_mark = proof::eviction_mark(hash);
    let mut credential = match store.unseal_credential(hash) {
        Ok(credential) => credential,
        Err(e) if e.kind == ErrorKind::Locked => return Ok(false),
        Err(e) => return Err(e),
    };
    let material = proof::WitnessMaterial {
        membership_hash: hash.to_string(),
        identity_secret_hash_hex: std::mem::take(&mut credential.identity_secret_hash),
        rate_limit,
        message_id: 0,
        path_elements_hex: path.path_elements_hex.clone(),
        path_indices: path.path_indices.clone(),
        path_version: path.version,
        eviction_mark,
    };
    proof::warm_with_fingerprint(&material, fingerprint).map_err(proof_error)
}

pub(crate) fn epoch_of_timestamp(timestamp: &str, epoch_size_sec: u64) -> Result<u64, ApiError> {
    Ok(rate_limit::current_epoch(
        timestamp.trim().parse::<u64>().map_err(|_| {
            ApiError::new(
                ErrorKind::InvalidArgument,
                "timestamp must be a Unix-seconds integer",
            )
        })?,
        epoch_size_sec,
    ))
}

pub(crate) fn epoch_in_window(epoch: u64, now_epoch: u64, gap: u64) -> bool {
    (now_epoch.saturating_sub(gap)..=now_epoch.saturating_add(gap)).contains(&epoch)
}

pub(crate) fn fresh_epoch_for(
    registry: &str,
    timestamp: &str,
) -> Result<(u64, u64, u64, u64), ApiError> {
    let (size, gap) = epoch_params_for(registry)?;
    let epoch = epoch_of_timestamp(timestamp, size)?;
    let now_epoch = rate_limit::current_epoch(now_unix(), size);
    if !epoch_in_window(epoch, now_epoch, gap) {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "timestamp is outside the acceptable epoch window (now ± max_epoch_gap)",
        ));
    }
    Ok((epoch, size, gap, now_epoch))
}

pub(crate) fn epoch_binding_holds(
    carried: Option<u64>,
    bound: &[u8; 32],
    rln_identifier: &[u8; 32],
    expected_epoch: u64,
    now_epoch: u64,
    gap: u64,
) -> bool {
    epoch_in_window(expected_epoch, now_epoch, gap)
        && carried.is_none_or(|e| e == expected_epoch)
        && proof::expected_external_nullifier(expected_epoch, rln_identifier) == *bound
}

const DEFAULT_HISTORICAL_TOLERANCE_SEC: u64 = 20;
const MAX_HISTORICAL_TOLERANCE_SEC: u64 = 3_600;
const DEFAULT_HISTORICAL_ROOT_WINDOW: u32 = 5;
const MAX_HISTORICAL_ROOT_WINDOW: u32 = 64;
const DEFAULT_HISTORICAL_MAX_AGE_SEC: u64 = 172_800; // 2 days
const MAX_HISTORICAL_MAX_AGE_SEC: u64 = 30 * 86_400; // 30 days
const MAX_BATCH_ITEMS: usize = 512;
const MAX_BATCH_FALLBACK_FETCHES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValidateMode {
    Live,
    Historical {
        tolerance_sec: u64,
        root_window_size: u32,
        max_age_sec: u64,
    },
}

impl ValidateMode {
    pub(crate) fn parse(options_json: &str) -> Result<Self, ApiError> {
        let trimmed = options_json.trim();
        if trimmed.is_empty() {
            return Ok(ValidateMode::Live);
        }
        let value: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("options_json: {e}")))?;
        let obj = value.as_object().ok_or_else(|| {
            ApiError::new(ErrorKind::InvalidArgument, "options_json must be an object")
        })?;
        let mode_str = match obj.get("mode") {
            None | Some(serde_json::Value::Null) => "live",
            Some(serde_json::Value::String(s)) => s.as_str(),
            Some(_) => {
                return Err(ApiError::new(
                    ErrorKind::InvalidArgument,
                    "options_json.mode must be a string ('live' or 'historical')",
                ));
            }
        };
        match mode_str {
            "live" => {
                for key in obj.keys() {
                    if key != "mode" {
                        return Err(ApiError::new(
                            ErrorKind::InvalidArgument,
                            format!(
                                "options_json: unknown or unsupported key '{key}' for live mode"
                            ),
                        ));
                    }
                }
                Ok(ValidateMode::Live)
            }
            "historical" => {
                for key in obj.keys() {
                    if !matches!(
                        key.as_str(),
                        "mode" | "tolerance_sec" | "root_window_size" | "max_age_sec"
                    ) {
                        return Err(ApiError::new(
                            ErrorKind::InvalidArgument,
                            format!("options_json: unknown key '{key}'"),
                        ));
                    }
                }
                let tolerance_sec = match obj.get("tolerance_sec") {
                    None | Some(serde_json::Value::Null) => DEFAULT_HISTORICAL_TOLERANCE_SEC,
                    Some(v) => v
                        .as_u64()
                        .filter(|n| *n <= MAX_HISTORICAL_TOLERANCE_SEC)
                        .ok_or_else(|| {
                            ApiError::new(
                                ErrorKind::InvalidArgument,
                                format!(
                                    "options_json.tolerance_sec must be 0 to {MAX_HISTORICAL_TOLERANCE_SEC}"
                                ),
                            )
                        })?,
                };
                let root_window_size = match obj.get("root_window_size") {
                    None | Some(serde_json::Value::Null) => DEFAULT_HISTORICAL_ROOT_WINDOW,
                    Some(v) => v
                        .as_u64()
                        .and_then(|n| u32::try_from(n).ok())
                        .filter(|n| (1..=MAX_HISTORICAL_ROOT_WINDOW).contains(n))
                        .ok_or_else(|| {
                            ApiError::new(
                                ErrorKind::InvalidArgument,
                                format!(
                                    "options_json.root_window_size must be 1 to {MAX_HISTORICAL_ROOT_WINDOW}"
                                ),
                            )
                        })?,
                };
                let max_age_sec = match obj.get("max_age_sec") {
                    None | Some(serde_json::Value::Null) => DEFAULT_HISTORICAL_MAX_AGE_SEC,
                    Some(v) => v
                        .as_u64()
                        .filter(|n| *n <= MAX_HISTORICAL_MAX_AGE_SEC)
                        .ok_or_else(|| {
                            ApiError::new(
                                ErrorKind::InvalidArgument,
                                format!(
                                    "options_json.max_age_sec must be 0 to {MAX_HISTORICAL_MAX_AGE_SEC}"
                                ),
                            )
                        })?,
                };
                Ok(ValidateMode::Historical {
                    tolerance_sec,
                    root_window_size,
                    max_age_sec,
                })
            }
            other => Err(ApiError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "options_json.mode: unknown mode '{other}' (expected 'live' or 'historical')"
                ),
            )),
        }
    }
}

fn slot_key_hex(external_nullifier: &[u8; 32], nullifier: &[u8; 32]) -> String {
    format!(
        "{}{}",
        registry_id::bytes_to_hex(external_nullifier),
        registry_id::bytes_to_hex(nullifier)
    )
}

fn parse_timestamp_sec(timestamp: &str) -> Result<u64, ApiError> {
    timestamp.trim().parse::<u64>().map_err(|_| {
        ApiError::new(
            ErrorKind::InvalidArgument,
            "timestamp must be a Unix-seconds integer",
        )
    })
}

#[cfg(test)]
pub(crate) fn validate_proof_impl(
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    signal_hex: &str,
    timestamp: &str,
    proof_json: &str,
) -> Result<serde_json::Value, ApiError> {
    validate_proof_with_options(
        registry_id_raw,
        rln_identifier_hex,
        SignalArg::Raw(signal_hex),
        timestamp,
        proof_json,
        "",
    )
}

#[cfg(test)]
pub(crate) fn validate_proof_with(
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    signal: SignalArg<'_>,
    timestamp: &str,
    proof_json: &str,
) -> Result<serde_json::Value, ApiError> {
    validate_proof_with_options(
        registry_id_raw,
        rln_identifier_hex,
        signal,
        timestamp,
        proof_json,
        "",
    )
}

struct ValidationContext<'a> {
    registry: &'a registry_id::CanonicalRegistryId,
    tree: &'a dyn TreeSource,
    rln_identifier: &'a [u8; 32],
    size: u64,
    gap: u64,
    mode: ValidateMode,
}

pub(crate) fn validate_proof_with_options(
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    signal: SignalArg<'_>,
    timestamp: &str,
    proof_json: &str,
    options_json: &str,
) -> Result<serde_json::Value, ApiError> {
    let mode = ValidateMode::parse(options_json)?;
    let (registry, rln_identifier, _) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let backend = backend_of(&registry)?;
    let (size, gap) = epoch_params_for(&registry.canonical)?;
    let x = signal.resolve()?;
    let proof_value: serde_json::Value = serde_json::from_str(proof_json)
        .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("proof_json: {e}")))?;
    let ctx = ValidationContext {
        registry: &registry,
        tree: backend.tree,
        rln_identifier: &rln_identifier,
        size,
        gap,
        mode,
    };
    validate_parsed_proof(&ctx, x, timestamp, proof_value, None, None)
}

fn validate_parsed_proof(
    ctx: &ValidationContext<'_>,
    x: rln_signal::Fr,
    timestamp: &str,
    mut proof_value: serde_json::Value,
    prefetched_roots: Option<&[crate::tree::HistoricalRoot]>,
    fallback_budget: Option<&mut usize>,
) -> Result<serde_json::Value, ApiError> {
    let registry = ctx.registry;
    let tree = ctx.tree;
    let rln_identifier = ctx.rln_identifier;
    let size = ctx.size;
    let gap = ctx.gap;
    let mode = ctx.mode;
    let ts_sec = parse_timestamp_sec(timestamp)?;
    let expected_epoch = rate_limit::current_epoch(ts_sec, size);
    let derive_external_nullifier =
        proof_value.get("root").is_some() && proof_value.get("external_nullifier").is_none();
    if derive_external_nullifier {
        proof_value["external_nullifier"] = serde_json::Value::String(registry_id::bytes_to_hex(
            &proof::expected_external_nullifier(expected_epoch, rln_identifier),
        ));
    }
    let rlp = proof::RateLimitProof::from_json(&proof_value).map_err(proof_error)?;
    let bound = rlp.external_nullifier();

    match mode {
        ValidateMode::Live => {
            let now_epoch = rate_limit::current_epoch(now_unix(), size);
            if !epoch_binding_holds(
                rlp.epoch(),
                &bound,
                rln_identifier,
                expected_epoch,
                now_epoch,
                gap,
            ) {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }

            roots::track(registry);
            let window = roots::window(&registry.canonical).ok_or_else(|| {
                ApiError::new(ErrorKind::NotReady, "valid-root window not warm yet; retry")
            })?;
            let slashed = roots::slashed_secrets_for(&registry.canonical);
            if proof::matches_slashed_secret(&rlp, &slashed) {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            if !window.contains(&rlp.root()) {
                roots::nudge();
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            if !proof::verify(&rlp, x, &window).map_err(proof_error)? {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }

            let retain_floor = now_epoch.saturating_sub(gap);
            let view = match nullifier_log::record_verified(
                &registry.canonical,
                size,
                expected_epoch,
                rlp.nullifier(),
                rlp.share_x(),
                rlp.share_y(),
                retain_floor,
            ) {
                nullifier_log::RecordOutcome::Fresh => views::VerdictReply::verdict("valid")
                    .with_slot_key(slot_key_hex(&bound, &rlp.nullifier())),
                nullifier_log::RecordOutcome::Duplicate => {
                    views::VerdictReply::verdict("duplicate")
                }
                nullifier_log::RecordOutcome::BelowFloor => views::VerdictReply::verdict("invalid"),
                nullifier_log::RecordOutcome::Collision { prior_x, prior_y } => {
                    let secret_bytes = proof::recover_identity_secret_bytes(
                        (prior_x, prior_y),
                        (rlp.share_x(), rlp.share_y()),
                    )
                    .map_err(proof_error)?;
                    roots::record_slashed_secrets(&registry.canonical, &[secret_bytes]);
                    views::VerdictReply::rate_limit_violation(registry_id::bytes_to_hex(
                        &secret_bytes,
                    ))
                }
            };
            let view = if derive_external_nullifier {
                view.with_external_nullifier(registry_id::bytes_to_hex(&bound))
            } else {
                view
            };
            ok_json(view)
        }
        ValidateMode::Historical {
            tolerance_sec,
            root_window_size,
            max_age_sec,
        } => {
            let now = now_unix();
            if ts_sec > now.saturating_add(tolerance_sec)
                || now.saturating_sub(ts_sec) > max_age_sec
            {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            if rlp.epoch().is_some_and(|e| e != expected_epoch)
                || proof::expected_external_nullifier(expected_epoch, rln_identifier) != bound
            {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            // Pre-network / pre-Groth16 O(1) check against already-known slashed secrets.
            let slashed = roots::slashed_secrets_for(&registry.canonical);
            if proof::matches_slashed_secret(&rlp, &slashed) {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            let ts_ms = ts_sec.saturating_mul(1_000);
            let tol_ms = tolerance_sec.saturating_mul(1_000);
            let (valid_roots, fetched) = if let Some(hist) = prefetched_roots {
                (
                    roots::valid_roots_for_timestamp(
                        hist,
                        ts_ms,
                        tol_ms,
                        root_window_size as usize,
                    ),
                    false,
                )
            } else {
                roots::historical_roots_for_budgeted(
                    registry,
                    tree,
                    ts_ms,
                    tol_ms,
                    root_window_size,
                    fallback_budget,
                )?
            };
            // Re-check against any newly fetched zone-reported slashed secrets.
            if fetched {
                let slashed_after = roots::slashed_secrets_for(&registry.canonical);
                if proof::matches_slashed_secret(&rlp, &slashed_after) {
                    return ok_json(views::VerdictReply::verdict("invalid"));
                }
            }
            if !valid_roots.contains(&rlp.root()) {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            if !proof::verify(&rlp, x, &valid_roots).map_err(proof_error)? {
                return ok_json(views::VerdictReply::verdict("invalid"));
            }
            let slot_key = slot_key_hex(&bound, &rlp.nullifier());
            let view = views::VerdictReply::verdict("valid").with_historical_fields(
                slot_key,
                registry_id::bytes_to_hex(&bound),
                registry_id::bytes_to_hex(&rlp.nullifier()),
                registry_id::bytes_to_hex(&rlp.share_x()),
                registry_id::bytes_to_hex(&rlp.share_y()),
            );
            ok_json(view)
        }
    }
}

fn parse_batch_item_timestamp(item: &serde_json::Value) -> Result<String, ApiError> {
    match item.get("timestamp") {
        Some(serde_json::Value::String(s)) => Ok(s.clone()),
        Some(serde_json::Value::Number(n)) => n.as_u64().map(|v| v.to_string()).ok_or_else(|| {
            ApiError::new(
                ErrorKind::InvalidArgument,
                "item.timestamp must be a Unix-seconds integer",
            )
        }),
        _ => Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "item.timestamp is required",
        )),
    }
}

fn parse_batch_item(
    idx: usize,
    item: &serde_json::Value,
) -> Result<(String, rln_signal::Fr, serde_json::Value), String> {
    if !item.is_object() {
        return Err(format!("items[{idx}] must be an object"));
    }
    let ts_str =
        parse_batch_item_timestamp(item).map_err(|e| format!("items[{idx}]: {}", e.message))?;
    let x = if let Some(hash_hex) = item
        .get("signal_hash_hex")
        .and_then(serde_json::Value::as_str)
    {
        SignalArg::Prehashed(hash_hex).resolve()
    } else if let Some(sig_hex) = item.get("signal_hex").and_then(serde_json::Value::as_str) {
        SignalArg::Raw(sig_hex).resolve()
    } else {
        Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "item needs signal_hex or signal_hash_hex",
        ))
    }
    .map_err(|e| format!("items[{idx}]: {}", e.message))?;
    let proof_value = match (item.get("proof"), item.get("proof_json")) {
        (Some(serde_json::Value::Object(o)), _) => serde_json::Value::Object(o.clone()),
        (Some(serde_json::Value::String(s)), _) | (_, Some(serde_json::Value::String(s))) => {
            serde_json::from_str(s).map_err(|e| format!("items[{idx}].proof: {e}"))?
        }
        _ => return Err(format!("items[{idx}] needs proof or proof_json")),
    };
    Ok((ts_str, x, proof_value))
}

pub(crate) fn validate_proofs_batch_impl(
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    items_json: &str,
    options_json: &str,
) -> Result<serde_json::Value, ApiError> {
    let mode = ValidateMode::parse(options_json)?;
    let (registry, rln_identifier, _) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let backend = backend_of(&registry)?;
    let (size, gap) = epoch_params_for(&registry.canonical)?;
    let items: Vec<serde_json::Value> = serde_json::from_str(items_json)
        .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("items_json: {e}")))?;
    if items.len() > MAX_BATCH_ITEMS {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            format!(
                "items_json holds {} items, max {MAX_BATCH_ITEMS}",
                items.len()
            ),
        ));
    }

    // In historical mode, prefetch the covering [min_ts - tol, max_ts + tol] range
    // in one zone_roots_range call (excluding future and expired timestamps so a
    // single bogus timestamp cannot blow up or poison the prefetch range).
    let mut prefetched_roots: Option<Vec<crate::tree::HistoricalRoot>> = None;
    if let ValidateMode::Historical {
        tolerance_sec,
        root_window_size,
        max_age_sec,
    } = mode
    {
        let now = now_unix();
        let mut bounds: Option<(u64, u64)> = None;
        for item in &items {
            if let Ok(ts_str) = parse_batch_item_timestamp(item) {
                if let Ok(ts_sec) = parse_timestamp_sec(&ts_str) {
                    if ts_sec <= now.saturating_add(tolerance_sec)
                        && now.saturating_sub(ts_sec) <= max_age_sec
                    {
                        bounds = Some(match bounds {
                            None => (ts_sec, ts_sec),
                            Some((lo, hi)) => (lo.min(ts_sec), hi.max(ts_sec)),
                        });
                    }
                }
            }
        }
        if let Some((min_ts, max_ts)) = bounds {
            let tol_ms = tolerance_sec.saturating_mul(1_000);
            let from_ms = min_ts.saturating_mul(1_000).saturating_sub(tol_ms);
            let to_ms = max_ts.saturating_mul(1_000).saturating_add(tol_ms);
            let fetch = roots::historical_roots_covering(
                &registry,
                backend.tree,
                from_ms,
                to_ms,
                root_window_size,
            )?;
            if !fetch.truncated {
                prefetched_roots = Some(fetch.roots);
            }
        }
    }

    let ctx = ValidationContext {
        registry: &registry,
        tree: backend.tree,
        rln_identifier: &rln_identifier,
        size,
        gap,
        mode,
    };
    let mut fallback_budget = MAX_BATCH_FALLBACK_FETCHES;
    let mut results = Vec::with_capacity(items.len());
    for (idx, item) in items.into_iter().enumerate() {
        let (ts_str, x, proof_value) = match parse_batch_item(idx, &item) {
            Ok(parsed) => parsed,
            Err(msg) => {
                results.push(serde_json::json!({
                    "verdict": "invalid",
                    "error": msg,
                }));
                continue;
            }
        };
        let verdict = match validate_parsed_proof(
            &ctx,
            x,
            &ts_str,
            proof_value,
            prefetched_roots.as_deref(),
            Some(&mut fallback_budget),
        ) {
            Ok(v) => v,
            Err(e) if e.kind == ErrorKind::InvalidArgument => serde_json::json!({
                "verdict": "invalid",
                "error": format!("items[{idx}]: {}", e.message),
            }),
            Err(e) => return Err(e),
        };
        results.push(verdict);
    }
    Ok(serde_json::json!({ "results": results }))
}

pub(crate) fn recover_secret_impl(
    proof_a_json: &str,
    proof_b_json: &str,
) -> Result<serde_json::Value, ApiError> {
    let val_a: serde_json::Value = serde_json::from_str(proof_a_json)
        .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("proof_a_json: {e}")))?;
    let val_b: serde_json::Value = serde_json::from_str(proof_b_json)
        .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("proof_b_json: {e}")))?;
    let proof_a = proof::RateLimitProof::from_json(&val_a).map_err(proof_error)?;
    let proof_b = proof::RateLimitProof::from_json(&val_b).map_err(proof_error)?;

    if proof_a.external_nullifier() != proof_b.external_nullifier()
        || proof_a.nullifier() != proof_b.nullifier()
    {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "proofs do not collide on (external_nullifier, nullifier)",
        ));
    }
    if proof_a.share_x() == proof_b.share_x() {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "proofs carry the same share_x (duplicate, not a rate-limit violation)",
        ));
    }
    proof::verify_shares_match_nullifier(&proof_a, &proof_b).map_err(proof_error)?;
    if !proof::verify_proof_stateless(&proof_a).map_err(proof_error)? {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "proof_a failed Groth16 verification",
        ));
    }
    if !proof::verify_proof_stateless(&proof_b).map_err(proof_error)? {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "proof_b failed Groth16 verification",
        ));
    }
    let secret_bytes = proof::recover_identity_secret_bytes(
        (proof_a.share_x(), proof_a.share_y()),
        (proof_b.share_x(), proof_b.share_y()),
    )
    .map_err(proof_error)?;
    roots::record_local_slashed_secret(secret_bytes);
    Ok(serde_json::json!({
        "recovered_secret": registry_id::bytes_to_hex(&secret_bytes),
        "external_nullifier": registry_id::bytes_to_hex(&proof_a.external_nullifier()),
        "nullifier": registry_id::bytes_to_hex(&proof_a.nullifier()),
    }))
}

pub(crate) fn get_epoch_quota_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    timestamp: &str,
) -> Result<serde_json::Value, ApiError> {
    let (registry, _, rln_id_hex) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    backend_of(&registry)?;
    let (epoch_index, size, ..) = fresh_epoch_for(&registry.canonical, timestamp)?;

    let store = store?;
    let records = records_for_registry(&store, &registry);
    let usable: Vec<_> = scope_candidates(&records, &rln_id_hex)
        .into_iter()
        .filter(|r| !r.quarantined && r.cache.state.is_usable())
        .collect();
    if usable.is_empty() {
        return ok_json(views::EpochQuotaView::new(epoch_index, 0, 0));
    }
    if usable.len() > 1 {
        return Err(ApiError::new(
            ErrorKind::AmbiguousSelection,
            "multiple memberships back this scope; use select_membership",
        ));
    }
    let record = &usable[0];
    let rate_limit = record.cache.rate_limit.unwrap_or(0);

    let remaining =
        store.remaining_budget(&record.hash, &rln_id_hex, epoch_index, rate_limit, size)?;
    ok_json(views::EpochQuotaView::new(
        epoch_index,
        rate_limit,
        remaining,
    ))
}

pub(crate) fn release_message_id_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    epoch: i64,
    message_id: i64,
) -> Result<serde_json::Value, ApiError> {
    let (registry, _, rln_id_hex) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    if epoch < 0 {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "epoch must be non-negative",
        ));
    }
    if message_id < 0 {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "message_id must be non-negative",
        ));
    }
    let epoch_u64 = epoch as u64;
    let message_id_u64 = message_id as u64;
    let (size, _gap) = epoch_params_for(&registry.canonical)?;
    let now_epoch = rate_limit::current_epoch(now_unix(), size);
    if epoch_u64 != now_epoch {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            format!("release_message_id requires the current epoch ({now_epoch}), got {epoch_u64}"),
        ));
    }

    let store = store?;
    let records = records_for_registry(&store, &registry);
    let candidates = scope_candidates(&records, &rln_id_hex);
    let selected = select::select(
        &candidates,
        (&registry.canonical, &rln_id_hex),
        &select::Selector::None,
    )?;
    let hash = selected.hash.as_str();
    let record = store.membership(hash).ok_or_else(|| {
        ApiError::new(ErrorKind::UnknownMembership, "selected membership vanished")
    })?;
    let rate_limit = record.cache.rate_limit.unwrap_or(0);
    let remaining = store.release_message_id(
        hash,
        &rln_id_hex,
        epoch_u64,
        message_id_u64,
        rate_limit,
        size,
    )?;
    Ok(serde_json::json!({
        "released": true,
        "epoch_index": epoch_u64,
        "message_id": message_id_u64,
        "membership_hash": hash,
        "remaining": remaining,
    }))
}

pub(crate) fn get_registry_parameters_impl(
    registry_id_raw: &str,
    rln_identifier_hex: &str,
) -> Result<serde_json::Value, ApiError> {
    let (registry, _, _) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let backend = backend_of(&registry)?;

    let bounds = backend.registry.get_registry_bounds(&registry)?;
    let (epoch_size_sec, max_epoch_gap) = epoch_params_for(&registry.canonical)?;
    let view = views::RegistryParametersView::from_bounds(epoch_size_sec, max_epoch_gap, bounds);
    ok_json(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{epoch_size, reset_config_for_test};
    use crate::generated::RlnModule;
    use crate::lifecycle::MembershipState;
    use crate::sealed_store;
    use crate::start_impl;
    use crate::test_support::{imp_with_store, no_store, seed_membership, TEST_GLOBAL_LOCK};

    #[test]
    fn rate_limiting_before_start_is_not_ready() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        let registry = format!("logos:local:{}", "ef".repeat(32));
        let rln_id_hex = "09".repeat(32);
        let signal_hex = "aa";

        let ts = now_unix().to_string();
        let err = get_epoch_quota_impl(no_store(), &registry, &rln_id_hex, &ts).unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotReady);
        let err =
            generate_proof_impl(no_store(), &registry, &rln_id_hex, signal_hex, &ts).unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotReady);
        let err = validate_proof_impl(&registry, &rln_id_hex, signal_hex, &ts, "{}").unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotReady);

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_impl_serves_from_local_window() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let account = "ab".repeat(32);
        let registry = format!("logos:local:{account}");
        let canonical = registry.clone();
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"hot-path-signal";
        let signal_hex = registry_id::bytes_to_hex(signal);

        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());
        let ts = (epoch * 600).to_string();
        let rlp = proof::generate_for_test(&[7u8; 32], signal, epoch, &rln_id);
        let root = rlp.root();
        let proof_json = rlp.to_json().to_string();

        let cold =
            validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &ts, &proof_json).unwrap_err();
        assert_eq!(cold.kind, ErrorKind::NotReady);

        roots::set_window_for_test(&canonical, vec![root], now_unix());
        let ok =
            validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &ts, &proof_json).unwrap();
        assert_eq!(ok["verdict"], "valid");
        assert_eq!(ok["slot_key"].as_str().map(str::len), Some(128));

        let other = registry_id::bytes_to_hex(b"another-signal");
        let bad = validate_proof_impl(&registry, &rln_id_hex, &other, &ts, &proof_json).unwrap();
        assert_eq!(bad, serde_json::json!({ "verdict": "invalid" }));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_prehashed_is_interchangeable_with_raw() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "cd".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"prehashed-signal";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let hash_hex = registry_id::bytes_to_hex(&rln_signal::signal_hash(signal));

        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());
        let ts = (epoch * 600).to_string();
        let rlp = proof::generate_for_test(&[7u8; 32], signal, epoch, &rln_id);
        let proof_json = rlp.to_json().to_string();
        assert_eq!(rlp.to_json()["share_x"].as_str().unwrap(), hash_hex);
        roots::set_window_for_test(&registry, vec![rlp.root()], now_unix());

        let prehashed = |hex: &str| {
            validate_proof_with(
                &registry,
                &rln_id_hex,
                SignalArg::Prehashed(hex),
                &ts,
                &proof_json,
            )
        };
        let pre_ok = prehashed(&hash_hex).unwrap();
        assert_eq!(pre_ok["verdict"], "valid");
        assert_eq!(pre_ok["slot_key"].as_str().map(str::len), Some(128));
        let dup =
            validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &ts, &proof_json).unwrap();
        assert_eq!(dup, serde_json::json!({ "verdict": "duplicate" }));
        let other = registry_id::bytes_to_hex(&rln_signal::signal_hash(b"another"));
        assert_eq!(
            prehashed(&other).unwrap(),
            serde_json::json!({ "verdict": "invalid" })
        );
        for bad in ["ff".repeat(32), "ab".repeat(31), signal_hex, "zz".into()] {
            let err = prehashed(&bad).unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::InvalidArgument,
                "{bad}: {}",
                err.message
            );
        }

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn root_window_miss_answers_invalid_and_nudges_the_refresher() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "bc".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"root-miss-check";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());
        let rlp = proof::generate_for_test(&[7u8; 32], signal, epoch, &rln_id);

        roots::set_window_for_test(&registry, vec![[3u8; 32]], now_unix());
        roots::reset_nudge_for_test();
        let before = crate::worker::nudges_for_test();
        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &(epoch * 600).to_string(),
            &rlp.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));
        assert_eq!(
            crate::worker::nudges_for_test(),
            before + 1,
            "a root miss must nudge"
        );

        roots::set_window_for_test(&registry, vec![rlp.root()], now_unix());
        roots::reset_nudge_for_test();
        let before = crate::worker::nudges_for_test();
        let other = registry_id::bytes_to_hex(b"a-different-signal");
        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &other,
            &(epoch * 600).to_string(),
            &rlp.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));
        assert_eq!(
            crate::worker::nudges_for_test(),
            before,
            "a crypto-invalid proof must not nudge"
        );
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_impl_rejects_stale_epoch_and_foreign_application() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "ba".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"binding-check";
        let signal_hex = registry_id::bytes_to_hex(signal);

        let stale = proof::generate_for_test(&[7u8; 32], signal, 1, &rln_id);
        let stale_ts = (600u64).to_string();
        roots::set_window_for_test(&registry, vec![stale.root()], now_unix());
        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &stale_ts,
            &stale.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());
        let foreign = proof::generate_for_test(&[7u8; 32], signal, epoch, &[8u8; 32]);
        roots::set_window_for_test(&registry, vec![foreign.root()], now_unix());
        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &(epoch * 600).to_string(),
            &foreign.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_impl_rejects_tampered_carried_epoch() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "ca".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"tampered-epoch";
        let signal_hex = registry_id::bytes_to_hex(signal);

        let rlp = proof::generate_for_test(&[7u8; 32], signal, 1, &rln_id);
        roots::set_window_for_test(&registry, vec![rlp.root()], now_unix());

        let now_epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());
        let mut epoch_bytes = [0u8; 32];
        epoch_bytes[..8].copy_from_slice(&now_epoch.to_le_bytes());
        let mut tampered = rlp.to_json();
        tampered["epoch"] = serde_json::json!(registry_id::bytes_to_hex(&epoch_bytes));

        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &(now_epoch * 600).to_string(),
            &tampered.to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_impl_respects_configured_epoch_gap() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        let out = start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 2}"#).unwrap();
        assert_eq!(out["max_epoch_gap"], serde_json::json!(2));
        let registry = format!("logos:local:{}", "da".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"gap-check";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let now_epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let within = proof::generate_for_test(&[7u8; 32], signal, now_epoch - 2, &rln_id);
        roots::set_window_for_test(&registry, vec![within.root()], now_unix());
        let ok = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &((now_epoch - 2) * 600).to_string(),
            &within.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(ok["verdict"], "valid");
        assert_eq!(ok["slot_key"].as_str().map(str::len), Some(128));

        let beyond = proof::generate_for_test(&[7u8; 32], signal, now_epoch - 3, &rln_id);
        roots::set_window_for_test(&registry, vec![beyond.root()], now_unix());
        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &((now_epoch - 3) * 600).to_string(),
            &beyond.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_impl_requires_proof_epoch_to_match_timestamp() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 2}"#).unwrap();
        let registry = format!("logos:local:{}", "db".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"epoch-equality";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let now_epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let rlp = proof::generate_for_test(&[7u8; 32], signal, now_epoch, &rln_id);
        roots::set_window_for_test(&registry, vec![rlp.root()], now_unix());
        let proof_json = rlp.to_json().to_string();

        let earlier = ((now_epoch - 1) * 600).to_string();
        let out = validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &earlier, &proof_json)
            .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        let honest = (now_epoch * 600).to_string();
        let ok =
            validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &honest, &proof_json).unwrap();
        assert_eq!(ok["verdict"], "valid");
        assert_eq!(ok["slot_key"].as_str().map(str::len), Some(128));

        let bound = proof::generate_for_test(&[7u8; 32], signal, now_epoch - 1, &rln_id);
        roots::set_window_for_test(&registry, vec![bound.root()], now_unix());
        let mut rewritten = bound.to_json();
        rewritten["epoch"] = serde_json::json!(now_epoch);
        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &signal_hex,
            &((now_epoch - 1) * 600).to_string(),
            &rewritten.to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_impl_reconstructs_mix_external_nullifier() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 10, "max_epoch_gap": 3}"#).unwrap();
        let registry = format!("logos:local:{}", "dc".repeat(32));
        let id = [9u8; 32];
        let scope = registry_id::bytes_to_hex(&id);
        let signal = b"mix packet";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let timestamp = now_unix();
        let epoch = timestamp / 10;
        let proof = proof::generate_for_test(&[7u8; 32], signal, epoch, &id);
        roots::set_window_for_test(&registry, vec![proof.root()], timestamp);
        let mut wire = proof.to_json();
        wire.as_object_mut().unwrap().remove("external_nullifier");
        let wire = wire.to_string();
        let time = timestamp.to_string();
        let wrong =
            validate_proof_impl(&registry, &"aa".repeat(32), &signal_hex, &time, &wire).unwrap();
        assert_eq!(wrong["verdict"], "invalid");
        assert!(wrong.get("external_nullifier").is_none());
        let wrong = validate_proof_impl(&registry, &scope, "00", &time, &wire).unwrap();
        assert_eq!(wrong["verdict"], "invalid");
        assert!(wrong.get("external_nullifier").is_none());
        let valid = validate_proof_impl(&registry, &scope, &signal_hex, &time, &wire).unwrap();
        assert_eq!(valid["verdict"], "valid");
        assert_eq!(
            valid["external_nullifier"],
            registry_id::bytes_to_hex(&proof.external_nullifier())
        );
        let duplicate = validate_proof_impl(&registry, &scope, &signal_hex, &time, &wire).unwrap();
        assert_eq!(duplicate["verdict"], "duplicate");
        assert_eq!(
            duplicate["external_nullifier"],
            registry_id::bytes_to_hex(&proof.external_nullifier())
        );
    }

    #[test]
    fn validate_proof_impl_resolves_epochless_proof_from_timestamp() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 2}"#).unwrap();
        let registry = format!("logos:local:{}", "dc".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let signal = b"epochless";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let now_epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let rlp = proof::generate_for_test(&[7u8; 32], signal, now_epoch - 1, &rln_id);
        roots::set_window_for_test(&registry, vec![rlp.root()], now_unix());
        let mut json = rlp.to_json();
        json.as_object_mut().unwrap().remove("epoch");
        let proof_json = json.to_string();

        let neighbor = (now_epoch * 600).to_string();
        let out = validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &neighbor, &proof_json)
            .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        let honest = ((now_epoch - 1) * 600).to_string();
        let ok =
            validate_proof_impl(&registry, &rln_id_hex, &signal_hex, &honest, &proof_json).unwrap();
        assert_eq!(ok["verdict"], "valid");
        assert_eq!(ok["slot_key"].as_str().map(str::len), Some(128));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_rate_limit_violation_recovers_secret() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "e1".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let pa = proof::generate_for_test(&[7u8; 32], b"sig-A", epoch, &rln_id);
        let pb = proof::generate_for_test(&[7u8; 32], b"sig-B", epoch, &rln_id);
        roots::set_window_for_test(&registry, vec![pa.root()], now_unix());

        let ts = (epoch * 600).to_string();
        let sig_a = registry_id::bytes_to_hex(b"sig-A");
        let first = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &sig_a,
            &ts,
            &pa.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(first["verdict"], "valid");
        assert_eq!(first["slot_key"].as_str().map(str::len), Some(128));

        let sig_b = registry_id::bytes_to_hex(b"sig-B");
        let second = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &sig_b,
            &ts,
            &pb.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(second["verdict"], serde_json::json!("rate_limit_violation"));
        assert_eq!(
            second["recovered_secret"],
            serde_json::json!("3c87aa7480ec2cad022ef39c256ddb6e4fb083c7d4a0dfdc4eee891feda7a62b")
        );

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_duplicate_on_retransmission() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "e2".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let p = proof::generate_for_test(&[7u8; 32], b"dup-sig", epoch, &rln_id);
        roots::set_window_for_test(&registry, vec![p.root()], now_unix());
        let ts = (epoch * 600).to_string();
        let sig = registry_id::bytes_to_hex(b"dup-sig");
        let proof_json = p.to_json().to_string();

        let first = validate_proof_impl(&registry, &rln_id_hex, &sig, &ts, &proof_json).unwrap();
        assert_eq!(first["verdict"], "valid");
        assert_eq!(first["slot_key"].as_str().map(str::len), Some(128));

        let second = validate_proof_impl(&registry, &rln_id_hex, &sig, &ts, &proof_json).unwrap();
        assert_eq!(second["verdict"], serde_json::json!("duplicate"));
        assert!(second.get("recovered_secret").is_none());

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn validate_proof_invalid_never_logs() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "e3".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let p = proof::generate_for_test(&[7u8; 32], b"correct-sig", epoch, &rln_id);
        roots::set_window_for_test(&registry, vec![p.root()], now_unix());
        let ts = (epoch * 600).to_string();
        let proof_json = p.to_json().to_string();

        let wrong = registry_id::bytes_to_hex(b"wrong-sig");
        for _ in 0..2 {
            let out =
                validate_proof_impl(&registry, &rln_id_hex, &wrong, &ts, &proof_json).unwrap();
            assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));
        }

        let correct = registry_id::bytes_to_hex(b"correct-sig");
        let ok = validate_proof_impl(&registry, &rln_id_hex, &correct, &ts, &proof_json).unwrap();
        assert_eq!(ok["verdict"], "valid");
        assert_eq!(ok["slot_key"].as_str().map(str::len), Some(128));

        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn epoch_quota_snapshot_tracks_spent_slots() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let dir = std::env::temp_dir().join(format!("rln-ms-quota-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::open(dir.clone()).expect("test store open");

        let registry = format!("logos:local:{}", "aa".repeat(32));
        let rln_id = "ef".repeat(32);

        let now = now_unix();
        let ts = now.to_string();

        let q = get_epoch_quota_impl(Ok(Arc::clone(&store)), &registry, &rln_id, &ts).unwrap();
        assert_eq!(q["rate_limit"], 0, "got: {q}");
        assert_eq!(q["remaining"], 0, "got: {q}");
        assert!(q["epoch_index"].as_u64().is_some(), "got: {q}");

        let commitment = [0x77u8; 32];
        let hash = registry_id::membership_hash(&registry, &commitment);
        store.unlock("pw").unwrap();
        seed_membership(
            &store,
            &hash,
            &registry,
            &registry_id::bytes_to_hex(&commitment),
            &rln_id,
            &"88".repeat(32),
            MembershipState::Active,
            4,
            100,
        );

        let fresh = get_epoch_quota_impl(Ok(Arc::clone(&store)), &registry, &rln_id, &ts).unwrap();
        assert_eq!(fresh["rate_limit"], serde_json::json!(100));
        assert_eq!(fresh["remaining"], serde_json::json!(100));
        let epoch_index = fresh["epoch_index"].as_u64().expect("numeric epoch index");
        assert_eq!(epoch_index, now / 600);

        store
            .reserve_message_id(&hash, &rln_id, epoch_index, epoch_index, 100, 600)
            .unwrap();
        store
            .reserve_message_id(&hash, &rln_id, epoch_index, epoch_index, 100, 600)
            .unwrap();
        let spent = get_epoch_quota_impl(Ok(Arc::clone(&store)), &registry, &rln_id, &ts).unwrap();
        assert_eq!(spent["epoch_index"], serde_json::json!(epoch_index));
        assert_eq!(spent["remaining"], serde_json::json!(98));

        let next_ts = ((epoch_index + 1) * 600).to_string();
        let next =
            get_epoch_quota_impl(Ok(Arc::clone(&store)), &registry, &rln_id, &next_ts).unwrap();
        assert_eq!(next["epoch_index"], serde_json::json!(epoch_index + 1));
        assert_eq!(next["rate_limit"], serde_json::json!(100));
        assert_eq!(next["remaining"], serde_json::json!(100));

        store.close();
        let _ = std::fs::remove_dir_all(&dir);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn epoch_quota_rejects_bad_or_out_of_window_timestamp() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "ae".repeat(32));
        let rln_id = "ef".repeat(32);

        let err = get_epoch_quota_impl(no_store(), &registry, &rln_id, "not-a-number").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);

        let err = get_epoch_quota_impl(no_store(), &registry, &rln_id, "0").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);
        assert_eq!(err.kind.class(), "permanent");
        assert!(err.message.contains("epoch window"), "got: {}", err.message);
    }

    #[test]
    fn validate_proof_impl_rejects_malformed_input() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "cd".repeat(32));
        let rln_id_hex = "ef".repeat(32);
        let ts = now_unix().to_string();
        let e1 = validate_proof_impl(&registry, &rln_id_hex, "zz", &ts, "{}").unwrap_err();
        assert_eq!(e1.kind, ErrorKind::InvalidArgument);
        let e2 = validate_proof_impl(&registry, &rln_id_hex, "00", &ts, "not json").unwrap_err();
        assert_eq!(e2.kind, ErrorKind::InvalidArgument);
        let e3 = validate_proof_impl(&registry, &rln_id_hex, "00", "later", "{}").unwrap_err();
        assert_eq!(e3.kind, ErrorKind::InvalidArgument);
        assert!(e3.message.contains("timestamp"), "got: {}", e3.message);
        let e4 = get_epoch_quota_impl(no_store(), &registry, &rln_id_hex, "later").unwrap_err();
        assert_eq!(e4.kind, ErrorKind::InvalidArgument);
        assert!(e4.message.contains("timestamp"), "got: {}", e4.message);
    }

    #[test]
    fn generate_proof_impl_rejects_bad_signal_before_touching_state() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = format!("logos:local:{}", "cd".repeat(32));
        let rln_id_hex = "ef".repeat(32);
        let err = generate_proof_impl(
            no_store(),
            &registry,
            &rln_id_hex,
            "nothex",
            &now_unix().to_string(),
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);
    }

    #[test]
    fn generate_proof_impl_refuses_a_usable_row_without_a_leaf_index() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ms-no-leaf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let reg = format!("logos:local:{}", "ab".repeat(32));
        let rln_id_hex = "ef".repeat(32);
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment =
            registry_id::hex_to_bytes32(&commitment_hex).expect("generated commitment is 32 bytes");
        let hash = registry_id::membership_hash(&reg, &commitment);

        seed_membership(
            &store,
            &hash,
            &reg,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Active,
            5,
            300,
        );
        path_cache::set_path_for_test(
            &hash,
            vec!["00".repeat(32); proof::RLN_TREE_DEPTH],
            vec![0u8; proof::RLN_TREE_DEPTH],
            0,
        );
        store
            .update_cache(&hash, |m| m.leaf_index = None)
            .expect("clear the leaf");

        let err = generate_proof_impl(Ok(store), &reg, &rln_id_hex, "aa", &now_unix().to_string())
            .expect_err("a usable row without a leaf must not prove against leaf 0");
        assert_eq!(
            err.kind,
            ErrorKind::UnknownMembership,
            "got: {}",
            err.message
        );
        assert!(err.message.contains("leaf_index"), "got: {}", err.message);

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_proof_impl_serves_cached_path_with_zero_registry_io() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-ms-path-cache-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let reg = format!("logos:local:{}", "ab".repeat(32));
        let rln_id_hex = "ef".repeat(32);
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment =
            registry_id::hex_to_bytes32(&commitment_hex).expect("generated commitment is 32 bytes");
        let hash = registry_id::membership_hash(&reg, &commitment);
        let leaf_index = 5u64;

        seed_membership(
            &store,
            &hash,
            &reg,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Active,
            leaf_index,
            300,
        );

        let signal_hex = "aa";

        let miss = generate_proof_impl(
            Ok(Arc::clone(&store)),
            &reg,
            &rln_id_hex,
            signal_hex,
            &now_unix().to_string(),
        )
        .unwrap_err();
        assert_eq!(
            miss.kind,
            ErrorKind::ProviderFailure,
            "a cold cache must fall back to the registry: {}",
            miss.message
        );

        path_cache::set_path_for_test(
            &hash,
            vec!["00".repeat(32); proof::RLN_TREE_DEPTH],
            vec![0u8; proof::RLN_TREE_DEPTH],
            leaf_index,
        );
        let out = generate_proof_impl(
            Ok(store),
            &reg,
            &rln_id_hex,
            signal_hex,
            &now_unix().to_string(),
        )
        .expect("a warm cache entry needs no registry call");
        assert!(
            out.get("proof").and_then(|v| v.as_str()).is_some(),
            "got: {out}"
        );
        assert!(
            out.get("root").and_then(|v| v.as_str()).is_some(),
            "got: {out}"
        );
        assert_eq!(
            out.get("message_id").and_then(|v| v.as_u64()),
            Some(0),
            "first allocation on a fresh (rln_identifier, epoch): {out}"
        );
        assert_eq!(
            out.get("membership_hash").and_then(|v| v.as_str()),
            Some(hash.as_str())
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_proof_prehashed_mints_a_proof_both_dialects_validate() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        let dir =
            std::env::temp_dir().join(format!("rln-ms-prehashed-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let reg = format!("logos:local:{}", "ac".repeat(32));
        let rln_id_hex = "ee".repeat(32);
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment =
            registry_id::hex_to_bytes32(&commitment_hex).expect("generated commitment is 32 bytes");
        let hash = registry_id::membership_hash(&reg, &commitment);
        let leaf_index = 5u64;
        seed_membership(
            &store,
            &hash,
            &reg,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Active,
            leaf_index,
            300,
        );
        path_cache::set_path_for_test(
            &hash,
            vec!["00".repeat(32); proof::RLN_TREE_DEPTH],
            vec![0u8; proof::RLN_TREE_DEPTH],
            leaf_index,
        );

        let signal = b"payload bytes, then a content topic, then eight timestamp bytes";
        let signal_hex = registry_id::bytes_to_hex(signal);
        let hash_hex = registry_id::bytes_to_hex(&rln_signal::signal_hash(signal));
        let ts = now_unix().to_string();

        let bad = generate_proof_with(
            Ok(Arc::clone(&store)),
            &reg,
            &rln_id_hex,
            SignalArg::Prehashed(&"ff".repeat(32)),
            &ts,
        )
        .unwrap_err();
        assert_eq!(bad.kind, ErrorKind::InvalidArgument, "got: {}", bad.message);

        let out = generate_proof_with(
            Ok(store),
            &reg,
            &rln_id_hex,
            SignalArg::Prehashed(&hash_hex),
            &ts,
        )
        .expect("prehashed generate over a warm cache");
        assert_eq!(out["share_x"].as_str().unwrap(), hash_hex, "got: {out}");
        assert_eq!(
            out["message_id"].as_u64(),
            Some(0),
            "the refused hash must not have spent a slot: {out}"
        );
        let root = registry_id::hex_to_bytes32(out["root"].as_str().unwrap()).expect("root");
        roots::set_window_for_test(&reg, vec![root], now_unix());
        let proof_json = out.to_string();

        let raw = validate_proof_impl(&reg, &rln_id_hex, &signal_hex, &ts, &proof_json).unwrap();
        assert_eq!(raw["verdict"], "valid");
        assert_eq!(raw["slot_key"].as_str().map(str::len), Some(128));
        let pre = validate_proof_with(
            &reg,
            &rln_id_hex,
            SignalArg::Prehashed(&hash_hex),
            &ts,
            &proof_json,
        )
        .unwrap();
        assert_eq!(pre, serde_json::json!({ "verdict": "duplicate" }));

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_proof_impl_derives_epoch_from_supplied_timestamp() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-ms-epoch-src-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 1}"#).unwrap();

        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let reg = format!("logos:local:{}", "1a".repeat(32));
        let rln_id_hex = "2b".repeat(32);
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment = registry_id::hex_to_bytes32(&commitment_hex).unwrap();
        let hash = registry_id::membership_hash(&reg, &commitment);
        let leaf_index = 3u64;
        seed_membership(
            &store,
            &hash,
            &reg,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Active,
            leaf_index,
            300,
        );
        path_cache::set_path_for_test(
            &hash,
            vec!["00".repeat(32); proof::RLN_TREE_DEPTH],
            vec![0u8; proof::RLN_TREE_DEPTH],
            leaf_index,
        );

        let size = epoch_size().unwrap();
        let now_epoch = rate_limit::current_epoch(now_unix(), size);
        let ts = (now_unix() - size).to_string();
        let out = generate_proof_impl(Ok(store), &reg, &rln_id_hex, "aa", &ts)
            .expect("a past-but-in-window timestamp still proves");
        assert_eq!(
            out.get("epoch_index").and_then(|v| v.as_u64()),
            Some(now_epoch - 1),
            "epoch must derive from the supplied timestamp, not the module clock: {out}"
        );
        let canonical = out
            .get("proof_canonical")
            .and_then(|v| v.as_str())
            .expect("reply carries proof_canonical");
        assert_eq!(canonical.len(), 289 * 2);
        assert!(canonical.starts_with(out["proof"].as_str().unwrap()));

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_proof_impl_rejects_timestamp_outside_epoch_window() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 1}"#).unwrap();
        let registry = format!("logos:local:{}", "3c".repeat(32));
        let rln_id_hex = "4d".repeat(32);
        let stale = (now_unix() - 100 * 600).to_string();
        let err =
            generate_proof_impl(no_store(), &registry, &rln_id_hex, "aa", &stale).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);
        assert!(err.message.contains("window"), "got: {}", err.message);
    }

    fn le_root(byte: u8) -> [u8; 32] {
        let mut root = [0u8; 32];
        root[0] = byte;
        root
    }

    fn planted_elements(sibling0: &str) -> Vec<String> {
        let mut elements = vec!["00".repeat(32); proof::RLN_TREE_DEPTH];
        elements[0] = sibling0.to_string();
        elements
    }

    struct OpenMembership {
        dir: std::path::PathBuf,
        store: Arc<Store>,
        hash: String,
        rln_id_hex: String,
        /// Its leaf at rate 100.
        leaf: [u8; 32],
        _imp: crate::test_support::TestImp,
    }

    fn open_membership(tag: &str, registry: &str) -> OpenMembership {
        let dir = std::env::temp_dir().join(format!("rln-root-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let rln_id_hex = "ef".repeat(32);
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment = registry_id::hex_to_bytes32(&commitment_hex).expect("commitment");
        let hash = registry_id::membership_hash(registry, &commitment);
        seed_membership(
            &store,
            &hash,
            registry,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Active,
            5,
            100,
        );
        OpenMembership {
            dir,
            store,
            hash,
            rln_id_hex,
            leaf: proof::rate_commitment(&commitment_hex, 100).expect("leaf"),
            _imp: imp,
        }
    }

    /// The zone answers `proof` to zone_merkle_proof and serves `window` as
    /// its valid roots.
    fn install_zone_tree(proof: Option<serde_json::Value>, window: &[[u8; 32]]) {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let roots: Vec<([u8; 32], bool)> = window.iter().map(|r| (*r, false)).collect();
        crate::test_support::install_backend(fake::backend(
            FakeTree {
                proof,
                roots: (!roots.is_empty()).then(|| crate::test_support::roots_reply(&roots)),
            },
            FakeRegistry::default(),
            FakePayer::default(),
        ));
    }

    fn budget_left(store: &Store, hash: &str, rln_id_hex: &str) -> u64 {
        let size = epoch_size().unwrap();
        let epoch = rate_limit::current_epoch(now_unix(), size);
        store
            .remaining_budget(hash, rln_id_hex, epoch, 100, size)
            .expect("budget")
    }

    fn close_membership(opened: &OpenMembership) {
        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&opened.dir);
    }

    #[test]
    fn generate_proof_accepts_a_cached_root_inside_the_window() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = "fakens:local:root-in";
        let opened = open_membership("in", registry);
        let new_root = le_root(2);
        path_cache::set_rooted_path_for_test(
            &opened.hash,
            planted_elements(&"00".repeat(32)),
            vec![0u8; proof::RLN_TREE_DEPTH],
            5,
            new_root,
        );
        let version = path_cache::hit(&opened.hash, 5).unwrap().version;
        roots::set_window_for_test(registry, vec![new_root], now_unix());
        install_zone_tree(None, &[]);

        let out = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "aa",
            &now_unix().to_string(),
        )
        .expect("a root inside the window proves without a refill");
        assert!(
            out.get("proof").and_then(|v| v.as_str()).is_some(),
            "got: {out}"
        );
        assert_eq!(out["message_id"].as_u64(), Some(0), "got: {out}");
        assert_eq!(
            path_cache::hit(&opened.hash, 5).unwrap().version,
            version,
            "an accepted root must not refill"
        );
        assert_eq!(
            budget_left(&opened.store, &opened.hash, &opened.rln_id_hex),
            99
        );

        close_membership(&opened);
    }

    #[test]
    fn generate_proof_refreshes_a_cached_root_that_left_the_window() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = "fakens:local:root-stale";
        let opened = open_membership("stale", registry);
        let old_root = le_root(1);
        let tree = crate::test_support::TestTree::new(&[
            (5, opened.leaf),
            (4, crate::test_support::TestTree::leaf(3, 100)),
        ]);
        let new_root = tree.root();
        path_cache::set_rooted_path_for_test(
            &opened.hash,
            planted_elements(&format!("04{}", "00".repeat(31))),
            vec![0u8; proof::RLN_TREE_DEPTH],
            5,
            old_root,
        );
        let before = path_cache::hit(&opened.hash, 5).unwrap();
        roots::set_window_for_test(registry, vec![new_root], now_unix());
        install_zone_tree(Some(tree.proof_reply(5)), &[new_root]);

        let out = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "aa",
            &now_unix().to_string(),
        )
        .expect("a refreshed root inside the window proves");
        assert!(
            out.get("proof").and_then(|v| v.as_str()).is_some(),
            "got: {out}"
        );
        let after = path_cache::hit(&opened.hash, 5).expect("refreshed path");
        assert_eq!(after.root, Some(new_root));
        assert_ne!(after.path_elements_hex, before.path_elements_hex);
        assert!(after.version > before.version);
        assert_eq!(
            budget_left(&opened.store, &opened.hash, &opened.rln_id_hex),
            99
        );

        close_membership(&opened);
    }

    #[test]
    fn generate_proof_refuses_a_root_that_stays_outside_the_window() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let registry = "fakens:local:root-stuck";
        let opened = open_membership("stuck", registry);
        let stale = le_root(3);
        let new_root = le_root(2);
        path_cache::set_rooted_path_for_test(
            &opened.hash,
            planted_elements(&"00".repeat(32)),
            vec![0u8; proof::RLN_TREE_DEPTH],
            5,
            stale,
        );
        let before = path_cache::hit(&opened.hash, 5).unwrap().version;
        roots::set_window_for_test(registry, vec![new_root], now_unix());
        // The zone's path hashes to a root its own window does not hold.
        let tree = crate::test_support::TestTree::new(&[(5, opened.leaf)]);
        install_zone_tree(Some(tree.proof_reply(5)), &[new_root]);
        assert_eq!(
            budget_left(&opened.store, &opened.hash, &opened.rln_id_hex),
            100
        );

        let err = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "aa",
            &now_unix().to_string(),
        )
        .expect_err("a root that stays outside the window must not prove");
        assert_eq!(err.kind, ErrorKind::NotReady, "got: {}", err.message);
        assert_eq!(err.kind.class(), "not_ready");
        assert!(
            err.message.contains("accepted-root window"),
            "got: {}",
            err.message
        );
        let after = path_cache::hit(&opened.hash, 5).expect("the old path stays");
        assert_eq!(after.root, Some(stale));
        assert_eq!(
            after.version, before,
            "a path outside the window is never published"
        );
        assert_eq!(
            budget_left(&opened.store, &opened.hash, &opened.rln_id_hex),
            100,
            "no message id is reserved"
        );

        close_membership(&opened);
    }

    #[test]
    fn validate_proof_returns_invalid_on_below_floor_after_widening_gap() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        nullifier_log::reset_for_test();
        // Use max_epoch_gap=3 with old_epoch=now_epoch-2 so a 600s boundary
        // crossing during debug Groth16 proving cannot push old_epoch outside
        // the initial window before it is seeded.
        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 3}"#).unwrap();

        let registry = format!("logos:local:{}", "ee".repeat(32));
        let rln_id = [9u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let now_epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());

        let old_epoch = now_epoch - 2;
        let old_sig = b"re-admitted-epoch-signal";
        let old_proof = proof::generate_for_test(&[7u8; 32], old_sig, old_epoch, &rln_id);
        roots::set_window_for_test(&registry, vec![old_proof.root()], now_unix());
        let seeded = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &registry_id::bytes_to_hex(old_sig),
            &(old_epoch * 600).to_string(),
            &old_proof.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(seeded["verdict"], "valid");
        assert_eq!(seeded["slot_key"].as_str().map(str::len), Some(128));

        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 1}"#).unwrap();
        let cur_epoch = rate_limit::current_epoch(now_unix(), epoch_size().unwrap());
        let cur_sig = b"current-epoch-signal";
        let cur_proof = proof::generate_for_test(&[7u8; 32], cur_sig, cur_epoch, &rln_id);
        roots::set_window_for_test(&registry, vec![cur_proof.root()], now_unix());
        let first = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &registry_id::bytes_to_hex(cur_sig),
            &(cur_epoch * 600).to_string(),
            &cur_proof.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(first["verdict"], "valid");
        assert_eq!(first["slot_key"].as_str().map(str::len), Some(128));

        start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 3}"#).unwrap();
        roots::set_window_for_test(&registry, vec![old_proof.root()], now_unix());

        let out = validate_proof_impl(
            &registry,
            &rln_id_hex,
            &registry_id::bytes_to_hex(old_sig),
            &(old_epoch * 600).to_string(),
            &old_proof.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(out, serde_json::json!({ "verdict": "invalid" }));

        nullifier_log::reset_for_test();
        reset_config_for_test();
        start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
    }

    #[test]
    fn release_message_id_reclaims_slot_updates_quota_and_enforces_invariants() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        let registry = "fakens:local:release-id";
        let now_ts = now_unix();
        let epoch_before = rate_limit::current_epoch(now_ts, 600) as i64;
        let err = release_message_id_impl(no_store(), registry, &"09".repeat(32), epoch_before, 0)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotReady);

        start_impl(r#"{"epoch_size_sec": 600, "provision": false}"#).unwrap();
        let opened = open_membership("release-id", registry);
        let tree = crate::test_support::TestTree::new(&[(5, opened.leaf)]);
        install_zone_tree(Some(tree.proof_reply(5)), &[tree.root()]);

        let ts = now_unix().to_string();
        let first = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "aa",
            &ts,
        )
        .expect("first proof");
        let epoch = first["epoch_index"].as_u64().unwrap();
        assert_eq!(first["message_id"].as_u64(), Some(0));
        assert_eq!(
            first["reservation"],
            serde_json::json!({
                "registry_id": registry,
                "rln_identifier": opened.rln_id_hex,
                "membership_hash": opened.hash,
                "epoch": epoch,
                "message_id": 0,
            })
        );

        let signal_hash_hex = format!("01{}", "00".repeat(31));
        let second = generate_proof_with(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            SignalArg::Prehashed(&signal_hash_hex),
            &ts,
        )
        .expect("second (prehashed) proof");
        assert_eq!(second["message_id"].as_u64(), Some(1));
        assert_eq!(second["reservation"]["message_id"].as_u64(), Some(1));

        let quota = get_epoch_quota_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            &ts,
        )
        .unwrap();
        assert_eq!(quota["remaining"].as_u64(), Some(98));

        // Release message_id 0 -> quota increases from 98 to 99.
        let rel = release_message_id_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            epoch as i64,
            0,
        )
        .expect("release id 0");
        assert_eq!(rel["released"], serde_json::json!(true));
        assert_eq!(rel["epoch_index"].as_u64(), Some(epoch));
        assert_eq!(rel["message_id"].as_u64(), Some(0));
        assert_eq!(rel["remaining"].as_u64(), Some(99));

        let quota_after = get_epoch_quota_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            &ts,
        )
        .unwrap();
        assert_eq!(quota_after["remaining"].as_u64(), Some(99));

        // Double release must fail.
        let dup = release_message_id_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            epoch as i64,
            0,
        )
        .unwrap_err();
        assert_eq!(dup.kind, ErrorKind::InvalidArgument);
        assert!(dup.message.contains("already released"), "{}", dup.message);

        // Unallocated message_id must fail.
        let unalloc = release_message_id_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            epoch as i64,
            2,
        )
        .unwrap_err();
        assert_eq!(unalloc.kind, ErrorKind::InvalidArgument);
        assert!(
            unalloc.message.contains("not allocated"),
            "{}",
            unalloc.message
        );

        // Wrong / stale / future / negative epochs and negative message_id must fail.
        for (bad_epoch, bad_id) in [
            (epoch as i64 - 1, 1),
            (epoch as i64 + 1, 1),
            (-1, 1),
            (epoch as i64, -1),
        ] {
            let err = release_message_id_impl(
                Ok(Arc::clone(&opened.store)),
                registry,
                &opened.rln_id_hex,
                bad_epoch,
                bad_id,
            )
            .unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidArgument);
        }

        // Next generate_proof reuses reclaimed message_id 0, then allocates fresh 2.
        let third = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "bb",
            &ts,
        )
        .expect("reused proof");
        assert_eq!(third["message_id"].as_u64(), Some(0));
        let fourth = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "cc",
            &ts,
        )
        .expect("fresh proof");
        assert_eq!(fourth["message_id"].as_u64(), Some(2));
        let quota_final = get_epoch_quota_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            &ts,
        )
        .unwrap();
        assert_eq!(quota_final["remaining"].as_u64(), Some(97));

        close_membership(&opened);
        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
    }

    /// The whole path at depth 20: the zone serves a tree built here, the
    /// proof is generated from its checked path and validates against the
    /// window the zone serves.
    #[test]
    fn a_depth_20_proof_from_a_zone_tree_generates_and_validates() {
        use crate::test_support::TestTree;
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        nullifier_log::reset_for_test();
        start_impl(r#"{"epoch_size_sec": 600, "provision": false}"#).unwrap();
        let registry = "fakens:local:zone-tree-20";
        let opened = open_membership("tree20", registry);
        let tree = TestTree::new(&[
            (0, TestTree::leaf(1, 100)),
            (4, TestTree::leaf(2, 300)),
            (5, opened.leaf),
            (9, TestTree::leaf(3, 20)),
            ((1 << 20) - 1, TestTree::leaf(4, 600)),
        ]);
        let older = TestTree::new(&[(5, opened.leaf)]).root();
        install_zone_tree(Some(tree.proof_reply(5)), &[tree.root(), older]);
        let ts = now_unix().to_string();

        let out = generate_proof_impl(
            Ok(Arc::clone(&opened.store)),
            registry,
            &opened.rln_id_hex,
            "aa",
            &ts,
        )
        .expect("proves from the zone's path");
        assert_eq!(
            out["root"],
            registry_id::bytes_to_hex(&tree.root()),
            "the circuit's root is the zone's"
        );
        assert_eq!(
            roots::window(registry),
            Some(vec![tree.root(), older]),
            "the window the root was checked in"
        );
        let proof_json = out.to_string();
        let valid =
            validate_proof_impl(registry, &opened.rln_id_hex, "aa", &ts, &proof_json).unwrap();
        assert_eq!(valid["verdict"], "valid");
        assert_eq!(valid["slot_key"].as_str().map(str::len), Some(128));
        assert_eq!(
            validate_proof_impl(registry, &opened.rln_id_hex, "ab", &ts, &proof_json).unwrap(),
            serde_json::json!({ "verdict": "invalid" })
        );

        roots::set_window_for_test(registry, vec![older], now_unix());
        roots::reset_nudge_for_test();
        assert_eq!(
            validate_proof_impl(registry, &opened.rln_id_hex, "aa", &ts, &proof_json).unwrap(),
            serde_json::json!({ "verdict": "invalid" }),
            "a root outside the window is refused"
        );

        close_membership(&opened);
        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
    }

    #[test]
    fn historical_mode_batch_prefetch_recover_secret_and_slashed_rejection() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::provider::fake::{FakePayer, FakeRegistry};
        use crate::provider::Backend;
        use crate::tree::{
            HistoricalRoot, HistoricalRootsReply, MerkleProof, TreeSource, ZoneRoot,
        };

        struct HistFakeTree {
            calls: AtomicUsize,
            reply: HistoricalRootsReply,
        }

        impl TreeSource for HistFakeTree {
            fn roots(
                &self,
                _: &registry_id::CanonicalRegistryId,
            ) -> Result<Vec<ZoneRoot>, ApiError> {
                Ok(Vec::new())
            }
            fn merkle_proof(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: u64,
            ) -> Result<MerkleProof, ApiError> {
                Err(ApiError::new(ErrorKind::NotReady, "unused"))
            }
            fn roots_in_range(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: u64,
                _: u64,
                _: u32,
            ) -> Result<HistoricalRootsReply, ApiError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.reply.clone())
            }
        }

        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::config::reset_config_for_test();
        roots::clear_historical_and_slashed_for_test();

        let registry =
            "fakens:hist:0000000000000000000000000000000000000000000000000000000000000042";
        crate::start_impl(
            &serde_json::json!({
                "epoch_size_sec": 60,
                "max_epoch_gap": 1,
                "provision": false,
                "registries": [registry],
            })
            .to_string(),
        )
        .unwrap();

        let rln_id = [0x42u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let now = now_unix();
        // 1 hour ago: far outside live max_epoch_gap=1, well within max_age_sec=172800.
        let t_msg = now - 3600;
        let t_msg_ms = t_msg * 1_000;
        let epoch_msg = rate_limit::current_epoch(t_msg, 60);

        let seed_honest = [0x11u8; 32];
        let seed_slashed = [0x22u8; 32];
        let (_, slashed_secret_hex) = proof::identity_for_test(&seed_slashed);
        let slashed_secret = registry_id::hex_to_bytes32(&slashed_secret_hex).unwrap();

        let proof_honest =
            proof::generate_for_test(&seed_honest, b"hist-msg-1", epoch_msg, &rln_id);
        let proof_honest_2 =
            proof::generate_for_test(&seed_honest, b"hist-msg-2", epoch_msg, &rln_id);
        let proof_slashed =
            proof::generate_for_test(&seed_slashed, b"slashed-msg", epoch_msg, &rln_id);
        let root_ok = proof_honest.root();
        let root_removed_before = [0x99u8; 32];

        // 1. Valid historical proof, expired/removed AFTER send still valid,
        //    removal INSIDE skew band [t_msg - 20s, t_msg + 20s] still accepts root_ok,
        //    zone-reported slashed_secrets rejects proof_slashed pre-Groth16.
        let fake_tree: &'static HistFakeTree = Box::leak(Box::new(HistFakeTree {
            calls: AtomicUsize::new(0),
            reply: HistoricalRootsReply {
                roots: vec![
                    // Removal AFTER T_msg + tol -> must not invalidate root_ok.
                    HistoricalRoot {
                        root: [0xEE; 32],
                        to_lez_block_id: 30,
                        from_timestamp_ms: t_msg_ms + 60_000,
                        to_timestamp_ms: t_msg_ms + 120_000,
                        has_removal: true,
                        finalized: true,
                    },
                    // Removal INSIDE skew band [t_msg - 20s, t_msg + 20s] -> must not cut off root_ok.
                    HistoricalRoot {
                        root: [0xDD; 32],
                        to_lez_block_id: 20,
                        from_timestamp_ms: t_msg_ms + 5_000,
                        to_timestamp_ms: t_msg_ms + 60_000,
                        has_removal: true,
                        finalized: true,
                    },
                    // root_ok active at T_msg.
                    HistoricalRoot {
                        root: root_ok,
                        to_lez_block_id: 10,
                        from_timestamp_ms: t_msg_ms - 10_000,
                        to_timestamp_ms: t_msg_ms + 5_000,
                        has_removal: false,
                        finalized: true,
                    },
                    // Removal strictly BEFORE T_msg - 20s -> cuts off root_removed_before.
                    HistoricalRoot {
                        root: [0xCC; 32],
                        to_lez_block_id: 5,
                        from_timestamp_ms: t_msg_ms - 120_000,
                        to_timestamp_ms: t_msg_ms - 60_000,
                        has_removal: true,
                        finalized: true,
                    },
                    HistoricalRoot {
                        root: root_removed_before,
                        to_lez_block_id: 1,
                        from_timestamp_ms: t_msg_ms - 240_000,
                        to_timestamp_ms: t_msg_ms - 120_000,
                        has_removal: false,
                        finalized: true,
                    },
                ],
                truncated: false,
                slashed_secrets: vec![slashed_secret],
                head_timestamp_ms: Some(now * 1_000),
            },
        }));
        crate::test_support::install_backend(Backend {
            tree: fake_tree,
            registry: Box::leak(Box::new(FakeRegistry::default())),
            payer: Box::leak(Box::new(FakePayer::default())),
        });

        let hist_opts = r#"{"mode":"historical","tolerance_sec":20,"root_window_size":5}"#;
        let ts_str = t_msg.to_string();

        // Batch of 2 items prefetches once (1 zone_roots_range call total).
        let items = serde_json::json!([
            {
                "signal_hex": registry_id::bytes_to_hex(b"hist-msg-1"),
                "timestamp": ts_str,
                "proof": proof_honest.to_json(),
            },
            {
                "signal_hex": registry_id::bytes_to_hex(b"slashed-msg"),
                "timestamp": ts_str,
                "proof": proof_slashed.to_json(),
            }
        ]);
        let batch =
            validate_proofs_batch_impl(registry, &rln_id_hex, &items.to_string(), hist_opts)
                .unwrap();
        assert_eq!(fake_tree.calls.load(Ordering::SeqCst), 1, "single prefetch");
        let results = batch["results"].as_array().unwrap();
        assert_eq!(results[0]["verdict"], "valid");
        assert_eq!(results[0]["slot_key"].as_str().map(str::len), Some(128));
        assert!(results[0]["external_nullifier"].is_string());
        assert!(results[0]["nullifier"].is_string());
        assert!(results[0]["share_x"].is_string());
        assert!(results[0]["share_y"].is_string());
        assert_eq!(
            results[1]["verdict"], "invalid",
            "zone-reported slashed_secret rejected pre-Groth16"
        );

        // max_age_sec guard rejects too-old proof without hitting zone.
        let calls_before = fake_tree.calls.load(Ordering::SeqCst);
        let too_old = validate_proof_with_options(
            registry,
            &rln_id_hex,
            SignalArg::Raw(&registry_id::bytes_to_hex(b"hist-msg-1")),
            &ts_str,
            &proof_honest.to_json().to_string(),
            r#"{"mode":"historical","max_age_sec":60}"#,
        )
        .unwrap();
        assert_eq!(too_old["verdict"], "invalid");
        assert_eq!(fake_tree.calls.load(Ordering::SeqCst), calls_before);

        // recover_secret recovers honest secret from colliding shares and bans it locally.
        let (_, honest_secret_hex) = proof::identity_for_test(&seed_honest);
        let recovered = recover_secret_impl(
            &proof_honest.to_json().to_string(),
            &proof_honest_2.to_json().to_string(),
        )
        .unwrap();
        assert_eq!(recovered["recovered_secret"], honest_secret_hex);

        // Same-share duplicate is refused by recover_secret.
        assert_eq!(
            recover_secret_impl(
                &proof_honest.to_json().to_string(),
                &proof_honest.to_json().to_string(),
            )
            .unwrap_err()
            .kind,
            ErrorKind::InvalidArgument
        );

        // Subsequent proof from locally recovered secret is now rejected pre-Groth16.
        let now_banned = validate_proof_with_options(
            registry,
            &rln_id_hex,
            SignalArg::Raw(&registry_id::bytes_to_hex(b"hist-msg-1")),
            &ts_str,
            &proof_honest.to_json().to_string(),
            hist_opts,
        )
        .unwrap();
        assert_eq!(now_banned["verdict"], "invalid");

        *crate::lock(&crate::test_support::INSTALLED_BACKEND) = None;
        roots::clear_historical_and_slashed_for_test();
        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
    }

    #[test]
    fn validate_mode_parse_rejects_bad_types_unknown_keys_and_out_of_bounds() {
        assert_eq!(ValidateMode::parse("").unwrap(), ValidateMode::Live);
        assert_eq!(
            ValidateMode::parse(r#"{"mode":"live"}"#).unwrap(),
            ValidateMode::Live
        );
        assert_eq!(
            ValidateMode::parse(r#"{"mode":null}"#).unwrap(),
            ValidateMode::Live
        );
        assert_eq!(
            ValidateMode::parse(
                r#"{"mode":"historical","tolerance_sec":3600,"root_window_size":64,"max_age_sec":2592000}"#
            )
            .unwrap(),
            ValidateMode::Historical {
                tolerance_sec: 3_600,
                root_window_size: 64,
                max_age_sec: 30 * 86_400,
            }
        );

        for bad in [
            r#"{"mode":123}"#,
            r#"{"mode":true}"#,
            r#"{"mode":[]}"#,
            r#"{"mode":"bogus"}"#,
            r#"{"mode":"live","tolerance_sec":20}"#,
            r#"{"tolerance_sec":20}"#,
            r#"{"mode":"live","extra":1}"#,
            r#"{"mode":"historical","extra":1}"#,
            r#"{"mode":"historical","tolerance_sec":3601}"#,
            r#"{"mode":"historical","max_age_sec":2592001}"#,
            r#"{"mode":"historical","root_window_size":0}"#,
            r#"{"mode":"historical","root_window_size":65}"#,
        ] {
            let err = ValidateMode::parse(bad).unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidArgument, "should reject {bad}");
        }
    }

    #[test]
    fn historical_future_timestamps_rejected_and_excluded_from_batch_prefetch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex;

        use crate::provider::fake::{FakePayer, FakeRegistry};
        use crate::provider::Backend;
        use crate::tree::{
            HistoricalRoot, HistoricalRootsReply, MerkleProof, TreeSource, ZoneRoot,
        };

        struct RecordingHistTree {
            calls: AtomicUsize,
            ranges: Mutex<Vec<(u64, u64)>>,
            reply: HistoricalRootsReply,
        }

        impl TreeSource for RecordingHistTree {
            fn roots(
                &self,
                _: &registry_id::CanonicalRegistryId,
            ) -> Result<Vec<ZoneRoot>, ApiError> {
                Ok(Vec::new())
            }
            fn merkle_proof(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: u64,
            ) -> Result<MerkleProof, ApiError> {
                Err(ApiError::new(ErrorKind::NotReady, "unused"))
            }
            fn roots_in_range(
                &self,
                _: &registry_id::CanonicalRegistryId,
                from_ms: u64,
                to_ms: u64,
                _: u32,
            ) -> Result<HistoricalRootsReply, ApiError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                crate::util::lock(&self.ranges).push((from_ms, to_ms));
                Ok(self.reply.clone())
            }
        }

        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::config::reset_config_for_test();
        roots::clear_historical_and_slashed_for_test();

        let registry =
            "fakens:hist:0000000000000000000000000000000000000000000000000000000000000043";
        crate::start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "max_epoch_gap": 1,
                "provision": false,
                "registries": [registry],
            })
            .to_string(),
        )
        .unwrap();

        let rln_id = [0x43u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let now = now_unix();
        let t_past = now - 3600;
        let t_past_ms = t_past * 1_000;
        let epoch_past = rate_limit::current_epoch(t_past, 600);

        let seed = [0x33u8; 32];
        let proof_past = proof::generate_for_test(&seed, b"past-ok", epoch_past, &rln_id);
        // Compute future timestamp after proof_past generation and choose an epoch
        // large enough (600s) that proof_future stays valid across debug proving time.
        let t_future_approx = now_unix() + 20 + 10;
        let epoch_future = rate_limit::current_epoch(t_future_approx, 600);
        let proof_future = proof::generate_for_test(&seed, b"future-msg", epoch_future, &rln_id);
        let t_future = now_unix() + 20 + 10;

        let tree: &'static RecordingHistTree = Box::leak(Box::new(RecordingHistTree {
            calls: AtomicUsize::new(0),
            ranges: Mutex::new(Vec::new()),
            reply: HistoricalRootsReply {
                roots: vec![HistoricalRoot {
                    root: proof_past.root(),
                    to_lez_block_id: 10,
                    from_timestamp_ms: t_past_ms - 10_000,
                    to_timestamp_ms: t_past_ms + 10_000,
                    has_removal: false,
                    finalized: true,
                }],
                truncated: false,
                slashed_secrets: Vec::new(),
                head_timestamp_ms: Some(now * 1_000),
            },
        }));
        crate::test_support::install_backend(Backend {
            tree,
            registry: Box::leak(Box::new(FakeRegistry::default())),
            payer: Box::leak(Box::new(FakePayer::default())),
        });

        let hist_opts = r#"{"mode":"historical","tolerance_sec":20,"root_window_size":5}"#;

        // Single validation rejects both near-future (now + tol + 10) and u64::MAX without RPC/caching.
        for bad_ts in [t_future.to_string(), u64::MAX.to_string()] {
            let res = validate_proof_with_options(
                registry,
                &rln_id_hex,
                SignalArg::Raw(&registry_id::bytes_to_hex(b"future-msg")),
                &bad_ts,
                &proof_future.to_json().to_string(),
                hist_opts,
            )
            .unwrap();
            assert_eq!(res["verdict"], "invalid", "ts={bad_ts}");
        }
        assert_eq!(tree.calls.load(Ordering::SeqCst), 0);
        assert_eq!(roots::hist_cache_len_for_test(), 0);

        // Batch containing valid past item + u64::MAX + future item prefetches ONLY the past item's range.
        let items = serde_json::json!([
            {
                "signal_hex": registry_id::bytes_to_hex(b"past-ok"),
                "timestamp": t_past.to_string(),
                "proof": proof_past.to_json(),
            },
            {
                "signal_hex": registry_id::bytes_to_hex(b"future-msg"),
                "timestamp": u64::MAX.to_string(),
                "proof": proof_future.to_json(),
            },
            {
                "signal_hex": registry_id::bytes_to_hex(b"future-msg"),
                "timestamp": t_future.to_string(),
                "proof": proof_future.to_json(),
            }
        ]);
        let batch =
            validate_proofs_batch_impl(registry, &rln_id_hex, &items.to_string(), hist_opts)
                .unwrap();
        let results = batch["results"].as_array().unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["verdict"], "valid");
        assert_eq!(results[1]["verdict"], "invalid");
        assert_eq!(results[2]["verdict"], "invalid");
        assert_eq!(tree.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *crate::util::lock(&tree.ranges),
            vec![(t_past_ms - 20_000, t_past_ms + 20_000)]
        );

        *crate::lock(&crate::test_support::INSTALLED_BACKEND) = None;
        roots::clear_historical_and_slashed_for_test();
        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
    }

    #[test]
    fn recover_secret_rejects_forged_or_inconsistent_proofs_without_poisoning_slashed() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        roots::clear_historical_and_slashed_for_test();

        let rln_id = [0x55u8; 32];
        let epoch = 100u64;
        let seed_victim = [0x77u8; 32];
        let (_, victim_secret_hex) = proof::identity_for_test(&seed_victim);
        let victim_secret = registry_id::hex_to_bytes32(&victim_secret_hex).unwrap();

        // Build two real proofs for the victim to extract valid Groth16 bytes and valid shares.
        let p1 = proof::generate_for_test(&seed_victim, b"msg-a", epoch, &rln_id);
        let p2 = proof::generate_for_test(&seed_victim, b"msg-b", epoch, &rln_id);

        // Case 1: Tamper with proof_b's shares so a_1 doesn't hash to nullifier.
        let mut bad_shares = p2.to_json();
        bad_shares["share_y"] = serde_json::json!(format!("01{}", "00".repeat(31)));
        let err =
            recover_secret_impl(&p1.to_json().to_string(), &bad_shares.to_string()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);
        assert!(
            roots::slashed_secrets_for("any").is_empty(),
            "inconsistent shares must not pollute SLASHED_SECRETS.local"
        );

        // Case 2: Valid (share_x, share_y, nullifier) equation (passes share/nullifier check!)
        // paired with a forged Groth16 proof (swapped proof bytes from p1 onto p2's public values).
        let mut forged_p2 = p2.to_json();
        forged_p2["proof"] = p1.to_json()["proof"].clone();
        let err =
            recover_secret_impl(&p1.to_json().to_string(), &forged_p2.to_string()).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);
        assert!(
            err.message.contains("Groth16"),
            "unexpected error: {}",
            err.message
        );
        assert!(
            roots::slashed_secrets_for("any").is_empty(),
            "forged Groth16 proof must not pollute SLASHED_SECRETS.local"
        );

        // Case 3: Both proofs genuinely valid -> succeeds and records victim_secret.
        let ok = recover_secret_impl(&p1.to_json().to_string(), &p2.to_json().to_string())
            .expect("genuine colliding proofs recover secret");
        assert_eq!(ok["recovered_secret"], victim_secret_hex);
        assert!(roots::slashed_secrets_for("any").contains(&victim_secret));

        roots::clear_historical_and_slashed_for_test();
    }

    #[test]
    fn batch_returns_per_item_errors_in_live_and_historical_and_caps_truncated_fallbacks() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::provider::fake::{FakePayer, FakeRegistry};
        use crate::provider::Backend;
        use crate::tree::{
            HistoricalRoot, HistoricalRootsReply, MerkleProof, TreeSource, ZoneRoot,
        };

        struct TruncatedFakeTree {
            calls: AtomicUsize,
            root: [u8; 32],
            base_ts_ms: u64,
        }

        impl TreeSource for TruncatedFakeTree {
            fn roots(
                &self,
                _: &registry_id::CanonicalRegistryId,
            ) -> Result<Vec<ZoneRoot>, ApiError> {
                Ok(Vec::new())
            }
            fn merkle_proof(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: u64,
            ) -> Result<MerkleProof, ApiError> {
                Err(ApiError::new(ErrorKind::NotReady, "unused"))
            }
            fn roots_in_range(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: u64,
                _: u64,
                _: u32,
            ) -> Result<HistoricalRootsReply, ApiError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(HistoricalRootsReply {
                    roots: vec![HistoricalRoot {
                        root: self.root,
                        to_lez_block_id: 1,
                        from_timestamp_ms: self.base_ts_ms.saturating_sub(600_000),
                        to_timestamp_ms: self.base_ts_ms.saturating_add(600_000),
                        has_removal: false,
                        finalized: true,
                    }],
                    truncated: true,
                    slashed_secrets: Vec::new(),
                    head_timestamp_ms: Some(self.base_ts_ms.saturating_add(1_000_000)),
                })
            }
        }

        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::config::reset_config_for_test();
        nullifier_log::reset_for_test();
        roots::clear_historical_and_slashed_for_test();

        let registry =
            "fakens:hist:0000000000000000000000000000000000000000000000000000000000000044";
        crate::start_impl(
            &serde_json::json!({
                "epoch_size_sec": 60,
                "max_epoch_gap": 2,
                "provision": false,
                "registries": [registry],
            })
            .to_string(),
        )
        .unwrap();

        let rln_id = [0x44u8; 32];
        let rln_id_hex = registry_id::bytes_to_hex(&rln_id);
        let now = now_unix();
        let now_epoch = rate_limit::current_epoch(now, 60);
        let live_proof = proof::generate_for_test(&[0x61u8; 32], b"live-ok", now_epoch, &rln_id);
        let t_past = now - 3600;
        let past_epoch = rate_limit::current_epoch(t_past, 60);
        let hist_proof = proof::generate_for_test(&[0x62u8; 32], b"hist-ok", past_epoch, &rln_id);
        let trunc_tree: &'static TruncatedFakeTree = Box::leak(Box::new(TruncatedFakeTree {
            calls: AtomicUsize::new(0),
            root: hist_proof.root(),
            base_ts_ms: t_past * 1_000,
        }));
        crate::test_support::install_backend(Backend {
            tree: trunc_tree,
            registry: Box::leak(Box::new(FakeRegistry::default())),
            payer: Box::leak(Box::new(FakePayer::default())),
        });
        roots::set_window_for_test(registry, vec![live_proof.root()], now_unix());

        // Live mode: valid item + malformed items return per-item results without aborting.
        let live_items = serde_json::json!([
            {
                "signal_hex": registry_id::bytes_to_hex(b"live-ok"),
                "timestamp": now.to_string(),
                "proof": live_proof.to_json(),
            },
            {
                "signal_hex": "not-valid-hex!",
                "timestamp": now.to_string(),
                "proof": live_proof.to_json(),
            },
            {
                "signal_hex": registry_id::bytes_to_hex(b"live-ok"),
                "timestamp": "not-a-number",
                "proof": live_proof.to_json(),
            },
            {
                "signal_hex": registry_id::bytes_to_hex(b"live-ok"),
                "timestamp": now.to_string(),
                "proof": {"proof": "zz"},
            },
            42
        ]);
        let live_batch =
            validate_proofs_batch_impl(registry, &rln_id_hex, &live_items.to_string(), "").unwrap();
        let live_res = live_batch["results"].as_array().unwrap();
        assert_eq!(live_res.len(), 5);
        assert_eq!(live_res[0]["verdict"], "valid");
        for item in &live_res[1..] {
            assert_eq!(item["verdict"], "invalid");
            assert!(item["error"].is_string(), "expected error string in {item}");
        }

        // Historical mode: mixed valid + malformed returns per-item results,
        // and truncated prefetch caps per-batch fallback RPCs at MAX_BATCH_FALLBACK_FETCHES.
        let hist_opts = r#"{"mode":"historical","tolerance_sec":20,"root_window_size":5}"#;
        let mixed_hist = serde_json::json!([
            {
                "signal_hex": registry_id::bytes_to_hex(b"hist-ok"),
                "timestamp": t_past.to_string(),
                "proof": hist_proof.to_json(),
            },
            {
                "signal_hex": registry_id::bytes_to_hex(b"hist-ok"),
                "timestamp": t_past.to_string(),
                "proof_json": "{broken",
            }
        ]);
        let hist_batch =
            validate_proofs_batch_impl(registry, &rln_id_hex, &mixed_hist.to_string(), hist_opts)
                .unwrap();
        let hist_res = hist_batch["results"].as_array().unwrap();
        assert_eq!(hist_res.len(), 2);
        assert_eq!(hist_res[0]["verdict"], "valid");
        assert_eq!(hist_res[1]["verdict"], "invalid");
        assert!(hist_res[1]["error"].is_string());

        // Now send MAX_BATCH_FALLBACK_FETCHES + 4 items against a truncated zone:
        // prefetch (1) + MAX_BATCH_FALLBACK_FETCHES fallbacks, then NotReady.
        trunc_tree.calls.store(0, Ordering::SeqCst);
        let many_items: Vec<serde_json::Value> = (0..(MAX_BATCH_FALLBACK_FETCHES + 4))
            .map(|_| {
                serde_json::json!({
                    "signal_hex": registry_id::bytes_to_hex(b"hist-ok"),
                    "timestamp": t_past.to_string(),
                    "proof": hist_proof.to_json(),
                })
            })
            .collect();
        let err = validate_proofs_batch_impl(
            registry,
            &rln_id_hex,
            &serde_json::Value::Array(many_items).to_string(),
            hist_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotReady);
        assert_eq!(
            trunc_tree.calls.load(Ordering::SeqCst),
            1 + MAX_BATCH_FALLBACK_FETCHES
        );

        *crate::lock(&crate::test_support::INSTALLED_BACKEND) = None;
        nullifier_log::reset_for_test();
        roots::clear_historical_and_slashed_for_test();
        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
    }
}
