use std::sync::{Arc, Mutex, Weak};

use crate::config::{epoch_params_for, DEFAULT_RATE_LIMIT};
use crate::delegated::{delegated_request_args, DelegatedOptions};
use crate::error::{ApiError, ErrorKind};
use crate::lifecycle::{
    self, note_granted_by, AllocationNote, CacheState, ErrorCertainty, ErrorOrigin, FailureDetails,
    FallbackCode, MembershipRecord, MembershipState, PendingStage, StoredCredential,
};
use crate::poller;
use crate::proof;
use crate::proof_api::proof_error;
use crate::provider;
use crate::registry_id;
use crate::scope::{
    backend_of, parse_hex32, parse_registry, parse_scope, records_for_registry, scope_matches,
};
use crate::sealed_store::{self, store::Store};
use crate::util::{lock, now_unix};
use crate::views;

pub(crate) fn parse_registry_options(
    options_json: &str,
) -> Result<(u64, serde_json::Value), ApiError> {
    let trimmed = options_json.trim();
    let entries = if trimmed.is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(serde_json::Value::Array(a)) => a,
            Ok(_) => return Err(ApiError::new(
                ErrorKind::InvalidArgument,
                "options_json must be a RegistryOptions array of {\"key\",\"value\"} string pairs",
            )),
            Err(e) => {
                return Err(ApiError::new(
                    ErrorKind::InvalidArgument,
                    format!("options_json: {e}"),
                ))
            }
        }
    };
    let mut map = serde_json::Map::new();
    for mut entry in entries {
        let key = match entry.get_mut("key").map(serde_json::Value::take) {
            Some(serde_json::Value::String(k)) if !k.is_empty() => k,
            _ => {
                return Err(ApiError::new(
                    ErrorKind::InvalidArgument,
                    "every RegistryOptions entry needs a string \"key\"",
                ))
            }
        };
        let value = match entry.get_mut("value").map(serde_json::Value::take) {
            Some(serde_json::Value::String(v)) => v,
            _ => {
                return Err(ApiError::new(
                    ErrorKind::InvalidArgument,
                    format!("RegistryOptions value for '{key}' must be a string (char* pair)"),
                ))
            }
        };
        if map.contains_key(&key) {
            return Err(ApiError::new(
                ErrorKind::InvalidArgument,
                format!("duplicate RegistryOptions key '{key}'"),
            ));
        }
        map.insert(key, serde_json::Value::String(value));
    }
    let raw = map.remove("rate_limit");
    let given = raw
        .as_ref()
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let rate_limit = match given {
        None => DEFAULT_RATE_LIMIT,
        Some(s) => s.parse::<u64>().ok().filter(|r| *r > 0).ok_or_else(|| {
            ApiError::new(
                ErrorKind::InvalidArgument,
                "rate_limit option must be a positive decimal string",
            )
        })?,
    };
    Ok((rate_limit, serde_json::Value::Object(map)))
}

pub(crate) fn is_retryable_submit_error(e: &ApiError) -> bool {
    matches!(
        e.kind,
        ErrorKind::Transient | ErrorKind::NotReady | ErrorKind::ProviderFailure
    )
}

pub(crate) const ALLOCATION_FAILED: &str = "allocation_failed";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AllocationFailure {
    Unconfirmed {
        error: String,
        timeout: bool,
    },
    DiscoveryMiss {
        error: String,
        error_code: String,
        retryable: bool,
    },
    Unavailable {
        error: String,
        error_code: String,
        error_origin: ErrorOrigin,
        retryable: bool,
    },
    CredentialUsed {
        error: String,
        allocator_reason: String,
    },
    Refused {
        error: String,
        error_code: String,
        allocator_reason: String,
        retryable: bool,
    },
    Failed {
        error: String,
        error_code: String,
        error_origin: ErrorOrigin,
        certainty: ErrorCertainty,
        retryable: bool,
        allocator_reason: Option<String>,
    },
}

fn clean_allocator_reason(error: &str, peer_id: Option<&str>) -> String {
    let head = error
        .split_once("; before that:")
        .map_or(error, |(before, _)| before)
        .trim();
    let unprefixed = match peer_id {
        Some(peer) if !peer.is_empty() => head
            .strip_prefix(peer)
            .and_then(|rest| rest.strip_prefix(": "))
            .map(str::trim)
            .unwrap_or(head),
        _ => head,
    };
    if unprefixed.is_empty() {
        head.to_owned()
    } else {
        unprefixed.to_owned()
    }
}

fn parse_certainty(raw: Option<&str>) -> Option<ErrorCertainty> {
    match raw? {
        "definitely_not_submitted" => Some(ErrorCertainty::DefinitelyNotSubmitted),
        "outcome_unknown" => Some(ErrorCertainty::OutcomeUnknown),
        "submitted" => Some(ErrorCertainty::Submitted),
        _ => None,
    }
}

fn is_transient_not_submitted(error: &str) -> bool {
    let lower = error.to_lowercase();
    [
        "send_failed: sequencer:",
        "send_failed: chain time unavailable",
        "send_failed: no reply from the wallet",
        "register_member: empty reply",
        "object_unavailable",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

impl AllocationFailure {
    pub(crate) fn of(reply: &mut serde_json::Value) -> Option<Self> {
        reply.get("kind")?;
        let error = reply.get_mut("error").map(serde_json::Value::take);
        let kind = reply
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let error = match error {
            Some(serde_json::Value::String(s)) => s,
            Some(other) => other.to_string(),
            None => kind.to_owned(),
        };
        let discovery = reply.get("discovery").and_then(serde_json::Value::as_str);
        let reason = reply.get("reason").and_then(serde_json::Value::as_str);
        let code = reply.get("code").and_then(serde_json::Value::as_str);
        let reply_retryable = reply.get("retryable").and_then(serde_json::Value::as_bool);
        let reply_certainty =
            parse_certainty(reply.get("certainty").and_then(serde_json::Value::as_str));
        let peer_id = reply
            .get("allocatorPeerId")
            .and_then(serde_json::Value::as_str);
        let lower = error.to_lowercase();
        let is_timeout =
            reason == Some("timeout") || lower.contains("timeout") || lower.contains("timed out");
        Some(match (kind, discovery, reason) {
            ("unconfirmed", _, _) => Self::Unconfirmed {
                error,
                timeout: is_timeout,
            },
            ("no_provider", Some(disc @ ("not_joined" | "none_advertising")), _) => {
                Self::DiscoveryMiss {
                    error,
                    error_code: code.unwrap_or(disc).to_owned(),
                    retryable: reply_retryable.unwrap_or(true),
                }
            }
            ("no_provider", Some("unavailable"), _) => Self::Unavailable {
                error,
                error_code: code.unwrap_or("no_provider").to_owned(),
                error_origin: ErrorOrigin::Discovery,
                retryable: reply_retryable.unwrap_or(false),
            },
            ("no_provider", None, _) => Self::Unavailable {
                error,
                error_code: code.unwrap_or("no_provider").to_owned(),
                error_origin: ErrorOrigin::Transport,
                retryable: reply_retryable.unwrap_or(true),
            },
            ("not_submitted", _, Some(r @ ("queue_full" | "unknown_job"))) => Self::Unavailable {
                error,
                error_code: code.unwrap_or(r).to_owned(),
                error_origin: ErrorOrigin::Transport,
                retryable: reply_retryable.unwrap_or(true),
            },
            ("not_submitted", _, _) if is_transient_not_submitted(&error) => Self::Unavailable {
                error,
                error_code: code.or(reason).unwrap_or("not_submitted").to_owned(),
                error_origin: ErrorOrigin::Transport,
                retryable: reply_retryable.unwrap_or(true),
            },
            ("refused", _, Some("credential_used")) => Self::CredentialUsed {
                allocator_reason: clean_allocator_reason(&error, peer_id),
                error,
            },
            ("refused", _, reason) => Self::Refused {
                error_code: reason.or(code).unwrap_or("refused").to_owned(),
                allocator_reason: clean_allocator_reason(&error, peer_id),
                retryable: reply_retryable.unwrap_or(false),
                error,
            },
            ("failed", _, _) if is_timeout => Self::Unconfirmed {
                error,
                timeout: true,
            },
            _ => {
                let error_code = reason
                    .or(code)
                    .or_else(|| (!kind.is_empty()).then_some(kind))
                    .unwrap_or(ALLOCATION_FAILED)
                    .to_owned();
                let error_origin = if kind == "not_submitted" {
                    ErrorOrigin::Transport
                } else {
                    ErrorOrigin::AllocatorRefused
                };
                Self::Failed {
                    error,
                    error_code,
                    error_origin,
                    certainty: reply_certainty.unwrap_or(ErrorCertainty::DefinitelyNotSubmitted),
                    retryable: reply_retryable.unwrap_or(false),
                    allocator_reason: None,
                }
            }
        })
    }
}

pub(crate) fn fail_pending(m: &mut CacheState, details: FailureDetails) {
    if m.state == MembershipState::Pending {
        m.set_failure(details);
    }
}

pub(crate) fn apply_allocation_failure(hash: &str, m: &mut CacheState, failure: AllocationFailure) {
    match failure {
        AllocationFailure::Unconfirmed { error, timeout } => {
            if m.state == MembershipState::Pending {
                let clamped = now_unix().saturating_add(lifecycle::CONFIRMATION_WINDOW_SECS);
                m.confirm_deadline = Some(match m.confirm_deadline {
                    Some(existing) => existing.min(clamped),
                    None => clamped,
                });
                lifecycle::note_allocation_outcome(
                    hash,
                    AllocationNote {
                        code: FallbackCode::Timeout,
                        retryable: true,
                        detail: Some(error.clone()),
                    },
                );
            }
            let label = if timeout { "timed out" } else { "unconfirmed" };
            eprintln!(
                "membership delegated ({label}): {error}; {hash} stays pending until \
                 the registry shows it or its confirmation window ends"
            );
        }
        AllocationFailure::DiscoveryMiss {
            error,
            error_code,
            retryable,
        } => {
            if m.state == MembershipState::Pending {
                lifecycle::note_allocation_outcome(
                    hash,
                    AllocationNote {
                        code: FallbackCode::NotFound,
                        retryable,
                        detail: None,
                    },
                );
            }
            fail_pending(
                m,
                FailureDetails {
                    failed_reason: format!("{ALLOCATION_FAILED}: {error}"),
                    retryable: Some(retryable),
                    error_code: Some(error_code),
                    error_origin: Some(ErrorOrigin::Discovery),
                    certainty: Some(ErrorCertainty::DefinitelyNotSubmitted),
                    allocator_reason: None,
                },
            );
        }
        AllocationFailure::Unavailable {
            error,
            error_code,
            error_origin,
            retryable,
        } => {
            if m.state == MembershipState::Pending {
                lifecycle::note_allocation_outcome(
                    hash,
                    AllocationNote {
                        code: FallbackCode::Unavailable,
                        retryable,
                        detail: None,
                    },
                );
            }
            fail_pending(
                m,
                FailureDetails {
                    failed_reason: format!("{ALLOCATION_FAILED}: {error}"),
                    retryable: Some(retryable),
                    error_code: Some(error_code),
                    error_origin: Some(error_origin),
                    certainty: Some(ErrorCertainty::DefinitelyNotSubmitted),
                    allocator_reason: None,
                },
            );
        }
        AllocationFailure::CredentialUsed {
            error,
            allocator_reason,
        } => {
            if m.state == MembershipState::Pending {
                lifecycle::note_allocation_outcome(
                    hash,
                    AllocationNote {
                        code: FallbackCode::CredentialUsed,
                        retryable: false,
                        detail: None,
                    },
                );
            }
            fail_pending(
                m,
                FailureDetails {
                    failed_reason: format!("{ALLOCATION_FAILED}: {error}"),
                    retryable: Some(false),
                    error_code: Some("credential_used".to_owned()),
                    error_origin: Some(ErrorOrigin::AllocatorRefused),
                    certainty: Some(ErrorCertainty::DefinitelyNotSubmitted),
                    allocator_reason: Some(allocator_reason),
                },
            );
        }
        AllocationFailure::Refused {
            error,
            error_code,
            allocator_reason,
            retryable,
        } => {
            if m.state == MembershipState::Pending {
                lifecycle::note_allocation_outcome(
                    hash,
                    AllocationNote {
                        code: FallbackCode::Refused,
                        retryable,
                        detail: None,
                    },
                );
            }
            fail_pending(
                m,
                FailureDetails {
                    failed_reason: format!("{ALLOCATION_FAILED}: {error}"),
                    retryable: Some(retryable),
                    error_code: Some(error_code),
                    error_origin: Some(ErrorOrigin::AllocatorRefused),
                    certainty: Some(ErrorCertainty::DefinitelyNotSubmitted),
                    allocator_reason: Some(allocator_reason),
                },
            );
        }
        AllocationFailure::Failed {
            error,
            error_code,
            error_origin,
            certainty,
            retryable,
            allocator_reason,
        } => {
            if m.state == MembershipState::Pending {
                lifecycle::note_allocation_outcome(
                    hash,
                    AllocationNote {
                        code: FallbackCode::Refused,
                        retryable,
                        detail: None,
                    },
                );
            }
            fail_pending(
                m,
                FailureDetails {
                    failed_reason: format!("{ALLOCATION_FAILED}: {error}"),
                    retryable: Some(retryable),
                    error_code: Some(error_code),
                    error_origin: Some(error_origin),
                    certainty: Some(certainty),
                    allocator_reason,
                },
            );
        }
    }
}

pub(crate) fn encode_delegated_tx_result(leaf_index: Option<u64>, tx_hash: &str) -> String {
    let inner = serde_json::json!(
        {"error": "", "secrets": [], "success": true, "tx_hash": tx_hash})
    .to_string();
    serde_json::json!(
        {"leaf_index": leaf_index.unwrap_or(0), "pending": true, "tx_result": inner})
    .to_string()
}

pub(crate) fn register_refusal(reply: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(reply)
        .ok()?
        .get("error")?
        .as_str()
        .map(str::to_owned)
}

fn is_ambiguous_send_refusal(reply: &str, why: &str) -> bool {
    let explicit = serde_json::from_str::<serde_json::Value>(reply)
        .ok()
        .and_then(|v| v.get("unconfirmed").and_then(serde_json::Value::as_bool))
        == Some(true);
    explicit
        || why.starts_with("send_failed: sequencer:")
        || why == "send_failed: no tx_hash in the send reply"
}

pub(crate) fn funded_submit_callback(
    store: Weak<Store>,
    hash: String,
) -> provider::RegisterCallback {
    Box::new(move |result| {
        let update = match store.upgrade() {
            Some(store) => store.update_cache(&hash, |m| match result {
                Ok(reply) => match register_refusal(&reply) {
                    Some(why) if is_ambiguous_send_refusal(&reply, &why) => {
                        eprintln!(
                            "membership register callback (unconfirmed): {why}; {hash} stays \
                             pending until the registry shows it or its confirmation window ends"
                        );
                    }
                    Some(why) => m.record_async_submit_error(&why, false),
                    None if m.state != MembershipState::Pending => {}
                    None => {
                        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&reply) {
                            if let Some(leaf) = v.get("leaf_index").and_then(|x| x.as_u64()) {
                                m.leaf_index = Some(leaf);
                            }
                        }
                        m.pending_stage = Some(PendingStage::ConfirmingChain);
                        m.tx_result = Some(reply);
                    }
                },
                Err(e) => m.record_async_submit_error(&e.message, is_retryable_submit_error(&e)),
            }),
            None => Err(ApiError::internal(
                "store closed before the submit callback landed",
            )),
        };
        if let Err(e) = update {
            eprintln!("membership register callback: {}", e.message);
        }
    })
}

pub(crate) const WINDOW_ELAPSED: &str = "confirmation_window_elapsed";

pub(crate) fn delegated_confirm_deadline(submitted_at: u64) -> u64 {
    submitted_at
        + provider::ALLOCATION_REQUEST_TIMEOUT.as_secs()
        + lifecycle::CONFIRMATION_WINDOW_SECS
}

pub(crate) fn delegated_submit_callback(
    store: Weak<Store>,
    hash: String,
    registry_account: String,
) -> provider::RegisterCallback {
    Box::new(move |result| {
        let Some(store) = store.upgrade() else {
            eprintln!(
                "membership delegated callback: store closed before the submit callback landed"
            );
            return;
        };
        let before = store.membership(&hash);
        let mut reopened = false;
        let mut accepted = false;
        let update = store.update_cache(&hash, |m| match result {
            Ok(reply) => match serde_json::from_str::<serde_json::Value>(&reply) {
                Ok(mut v) => {
                    let failure = AllocationFailure::of(&mut v).or_else(|| {
                        v.get("config_account")
                            .and_then(|x| x.as_str())
                            .filter(|got| !got.eq_ignore_ascii_case(&registry_account))
                            .map(|got| AllocationFailure::Failed {
                                error: format!("registered on {got}, not {registry_account}"),
                                error_code: "config_account_mismatch".to_owned(),
                                error_origin: ErrorOrigin::Local,
                                certainty: ErrorCertainty::DefinitelyNotSubmitted,
                                retryable: false,
                                allocator_reason: None,
                            })
                    });
                    if let Some(failure) = failure {
                        if matches!(failure, AllocationFailure::Unconfirmed { .. }) {
                            note_granted_by(&hash, &v);
                        }
                        apply_allocation_failure(&hash, m, failure);
                        return;
                    }
                    note_granted_by(&hash, &v);
                    if v.get("status").and_then(|x| x.as_str()) == Some("accepted") {
                        if m.state != MembershipState::Pending {
                            return;
                        }
                        let job_id = v
                            .get("jobId")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default()
                            .trim()
                            .to_owned();
                        let allocator_peer_id = v
                            .get("allocatorPeerId")
                            .and_then(|x| x.as_str())
                            .unwrap_or_default()
                            .trim()
                            .to_owned();
                        let allocator_addrs: Vec<String> = v
                            .get("addrs")
                            .and_then(|x| x.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|a| {
                                        a.as_str().map(str::trim).filter(|s| !s.is_empty())
                                    })
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let discovered = v
                            .get("discovered")
                            .and_then(|x| x.as_bool())
                            .unwrap_or(false);
                        let poll_after_ms = v.get("pollAfterMs").and_then(|x| x.as_u64());
                        let stage = v
                            .get("stage")
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        let tx_hash = v
                            .get("txHash")
                            .or_else(|| v.get("tx_hash"))
                            .and_then(|x| x.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        if stage.as_deref() == Some("submitted") || tx_hash.is_some() {
                            m.pending_stage = Some(PendingStage::ConfirmingChain);
                        }
                        if let Some(tx) = &tx_hash {
                            m.tx_result = Some(encode_delegated_tx_result(m.leaf_index, tx));
                        }
                        if !job_id.is_empty()
                            && !allocator_peer_id.is_empty()
                            && !allocator_addrs.is_empty()
                        {
                            m.pending_allocation = Some(lifecycle::PendingAllocation {
                                job_id,
                                allocator_peer_id,
                                allocator_addrs,
                                discovered,
                                poll_after_ms,
                                stage,
                                tx_hash,
                            });
                            accepted = true;
                        }
                        return;
                    }
                    match m.state {
                        MembershipState::Pending => {}
                        MembershipState::Failed
                            if m.failed_reason.as_deref() == Some(WINDOW_ELAPSED) =>
                        {
                            m.state = MembershipState::Pending;
                            m.clear_failure();
                            reopened = true;
                        }
                        _ => return,
                    }
                    m.pending_allocation = None;
                    if let Some(leaf) = v.get("leaf_index").and_then(|x| x.as_u64()) {
                        m.leaf_index = Some(leaf);
                    }
                    m.pending_stage = Some(PendingStage::ConfirmingChain);
                    m.zone_detail = None;
                    let tx = v
                        .get("tx_hash")
                        .or_else(|| v.get("txHash"))
                        .and_then(|x| x.as_str())
                        .unwrap_or("");
                    m.tx_result = Some(encode_delegated_tx_result(m.leaf_index, tx));
                }
                Err(parse) => {
                    eprintln!(
                        "membership delegated callback: unparseable allocation reply ({parse}): {reply}"
                    );
                    m.tx_result = Some(reply);
                }
            },
            Err(e) => m.record_async_submit_error(&e.message, is_retryable_submit_error(&e)),
        });
        let prior = match update {
            Ok(prior) => prior,
            Err(e) => {
                eprintln!("membership delegated callback: {}", e.message);
                return;
            }
        };
        if reopened || accepted {
            poller::ensure_running();
        }
        if let (Some(before), Some(after)) = (before, store.membership(&hash)) {
            lifecycle::emit_transition(&hash, &before, prior, after.cache.state);
        }
    })
}

pub(crate) static REGISTER_IN_FLIGHT: Mutex<Option<std::collections::HashSet<(String, String)>>> =
    Mutex::new(None);

const MAX_FUNDED_PER_REGISTRY_ENV: &str = "RLN_MAX_FUNDED_PER_REGISTRY";
pub(crate) const DEFAULT_MAX_FUNDED_PER_REGISTRY: usize = 4;
const MAX_FUNDED_PER_REGISTRY_LIMIT: usize = 1024;

static FUNDED_IN_FLIGHT: Mutex<Option<std::collections::HashMap<String, usize>>> = Mutex::new(None);

fn parse_funded_cap(raw: Option<&str>) -> Result<usize, ApiError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(DEFAULT_MAX_FUNDED_PER_REGISTRY),
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|&n| n <= MAX_FUNDED_PER_REGISTRY_LIMIT)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorKind::Permanent,
                    format!(
                        "{MAX_FUNDED_PER_REGISTRY_ENV} must be an integer in \
                         0..={MAX_FUNDED_PER_REGISTRY_LIMIT} (got '{text}')"
                    ),
                )
            }),
    }
}

#[derive(Debug)]
struct FundedClaim(String);

impl FundedClaim {
    fn take(registry: &str, live_count: usize, raw_env: Option<&str>) -> Result<Self, ApiError> {
        let cap = parse_funded_cap(raw_env)?;
        let mut map = lock(&FUNDED_IN_FLIGHT);
        let map = map.get_or_insert_with(std::collections::HashMap::new);
        let in_flight = *map.get(registry).unwrap_or(&0);
        if live_count.saturating_add(in_flight) >= cap {
            return Err(ApiError::new(
                ErrorKind::Permanent,
                format!(
                    "funded_membership_cap_reached: registry {registry} already has \
                     {live_count} live membership(s) ({in_flight} in flight; limit {cap}, \
                     set {MAX_FUNDED_PER_REGISTRY_ENV} to adjust)"
                ),
            ));
        }
        *map.entry(registry.to_string()).or_insert(0) += 1;
        Ok(Self(registry.to_string()))
    }
}

impl Drop for FundedClaim {
    fn drop(&mut self) {
        if let Some(map) = lock(&FUNDED_IN_FLIGHT).as_mut() {
            if let Some(n) = map.get_mut(&self.0) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    map.remove(&self.0);
                }
            }
        }
    }
}

pub(crate) struct RegisterClaim((String, String));

impl RegisterClaim {
    pub(crate) fn take(registry: &str, rln_id_hex: &str) -> Result<RegisterClaim, ApiError> {
        let mut set = lock(&REGISTER_IN_FLIGHT);
        let set = set.get_or_insert_with(std::collections::HashSet::new);
        let key = (registry.to_string(), rln_id_hex.to_string());
        if set.contains(&key) {
            return Err(ApiError::new(
                ErrorKind::ProviderFailure,
                "a registration for this scope is already in flight — retry to observe its result",
            ));
        }
        set.insert(key.clone());
        Ok(RegisterClaim(key))
    }
}

impl Drop for RegisterClaim {
    fn drop(&mut self) {
        if let Some(set) = lock(&REGISTER_IN_FLIGHT).as_mut() {
            set.remove(&self.0);
        }
    }
}

pub(crate) fn register_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    options_json: &str,
) -> Result<serde_json::Value, ApiError> {
    let (registry, _, rln_id_hex) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let (rate_limit, opts) = parse_registry_options(options_json)?;
    let delegated = DelegatedOptions::from_registry_options(opts)?.map(|d| d.on_network(&registry));
    register_scoped(
        store,
        &registry,
        &rln_id_hex,
        rate_limit,
        delegated.as_ref(),
    )
}

fn prepared_record(
    records: &[Arc<MembershipRecord>],
    rln_id_hex: &str,
) -> Option<Arc<MembershipRecord>> {
    records
        .iter()
        .filter(|r| {
            !r.quarantined
                && r.identity.rln_identifier == rln_id_hex
                && r.cache.state == MembershipState::Prepared
        })
        .max_by_key(|r| r.identity.submitted_at)
        .map(Arc::clone)
}

fn reusable_failed_record(
    records: &[Arc<MembershipRecord>],
    rln_id_hex: &str,
) -> Option<Arc<MembershipRecord>> {
    records
        .iter()
        .filter(|r| {
            !r.quarantined
                && r.identity.rln_identifier == rln_id_hex
                && r.cache.state == MembershipState::Failed
                && r.cache.first_active_at.is_none()
                && r.cache.failed_reason.as_deref().is_some_and(|why| {
                    (why == WINDOW_ELAPSED || why.starts_with(ALLOCATION_FAILED))
                        && !why.contains("invalid_commitment")
                })
        })
        .max_by_key(|r| r.identity.submitted_at)
        .map(Arc::clone)
}

pub(crate) fn prepare_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
) -> Result<serde_json::Value, ApiError> {
    let registry = parse_registry(registry_id_raw)?;
    let rln_id_hex = if rln_identifier_hex.trim().is_empty() {
        String::new()
    } else {
        let (_, hex) = parse_hex32("rln_identifier", rln_identifier_hex)?;
        hex
    };
    prepare_scoped(store, &registry, &rln_id_hex)
}

pub(crate) fn prepare_scoped(
    store: Result<Arc<Store>, ApiError>,
    registry: &registry_id::CanonicalRegistryId,
    rln_id_hex: &str,
) -> Result<serde_json::Value, ApiError> {
    let _claim = RegisterClaim::take(&registry.canonical, rln_id_hex)?;
    let store = store?;
    let records = records_for_registry(&store, registry);

    if let Some(rec) = records.iter().find(|r| {
        !r.quarantined && r.cache.state.is_live() && r.identity.rln_identifier == rln_id_hex
    }) {
        return Ok(views::public_membership(
            &rec.hash, rec, false, false, false,
        ));
    }
    if let Some(rec) = prepared_record(&records, rln_id_hex) {
        poller::ensure_running();
        return Ok(views::public_membership(
            &rec.hash, &rec, false, false, false,
        ));
    }
    if let Some(rec) = reusable_failed_record(&records, rln_id_hex) {
        poller::ensure_running();
        return Ok(views::public_membership(
            &rec.hash, &rec, false, false, false,
        ));
    }
    if !store.is_unlocked() {
        return Err(ApiError::new(
            ErrorKind::Locked,
            "unlock_keystore before preparing a membership",
        ));
    }

    let (commitment_hex, secret_hash_hex) = proof::generate_identity().map_err(proof_error)?;
    let credential = StoredCredential {
        identity_commitment: commitment_hex.clone(),
        identity_secret_hash: secret_hash_hex,
        registry_id: registry.canonical.clone(),
    };
    let commitment = registry_id::hex_to_bytes32(&commitment_hex)
        .ok_or_else(|| ApiError::internal("generated commitment is not 32 bytes"))?;
    let hash = registry_id::membership_hash(&registry.canonical, &commitment);
    let identity = sealed_store::format::IdentityBlock {
        registry_id: registry.canonical.clone(),
        rln_identifier: rln_id_hex.to_string(),
        identity_commitment: commitment_hex,
        submitted_at: now_unix(),
    };
    store.insert_prepared(&hash, identity, &credential)?;
    poller::ensure_running();

    let record = store
        .membership(&hash)
        .ok_or_else(|| ApiError::internal("prepared record vanished after insert"))?;
    Ok(views::public_membership(
        &hash, &record, false, false, false,
    ))
}

pub(crate) fn register_scoped(
    store: Result<Arc<Store>, ApiError>,
    registry: &registry_id::CanonicalRegistryId,
    rln_id_hex: &str,
    rate_limit: u64,
    delegated: Option<&DelegatedOptions>,
) -> Result<serde_json::Value, ApiError> {
    let backend = backend_of(registry)?;
    let _claim = RegisterClaim::take(&registry.canonical, rln_id_hex)?;

    let store = store?;
    let records = records_for_registry(&store, registry);
    if let Some(rec) = records
        .iter()
        .find(|r| !r.quarantined && r.cache.state.is_live() && scope_matches(r, rln_id_hex))
    {
        let mismatch = rec.cache.rate_limit != Some(rate_limit);
        let bound = rec.alloc.epoch_size_sec;
        let epoch_mismatch = epoch_params_for(&registry.canonical)
            .is_ok_and(|(size, _)| bound != 0 && bound != size);
        return Ok(views::public_membership(
            &rec.hash,
            rec,
            false,
            mismatch,
            epoch_mismatch,
        ));
    }

    let _funded_claim = if delegated.is_none() {
        let live_count = records
            .iter()
            .filter(|r| !r.quarantined && r.cache.state.is_live())
            .count();
        let env_cap = std::env::var(MAX_FUNDED_PER_REGISTRY_ENV).ok();
        Some(FundedClaim::take(
            &registry.canonical,
            live_count,
            env_cap.as_deref(),
        )?)
    } else {
        None
    };

    match backend.registry.get_registry_bounds(registry) {
        Ok(bounds) => {
            let max = bounds.get("max_rate_limit").and_then(|x| x.as_u64());
            let min = bounds.get("min_rate_limit").and_then(|x| x.as_u64());
            if max.is_some_and(|m| rate_limit > m) || min.is_some_and(|m| rate_limit < m) {
                return Err(ApiError::new(
                    ErrorKind::InvalidArgument,
                    format!(
                        "rate_limit {rate_limit} outside registry bounds [{}, {}]",
                        min.map(|m| m.to_string()).unwrap_or_else(|| "?".into()),
                        max.map(|m| m.to_string()).unwrap_or_else(|| "?".into()),
                    ),
                ));
            }
        }
        Err(e) if !is_retryable_submit_error(&e) => return Err(e),
        Err(e) => eprintln!("register: bounds pre-check skipped: {}", e.message),
    }

    let reusable = prepared_record(&records, rln_id_hex)
        .or_else(|| reusable_failed_record(&records, rln_id_hex));
    let (hash, commitment_hex) = match reusable {
        Some(existing) => {
            if !store.is_unlocked() {
                return Err(ApiError::new(
                    ErrorKind::Locked,
                    "unlock_keystore before registering",
                ));
            }
            let deadline = if delegated.is_some() {
                delegated_confirm_deadline(now_unix())
            } else {
                now_unix().saturating_add(lifecycle::CONFIRMATION_WINDOW_SECS)
            };
            let prior = store.update_cache(&existing.hash, |m| {
                m.state = MembershipState::Pending;
                m.rate_limit = Some(rate_limit);
                m.clear_failure();
                m.pending_stage = Some(PendingStage::Submitting);
                m.zone_detail = None;
                m.confirm_deadline = Some(deadline);
                m.pending_allocation = None;
            })?;
            lifecycle::emit_transition(&existing.hash, &existing, prior, MembershipState::Pending);
            (
                existing.hash.clone(),
                existing.identity.identity_commitment.clone(),
            )
        }
        None => {
            let (commitment_hex, secret_hash_hex) =
                proof::generate_identity().map_err(proof_error)?;
            let credential = StoredCredential {
                identity_commitment: commitment_hex.clone(),
                identity_secret_hash: secret_hash_hex,
                registry_id: registry.canonical.clone(),
            };
            let commitment = registry_id::hex_to_bytes32(&commitment_hex)
                .ok_or_else(|| ApiError::internal("generated commitment is not 32 bytes"))?;
            let hash = registry_id::membership_hash(&registry.canonical, &commitment);

            let identity = sealed_store::format::IdentityBlock {
                registry_id: registry.canonical.clone(),
                rln_identifier: rln_id_hex.to_string(),
                identity_commitment: commitment_hex.clone(),
                submitted_at: now_unix(),
            };
            store.insert(&hash, identity, &credential, rate_limit)?;
            let deadline = delegated.map(|_| delegated_confirm_deadline(now_unix()));
            store.update_cache(&hash, |m| {
                m.pending_stage = Some(PendingStage::Submitting);
                if let Some(d) = deadline {
                    m.confirm_deadline = Some(d);
                }
            })?;
            (hash, commitment_hex)
        }
    };

    let submit = match delegated {
        Some(d) => provider::allocation_submit_async(
            &delegated_request_args(d, &commitment_hex, rate_limit, &registry.account),
            delegated_submit_callback(
                Arc::downgrade(&store),
                hash.clone(),
                registry.account.clone(),
            ),
        ),
        None => backend.registry.register_async(
            registry,
            &commitment_hex,
            rate_limit,
            funded_submit_callback(Arc::downgrade(&store), hash.clone()),
        ),
    };
    if let Err(e) = submit {
        let retryable = is_retryable_submit_error(&e);
        store.update_cache(&hash, |m| m.mark_submit_failed(&e.message, retryable))?;
        return Err(e);
    }
    poller::ensure_running();

    let record = store
        .membership(&hash)
        .ok_or_else(|| ApiError::internal("record vanished after insert"))?;
    Ok(views::public_membership(
        &hash, &record, false, false, false,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generated::RlnModule;
    use crate::test_support::{imp_with_store, opts_arr, seed_membership, TEST_GLOBAL_LOCK};
    use crate::RlnModuleImpl;

    #[test]
    fn an_unconfirmed_allocation_stays_pending_for_the_poller() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-unconfirmed-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "6f".repeat(32));
        let account = "6f".repeat(32);
        let seed = |hash: &str, commitment: &str, secret: &str| {
            seed_membership(
                &store,
                hash,
                &registry,
                &commitment.repeat(32),
                "",
                &secret.repeat(32),
                MembershipState::Pending,
                0,
                100,
            )
        };
        seed("hu", "49", "fb");
        delegated_submit_callback(Arc::downgrade(&store), "hu".into(), account.clone())(Ok(
            r#"{"kind":"unconfirmed","error":"p: registration submitted (tx ab), not on chain within 150s","allocatorPeerId":"p","discovered":true,"unconfirmed":true}"#.to_string(),
        ));
        let rec = store.membership("hu").unwrap();
        assert_eq!(
            rec.cache.state,
            MembershipState::Pending,
            "left for the poller: {:?}",
            rec.cache.failed_reason
        );
        assert!(rec.cache.failed_reason.is_none());
        assert_eq!(
            lifecycle::granted_by("hu").as_deref(),
            Some("p (discovered)")
        );

        seed("hr", "4a", "fc");
        delegated_submit_callback(Arc::downgrade(&store), "hr".into(), account.clone())(Ok(
            r#"{"kind":"refused","reason":"credential_used","error":"p: credential already used: x","allocatorPeerId":"p","discovered":true}"#
                .to_string(),
        ));
        let rec = store.membership("hr").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.failed_reason.as_deref(),
            Some("allocation_failed: p: credential already used: x")
        );
        assert_eq!(
            lifecycle::take_allocation_outcome("hr"),
            Some(AllocationNote {
                code: FallbackCode::CredentialUsed,
                retryable: false,
                detail: None,
            })
        );

        seed("hm", "4b", "fd");
        delegated_submit_callback(Arc::downgrade(&store), "hm".into(), account.clone())(Ok(
            r#"{"kind":"no_provider","discovery":"none_advertising","error":"no allocator granted and none is configured"}"#
                .to_string(),
        ));
        let rec = store.membership("hm").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.failed_reason.as_deref(),
            Some("allocation_failed: no allocator granted and none is configured")
        );
        assert_eq!(
            lifecycle::take_allocation_outcome("hm"),
            Some(AllocationNote {
                code: FallbackCode::NotFound,
                retryable: true,
                detail: None,
            })
        );
        assert!(
            lifecycle::take_allocation_outcome("hm").is_none(),
            "the note is taken once"
        );

        seed("ht", "4c", "fe");
        delegated_submit_callback(Arc::downgrade(&store), "ht".into(), account)(Ok(
            r#"{"kind":"unconfirmed","reason":"timeout","unconfirmed":true,"error":"p: protocolRequest: read failed: timeout (355000ms limit)"}"#
                .to_string(),
        ));
        let rec = store.membership("ht").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        assert_eq!(
            lifecycle::take_allocation_outcome("ht"),
            Some(AllocationNote {
                code: FallbackCode::Timeout,
                retryable: true,
                detail: Some(
                    "p: protocolRequest: read failed: timeout (355000ms limit)".to_owned()
                ),
            })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn late_submit_replies_respect_the_registry_and_reopen_a_window_failed_allocation() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-late-reply-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "6f".repeat(32));
        let account = "6f".repeat(32);
        seed_membership(
            &store,
            "ha",
            &registry,
            &"46".repeat(32),
            "",
            &"f8".repeat(32),
            MembershipState::Active,
            7,
            100,
        );
        funded_submit_callback(Arc::downgrade(&store), "ha".into())(Ok(
            r#"{"leaf_index":3,"pending":true,"tx_result":"{}"}"#.to_string(),
        ));
        let rec = store.membership("ha").unwrap();
        assert_eq!(
            (rec.cache.state, rec.cache.leaf_index),
            (MembershipState::Active, Some(7)),
            "funded estimate kept out"
        );
        delegated_submit_callback(Arc::downgrade(&store), "ha".into(), account.clone())(Ok(
            format!(r#"{{"leaf_index":3,"allocatorPeerId":"p","config_account":"{account}"}}"#),
        ));
        let rec = store.membership("ha").unwrap();
        assert_eq!(
            (rec.cache.state, rec.cache.leaf_index),
            (MembershipState::Active, Some(7)),
            "allocator leaf kept out"
        );

        seed_membership(
            &store,
            "hg",
            &registry,
            &"47".repeat(32),
            "",
            &"f9".repeat(32),
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache("hg", |m| {
                m.failed_reason = Some(WINDOW_ELAPSED.into());
                m.retryable = Some(true);
            })
            .unwrap();
        delegated_submit_callback(Arc::downgrade(&store), "hg".into(), account.clone())(Ok(
            format!(
                r#"{{"leaf_index":9,"allocatorPeerId":"p","discovered":true,"config_account":"{account}"}}"#
            ),
        ));
        let rec = store.membership("hg").unwrap();
        assert_eq!(
            rec.cache.state,
            MembershipState::Pending,
            "re-opened for the poller: {:?}",
            rec.cache.failed_reason
        );
        assert_eq!(rec.cache.leaf_index, Some(9));
        assert!(rec.cache.failed_reason.is_none() && rec.cache.retryable.is_none());
        assert_eq!(
            lifecycle::granted_by("hg").as_deref(),
            Some("p (discovered)")
        );

        seed_membership(
            &store,
            "hf",
            &registry,
            &"48".repeat(32),
            "",
            &"fa".repeat(32),
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache("hf", |m| {
                m.failed_reason = Some("allocation_failed: refused".into())
            })
            .unwrap();
        delegated_submit_callback(Arc::downgrade(&store), "hf".into(), account)(Ok(
            r#"{"leaf_index":9,"allocatorPeerId":"p"}"#.to_string(),
        ));
        assert_eq!(
            store.membership("hf").unwrap().cache.state,
            MembershipState::Failed
        );

        seed_membership(
            &store,
            "hp",
            &registry,
            &"49".repeat(32),
            "",
            &"fb".repeat(32),
            MembershipState::Pending,
            0,
            100,
        );
        let written = poller::write_if_still("hp", MembershipState::Pending, |m| {
            m.state = MembershipState::Active
        })
        .unwrap();
        assert_eq!(written, Some(MembershipState::Pending));
        let yielded = poller::write_if_still("hp", MembershipState::Pending, |m| {
            m.state = MembershipState::Failed
        })
        .unwrap();
        assert_eq!(
            yielded, None,
            "the snapshot was Pending, the record is Active: no write"
        );
        assert_eq!(
            store.membership("hp").unwrap().cache.state,
            MembershipState::Active
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn funded_reply_refusal_fails_a_pending_record_and_an_acceptance_records_its_estimate() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-funded-refusal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "6f".repeat(32));
        for (hash, seed) in [("hr", "4a"), ("hk", "4b")] {
            seed_membership(
                &store,
                hash,
                &registry,
                &seed.repeat(32),
                "",
                &"fc".repeat(32),
                MembershipState::Pending,
                0,
                100,
            );
        }
        funded_submit_callback(Arc::downgrade(&store), "hr".into())(Ok(
            r#"{"error":"insufficient_funds: x"}"#.to_string(),
        ));
        let rec = store.membership("hr").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.failed_reason.as_deref(),
            Some("submit_failed: insufficient_funds: x")
        );
        assert_eq!(rec.cache.retryable, Some(false));

        let accepted = r#"{"leaf_index":3,"pending":true,"tx_result":"{}"}"#;
        funded_submit_callback(Arc::downgrade(&store), "hk".into())(Ok(accepted.to_string()));
        let rec = store.membership("hk").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        assert_eq!(rec.cache.leaf_index, Some(3));
        assert_eq!(rec.cache.tx_result.as_deref(), Some(accepted));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_allocation_failure_is_read_from_its_fields_not_its_text() {
        use AllocationFailure::*;
        let of = |mut reply: serde_json::Value| AllocationFailure::of(&mut reply);
        let miss = |discovery: &str| {
            of(serde_json::json!({ "kind": "no_provider", "discovery": discovery, "error": "e" }))
        };
        assert_eq!(
            miss("none_advertising"),
            Some(DiscoveryMiss {
                error: "e".into(),
                error_code: "none_advertising".into(),
                retryable: true,
            })
        );
        assert_eq!(
            miss("not_joined"),
            Some(DiscoveryMiss {
                error: "e".into(),
                error_code: "not_joined".into(),
                retryable: true,
            })
        );
        assert_eq!(
            miss("unavailable"),
            Some(Unavailable {
                error: "e".into(),
                error_code: "no_provider".into(),
                error_origin: ErrorOrigin::Discovery,
                retryable: false,
            })
        );
        assert_eq!(
            of(serde_json::json!({ "kind": "no_provider", "error": "A: dial failed" })),
            Some(Unavailable {
                error: "A: dial failed".into(),
                error_code: "no_provider".into(),
                error_origin: ErrorOrigin::Transport,
                retryable: true,
            }),
            "found, and none reachable"
        );
        assert_eq!(
            of(serde_json::json!({
                "kind": "refused", "reason": "auth_rejected",
                "error": "no allocator advertises R/peer-any", "allocatorPeerId": "p",
            })),
            Some(Refused {
                error: "no allocator advertises R/peer-any".into(),
                error_code: "auth_rejected".into(),
                allocator_reason: "no allocator advertises R/peer-any".into(),
                retryable: false,
            })
        );
        assert_eq!(
            of(serde_json::json!({
                "kind": "refused", "reason": "credential_used",
                "error": "credential already used: x", "allocatorPeerId": "p",
            })),
            Some(CredentialUsed {
                error: "credential already used: x".into(),
                allocator_reason: "credential already used: x".into(),
            })
        );
        assert_eq!(
            of(serde_json::json!({ "kind": "not_submitted", "error": "discovery not joined" })),
            Some(Failed {
                error: "discovery not joined".into(),
                error_code: "not_submitted".into(),
                error_origin: ErrorOrigin::Transport,
                certainty: ErrorCertainty::DefinitelyNotSubmitted,
                retryable: false,
                allocator_reason: None,
            })
        );
        assert_eq!(
            of(serde_json::json!({ "kind": "unconfirmed", "unconfirmed": true, "error": "u" })),
            Some(Unconfirmed {
                error: "u".into(),
                timeout: false,
            })
        );
        assert_eq!(
            of(serde_json::json!({
                "kind": "unconfirmed", "reason": "timeout", "unconfirmed": true,
                "error": "A: protocolRequest: read failed: timeout",
            })),
            Some(Unconfirmed {
                error: "A: protocolRequest: read failed: timeout".into(),
                timeout: true,
            })
        );
        assert_eq!(
            of(serde_json::json!({
                "kind": "failed",
                "error": "A: protocolRequest: read failed: Failed to read LP from stream: timeout",
            })),
            Some(Unconfirmed {
                error: "A: protocolRequest: read failed: Failed to read LP from stream: timeout"
                    .into(),
                timeout: true,
            }),
            "compat: older client 0.3.3 read timeout stays pending"
        );
        assert_eq!(
            of(serde_json::json!({ "kind": "auth_failed" })),
            Some(Failed {
                error: "auth_failed".into(),
                error_code: "auth_failed".into(),
                error_origin: ErrorOrigin::AllocatorRefused,
                certainty: ErrorCertainty::DefinitelyNotSubmitted,
                retryable: false,
                allocator_reason: None,
            })
        );
        assert_eq!(
            of(serde_json::json!({ "leaf_index": 3, "allocatorPeerId": "p", "discovered": false })),
            None
        );
    }

    #[test]
    fn register_validates_arguments_before_touching_anything() {
        let imp = RlnModuleImpl::default();
        let rln_id = "7a".repeat(32);

        let out = imp.register_membership("not-caip10".into(), rln_id.clone(), String::new());
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");

        let out = imp.register_membership(
            "eip155:1:0xB9cd878C90E49F797B4431fBF4fb333108CB90e6".into(),
            rln_id.clone(),
            String::new(),
        );
        assert!(out.contains(r#""kind":"unknown_registry""#), "got: {out}");

        let logos = format!("logos:local:{}", "8b".repeat(32));
        let out = imp.register_membership(logos.clone(), rln_id, opts_arr(&[("rate_limit", "0")]));
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");

        let out = imp.register_membership(logos, "xyz".into(), String::new());
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");
    }

    #[test]
    fn register_defaults_rate_limit_when_option_absent() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ms-default-rate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, _store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let registry = format!("logos:local:{}", "ab".repeat(32));

        let out = imp.register_membership(registry.clone(), "ef".repeat(32), opts_arr(&[]));
        assert!(
            out.contains(r#""kind":"provider_failure""#),
            "dead transport: {out}"
        );
        let listed = imp.get_memberships(registry);
        assert!(
            listed.contains(&format!(r#""rate_limit":{DEFAULT_RATE_LIMIT}"#)),
            "absent rate_limit option must apply the module default: {listed}"
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_local_idempotency_and_dead_transport() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ms-lib-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let rln_id = "ef".repeat(32);

        let reg_a = format!("logos:local:{}", "ab".repeat(32));
        let funding = opts_arr(&[("rate_limit", "300")]);
        let out = imp.register_membership(reg_a.clone(), rln_id.clone(), funding);
        assert!(out.contains(r#""kind":"provider_failure""#), "got: {out}");
        let listed = imp.get_memberships(reg_a);
        assert!(
            listed.contains("membership_hash"),
            "a credential was generated and persisted"
        );
        assert!(
            listed.contains(r#""retryable":true"#),
            "a provider_failure dispatch is retryable (spec: a failed submission SHALL report whether it is retryable): {listed}"
        );

        let reg_b = format!("logos:local:{}", "12".repeat(32));
        let commitment = [0x34u8; 32];
        let hash = registry_id::membership_hash(&reg_b, &commitment);
        seed_membership(
            &store,
            &hash,
            &reg_b,
            &registry_id::bytes_to_hex(&commitment),
            &"ef".repeat(32),
            &"22".repeat(32),
            MembershipState::Active,
            7,
            300,
        );

        let out =
            imp.register_membership(reg_b.clone(), rln_id, opts_arr(&[("rate_limit", "250")]));
        assert!(
            !out.contains(r#""error""#),
            "idempotent short-circuit, no provider call: {out}"
        );
        assert!(out.contains(r#""state":"active""#), "got: {out}");
        assert!(
            out.contains(r#""rate_limit":300"#),
            "existing registration's rate wins: {out}"
        );
        assert!(out.contains(r#""rate_limit_mismatch":true"#), "got: {out}");
        assert!(
            out.contains(&format!(r#""membership_hash":"{hash}""#)),
            "got: {out}"
        );

        let funding = opts_arr(&[("rate_limit", "300")]);
        let out = imp.register_membership(reg_b.clone(), "aa".repeat(32), funding);
        assert!(out.contains(r#""kind":"provider_failure""#), "got: {out}");
        let listed = imp.get_memberships(reg_b);
        assert_eq!(
            listed.matches("membership_hash").count(),
            2,
            "distinct scope must mint its own membership: {listed}"
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_ignores_terminal_records_mints_fresh_credential() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ms-terminal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let rln_id = "ef".repeat(32);
        let funding = opts_arr(&[("rate_limit", "300")]);

        let reg_expired = format!("logos:local:{}", "56".repeat(32));
        let expired_commitment = [0x9au8; 32];
        let expired_hash = registry_id::membership_hash(&reg_expired, &expired_commitment);
        seed_membership(
            &store,
            &expired_hash,
            &reg_expired,
            &registry_id::bytes_to_hex(&expired_commitment),
            &rln_id,
            &"99".repeat(32),
            MembershipState::Expired,
            3,
            300,
        );

        let out = imp.register_membership(reg_expired.clone(), rln_id.clone(), funding.clone());
        assert!(
            out.contains(r#""kind":"provider_failure""#),
            "no short-circuit — the fresh submit hits the dead transport: {out}"
        );
        let records = store.records_for(&reg_expired);
        let hashes: Vec<&str> = records.iter().map(|r| r.hash.as_str()).collect();
        assert_eq!(
            records.len(),
            2,
            "the expired record is retained AND a fresh one was minted: {hashes:?}"
        );
        assert!(
            records
                .iter()
                .any(|r| r.hash != expired_hash && r.cache.state == MembershipState::Failed),
            "a NEW credential (different membership_hash) was minted, then failed at the \
             dead transport: {hashes:?}"
        );

        let reg_erased = format!("logos:local:{}", "78".repeat(32));
        let erased_commitment = [0x9bu8; 32];
        let erased_hash = registry_id::membership_hash(&reg_erased, &erased_commitment);
        seed_membership(
            &store,
            &erased_hash,
            &reg_erased,
            &registry_id::bytes_to_hex(&erased_commitment),
            &rln_id,
            &"aa".repeat(32),
            MembershipState::Erased,
            5,
            300,
        );

        let out = imp.register_membership(reg_erased.clone(), rln_id, funding);
        assert!(out.contains(r#""kind":"provider_failure""#), "got: {out}");
        let records = store.records_for(&reg_erased);
        assert_eq!(
            records.len(),
            2,
            "the erased record is retained AND a fresh one was minted"
        );
        assert!(records
            .iter()
            .any(|r| r.hash != erased_hash && r.cache.state == MembershipState::Failed));

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delegated_register_validates_then_fails_cleanly_on_dead_transport() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-ms-delegated-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, _store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let registry = format!("logos:local:{}", "ab".repeat(32));
        let rln_id = "ef".repeat(32);

        let out = imp.register_membership(
            registry.clone(),
            rln_id.clone(),
            opts_arr(&[("delegated", "true"), ("discover", "false")]),
        );
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");
        assert_eq!(
            imp.get_memberships(registry.clone()),
            r#"{"memberships":[]}"#,
            "invalid delegated options must not mint a credential"
        );

        let opts = opts_arr(&[
            ("delegated", "true"),
            ("allocator_peer_id", "12D3KooWTest"),
            ("allocator_multiaddr", "/ip4/127.0.0.1/tcp/1"),
            ("auth_type", "keycard-attestation"),
            ("auth_provider", "keycard_capture_module"),
        ]);
        let out = imp.register_membership(registry.clone(), rln_id.clone(), opts);
        assert!(out.contains(r#""kind":"provider_failure""#), "got: {out}");
        assert!(
            imp.get_memberships(registry.clone())
                .contains("membership_hash"),
            "the credential was minted and the failed record retained"
        );

        let opts = opts_arr(&[
            ("delegated", "true"),
            ("allocator_peer_id", "12D3KooWTest"),
            ("allocator_multiaddr", "/ip4/127.0.0.1/tcp/1"),
            ("auth_type", "voucher-v1"),
            ("auth_payload", "deadbeef"),
        ]);
        let out = imp.register_membership(registry, rln_id, opts);
        assert!(out.contains(r#""kind":"provider_failure""#), "got: {out}");

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_auth_type_alone_reaches_the_allocator_with_no_payload() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-auth-type-alone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, _store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let sent = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&sent);
        crate::test_support::install_allocator(Box::new(move |method, args| {
            crate::lock(&log).push((method.to_owned(), args.clone()));
            Ok(serde_json::json!({
                "kind": "refused", "reason": "auth_type_not_served",
                "error": "p: peer-any not served", "allocatorPeerId": "p", "discovered": false,
            })
            .to_string())
        }));
        let out = imp.register_membership(
            format!("logos:local:{}", "5c".repeat(32)),
            "ef".repeat(32),
            opts_arr(&[
                ("delegated", "true"),
                ("allocator_peer_id", "12D3KooWTest"),
                ("allocator_multiaddr", "/ip4/127.0.0.1/tcp/1"),
                ("auth_type", "peer-any"),
            ]),
        );
        *crate::lock(&crate::test_support::INSTALLED_ALLOCATOR) = None;
        assert!(
            out.contains(r#""failed_reason":"allocation_failed: p: peer-any not served""#)
                && out.contains(r#""state":"failed""#),
            "the refusal lands on the record: {out}"
        );
        let sent = std::mem::take(&mut *crate::lock(&sent));
        let [(method, args)] = sent.as_slice() else {
            panic!("one call expected: {sent:?}");
        };
        assert_eq!(method, "submit");
        assert_eq!(args["authType"], "peer-any", "got: {args}");
        for key in ["authPayload", "authProvider", "authArgs"] {
            assert!(args.get(key).is_none(), "{key} must stay absent: {args}");
        }
        assert_eq!(args["allocatorPeerId"], "12D3KooWTest", "got: {args}");
        assert_eq!(args["allocatorMultiaddr"], "/ip4/127.0.0.1/tcp/1");

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn register_rejects_non_string_values_and_non_array_options() {
        let imp = RlnModuleImpl::default();
        let registry = format!("logos:local:{}", "9d".repeat(32));
        let rln_id = "6e".repeat(32);

        let out = imp.register_membership(
            registry.clone(),
            rln_id.clone(),
            r#"[{"key":"delegated","value":true}]"#.into(),
        );
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");
        assert!(out.contains("'delegated' must be a string"), "got: {out}");

        let out = imp.register_membership(
            registry.clone(),
            rln_id.clone(),
            r#"{"delegated":"true"}"#.into(),
        );
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");
        assert!(
            out.contains("must be a RegistryOptions array"),
            "got: {out}"
        );

        let out = imp.register_membership(
            registry,
            rln_id,
            r#"[{"key":"rate_limit","value":"5"},{"key":"rate_limit","value":"9"}]"#.into(),
        );
        assert!(
            out.contains("duplicate RegistryOptions key 'rate_limit'"),
            "got: {out}"
        );
    }

    #[test]
    fn delegated_register_validates_auth_options_before_minting() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ms-auth-validate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, _store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let registry = format!("logos:local:{}", "ab".repeat(32));
        let rln_id = "ef".repeat(32);
        let opts = |extra: &str| {
            format!(
                r#"[{{"key":"delegated","value":"true"}},
                    {{"key":"allocator_peer_id","value":"12D3KooWTest"}},
                    {{"key":"allocator_multiaddr","value":"/ip4/127.0.0.1/tcp/1"}},{extra}]"#
            )
        };
        let reg = |imp: &RlnModuleImpl, extra: &str| {
            imp.register_membership(registry.clone(), rln_id.clone(), opts(extra))
        };

        for (extra, expect) in [
            (
                r#"{"key":"auth_type","value":42}"#,
                "'auth_type' must be a string",
            ),
            (
                r#"{"key":"auth_payload","value":"deadbeef"}"#,
                "need auth_type",
            ),
            (
                r#"{"key":"auth_type","value":"voucher-v1"},{"key":"auth_payload","value":"deadbeef"},{"key":"auth_provider","value":"voucher_module"}"#,
                "mutually exclusive",
            ),
            (
                r#"{"key":"auth_type","value":"voucher-v1"},{"key":"auth_payload","value":"not-hex!"}"#,
                "must be hex",
            ),
        ] {
            let out = reg(&imp, extra);
            assert!(
                out.contains(r#""kind":"invalid_argument""#),
                "{extra} got: {out}"
            );
            assert!(out.contains(expect), "{extra} got: {out}");
        }

        let out = imp.register_membership(
            registry.clone(),
            rln_id.clone(),
            opts_arr(&[("auth_type", "voucher-v1"), ("auth_payload", "deadbeef")]),
        );
        assert!(out.contains(r#""kind":"invalid_argument""#), "got: {out}");
        assert!(out.contains("delegated registration only"), "got: {out}");

        assert_eq!(
            imp.get_memberships(registry),
            r#"{"memberships":[]}"#,
            "no rejection above may mint a credential"
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_allocator_block_without_a_pair_discovers() {
        let d = DelegatedOptions::from_allocator_block(Some(&serde_json::json!({})), "x")
            .unwrap()
            .unwrap();
        assert!(d.discover && d.allocator_peer_id.is_empty() && d.allocator_multiaddr.is_empty());
        let v: serde_json::Value =
            serde_json::from_str(&delegated_request_args(&d, "ab", 300, "cf")).unwrap();
        assert_eq!(v["discover"], true, "got: {v}");
        assert!(
            v.get("allocatorPeerId").is_none() && v.get("allocatorMultiaddr").is_none(),
            "got: {v}"
        );
        let flat = |pairs: serde_json::Value| {
            let (_, flat) = parse_registry_options(&pairs.to_string()).unwrap();
            DelegatedOptions::from_registry_options(flat).unwrap()
        };
        assert_eq!(
            flat(serde_json::json!([{ "key": "delegated", "value": "true" }])),
            Some(d)
        );

        let d = DelegatedOptions::from_allocator_block(
            Some(&serde_json::json!({ "discover": false, "peer_id": "p", "multiaddr": "/m" })),
            "x",
        )
        .unwrap()
        .unwrap();
        assert!(!d.discover);
        let v: serde_json::Value =
            serde_json::from_str(&delegated_request_args(&d, "ab", 300, "cf")).unwrap();
        assert_eq!(v["discover"], false, "got: {v}");
        assert_eq!(v["allocatorPeerId"], "p", "got: {v}");
        assert_eq!(
            flat(serde_json::json!([
                { "key": "delegated", "value": "true" },
                { "key": "discover", "value": "false" },
                { "key": "allocator_peer_id", "value": "p" },
                { "key": "allocator_multiaddr", "value": "/m" },
            ])),
            Some(d)
        );
        assert_eq!(
            flat(serde_json::json!([{ "key": "rate_limit", "value": "7" }])),
            None
        );
    }

    #[test]
    fn funded_submit_callback_keeps_ambiguous_sequencer_errors_pending() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-funded-ambiguous-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "6e".repeat(32));

        seed_membership(
            &store,
            "ha",
            &registry,
            &"48".repeat(32),
            "",
            &"f1".repeat(32),
            MembershipState::Pending,
            0,
            100,
        );
        funded_submit_callback(Arc::downgrade(&store), "ha".into())(Ok(
            r#"{"error":"send_failed: sequencer: the transaction was not accepted"}"#.to_string(),
        ));
        let rec = store.membership("ha").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        assert!(rec.cache.failed_reason.is_none());

        seed_membership(
            &store,
            "hb",
            &registry,
            &"49".repeat(32),
            "",
            &"f2".repeat(32),
            MembershipState::Pending,
            0,
            100,
        );
        funded_submit_callback(Arc::downgrade(&store), "hb".into())(Ok(
            r#"{"error":"send_failed: would_revert: the transaction reverts when simulated"}"#
                .to_string(),
        ));
        let rec = store.membership("hb").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(rec.cache.retryable, Some(false));
        assert!(rec
            .cache
            .failed_reason
            .as_deref()
            .is_some_and(|r| r.contains("would_revert")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn transient_not_submitted_is_retryable_while_permanent_not_submitted_is_refused() {
        let mut transient = serde_json::json!({
            "kind": "not_submitted",
            "error": "p: register_member refused: send_failed: sequencer: the transaction was not accepted",
            "allocatorPeerId": "p",
            "discovered": true,
        });
        assert_eq!(
            AllocationFailure::of(&mut transient),
            Some(AllocationFailure::Unavailable {
                error: "p: register_member refused: send_failed: sequencer: the transaction was not accepted".to_owned(),
                error_code: "not_submitted".to_owned(),
                error_origin: ErrorOrigin::Transport,
                retryable: true,
            })
        );

        for permanent_err in [
            "p: register_member refused: registry_full: tree is full",
            "p: register_member refused: insufficient_balance: payer holds 0",
            "p: register_member refused: send_failed: would_revert: simulated revert",
        ] {
            let mut v = serde_json::json!({
                "kind": "not_submitted",
                "error": permanent_err,
                "allocatorPeerId": "p",
                "discovered": true,
            });
            assert_eq!(
                AllocationFailure::of(&mut v),
                Some(AllocationFailure::Failed {
                    error: permanent_err.to_owned(),
                    error_code: "not_submitted".to_owned(),
                    error_origin: ErrorOrigin::Transport,
                    certainty: ErrorCertainty::DefinitelyNotSubmitted,
                    retryable: false,
                    allocator_reason: None,
                }),
                "{permanent_err}"
            );
        }
    }

    #[test]
    fn register_scoped_fails_closed_on_unknown_registry_bounds_without_inserting() {
        use crate::provider::fake::{FakePayer, FakeTree};
        use crate::provider::{Backend, ProviderMembership, RegisterCallback, Registry};

        struct UnknownBoundsRegistry;

        impl Registry for UnknownBoundsRegistry {
            fn get_membership(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: &str,
            ) -> Result<Option<ProviderMembership>, ApiError> {
                unreachable!("get_membership should not be called")
            }

            fn register_async(
                &self,
                _: &registry_id::CanonicalRegistryId,
                _: &str,
                _: u64,
                _: RegisterCallback,
            ) -> Result<(), ApiError> {
                panic!("register_async must not be called when get_registry_bounds fails closed")
            }

            fn get_registry_bounds(
                &self,
                registry: &registry_id::CanonicalRegistryId,
            ) -> Result<serde_json::Value, ApiError> {
                Err(ApiError::new(
                    ErrorKind::UnknownRegistry,
                    format!("{}: unknown network", registry.canonical),
                ))
            }

            fn check_registry(
                &self,
                _: &registry_id::CanonicalRegistryId,
            ) -> Result<serde_json::Value, ApiError> {
                unreachable!("check_registry should not be called")
            }
        }

        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!(
            "rln-bounds-unknown-reg-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        crate::test_support::install_backend(Backend {
            tree: Box::leak(Box::new(FakeTree::default())),
            registry: Box::leak(Box::new(UnknownBoundsRegistry)),
            payer: Box::leak(Box::new(FakePayer::default())),
        });

        let registry = "fakens:local:unknown-reg";
        let parsed = registry_id::parse(registry).unwrap();
        let err = register_scoped(Ok(Arc::clone(&store)), &parsed, &"ef".repeat(32), 100, None)
            .unwrap_err();
        *crate::lock(&crate::test_support::INSTALLED_BACKEND) = None;

        assert_eq!(err.kind, ErrorKind::UnknownRegistry);
        assert!(
            err.message.contains("unknown network"),
            "got: {}",
            err.message
        );
        assert!(
            store.records_for(&parsed.canonical).is_empty(),
            "fail-closed UnknownRegistry must not mint or insert a credential"
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_membership_is_idempotent_across_calls_and_restarts() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir =
            std::env::temp_dir().join(format!("rln-prepare-idempotent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        let registry = "fakens:local:prepare-reg".to_string();

        // Locked keystore must fail cleanly.
        let locked_out = imp.prepare_membership(registry.clone(), String::new());
        assert!(
            locked_out.contains(r#""kind":"locked""#),
            "locked keystore should refuse prepare: {locked_out}"
        );

        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        // Invalid non-empty rln_identifier is rejected.
        let bad_scope = imp.prepare_membership(registry.clone(), "not-hex32".into());
        assert!(
            bad_scope.contains(r#""kind":"invalid_argument""#),
            "bad rln_identifier must be invalid_argument: {bad_scope}"
        );

        // First registry-wide prepare mints one Prepared record with no confirm_deadline.
        let first: serde_json::Value =
            serde_json::from_str(&imp.prepare_membership(registry.clone(), String::new())).unwrap();
        assert_eq!(first["state"], "prepared");
        let commitment = first["credential"]["identity_commitment"]
            .as_str()
            .unwrap()
            .to_string();
        let hash = first["membership_hash"].as_str().unwrap().to_string();
        assert_eq!(commitment.len(), 64);
        assert!(first.get("rln_identifier").is_none());
        let rec = store.membership(&hash).unwrap();
        assert_eq!(rec.cache.state, MembershipState::Prepared);
        assert!(rec.cache.confirm_deadline.is_none());
        assert_eq!(store.records_for(&registry).len(), 1);

        // Second call is idempotent and returns the exact same commitment & hash.
        let second: serde_json::Value =
            serde_json::from_str(&imp.prepare_membership(registry.clone(), String::new())).unwrap();
        assert_eq!(second["credential"]["identity_commitment"], commitment);
        assert_eq!(second["membership_hash"], hash);
        assert_eq!(store.records_for(&registry).len(), 1);

        // Scoped prepare creates an independent Prepared identity for that scope.
        let scope = "ab".repeat(32);
        let scoped1: serde_json::Value =
            serde_json::from_str(&imp.prepare_membership(registry.clone(), scope.clone())).unwrap();
        assert_eq!(scoped1["state"], "prepared");
        assert_eq!(scoped1["rln_identifier"], scope);
        assert_ne!(scoped1["membership_hash"], hash);
        let scoped2: serde_json::Value =
            serde_json::from_str(&imp.prepare_membership(registry.clone(), scope.clone())).unwrap();
        assert_eq!(scoped2["membership_hash"], scoped1["membership_hash"]);
        assert_eq!(store.records_for(&registry).len(), 2);

        // Simulate restart: stop workers, close, and reopen store from the same directory.
        crate::worker::stop();
        drop(store);
        drop(imp);
        sealed_store::store::publish(None);
        crate::worker::reset_for_test();
        let (imp2, store2) = imp_with_store(dir.clone());
        assert!(imp2
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        assert!(store2.has_prepared());
        let after_restart: serde_json::Value =
            serde_json::from_str(&imp2.prepare_membership(registry.clone(), String::new()))
                .unwrap();
        assert_eq!(
            after_restart["credential"]["identity_commitment"],
            commitment
        );
        assert_eq!(after_restart["membership_hash"], hash);
        assert_eq!(store2.records_for(&registry).len(), 2);

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_sealed_store_backwards_compatible_with_prepared_records() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir =
            std::env::temp_dir().join(format!("rln-v1-compat-prepared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        // Seed a classic v1 Active record first.
        let reg_v1 = "fakens:local:v1-existing".to_string();
        let v1_commitment = [0x22u8; 32];
        let v1_hash = registry_id::membership_hash(&reg_v1, &v1_commitment);
        seed_membership(
            &store,
            &v1_hash,
            &reg_v1,
            &registry_id::bytes_to_hex(&v1_commitment),
            "",
            &"33".repeat(32),
            MembershipState::Active,
            4,
            100,
        );
        let sealed_json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(sealed_store::format::SEALED_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(sealed_json["version"], 1);

        // Reopen existing v1 store and add a Prepared record alongside it.
        crate::worker::stop();
        drop(store);
        drop(imp);
        sealed_store::store::publish(None);
        crate::worker::reset_for_test();
        let (imp2, store2) = imp_with_store(dir.clone());
        assert!(imp2
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let reg_new = "fakens:local:v1-prepared".to_string();
        let prep: serde_json::Value =
            serde_json::from_str(&imp2.prepare_membership(reg_new.clone(), String::new())).unwrap();
        assert_eq!(prep["state"], "prepared");
        let prep_hash = prep["membership_hash"].as_str().unwrap().to_string();

        // Format stays v1 and both records reload cleanly across another restart.
        let sealed_after: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.join(sealed_store::format::SEALED_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(sealed_after["version"], 1);

        crate::worker::stop();
        drop(store2);
        drop(imp2);
        sealed_store::store::publish(None);
        crate::worker::reset_for_test();
        let (imp3, store3) = imp_with_store(dir.clone());
        assert!(imp3
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let existing = store3.membership(&v1_hash).unwrap();
        assert_eq!(existing.cache.state, MembershipState::Active);
        assert_eq!(existing.cache.leaf_index, Some(4));
        assert!(store3.unseal_credential(&v1_hash).is_ok());

        let prepared = store3.membership(&prep_hash).unwrap();
        assert_eq!(prepared.cache.state, MembershipState::Prepared);
        assert!(store3.unseal_credential(&prep_hash).is_ok());

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unconfirmed_callback_clamps_delegated_confirm_deadline_to_confirmation_window() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-unconfirmed-clamp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "70".repeat(32));
        let account = "70".repeat(32);

        // Early read_failed clamps the 810s delegated deadline down to now + 300s.
        seed_membership(
            &store,
            "hc",
            &registry,
            &"51".repeat(32),
            "",
            &"e1".repeat(32),
            MembershipState::Pending,
            0,
            100,
        );
        let before = now_unix();
        let full_delegated = delegated_confirm_deadline(before);
        store
            .update_cache("hc", |m| m.confirm_deadline = Some(full_delegated))
            .unwrap();
        delegated_submit_callback(Arc::downgrade(&store), "hc".into(), account.clone())(Ok(
            r#"{"kind":"unconfirmed","reason":"read_failed","unconfirmed":true,"error":"p: stream closed","allocatorPeerId":"p","discovered":true}"#
                .to_string(),
        ));
        let after = now_unix();
        let rec = store.membership("hc").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        let deadline = rec.cache.confirm_deadline.expect("deadline must be set");
        assert!(
            deadline >= before + lifecycle::CONFIRMATION_WINDOW_SECS
                && deadline <= after + lifecycle::CONFIRMATION_WINDOW_SECS,
            "expected clamped deadline ~now+300s, got {deadline} (before={before}, full={full_delegated})"
        );
        assert!(deadline < full_delegated);

        // An already-tighter deadline must never be extended.
        seed_membership(
            &store,
            "ht2",
            &registry,
            &"52".repeat(32),
            "",
            &"e2".repeat(32),
            MembershipState::Pending,
            0,
            100,
        );
        let tight = before + 30;
        store
            .update_cache("ht2", |m| m.confirm_deadline = Some(tight))
            .unwrap();
        delegated_submit_callback(Arc::downgrade(&store), "ht2".into(), account)(Ok(
            r#"{"kind":"unconfirmed","reason":"read_failed","unconfirmed":true,"error":"p: stream closed"}"#
                .to_string(),
        ));
        assert_eq!(
            store.membership("ht2").unwrap().cache.confirm_deadline,
            Some(tight),
            "clamping must never extend an already-tighter deadline"
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn funded_cap_parser_validates_bounds_and_fails_closed() {
        assert_eq!(
            parse_funded_cap(None).unwrap(),
            DEFAULT_MAX_FUNDED_PER_REGISTRY
        );
        assert_eq!(
            parse_funded_cap(Some("")).unwrap(),
            DEFAULT_MAX_FUNDED_PER_REGISTRY
        );
        assert_eq!(
            parse_funded_cap(Some("  ")).unwrap(),
            DEFAULT_MAX_FUNDED_PER_REGISTRY
        );
        assert_eq!(parse_funded_cap(Some("0")).unwrap(), 0);
        assert_eq!(parse_funded_cap(Some("12")).unwrap(), 12);
        assert_eq!(
            parse_funded_cap(Some("1024")).unwrap(),
            MAX_FUNDED_PER_REGISTRY_LIMIT
        );
        for bad in ["-1", "abc", "1025", "999999"] {
            let err = parse_funded_cap(Some(bad)).unwrap_err();
            assert_eq!(err.kind, ErrorKind::Permanent, "{bad}: {}", err.message);
        }
    }

    #[test]
    fn funded_registration_stops_at_live_cap_without_minting_or_spending() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-funded-cap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();

        let registry_str = format!("logos:local:{}", "88".repeat(32));
        let registry = registry_id::parse(&registry_str).unwrap();

        // Seed DEFAULT_MAX_FUNDED_PER_REGISTRY live memberships on distinct scopes.
        for i in 0..DEFAULT_MAX_FUNDED_PER_REGISTRY {
            let byte = format!("{:02x}", 0x10 + i);
            let scope = byte.repeat(32);
            seed_membership(
                &store,
                &format!("cap{i}"),
                &registry_str,
                &byte.repeat(32),
                &scope,
                &format!("{:02x}", 0xa0 + i).repeat(32),
                MembershipState::Active,
                i as u64,
                100,
            );
        }
        let before_count = records_for_registry(&store, &registry).len();

        // A funded registration on a fresh rln_identifier must be refused before
        // minting a credential or touching the registry backend.
        let fresh_scope = "ff".repeat(32);
        let err = register_scoped(Ok(Arc::clone(&store)), &registry, &fresh_scope, 100, None)
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Permanent, "got: {}", err.message);
        assert!(
            err.message.contains("funded_membership_cap_reached"),
            "got: {}",
            err.message
        );
        assert_eq!(
            records_for_registry(&store, &registry).len(),
            before_count,
            "refused funded registration must not mint or store a new credential"
        );

        // Concurrent in-flight funded claim counts toward the cap and releases on drop.
        {
            let _c1 = FundedClaim::take(&registry_str, 0, Some("1")).unwrap();
            let err = FundedClaim::take(&registry_str, 0, Some("1")).unwrap_err();
            assert_eq!(err.kind, ErrorKind::Permanent);
            assert!(err.message.contains("funded_membership_cap_reached"));
        }
        let _c2 = FundedClaim::take(&registry_str, 0, Some("1")).unwrap();

        // Zero cap disallows funded registrations immediately.
        let err = FundedClaim::take(&registry_str, 0, Some("0")).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Permanent);

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delegated_refusals_and_grants_populate_structured_failure_and_pending_stage() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!(
            "rln-structured-refusal-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "7f".repeat(32));
        let account = "7f".repeat(32);
        let seed = |hash: &str, commitment: &str, secret: &str| {
            seed_membership(
                &store,
                hash,
                &registry,
                &commitment.repeat(32),
                "",
                &secret.repeat(32),
                MembershipState::Pending,
                0,
                100,
            );
            store
                .update_cache(hash, |m| m.pending_stage = Some(PendingStage::Submitting))
                .unwrap();
        };

        // 1. Allocator refusal strips "; before that: ..." and peer prefix for clean allocator_reason.
        seed("h-refused", "61", "a1");
        delegated_submit_callback(Arc::downgrade(&store), "h-refused".into(), account.clone())(Ok(
            r#"{"kind":"refused","reason":"scope_not_served","allocatorPeerId":"16Uiu2Peer","error":"16Uiu2Peer: registry not served; before that: 16Uiu2Other: dial failed"}"#
                .to_string(),
        ));
        let rec = store.membership("h-refused").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.failed_reason.as_deref(),
            Some("allocation_failed: 16Uiu2Peer: registry not served; before that: 16Uiu2Other: dial failed")
        );
        assert_eq!(rec.cache.error_code.as_deref(), Some("scope_not_served"));
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::AllocatorRefused));
        assert_eq!(
            rec.cache.certainty,
            Some(ErrorCertainty::DefinitelyNotSubmitted)
        );
        assert_eq!(rec.cache.retryable, Some(false));
        assert_eq!(
            rec.cache.allocator_reason.as_deref(),
            Some("registry not served")
        );
        assert_eq!(rec.cache.pending_stage, None);

        // 2. Credential used maps to allocator_refused with clean allocator_reason.
        seed("h-cred", "62", "a2");
        delegated_submit_callback(Arc::downgrade(&store), "h-cred".into(), account.clone())(Ok(
            r#"{"kind":"refused","reason":"credential_used","allocatorPeerId":"p1","error":"p1: credential already used: abc"}"#
                .to_string(),
        ));
        let rec = store.membership("h-cred").unwrap();
        assert_eq!(rec.cache.error_code.as_deref(), Some("credential_used"));
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::AllocatorRefused));
        assert_eq!(
            rec.cache.certainty,
            Some(ErrorCertainty::DefinitelyNotSubmitted)
        );
        assert_eq!(rec.cache.retryable, Some(false));
        assert_eq!(
            rec.cache.allocator_reason.as_deref(),
            Some("credential already used: abc")
        );

        // 3. Discovery miss maps to discovery origin, retryable = true.
        seed("h-disc", "63", "a3");
        delegated_submit_callback(Arc::downgrade(&store), "h-disc".into(), account.clone())(Ok(
            r#"{"kind":"no_provider","discovery":"not_joined","error":"no connected peers"}"#
                .to_string(),
        ));
        let rec = store.membership("h-disc").unwrap();
        assert_eq!(rec.cache.error_code.as_deref(), Some("not_joined"));
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::Discovery));
        assert_eq!(
            rec.cache.certainty,
            Some(ErrorCertainty::DefinitelyNotSubmitted)
        );
        assert_eq!(rec.cache.retryable, Some(true));
        assert_eq!(rec.cache.allocator_reason, None);

        // 4. Discovery unavailable maps to discovery origin, retryable = false.
        seed("h-disc-unavail", "64", "a4");
        delegated_submit_callback(
            Arc::downgrade(&store),
            "h-disc-unavail".into(),
            account.clone(),
        )(Ok(
            r#"{"kind":"no_provider","discovery":"unavailable","error":"no bootstrap peers"}"#
                .to_string(),
        ));
        let rec = store.membership("h-disc-unavail").unwrap();
        assert_eq!(rec.cache.error_code.as_deref(), Some("no_provider"));
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::Discovery));
        assert_eq!(rec.cache.retryable, Some(false));

        // 5. Transport no_provider without discovery maps to transport origin, retryable = true.
        seed("h-trans", "65", "a5");
        delegated_submit_callback(Arc::downgrade(&store), "h-trans".into(), account.clone())(Ok(
            r#"{"kind":"no_provider","error":"dial failed"}"#.to_string(),
        ));
        let rec = store.membership("h-trans").unwrap();
        assert_eq!(rec.cache.error_code.as_deref(), Some("no_provider"));
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::Transport));
        assert_eq!(rec.cache.retryable, Some(true));

        // 6. Config account mismatch maps to local origin.
        seed("h-mismatch", "66", "a6");
        let wrong_account = "88".repeat(32);
        delegated_submit_callback(Arc::downgrade(&store), "h-mismatch".into(), account.clone())(
            Ok(format!(
                r#"{{"leaf_index":2,"config_account":"{wrong_account}"}}"#
            )),
        );
        let rec = store.membership("h-mismatch").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.error_code.as_deref(),
            Some("config_account_mismatch")
        );
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::Local));
        assert_eq!(
            rec.cache.certainty,
            Some(ErrorCertainty::DefinitelyNotSubmitted)
        );

        // 7. Successful grant moves pending_stage to confirming_chain.
        seed("h-grant", "67", "a7");
        delegated_submit_callback(Arc::downgrade(&store), "h-grant".into(), account)(Ok(format!(
            r#"{{"leaf_index":5,"tx_hash":"ab","config_account":"{}"}}"#,
            "7f".repeat(32)
        )));
        let rec = store.membership("h-grant").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        assert_eq!(rec.cache.pending_stage, Some(PendingStage::ConfirmingChain));

        // 8. Funded submit acceptance moves pending_stage to confirming_chain; refusal sets chain error.
        seed("h-funded-ok", "68", "a8");
        funded_submit_callback(Arc::downgrade(&store), "h-funded-ok".into())(Ok(
            r#"{"leaf_index":9,"pending":true,"tx_result":"{}"}"#.to_string(),
        ));
        let rec = store.membership("h-funded-ok").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        assert_eq!(rec.cache.pending_stage, Some(PendingStage::ConfirmingChain));

        seed("h-funded-err", "69", "a9");
        funded_submit_callback(Arc::downgrade(&store), "h-funded-err".into())(Ok(
            r#"{"error":"insufficient_funds"}"#.to_string(),
        ));
        let rec = store.membership("h-funded-err").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(rec.cache.error_code.as_deref(), Some("submit_failed"));
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::Chain));
        assert_eq!(
            rec.cache.certainty,
            Some(ErrorCertainty::DefinitelyNotSubmitted)
        );
        assert_eq!(rec.cache.pending_stage, None);

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
