use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MembershipState {
    Unknown,
    Prepared,
    Pending,
    Failed,
    Active,
    GracePeriod,
    Expired,
    ErasedAwaitsWithdrawal,
    Erased,
    Slashed,
}

impl MembershipState {
    pub(crate) fn is_usable(self) -> bool {
        matches!(self, Self::Active | Self::GracePeriod)
    }

    pub(crate) fn is_live(self) -> bool {
        matches!(self, Self::Pending) || self.is_usable()
    }

    pub(crate) fn is_active_like(self) -> bool {
        matches!(
            self,
            Self::Active
                | Self::GracePeriod
                | Self::Expired
                | Self::ErasedAwaitsWithdrawal
                | Self::Erased
                | Self::Slashed
        )
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct StoredCredential {
    pub(crate) identity_commitment: String,
    pub(crate) identity_secret_hash: String,
    pub(crate) registry_id: String,
}

pub const CONFIRMATION_WINDOW_SECS: u64 = 300;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingAllocation {
    pub job_id: String,
    pub allocator_peer_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allocator_addrs: Vec<String>,
    #[serde(default)]
    pub discovered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum PendingStage {
    Submitting,
    ConfirmingChain,
    AwaitingZone,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ErrorOrigin {
    AllocatorRefused,
    Discovery,
    Transport,
    Chain,
    Zone,
    Local,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCertainty {
    DefinitelyNotSubmitted,
    OutcomeUnknown,
    Submitted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FailureDetails {
    pub(crate) failed_reason: String,
    pub(crate) retryable: Option<bool>,
    pub(crate) error_code: Option<String>,
    pub(crate) error_origin: Option<ErrorOrigin>,
    pub(crate) certainty: Option<ErrorCertainty>,
    pub(crate) allocator_reason: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct CacheState {
    pub state: MembershipState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_origin: Option<ErrorOrigin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certainty: Option<ErrorCertainty>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allocator_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_stage: Option<PendingStage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_active_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_deadline: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_allocation: Option<PendingAllocation>,
}

impl Default for CacheState {
    fn default() -> CacheState {
        CacheState {
            state: MembershipState::Unknown,
            leaf_index: None,
            rate_limit: None,
            failed_reason: None,
            retryable: None,
            error_code: None,
            error_origin: None,
            certainty: None,
            allocator_reason: None,
            pending_stage: None,
            zone_detail: None,
            tx_result: None,
            first_active_at: None,
            confirm_deadline: None,
            pending_allocation: None,
        }
    }
}

impl CacheState {
    pub(crate) fn clear_failure(&mut self) {
        self.failed_reason = None;
        self.retryable = None;
        self.error_code = None;
        self.error_origin = None;
        self.certainty = None;
        self.allocator_reason = None;
    }

    pub(crate) fn clear_pending_stage(&mut self) {
        self.pending_stage = None;
        self.zone_detail = None;
    }

    pub(crate) fn set_failure(&mut self, details: FailureDetails) {
        self.state = MembershipState::Failed;
        self.failed_reason = Some(details.failed_reason);
        self.retryable = details.retryable;
        self.error_code = details.error_code;
        self.error_origin = details.error_origin;
        self.certainty = details.certainty;
        self.allocator_reason = details.allocator_reason;
        self.clear_pending_stage();
        self.pending_allocation = None;
    }

    pub(crate) fn mark_submit_failed(&mut self, message: &str, retryable: bool) {
        self.set_failure(FailureDetails {
            failed_reason: format!("submit_failed: {message}"),
            retryable: Some(retryable),
            error_code: Some("submit_failed".to_string()),
            error_origin: Some(ErrorOrigin::Chain),
            certainty: Some(ErrorCertainty::DefinitelyNotSubmitted),
            allocator_reason: None,
        });
    }

    pub(crate) fn record_async_submit_error(&mut self, message: &str, retryable: bool) {
        if self.state != MembershipState::Pending || retryable {
            return;
        }
        self.mark_submit_failed(message, retryable);
    }
}

#[derive(Clone)]
pub struct MembershipRecord {
    pub hash: String,
    pub identity: crate::sealed_store::format::IdentityBlock,
    pub cache: CacheState,
    pub alloc: crate::rate_limit::AllocationState,
    pub quarantined: bool,
}

fn has_been_active(record: &MembershipRecord) -> bool {
    record.cache.first_active_at.is_some() || record.cache.state.is_active_like()
}

pub fn confirmation_deadline(record: &MembershipRecord) -> u64 {
    record.cache.confirm_deadline.unwrap_or_else(|| {
        record
            .identity
            .submitted_at
            .saturating_add(CONFIRMATION_WINDOW_SECS)
    })
}

pub fn merge_state(
    local: Option<&MembershipRecord>,
    registry_state: Option<MembershipState>,
    now: u64,
) -> MembershipState {
    match (local, registry_state) {
        (None, None) => MembershipState::Unknown,
        (_, Some(state)) => state,
        (Some(record), None) => {
            if record.cache.state == MembershipState::Pending {
                if now > confirmation_deadline(record) {
                    MembershipState::Failed
                } else {
                    MembershipState::Pending
                }
            } else if has_been_active(record) {
                MembershipState::Erased
            } else {
                record.cache.state
            }
        }
    }
}

pub fn transition_event<'a>(
    hash: &'a str,
    record: &'a MembershipRecord,
    prior: MembershipState,
    new_state: MembershipState,
) -> Option<(&'a str, &'a str, &'a str, String, String)> {
    if new_state == prior {
        return None;
    }
    let wire = |s: MembershipState| match serde_json::to_value(s) {
        Ok(serde_json::Value::String(text)) => text,
        _ => String::new(),
    };
    Some((
        &record.identity.registry_id,
        &record.identity.rln_identifier,
        hash,
        wire(new_state),
        wire(prior),
    ))
}

pub(crate) fn emit_transition(
    hash: &str,
    record: &MembershipRecord,
    prior: MembershipState,
    new_state: MembershipState,
) {
    if prior.is_usable() && !new_state.is_usable() {
        crate::proof::evict_partial(hash);
    }
    if let Some((registry_id, rln_identifier, membership_hash, state, previous)) =
        transition_event(hash, record, prior, new_state)
    {
        crate::generated::emit_membership_state_changed(
            registry_id,
            rln_identifier,
            membership_hash,
            &state,
            &previous,
        );
    }
}

pub const FORMAT_CACHE: &str = "rln-sealed-cache";

#[derive(Serialize, Deserialize, Clone)]
pub struct CacheFile {
    pub format: String,
    pub version: u32,
    pub entries: BTreeMap<String, CacheState>,
}

impl CacheFile {
    pub fn new() -> CacheFile {
        CacheFile {
            format: FORMAT_CACHE.to_string(),
            version: crate::sealed_store::format::FORMAT_VERSION,
            entries: BTreeMap::new(),
        }
    }
}

impl Default for CacheFile {
    fn default() -> CacheFile {
        CacheFile::new()
    }
}

#[derive(Serialize)]
pub struct CacheFileRef<'a> {
    pub format: &'static str,
    pub version: u32,
    pub entries: &'a BTreeMap<String, CacheState>,
}

impl<'a> CacheFileRef<'a> {
    pub fn new(entries: &'a BTreeMap<String, CacheState>) -> CacheFileRef<'a> {
        CacheFileRef {
            format: FORMAT_CACHE,
            version: crate::sealed_store::format::FORMAT_VERSION,
            entries,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FallbackCode {
    NotFound,
    Unavailable,
    Timeout,
    CredentialUsed,
    Refused,
}

impl FallbackCode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Unavailable => "unavailable",
            Self::Timeout => "timeout",
            Self::CredentialUsed => "credential_used",
            Self::Refused => "refused",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AllocationNote {
    pub(crate) code: FallbackCode,
    pub(crate) retryable: bool,
    pub(crate) detail: Option<String>,
}

static GRANTED_BY: Mutex<Option<std::collections::HashMap<String, String>>> = Mutex::new(None);

static ALLOCATION_NOTES: Mutex<Option<std::collections::HashMap<String, AllocationNote>>> =
    Mutex::new(None);

pub(crate) fn note_allocation_outcome(hash: &str, note: AllocationNote) {
    crate::util::lock(&ALLOCATION_NOTES)
        .get_or_insert_with(std::collections::HashMap::new)
        .insert(hash.to_owned(), note);
}

pub(crate) fn take_allocation_outcome(hash: &str) -> Option<AllocationNote> {
    crate::util::lock(&ALLOCATION_NOTES)
        .as_mut()
        .and_then(|m| m.remove(hash))
}

pub(crate) fn note_granted_by_peer(hash: &str, peer: &str, discovered: bool) {
    if peer.is_empty() {
        return;
    }
    let who = if discovered {
        format!("{peer} (discovered)")
    } else {
        peer.to_string()
    };
    crate::util::lock(&GRANTED_BY)
        .get_or_insert_with(std::collections::HashMap::new)
        .insert(hash.to_owned(), who);
}

pub(crate) fn note_granted_by(hash: &str, reply: &serde_json::Value) {
    let Some(peer) = reply.get("allocatorPeerId").and_then(|p| p.as_str()) else {
        return;
    };
    let discovered = reply
        .get("discovered")
        .and_then(|d| d.as_bool())
        .unwrap_or(false);
    note_granted_by_peer(hash, peer, discovered);
}

pub(crate) fn granted_by(hash: &str) -> Option<String> {
    crate::util::lock(&GRANTED_BY)
        .as_ref()
        .and_then(|m| m.get(hash).cloned())
}

pub(crate) fn forget_granted_by(hash: &str) {
    if let Some(m) = crate::util::lock(&GRANTED_BY).as_mut() {
        m.remove(hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(state: MembershipState, submitted_at: u64) -> MembershipRecord {
        MembershipRecord {
            hash: "h".to_string(),
            identity: crate::sealed_store::format::IdentityBlock {
                registry_id: format!("logos:local:{}", "ab".repeat(32)),
                rln_identifier: String::new(),
                identity_commitment: "11".repeat(32),
                submitted_at,
            },
            cache: CacheState {
                state,
                leaf_index: Some(7),
                rate_limit: Some(300),
                ..CacheState::default()
            },
            alloc: crate::rate_limit::AllocationState::default(),
            quarantined: false,
        }
    }

    #[test]
    fn merge_state_matrix() {
        use MembershipState::*;
        let now = 10_000;
        assert_eq!(merge_state(None, None, now), Unknown);
        assert_eq!(merge_state(None, Some(Active), now), Active);
        let fresh = rec(Pending, now - 10);
        assert_eq!(merge_state(Some(&fresh), None, now), Pending);
        let stale = rec(Pending, now - CONFIRMATION_WINDOW_SECS - 1);
        assert_eq!(merge_state(Some(&stale), None, now), Failed);
        let unset = rec(Pending, 0);
        assert_eq!(merge_state(Some(&unset), None, now), Failed);
        let mut delegated = rec(Pending, now - CONFIRMATION_WINDOW_SECS - 1);
        delegated.cache.confirm_deadline = Some(now + 1);
        assert_eq!(merge_state(Some(&delegated), None, now), Pending);
        delegated.cache.confirm_deadline = Some(now - 1);
        assert_eq!(merge_state(Some(&delegated), None, now), Failed);
        assert_eq!(
            merge_state(Some(&stale), Some(GracePeriod), now),
            GracePeriod
        );
        let failed = rec(Failed, now - 1_000);
        assert_eq!(merge_state(Some(&failed), None, now), Failed);
        let was_active = rec(Active, now - 1_000);
        assert_eq!(merge_state(Some(&was_active), None, now), Erased);
        let mut ever_active = rec(Failed, now - 1_000);
        ever_active.cache.first_active_at = Some(now - 500);
        assert_eq!(merge_state(Some(&ever_active), None, now), Erased);
    }

    #[test]
    fn transition_event_gates_on_actual_state_change() {
        use MembershipState::*;
        let active = rec(Active, 0);
        assert!(transition_event("h", &active, active.cache.state, Active).is_none());

        let pending = rec(Pending, 0);
        let (registry_id, rln_identifier, hash, state, previous) =
            transition_event("h1", &pending, pending.cache.state, Active).expect("real transition");
        assert_eq!(registry_id, pending.identity.registry_id);
        assert_eq!(rln_identifier, "");
        assert_eq!(hash, "h1");
        assert_eq!(state, "active");
        assert_eq!(previous, "pending");

        let mut scoped = rec(Pending, 0);
        scoped.identity.rln_identifier = "ab".repeat(32);
        let (_, rln_identifier, ..) =
            transition_event("h2", &scoped, scoped.cache.state, Failed).expect("real transition");
        assert_eq!(rln_identifier, scoped.identity.rln_identifier);
    }

    #[test]
    fn first_active_at_semantics() {
        use MembershipState::*;
        let now = 10_000;
        let mut once_active = rec(Failed, now - 1_000);
        once_active.cache.first_active_at = Some(now - 500);
        assert_eq!(merge_state(Some(&once_active), None, now), Erased);
        let never_active = rec(Failed, now - 1_000);
        assert_eq!(merge_state(Some(&never_active), None, now), Failed);
    }

    #[test]
    fn async_submit_error_policy() {
        use MembershipState::*;
        let mut confirmed = rec(Active, 0).cache;
        confirmed.record_async_submit_error("boom", false);
        assert_eq!(confirmed.state, Active);
        assert!(confirmed.failed_reason.is_none());
        let mut retryable = rec(Pending, 0).cache;
        retryable.record_async_submit_error("boom", true);
        assert_eq!(retryable.state, Pending);
        assert!(retryable.failed_reason.is_none());
        let mut fatal = rec(Pending, 0).cache;
        fatal.record_async_submit_error("boom", false);
        assert_eq!(fatal.state, Failed);
        assert_eq!(fatal.failed_reason.as_deref(), Some("submit_failed: boom"));
        assert_eq!(fatal.retryable, Some(false));
    }

    #[test]
    fn grant_log_names_whoever_the_allocation_client_reported() {
        note_granted_by(
            "h1",
            &serde_json::json!({ "allocatorPeerId": "16Uiu2Found", "discovered": true }),
        );
        note_granted_by(
            "h2",
            &serde_json::json!({ "allocatorPeerId": "16Uiu2Fixed", "discovered": false }),
        );
        note_granted_by("h3", &serde_json::json!({ "leaf_index": 1 }));
        assert_eq!(
            granted_by("h1").as_deref(),
            Some("16Uiu2Found (discovered)")
        );
        assert_eq!(granted_by("h2").as_deref(), Some("16Uiu2Fixed"));
        assert!(granted_by("h3").is_none());
    }

    #[test]
    fn membership_state_wire_strings() {
        assert_eq!(
            serde_json::to_value(MembershipState::Unknown).unwrap(),
            serde_json::json!("unknown")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::Pending).unwrap(),
            serde_json::json!("pending")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::Failed).unwrap(),
            serde_json::json!("failed")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::Active).unwrap(),
            serde_json::json!("active")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::GracePeriod).unwrap(),
            serde_json::json!("grace_period")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::Expired).unwrap(),
            serde_json::json!("expired")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::ErasedAwaitsWithdrawal).unwrap(),
            serde_json::json!("erased_awaits_withdrawal")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::Erased).unwrap(),
            serde_json::json!("erased")
        );
        assert_eq!(
            serde_json::to_value(MembershipState::Slashed).unwrap(),
            serde_json::json!("slashed")
        );
    }

    #[test]
    fn cache_state_serde_is_backwards_compatible_with_legacy_json() {
        let legacy = serde_json::json!({
            "state": "failed",
            "leaf_index": 3,
            "rate_limit": 100,
            "failed_reason": "submit_failed: boom",
            "retryable": false
        });
        let parsed: CacheState = serde_json::from_value(legacy).unwrap();
        assert_eq!(parsed.state, MembershipState::Failed);
        assert_eq!(parsed.leaf_index, Some(3));
        assert_eq!(parsed.rate_limit, Some(100));
        assert_eq!(parsed.failed_reason.as_deref(), Some("submit_failed: boom"));
        assert_eq!(parsed.retryable, Some(false));
        assert_eq!(parsed.error_code, None);
        assert_eq!(parsed.error_origin, None);
        assert_eq!(parsed.certainty, None);
        assert_eq!(parsed.allocator_reason, None);
        assert_eq!(parsed.pending_stage, None);
        assert_eq!(parsed.zone_detail, None);

        // None fields are omitted on serialize.
        let encoded = serde_json::to_value(&parsed).unwrap();
        assert!(encoded.get("error_code").is_none());
        assert!(encoded.get("error_origin").is_none());
        assert!(encoded.get("certainty").is_none());
        assert!(encoded.get("allocator_reason").is_none());
        assert!(encoded.get("pending_stage").is_none());
        assert!(encoded.get("zone_detail").is_none());

        // Wire strings for the structured enums.
        assert_eq!(
            serde_json::to_value(PendingStage::Submitting).unwrap(),
            serde_json::json!("submitting")
        );
        assert_eq!(
            serde_json::to_value(PendingStage::ConfirmingChain).unwrap(),
            serde_json::json!("confirming_chain")
        );
        assert_eq!(
            serde_json::to_value(PendingStage::AwaitingZone).unwrap(),
            serde_json::json!("awaiting_zone")
        );
        assert_eq!(
            serde_json::to_value(ErrorOrigin::AllocatorRefused).unwrap(),
            serde_json::json!("allocator_refused")
        );
        assert_eq!(
            serde_json::to_value(ErrorOrigin::Discovery).unwrap(),
            serde_json::json!("discovery")
        );
        assert_eq!(
            serde_json::to_value(ErrorOrigin::Transport).unwrap(),
            serde_json::json!("transport")
        );
        assert_eq!(
            serde_json::to_value(ErrorOrigin::Chain).unwrap(),
            serde_json::json!("chain")
        );
        assert_eq!(
            serde_json::to_value(ErrorOrigin::Zone).unwrap(),
            serde_json::json!("zone")
        );
        assert_eq!(
            serde_json::to_value(ErrorOrigin::Local).unwrap(),
            serde_json::json!("local")
        );
        assert_eq!(
            serde_json::to_value(ErrorCertainty::DefinitelyNotSubmitted).unwrap(),
            serde_json::json!("definitely_not_submitted")
        );
        assert_eq!(
            serde_json::to_value(ErrorCertainty::OutcomeUnknown).unwrap(),
            serde_json::json!("outcome_unknown")
        );
        assert_eq!(
            serde_json::to_value(ErrorCertainty::Submitted).unwrap(),
            serde_json::json!("submitted")
        );
    }
}
