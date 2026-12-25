use serde::Serialize;

use crate::lifecycle::{
    CacheState, ErrorCertainty, ErrorOrigin, MembershipRecord, MembershipState, PendingStage,
};

#[derive(Serialize)]
pub(crate) struct CredentialView<'a> {
    identity_commitment: &'a str,
}

#[derive(Serialize)]
pub(crate) struct MembershipView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    allocator_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certainty: Option<ErrorCertainty>,
    credential: CredentialView<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epoch_size_mismatch: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_origin: Option<ErrorOrigin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_reason: Option<&'a str>,
    leaf_index: u64,
    membership_hash: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_stage: Option<PendingStage>,
    rate_limit: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limit_mismatch: Option<bool>,
    registry_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rln_identifier: Option<&'a str>,
    state: MembershipState,
    submitted_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_result: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zone_detail: Option<&'a str>,
}

impl<'a> MembershipView<'a> {
    pub(crate) fn new(
        hash: &'a str,
        record: &'a MembershipRecord,
        quarantined: bool,
        rate_limit_mismatch: bool,
        epoch_size_mismatch: bool,
    ) -> Self {
        let cache = &record.cache;
        let identity = &record.identity;
        let (failed_reason, retryable, error_code, error_origin, certainty, allocator_reason) =
            if quarantined {
                (
                    Some("metadata_tamper"),
                    None,
                    Some("metadata_tamper"),
                    Some(ErrorOrigin::Local),
                    None,
                    None,
                )
            } else if cache.failed_reason.is_some() {
                (
                    cache.failed_reason.as_deref(),
                    cache.retryable,
                    cache.error_code.as_deref(),
                    cache.error_origin,
                    cache.certainty,
                    cache.allocator_reason.as_deref(),
                )
            } else {
                (None, None, None, None, None, None)
            };
        let state = if quarantined {
            MembershipState::Failed
        } else {
            cache.state
        };
        let (pending_stage, zone_detail) = if state == MembershipState::Pending {
            (cache.pending_stage, cache.zone_detail.as_deref())
        } else {
            (None, None)
        };
        MembershipView {
            allocator_reason,
            certainty,
            credential: CredentialView {
                identity_commitment: &identity.identity_commitment,
            },
            epoch_size_mismatch: epoch_size_mismatch.then_some(true),
            error_code,
            error_origin,
            failed_reason,
            leaf_index: cache.leaf_index.unwrap_or(0),
            membership_hash: hash,
            pending_stage,
            rate_limit: cache.rate_limit.unwrap_or(0),
            rate_limit_mismatch: rate_limit_mismatch.then_some(true),
            registry_id: &identity.registry_id,
            retryable,
            rln_identifier: (!identity.rln_identifier.is_empty())
                .then_some(identity.rln_identifier.as_str()),
            state,
            submitted_at: identity.submitted_at,
            tx_result: cache.tx_result.as_deref(),
            zone_detail,
        }
    }
}

pub(crate) fn public_membership(
    hash: &str,
    record: &MembershipRecord,
    quarantined: bool,
    rate_limit_mismatch: bool,
    epoch_size_mismatch: bool,
) -> serde_json::Value {
    serde_json::to_value(MembershipView::new(
        hash,
        record,
        quarantined,
        rate_limit_mismatch,
        epoch_size_mismatch,
    ))
    .unwrap_or(serde_json::Value::Null)
}

#[derive(Serialize)]
pub(crate) struct MembershipStateView<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    leaf_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    membership_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provisioning: Option<ProvisioningView>,
    registry_id: &'a str,
    state: MembershipState,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_origin: Option<ErrorOrigin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certainty: Option<ErrorCertainty>,
    #[serde(skip_serializing_if = "Option::is_none")]
    allocator_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_stage: Option<PendingStage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zone_detail: Option<&'a str>,
}

#[derive(Serialize)]
pub(crate) struct ProvisioningView {
    #[serde(skip_serializing_if = "Option::is_none")]
    balance: Option<String>,
    #[serde(skip_serializing_if = "str::is_empty")]
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fallback_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fee_reserve: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payer_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    price: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required: Option<String>,
    step: &'static str,
}

impl ProvisioningView {
    pub(crate) fn new(step: &'static str, detail: String) -> Self {
        ProvisioningView {
            balance: None,
            detail,
            fallback_code: None,
            fallback_reason: None,
            fee_reserve: None,
            payer: None,
            payer_public_key: None,
            price: None,
            required: None,
            step,
        }
    }

    pub(crate) fn with_fallback_code(mut self, code: Option<&'static str>) -> Self {
        self.fallback_code = code;
        self
    }

    pub(crate) fn with_fallback_reason(mut self, reason: Option<String>) -> Self {
        self.fallback_reason = reason;
        self
    }

    pub(crate) fn with_payer_public_key(mut self, key: Option<String>) -> Self {
        self.payer_public_key = key;
        self
    }

    pub(crate) fn with_funding(
        mut self,
        payer: impl Into<String>,
        required: u128,
        price: u128,
        fee_reserve: u128,
        balance: Option<u128>,
    ) -> Self {
        self.payer = Some(payer.into());
        self.required = Some(required.to_string());
        self.price = Some(price.to_string());
        self.fee_reserve = Some(fee_reserve.to_string());
        self.balance = balance.map(|b| b.to_string());
        self
    }
}

impl<'a> MembershipStateView<'a> {
    pub(crate) fn unknown(registry_id: &'a str) -> Self {
        MembershipStateView {
            leaf_index: None,
            membership_hash: None,
            rate_limit: None,
            provisioning: None,
            registry_id,
            state: MembershipState::Unknown,
            failed_reason: None,
            retryable: None,
            error_code: None,
            error_origin: None,
            certainty: None,
            allocator_reason: None,
            pending_stage: None,
            zone_detail: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_failure(mut self, reason: Option<&'a str>, retryable: Option<bool>) -> Self {
        self.failed_reason = reason;
        self.retryable = retryable;
        self
    }

    pub(crate) fn with_failure_from_cache(mut self, cache: &'a CacheState) -> Self {
        if cache.failed_reason.is_some() {
            self.failed_reason = cache.failed_reason.as_deref();
            self.retryable = cache.retryable;
            self.error_code = cache.error_code.as_deref();
            self.error_origin = cache.error_origin;
            self.certainty = cache.certainty;
            self.allocator_reason = cache.allocator_reason.as_deref();
        }
        self
    }

    pub(crate) fn with_pending_stage(
        mut self,
        pending_stage: Option<PendingStage>,
        zone_detail: Option<&'a str>,
    ) -> Self {
        if self.state == MembershipState::Pending {
            self.pending_stage = pending_stage;
            self.zone_detail = zone_detail;
        }
        self
    }

    pub(crate) fn with_provisioning(mut self, view: Option<ProvisioningView>) -> Self {
        self.provisioning = view;
        self
    }

    pub(crate) fn resolved(
        hash: &'a str,
        registry_id: &'a str,
        state: MembershipState,
        leaf_index: u64,
        rate_limit: u64,
    ) -> Self {
        MembershipStateView {
            provisioning: None,
            leaf_index: Some(leaf_index),
            membership_hash: Some(hash),
            rate_limit: Some(rate_limit),
            registry_id,
            state,
            failed_reason: None,
            retryable: None,
            error_code: None,
            error_origin: None,
            certainty: None,
            allocator_reason: None,
            pending_stage: None,
            zone_detail: None,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct EpochQuotaView {
    epoch_index: u64,
    rate_limit: u64,
    remaining: u64,
}

impl EpochQuotaView {
    pub(crate) fn new(epoch_index: u64, rate_limit: u64, remaining: u64) -> Self {
        EpochQuotaView {
            epoch_index,
            rate_limit,
            remaining,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct StartReply<'a> {
    epoch_size_sec: u64,
    max_epoch_gap: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    overrides: Option<serde_json::Value>,
    registries: &'a [String],
    started: bool,
}

impl<'a> StartReply<'a> {
    pub(crate) fn new(
        epoch_size_sec: u64,
        max_epoch_gap: u64,
        overrides: Option<serde_json::Value>,
        registries: &'a [String],
    ) -> Self {
        StartReply {
            epoch_size_sec,
            max_epoch_gap,
            overrides,
            registries,
            started: true,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct StopReply {
    stopped: bool,
}

impl StopReply {
    pub(crate) fn new() -> Self {
        StopReply { stopped: true }
    }
}

#[derive(Serialize)]
pub(crate) struct RegistryParametersView {
    epoch_size_sec: u64,
    max_epoch_gap: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_rate_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_total_rate_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    min_rate_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    price_per_unit: Option<serde_json::Value>,
}

impl RegistryParametersView {
    pub(crate) fn from_bounds(
        epoch_size_sec: u64,
        max_epoch_gap: u64,
        mut bounds: serde_json::Value,
    ) -> Self {
        RegistryParametersView {
            epoch_size_sec,
            max_epoch_gap,
            max_rate_limit: bounds.get("max_rate_limit").and_then(|v| v.as_u64()),
            max_total_rate_limit: bounds.get("max_total_rate_limit").and_then(|v| v.as_u64()),
            min_rate_limit: bounds.get("min_rate_limit").and_then(|v| v.as_u64()),
            price_per_unit: bounds
                .get_mut("price_per_unit")
                .map(serde_json::Value::take),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct VerdictReply {
    #[serde(skip_serializing_if = "Option::is_none")]
    external_nullifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nullifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovered_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    share_x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    share_y: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot_key: Option<String>,
    verdict: &'static str,
}

impl VerdictReply {
    pub(crate) fn verdict(verdict: &'static str) -> Self {
        VerdictReply {
            external_nullifier: None,
            nullifier: None,
            recovered_secret: None,
            share_x: None,
            share_y: None,
            slot_key: None,
            verdict,
        }
    }

    pub(crate) fn rate_limit_violation(recovered_secret: String) -> Self {
        VerdictReply {
            external_nullifier: None,
            nullifier: None,
            recovered_secret: Some(recovered_secret),
            share_x: None,
            share_y: None,
            slot_key: None,
            verdict: "rate_limit_violation",
        }
    }

    pub(crate) fn with_external_nullifier(mut self, external_nullifier: String) -> Self {
        self.external_nullifier = Some(external_nullifier);
        self
    }

    pub(crate) fn with_slot_key(mut self, slot_key: String) -> Self {
        self.slot_key = Some(slot_key);
        self
    }

    pub(crate) fn with_historical_fields(
        mut self,
        slot_key: String,
        external_nullifier: String,
        nullifier: String,
        share_x: String,
        share_y: String,
    ) -> Self {
        self.slot_key = Some(slot_key);
        self.external_nullifier = Some(external_nullifier);
        self.nullifier = Some(nullifier);
        self.share_x = Some(share_x);
        self.share_y = Some(share_y);
        self
    }
}

#[derive(Serialize)]
pub(crate) struct UnlockKeystoreReply {
    membership_count: u64,
    unlocked: bool,
}

impl UnlockKeystoreReply {
    pub(crate) fn new(membership_count: u64) -> Self {
        UnlockKeystoreReply {
            membership_count,
            unlocked: true,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct ErrorBody<'a> {
    class: &'static str,
    kind: &'static str,
    message: &'a str,
}

impl<'a> ErrorBody<'a> {
    pub(crate) fn new(class: &'static str, kind: &'static str, message: &'a str) -> Self {
        ErrorBody {
            class,
            kind,
            message,
        }
    }
}

#[cfg(test)]
mod provisioning_view_tests {
    use super::*;

    #[test]
    fn provisioning_funding_fields_are_strings_and_optional() {
        let bare = MembershipStateView::unknown("logos:test:r").with_provisioning(Some(
            ProvisioningView::new("waiting_for_wallet", String::new()),
        ));
        assert_eq!(
            serde_json::to_string(&bare).unwrap(),
            r#"{"provisioning":{"step":"waiting_for_wallet"},"registry_id":"logos:test:r","state":"unknown"}"#
        );

        let payer = "ab".repeat(32);
        let quoted = ProvisioningView::new("awaiting_funding", "needs 183000000".into())
            .with_funding(&payer, 183_000_000, 1_000_000, 182_000_000, None);
        assert_eq!(
            serde_json::to_string(&quoted).unwrap(),
            format!(
                r#"{{"detail":"needs 183000000","fee_reserve":"182000000","payer":"{payer}","price":"1000000","required":"183000000","step":"awaiting_funding"}}"#
            )
        );

        let read = ProvisioningView::new("awaiting_funding", String::new()).with_funding(
            &payer,
            u128::MAX,
            1,
            u128::MAX - 1,
            Some(7),
        );
        let json = serde_json::to_value(read).unwrap();
        assert_eq!(json["balance"], "7");
        assert_eq!(
            json["required"],
            u128::MAX.to_string(),
            "u128 travels as a string"
        );
        assert!(json.get("detail").is_none(), "empty detail is omitted");

        let with_extras = ProvisioningView::new("awaiting_funding", String::new())
            .with_fallback_code(Some("timeout"))
            .with_fallback_reason(Some("allocator timed out".into()))
            .with_funding(&payer, 100, 10, 90, Some(0))
            .with_payer_public_key(Some("02".to_owned() + &"cd".repeat(32)));
        assert_eq!(
            serde_json::to_string(&with_extras).unwrap(),
            format!(
                r#"{{"balance":"0","fallback_code":"timeout","fallback_reason":"allocator timed out","fee_reserve":"90","payer":"{payer}","payer_public_key":"02{}","price":"10","required":"100","step":"awaiting_funding"}}"#,
                "cd".repeat(32)
            )
        );
    }
}

#[cfg(test)]
mod registry_parameters_tests {
    use super::*;

    #[test]
    fn registry_parameters_include_epoch_window_without_registry_bounds() {
        let view = RegistryParametersView::from_bounds(10, 3, serde_json::json!({}));
        assert_eq!(
            serde_json::to_value(view).unwrap(),
            serde_json::json!({
                "epoch_size_sec": 10, "max_epoch_gap": 3
            })
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle;
    use crate::rate_limit;
    use crate::sealed_store;

    #[test]
    fn membership_view_serializes_alphabetical_keys() {
        let commitment = "11".repeat(32);
        let registry = format!("logos:local:{}", "ab".repeat(32));
        let rln_identifier = "ef".repeat(32);
        let record = MembershipRecord {
            hash: "fixture-hash".to_string(),
            identity: sealed_store::format::IdentityBlock {
                registry_id: registry.clone(),
                rln_identifier: rln_identifier.clone(),
                identity_commitment: commitment.clone(),
                submitted_at: 1_234_567_890,
            },
            cache: lifecycle::CacheState {
                state: MembershipState::Failed,
                leaf_index: Some(7),
                rate_limit: Some(300),
                failed_reason: Some("submit_failed: boom".to_string()),
                retryable: Some(true),
                tx_result: Some("tx-result-blob".to_string()),
                ..lifecycle::CacheState::default()
            },
            alloc: rate_limit::AllocationState::default(),
            quarantined: false,
        };
        let out = public_membership("fixture-hash", &record, false, true, false);
        assert_eq!(
            out.to_string(),
            format!(
                r#"{{"credential":{{"identity_commitment":"{commitment}"}},"failed_reason":"submit_failed: boom","leaf_index":7,"membership_hash":"fixture-hash","rate_limit":300,"rate_limit_mismatch":true,"registry_id":"{registry}","retryable":true,"rln_identifier":"{rln_identifier}","state":"failed","submitted_at":1234567890,"tx_result":"tx-result-blob"}}"#
            )
        );

        let quarantined = public_membership("fixture-hash", &record, true, false, false);
        assert_eq!(
            quarantined.to_string(),
            format!(
                r#"{{"credential":{{"identity_commitment":"{commitment}"}},"error_code":"metadata_tamper","error_origin":"local","failed_reason":"metadata_tamper","leaf_index":7,"membership_hash":"fixture-hash","rate_limit":300,"registry_id":"{registry}","rln_identifier":"{rln_identifier}","state":"failed","submitted_at":1234567890,"tx_result":"tx-result-blob"}}"#
            )
        );

        let bound_elsewhere = public_membership("fixture-hash", &record, false, false, true);
        assert!(
            bound_elsewhere
                .to_string()
                .contains(r#""epoch_size_mismatch":true"#),
            "got: {bound_elsewhere}"
        );
    }

    #[test]
    fn state_and_verdict_views_serialize_every_field() {
        let state =
            MembershipStateView::resolved("h-1", "logos:local:r", MembershipState::Failed, 7, 300)
                .with_failure(Some("confirmation_window_elapsed"), Some(true))
                .with_provisioning(Some(ProvisioningView::new(
                    "registering",
                    "step detail".into(),
                )));
        assert_eq!(
            serde_json::to_string(&state).unwrap(),
            r#"{"leaf_index":7,"membership_hash":"h-1","rate_limit":300,"provisioning":{"detail":"step detail","step":"registering"},"registry_id":"logos:local:r","state":"failed","failed_reason":"confirmation_window_elapsed","retryable":true}"#
        );
        assert_eq!(
            serde_json::to_value(&state).unwrap().to_string(),
            r#"{"failed_reason":"confirmation_window_elapsed","leaf_index":7,"membership_hash":"h-1","provisioning":{"detail":"step detail","step":"registering"},"rate_limit":300,"registry_id":"logos:local:r","retryable":true,"state":"failed"}"#
        );

        let (secret, nullifier) = ("5e".repeat(32), "e7".repeat(32));
        let expected = format!(
            r#"{{"external_nullifier":"{nullifier}","recovered_secret":"{secret}","verdict":"rate_limit_violation"}}"#
        );
        let violation =
            VerdictReply::rate_limit_violation(secret).with_external_nullifier(nullifier);
        assert_eq!(serde_json::to_string(&violation).unwrap(), expected);
        assert_eq!(
            serde_json::to_value(&violation).unwrap().to_string(),
            expected
        );
        assert_eq!(
            serde_json::to_value(VerdictReply::verdict("duplicate"))
                .unwrap()
                .to_string(),
            r#"{"verdict":"duplicate"}"#
        );
    }

    #[test]
    fn views_gate_pending_stage_and_structured_failure_fields_by_state() {
        let commitment = "22".repeat(32);
        let registry = format!("logos:local:{}", "cd".repeat(32));
        let mut record = MembershipRecord {
            hash: "stage-hash".to_string(),
            identity: sealed_store::format::IdentityBlock {
                registry_id: registry.clone(),
                rln_identifier: String::new(),
                identity_commitment: commitment,
                submitted_at: 1_700_000_000,
            },
            cache: lifecycle::CacheState {
                state: MembershipState::Pending,
                leaf_index: Some(4),
                rate_limit: Some(100),
                pending_stage: Some(PendingStage::AwaitingZone),
                zone_detail: Some("RLN zone not ready".to_string()),
                // Even if stale failure fields existed without failed_reason, they must not appear.
                error_code: Some("stale".to_string()),
                error_origin: Some(ErrorOrigin::Chain),
                ..lifecycle::CacheState::default()
            },
            alloc: rate_limit::AllocationState::default(),
            quarantined: false,
        };

        let pending_view = public_membership("stage-hash", &record, false, false, false);
        assert_eq!(pending_view["pending_stage"], "awaiting_zone");
        assert_eq!(pending_view["zone_detail"], "RLN zone not ready");
        assert!(pending_view.get("error_code").is_none());
        assert!(pending_view.get("error_origin").is_none());

        let pending_state = MembershipStateView::resolved(
            "stage-hash",
            &registry,
            MembershipState::Pending,
            4,
            100,
        )
        .with_failure_from_cache(&record.cache)
        .with_pending_stage(
            record.cache.pending_stage,
            record.cache.zone_detail.as_deref(),
        );
        let pending_state_json = serde_json::to_value(&pending_state).unwrap();
        assert_eq!(pending_state_json["pending_stage"], "awaiting_zone");
        assert_eq!(pending_state_json["zone_detail"], "RLN zone not ready");
        assert!(pending_state_json.get("error_code").is_none());

        // When Failed, pending_stage and zone_detail are omitted and structured failure fields appear.
        record.cache.set_failure(lifecycle::FailureDetails {
            failed_reason: "allocation_failed: p: scope not served".to_string(),
            retryable: Some(false),
            error_code: Some("scope_not_served".to_string()),
            error_origin: Some(ErrorOrigin::AllocatorRefused),
            certainty: Some(ErrorCertainty::DefinitelyNotSubmitted),
            allocator_reason: Some("scope not served".to_string()),
        });
        let failed_view = public_membership("stage-hash", &record, false, false, false);
        assert_eq!(failed_view["error_code"], "scope_not_served");
        assert_eq!(failed_view["error_origin"], "allocator_refused");
        assert_eq!(failed_view["certainty"], "definitely_not_submitted");
        assert_eq!(failed_view["allocator_reason"], "scope not served");
        assert!(failed_view.get("pending_stage").is_none());
        assert!(failed_view.get("zone_detail").is_none());

        let failed_state =
            MembershipStateView::resolved("stage-hash", &registry, MembershipState::Failed, 4, 100)
                .with_failure_from_cache(&record.cache)
                .with_pending_stage(Some(PendingStage::AwaitingZone), Some("ignored"));
        let failed_state_json = serde_json::to_value(&failed_state).unwrap();
        assert_eq!(failed_state_json["error_code"], "scope_not_served");
        assert_eq!(failed_state_json["error_origin"], "allocator_refused");
        assert_eq!(failed_state_json["certainty"], "definitely_not_submitted");
        assert_eq!(failed_state_json["allocator_reason"], "scope not served");
        assert!(failed_state_json.get("pending_stage").is_none());
        assert!(failed_state_json.get("zone_detail").is_none());
    }
}
