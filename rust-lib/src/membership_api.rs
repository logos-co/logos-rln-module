use std::sync::Arc;

use crate::ensure;
use crate::error::{ApiError, ErrorKind};
use crate::lifecycle::{
    self, ErrorCertainty, ErrorOrigin, FailureDetails, MembershipRecord, MembershipState,
    PendingStage,
};
use crate::ok_json;
use crate::provider;
use crate::register::parse_registry_options;
use crate::registry_id;
use crate::scope::{
    backend_of, parse_registry, parse_scope, records_for_registry, resolve_scope_state, ScopeState,
};
use crate::sealed_store::store::Store;
use crate::select;
use crate::util::now_unix;
use crate::views;
use crate::worker;

pub(crate) fn provisioning_view(registry: &str) -> Option<views::ProvisioningView> {
    ensure::progress(registry).map(|p| {
        let view = views::ProvisioningView::new(p.step.as_str(), p.detail)
            .with_fallback_code(p.fallback_code.map(|c| c.as_str()))
            .with_fallback_reason(p.fallback_reason);
        match p.funding {
            Some(f) => view
                .with_funding(f.payer, f.required, f.price, f.fee_reserve, f.balance)
                .with_payer_public_key(f.payer_public_key),
            None => view,
        }
    })
}

pub(crate) fn get_membership_state_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
) -> Result<serde_json::Value, ApiError> {
    let (registry, _, rln_id_hex) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let backend = backend_of(&registry)?;

    let Ok(store) = store else {
        return ok_json(
            views::MembershipStateView::unknown(&registry.canonical)
                .with_provisioning(provisioning_view(&registry.canonical)),
        );
    };
    let records = records_for_registry(&store, &registry);
    let record = match resolve_scope_state(&records, &rln_id_hex) {
        ScopeState::None => {
            return ok_json(
                views::MembershipStateView::unknown(&registry.canonical)
                    .with_provisioning(provisioning_view(&registry.canonical)),
            )
        }
        ScopeState::Ambiguous(why) => {
            return Err(ApiError::new(ErrorKind::AmbiguousSelection, why))
        }
        ScopeState::One(r) => r,
    };
    let hash = &record.hash;
    let masked_allocation_failure = !record.cache.state.is_live()
        && record.cache.failed_reason.as_deref().is_some_and(|w| {
            w.starts_with(crate::register::ALLOCATION_FAILED)
                || w == crate::register::WINDOW_ELAPSED
        })
        && ensure::is_running(&registry.canonical);

    let pm = match backend
        .registry
        .get_membership(&registry, &record.identity.identity_commitment)
    {
        Ok(Some(pm)) => Some(pm),
        Ok(None) | Err(_) if masked_allocation_failure => {
            return ok_json(
                views::MembershipStateView::unknown(&registry.canonical)
                    .with_provisioning(provisioning_view(&registry.canonical)),
            );
        }
        Ok(None) => None,
        Err(e) => return Err(e),
    };
    let registry_state = pm.as_ref().map(|p| p.state);
    let merged = lifecycle::merge_state(Some(record), registry_state, now_unix());
    // A pending membership the registry reports usable stays pending until
    // the RLN zone has served a checked path for its leaf (the poller
    // publishes that path, then confirms the record).
    let leaf = pm
        .as_ref()
        .and_then(|p| p.leaf_index)
        .or(record.cache.leaf_index);
    let merged = if merged.is_usable()
        && record.cache.state == MembershipState::Pending
        && leaf.is_none_or(|l| crate::path_cache::hit(hash, l).is_none())
    {
        MembershipState::Pending
    } else {
        merged
    };

    if merged != record.cache.state {
        let snapshot_state = record.cache.state;
        let persist = store.update_cache(hash, |m| {
            if m.state != snapshot_state {
                return;
            }
            m.state = merged;
            if let Some(pm) = &pm {
                if let Some(l) = pm.leaf_index {
                    m.leaf_index = Some(l);
                }
                m.rate_limit = Some(pm.rate_limit);
                m.clear_failure();
                m.clear_pending_stage();
            } else if merged == MembershipState::Failed {
                let origin = if m.pending_stage == Some(PendingStage::AwaitingZone) {
                    ErrorOrigin::Zone
                } else {
                    ErrorOrigin::Chain
                };
                m.set_failure(FailureDetails {
                    failed_reason: "confirmation_window_elapsed".to_string(),
                    retryable: Some(true),
                    error_code: Some("confirmation_window_elapsed".to_string()),
                    error_origin: Some(origin),
                    certainty: Some(ErrorCertainty::OutcomeUnknown),
                    allocator_reason: None,
                });
            } else if merged == MembershipState::Erased {
                m.failed_reason = Some("removed_from_registry".to_string());
                m.clear_pending_stage();
            }
        });
        match persist {
            Err(e) => eprintln!("membership state persist: {}", e.message),
            Ok(prior) if prior == snapshot_state => {
                lifecycle::emit_transition(hash, record, prior, merged);
            }
            Ok(_) => {}
        }
    }

    let (leaf_index, rate_limit) = match &pm {
        Some(pm) => (
            pm.leaf_index.or(record.cache.leaf_index).unwrap_or(0),
            pm.rate_limit,
        ),
        None => (
            record.cache.leaf_index.unwrap_or(0),
            record.cache.rate_limit.unwrap_or(0),
        ),
    };
    let now = if merged.is_live() {
        None
    } else {
        store.membership(hash)
    };
    let mut view = views::MembershipStateView::resolved(
        hash,
        &registry.canonical,
        merged,
        leaf_index,
        rate_limit,
    );
    if let Some(now) = &now {
        view = view.with_failure_from_cache(&now.cache);
    }
    if merged == MembershipState::Pending {
        view = view.with_pending_stage(
            record.cache.pending_stage,
            record.cache.zone_detail.as_deref(),
        );
    }
    if merged == MembershipState::Prepared && ensure::is_running(&registry.canonical) {
        view = view.with_provisioning(provisioning_view(&registry.canonical));
    }
    ok_json(view)
}

pub(crate) fn select_membership_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    rln_identifier_hex: &str,
    selector_json: &str,
) -> Result<serde_json::Value, ApiError> {
    let (registry, _, rln_identifier_hex) = parse_scope(registry_id_raw, rln_identifier_hex)?;
    let selector = select::parse_selector(selector_json)?;

    let store = store?;
    let records = records_for_registry(&store, &registry);
    let record = select::select(
        &records,
        (&registry.canonical, &rln_identifier_hex),
        &selector,
    )?;
    Ok(views::public_membership(
        &record.hash,
        record,
        false,
        false,
        false,
    ))
}

pub(crate) fn ensure_membership_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
    options_json: &str,
) -> Result<serde_json::Value, ApiError> {
    let registry = parse_registry(registry_id_raw)?;
    let (rate_limit, rest) = parse_registry_options(options_json)?;
    if let Some(key) = rest.as_object().and_then(|o| o.keys().next()) {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            format!(
                "ensure_membership takes only rate_limit; '{key}' selects a scoped \
                 registration, which is register_membership's"
            ),
        ));
    }
    let store = store?;
    let records = records_for_registry(&store, &registry);
    let live: Vec<&MembershipRecord> = records
        .iter()
        .map(Arc::as_ref)
        .filter(|r| !r.quarantined && r.cache.state.is_live())
        .collect();
    match live.as_slice() {
        [] => {}
        [record] => {
            let mut view = views::MembershipStateView::resolved(
                &record.hash,
                &registry.canonical,
                record.cache.state,
                record.cache.leaf_index.unwrap_or(0),
                record.cache.rate_limit.unwrap_or(0),
            );
            if record.cache.state == MembershipState::Pending {
                view = view.with_pending_stage(
                    record.cache.pending_stage,
                    record.cache.zone_detail.as_deref(),
                );
            }
            return ok_json(view);
        }
        _ => return Err(ApiError::new(
            ErrorKind::AmbiguousSelection,
            "multiple live memberships on this registry; use get_memberships / select_membership",
        )),
    }
    if worker::is_stopped() {
        return Err(ApiError::new(
            ErrorKind::NotReady,
            "module stopped; start() first",
        ));
    }
    if let Some(pass) = ensure::ActivePass::claim(&registry.canonical) {
        ensure::mark_requested(&registry.canonical);
        let canonical = registry.canonical.clone();
        let ticket = pass.ticket();
        std::thread::Builder::new()
            .name("rln-ensure".to_owned())
            .spawn(move || {
                let _claim = pass;
                provider::select_networks(std::slice::from_ref(&canonical));
                ensure::run_alongside(canonical, rate_limit, ticket);
            })
            .map_err(|e| ApiError::internal(format!("cannot spawn provisioning: {e}")))?;
    }
    ok_json(
        views::MembershipStateView::unknown(&registry.canonical)
            .with_provisioning(provisioning_view(&registry.canonical)),
    )
}

pub(crate) fn get_memberships_impl(
    store: Result<Arc<Store>, ApiError>,
    registry_id_raw: &str,
) -> Result<serde_json::Value, ApiError> {
    let registry = parse_registry(registry_id_raw)?;
    let store = store?;
    let records = records_for_registry(&store, &registry);
    let memberships: Vec<serde_json::Value> = records
        .iter()
        .map(|r| views::public_membership(&r.hash, r, r.quarantined, false, false))
        .collect();
    Ok(serde_json::json!({ "memberships": memberships }))
}

pub(crate) fn check_zone_ready_impl(registry_id_raw: &str) -> Result<serde_json::Value, ApiError> {
    let registry = parse_registry(registry_id_raw)?;
    let backend = backend_of(&registry)?;
    match backend.tree.roots(&registry) {
        Ok(roots) if !roots.is_empty() => Ok(serde_json::json!({
            "latest_root": registry_id::bytes_to_hex(&roots[0].root),
            "ready": true,
            "registry_id": registry.canonical,
            "root_count": roots.len(),
        })),
        Ok(_) => Ok(serde_json::json!({
            "detail": "the RLN zone returned no valid roots yet",
            "error_kind": "not_ready",
            "ready": false,
            "registry_id": registry.canonical,
        })),
        Err(e) => Ok(serde_json::json!({
            "detail": e.message,
            "error_kind": e.kind.as_str(),
            "ready": false,
            "registry_id": registry.canonical,
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generated::RlnModule;
    use crate::proof;
    use crate::proof_api::{generate_proof_impl, validate_proof_impl};
    use crate::register::{RegisterClaim, WINDOW_ELAPSED};
    use crate::registry_id;
    use crate::sealed_store;
    use crate::test_support::{
        imp_with_store, no_store, opts_arr, seed_membership, TEST_GLOBAL_LOCK,
    };

    #[test]
    fn a_terminal_record_reads_unknown_while_provisioning_runs() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!(
            "rln-terminal-while-prov-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "6d".repeat(32));
        let canonical = registry_id::parse(&registry).unwrap().canonical;
        let rid = "b1".repeat(32);
        seed_membership(
            &store,
            "hf",
            &registry,
            &"44".repeat(32),
            "",
            &"f6".repeat(32),
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache("hf", |m| {
                m.failed_reason = Some("allocation_failed: dead allocator".into())
            })
            .unwrap();
        {
            let _pass = ensure::ActivePass::enter(&canonical);
            ensure::mark_requested(&canonical);
            let out = get_membership_state_impl(imp.store(), &registry, &rid).unwrap();
            assert_eq!(out["state"], serde_json::json!("unknown"), "got: {out}");
            assert!(
                out.get("provisioning").is_some(),
                "the pass's step rides along: {out}"
            );
        }
        assert!(get_membership_state_impl(imp.store(), &registry, &rid).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_allocator_refusal_that_landed_on_chain_is_adopted_before_masking() {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-adopt-before-mask-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = "fakens:local:adoptmask";
        let canonical = registry_id::parse(registry).unwrap().canonical;
        let rid = "b3".repeat(32);
        seed_membership(
            &store,
            "hm",
            &canonical,
            &"46".repeat(32),
            "",
            &"f8".repeat(32),
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache("hm", |m| {
                m.failed_reason = Some("allocation_failed: dial failed".into());
            })
            .unwrap();
        let _pass = ensure::ActivePass::enter(&canonical);
        ensure::mark_requested(&canonical);

        // Still absent on-chain: masked as unknown with provisioning step.
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: None,
            },
            FakePayer::default(),
        ));
        let out = get_membership_state_impl(imp.store(), registry, &rid).unwrap();
        assert_eq!(out["state"], serde_json::json!("unknown"), "got: {out}");
        assert!(out.get("provisioning").is_some(), "got: {out}");

        // Once registered externally on-chain, get_membership_state promotes immediately.
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(Some((MembershipState::Active, Some(82), 600))),
                bounds: None,
            },
            FakePayer::default(),
        ));
        let out = get_membership_state_impl(imp.store(), registry, &rid).unwrap();
        assert_eq!(out["state"], serde_json::json!("active"), "got: {out}");
        assert_eq!(out["leaf_index"], serde_json::json!(82), "got: {out}");
        assert_eq!(out["rate_limit"], serde_json::json!(600), "got: {out}");
        let rec = store.membership("hm").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Active);
        assert_eq!(rec.cache.leaf_index, Some(82));
        assert!(rec.cache.failed_reason.is_none());

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_an_allocator_or_window_failure_is_masked_while_provisioning_runs() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-mask-window-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "6e".repeat(32));
        let canonical = registry_id::parse(&registry).unwrap().canonical;
        let rid = "b2".repeat(32);
        seed_membership(
            &store,
            "hs",
            &registry,
            &"45".repeat(32),
            "",
            &"f7".repeat(32),
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache("hs", |m| {
                m.failed_reason = Some("submit_failed: insufficient balance".into())
            })
            .unwrap();
        let _pass = ensure::ActivePass::enter(&canonical);
        ensure::mark_requested(&canonical);
        assert!(
            get_membership_state_impl(imp.store(), &registry, &rid).is_err(),
            "submit_failed must read through instead of being masked"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn window_elapsed_is_masked_with_provisioning_while_ensure_runs() {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-mask-window-prov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = "fakens:local:window-mask".to_string();
        let canonical = registry_id::parse(&registry).unwrap().canonical;
        let rid = "b3".repeat(32);
        seed_membership(
            &store,
            "hw",
            &registry,
            &"46".repeat(32),
            "",
            &"f8".repeat(32),
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache("hw", |m| m.failed_reason = Some(WINDOW_ELAPSED.into()))
            .unwrap();

        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: None,
            },
            FakePayer::default(),
        ));
        let pass = ensure::ActivePass::enter(&canonical);
        ensure::record_funding_for_test(
            &canonical,
            "payer needs 1000",
            ensure::Funding {
                payer: "aa".repeat(32),
                payer_public_key: Some("02".to_string() + &"bb".repeat(32)),
                required: 1000,
                price: 100,
                fee_reserve: 900,
                balance: Some(0),
            },
        );
        ensure::set_fallback_for_test(
            &canonical,
            crate::lifecycle::FallbackCode::Timeout,
            "allocator timed out (confirmation window 300s elapsed)",
        );

        let masked = get_membership_state_impl(imp.store(), &registry, &rid).unwrap();
        assert_eq!(masked["state"], "unknown", "got: {masked}");
        assert_eq!(masked["provisioning"]["step"], "awaiting_funding");
        assert_eq!(masked["provisioning"]["fallback_code"], "timeout");
        assert_eq!(masked["provisioning"]["payer"], "aa".repeat(32));
        assert_eq!(
            masked["provisioning"]["payer_public_key"],
            "02".to_string() + &"bb".repeat(32)
        );

        // If the commitment lands on-chain while masked, live read adopts it immediately.
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(Some((MembershipState::Active, Some(5), 100))),
                bounds: None,
            },
            FakePayer::default(),
        ));
        let adopted = get_membership_state_impl(imp.store(), &registry, &rid).unwrap();
        assert_eq!(adopted["state"], "active", "got: {adopted}");
        assert_eq!(adopted["leaf_index"], 5);

        drop(pass);
        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_membership_after_stop_is_not_ready() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-ensure-stopped-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, _store) = imp_with_store(dir.clone());
        imp.stop().unwrap();
        let registry = format!("logos:local:{}", "7a".repeat(32));
        let e = ensure_membership_impl(imp.store(), &registry, "").unwrap_err();
        assert_eq!(e.kind, ErrorKind::NotReady, "{}", e.message);
        worker::reset_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_scope_args_are_invalid_argument() {
        let registry = format!("logos:local:{}", "dd".repeat(32));
        let rln_id = "ef".repeat(32);

        let err = get_membership_state_impl(no_store(), "", "").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);
        let err = get_membership_state_impl(no_store(), &registry, "").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);
        let err = get_membership_state_impl(no_store(), "", &rln_id).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);

        let err = validate_proof_impl("", "", "00", "0", "{}").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);
        let err = validate_proof_impl(&registry, "", "00", "0", "{}").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);
    }

    #[test]
    fn membership_state_reads_take_no_register_claim() {
        let registry = format!("logos:local:{}", "1a".repeat(32));
        let rln_id = "2b".repeat(32);
        let (canonical, _, rln_id_hex) = parse_scope(&registry, &rln_id).unwrap();

        let claim = RegisterClaim::take(&canonical.canonical, &rln_id_hex).ok();
        assert!(claim.is_some(), "the first claim must be granted");
        match RegisterClaim::take(&canonical.canonical, &rln_id_hex) {
            Ok(_) => panic!("the register claim must stay exclusive"),
            Err(e) => assert!(
                e.message.contains("already in flight"),
                "got: {}",
                e.message
            ),
        }

        for _ in 0..2 {
            let out = get_membership_state_impl(no_store(), &registry, &rln_id).unwrap();
            assert_eq!(out["state"], serde_json::json!("unknown"), "got: {out}");
        }
        drop(claim);

        let out = get_membership_state_impl(no_store(), &registry, &rln_id).unwrap();
        assert_eq!(out["state"], serde_json::json!("unknown"), "got: {out}");
        assert!(
            RegisterClaim::take(&canonical.canonical, &rln_id_hex).is_ok(),
            "a read must leave no claim behind"
        );
    }

    #[test]
    fn ensure_membership_validates_before_touching_the_store() {
        let registry = format!("logos:local:{}", "e1".repeat(32));
        let canonical = parse_registry(&registry).unwrap().canonical;

        let err = ensure_membership_impl(no_store(), "", "").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);

        let err =
            ensure_membership_impl(no_store(), &registry, &opts_arr(&[("delegated", "true")]))
                .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);
        assert!(
            err.message.contains("register_membership"),
            "got: {}",
            err.message
        );

        let err = ensure_membership_impl(no_store(), &registry, &opts_arr(&[("rate_limit", "0")]))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument, "got: {}", err.message);

        let err = ensure_membership_impl(no_store(), &registry, "").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Internal, "got: {}", err.message);
        assert!(!ensure::is_running(&canonical));
        assert!(
            ensure::progress(&canonical).is_none(),
            "nothing may be recorded for it"
        );
    }

    #[test]
    fn an_active_membership_without_a_leaf_keeps_the_stored_one() {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(Some((MembershipState::Active, None, 300))),
                bounds: None,
            },
            FakePayer::default(),
        ));
        crate::start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        let dir =
            std::env::temp_dir().join(format!("rln-no-leaf-read-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));
        let rln_id_hex = "ef".repeat(32);

        let fresh = "fakens:local:fresh";
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment = registry_id::hex_to_bytes32(&commitment_hex).unwrap();
        let hash = registry_id::membership_hash(fresh, &commitment);
        seed_membership(
            &store,
            &hash,
            fresh,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Pending,
            0,
            300,
        );
        store.update_cache(&hash, |m| m.leaf_index = None).unwrap();
        let out = get_membership_state_impl(imp.store(), fresh, &rln_id_hex).unwrap();
        assert_eq!(
            out["state"],
            serde_json::json!("pending"),
            "no leaf, so no zone path: still pending: {out}"
        );
        assert_eq!(out["leaf_index"], serde_json::json!(0), "got: {out}");
        let rec = store.membership(&hash).unwrap();
        assert_eq!(
            (rec.cache.state, rec.cache.leaf_index),
            (MembershipState::Pending, None)
        );
        let err = generate_proof_impl(
            imp.store(),
            fresh,
            &rln_id_hex,
            "aa",
            &now_unix().to_string(),
        )
        .expect_err("pending, no proof");
        assert_eq!(err.kind, ErrorKind::NotReady, "got: {}", err.message);
        assert!(err.message.contains("pending"), "got: {}", err.message);

        let known = "fakens:local:known";
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment = registry_id::hex_to_bytes32(&commitment_hex).unwrap();
        let hash = registry_id::membership_hash(known, &commitment);
        seed_membership(
            &store,
            &hash,
            known,
            &commitment_hex,
            &rln_id_hex,
            &secret_hex,
            MembershipState::Pending,
            7,
            300,
        );
        let out = get_membership_state_impl(imp.store(), known, &rln_id_hex).unwrap();
        assert_eq!(out["state"], serde_json::json!("pending"), "got: {out}");
        assert_eq!(out["leaf_index"], serde_json::json!(7), "got: {out}");
        crate::path_cache::set_path_for_test(
            &hash,
            vec!["00".repeat(32); proof::RLN_TREE_DEPTH],
            vec![0u8; proof::RLN_TREE_DEPTH],
            7,
        );
        let out = get_membership_state_impl(imp.store(), known, &rln_id_hex).unwrap();
        assert_eq!(
            out["state"],
            serde_json::json!("active"),
            "the zone served leaf 7: {out}"
        );
        assert_eq!(out["leaf_index"], serde_json::json!(7), "got: {out}");
        let rec = store.membership(&hash).unwrap();
        assert_eq!(
            (rec.cache.state, rec.cache.leaf_index),
            (MembershipState::Active, Some(7))
        );

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_membership_reports_a_live_membership_of_any_scope_without_spawning() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ensure-live-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let registry = format!("logos:local:{}", "e2".repeat(32));
        let canonical = parse_registry(&registry).unwrap().canonical;
        let scoped_rln_id = "ef".repeat(32);
        let (commitment_hex, secret_hex) = proof::generate_identity().expect("test identity");
        let commitment =
            registry_id::hex_to_bytes32(&commitment_hex).expect("generated commitment is 32 bytes");
        let hash = registry_id::membership_hash(&registry, &commitment);
        seed_membership(
            &store,
            &hash,
            &registry,
            &commitment_hex,
            &scoped_rln_id,
            &secret_hex,
            MembershipState::Active,
            7,
            300,
        );

        let out = ensure_membership_impl(imp.store(), &registry, "").unwrap();
        assert_eq!(out["state"], serde_json::json!("active"), "got: {out}");
        assert_eq!(
            out["membership_hash"],
            serde_json::json!(hash),
            "got: {out}"
        );
        assert_eq!(out["leaf_index"], serde_json::json!(7), "got: {out}");
        assert_eq!(out["rate_limit"], serde_json::json!(300), "got: {out}");
        assert!(
            out.get("provisioning").is_none(),
            "a provisioned registry has no pass: {out}"
        );
        assert!(!ensure::is_running(&canonical));
        assert!(ensure::progress(&canonical).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_membership_spawns_one_pass_and_reports_its_step() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-ensure-spawn-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, _store) = imp_with_store(dir.clone());

        let busy = format!("logos:local:{}", "e3".repeat(32));
        let busy_canonical = parse_registry(&busy).unwrap().canonical;
        {
            let _held = ensure::ActivePass::enter(&busy_canonical);
            let out = ensure_membership_impl(imp.store(), &busy, "").unwrap();
            assert_eq!(out["state"], serde_json::json!("unknown"), "got: {out}");
            assert!(
                out.get("provisioning").is_none(),
                "a running pass is reported as it stands, not re-marked: {out}"
            );
            assert!(ensure::progress(&busy_canonical).is_none());
        }

        let fresh = format!("logos:local:{}", "e4".repeat(32));
        let fresh_canonical = parse_registry(&fresh).unwrap().canonical;
        let out = ensure_membership_impl(imp.store(), &fresh, &opts_arr(&[("rate_limit", "250")]))
            .unwrap();
        assert_eq!(out["state"], serde_json::json!("unknown"), "got: {out}");
        assert_eq!(
            out["registry_id"],
            serde_json::json!(fresh_canonical),
            "got: {out}"
        );
        assert!(
            out["provisioning"]["step"].is_string(),
            "the spawning reply carries the pass's first step: {out}"
        );
        assert!(ensure::progress(&fresh_canonical).is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn select_membership_returns_public_view_without_releasing_secret() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir = std::env::temp_dir().join(format!("rln-ms-select-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let registry = format!("logos:local:{}", "cd".repeat(32));
        let commitment = [0x66u8; 32];
        let hash = registry_id::membership_hash(&registry, &commitment);
        seed_membership(
            &store,
            &hash,
            &registry,
            &registry_id::bytes_to_hex(&commitment),
            "",
            &"77".repeat(32),
            MembershipState::Active,
            3,
            300,
        );

        let rln_id = "ef".repeat(32);
        assert!(imp.lock_keystore().contains(r#""locked":true"#));
        let out = imp.select_membership(registry.clone(), rln_id, String::new());
        assert!(
            out.contains(&format!(r#""membership_hash":"{hash}""#)),
            "got: {out}"
        );
        assert!(
            !out.contains("identity_secret_hash"),
            "the identity secret must NEVER be released: {out}"
        );
        assert!(
            !out.contains(r#""kind":"locked""#),
            "no unlock required to select: {out}"
        );
        assert!(imp.get_memberships(registry).contains(&hash));

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_membership_state_live_reads_prepared_and_promotes_gifted_membership() {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir = std::env::temp_dir().join(format!("rln-ms-prepared-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let registry = "fakens:local:ms-prepared".to_string();
        let rln_id = "cc".repeat(32);
        let prep: serde_json::Value =
            serde_json::from_str(&imp.prepare_membership(registry.clone(), String::new())).unwrap();
        let hash = prep["membership_hash"].as_str().unwrap().to_string();

        // Not yet on-chain: get_membership_state reports "prepared".
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: None,
            },
            FakePayer::default(),
        ));
        let before: serde_json::Value =
            serde_json::from_str(&imp.get_membership_state(registry.clone(), rln_id.clone()))
                .unwrap();
        assert_eq!(before["state"], "prepared");
        assert_eq!(before["membership_hash"], hash);

        // Gifted externally on-chain: get_membership_state promotes Prepared -> Active immediately.
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(Some((MembershipState::Active, Some(11), 600))),
                bounds: None,
            },
            FakePayer::default(),
        ));
        let after: serde_json::Value =
            serde_json::from_str(&imp.get_membership_state(registry, rln_id)).unwrap();
        assert_eq!(after["state"], "active");
        assert_eq!(after["membership_hash"], hash);
        assert_eq!(after["leaf_index"], 11);
        assert_eq!(after["rate_limit"], 600);
        let rec = store.membership(&hash).unwrap();
        assert_eq!(rec.cache.state, MembershipState::Active);
        assert_eq!(rec.cache.leaf_index, Some(11));

        sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_zone_ready_reports_ready_not_ready_empty_and_invalid_caip10() {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        use crate::test_support::roots_reply;
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let registry = "fakens:local:zone-ready";

        // 1. Malformed CAIP-10 returns invalid_argument error.
        let err = check_zone_ready_impl("not-caip10").unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);

        // 2. Ready zone returns newest root (roots[0]) and root_count.
        let newest = [0xaa; 32];
        let older = [0xbb; 32];
        crate::test_support::install_backend(fake::backend(
            FakeTree {
                roots: Some(roots_reply(&[(newest, false), (older, false)])),
                proof: None,
            },
            FakeRegistry::default(),
            FakePayer::default(),
        ));
        let ready = check_zone_ready_impl(registry).unwrap();
        assert_eq!(ready["ready"], true);
        assert_eq!(ready["registry_id"], registry);
        assert_eq!(ready["root_count"], 2);
        assert_eq!(ready["latest_root"], registry_id::bytes_to_hex(&newest));

        // 3. Empty roots list returns ready: false with error_kind: not_ready.
        crate::test_support::install_backend(fake::backend(
            FakeTree {
                roots: Some(serde_json::json!({ "roots": [] })),
                proof: None,
            },
            FakeRegistry::default(),
            FakePayer::default(),
        ));
        let empty = check_zone_ready_impl(registry).unwrap();
        assert_eq!(empty["ready"], false);
        assert_eq!(empty["error_kind"], "not_ready");
        assert_eq!(empty["registry_id"], registry);
        assert!(empty["detail"].as_str().is_some());

        // 4. Zone returning not_ready refusal returns ready: false (not an IPC error).
        crate::test_support::install_backend(fake::backend(
            FakeTree {
                roots: Some(serde_json::json!({ "kind": "not_ready", "error": "bootstrapping" })),
                proof: None,
            },
            FakeRegistry::default(),
            FakePayer::default(),
        ));
        let not_ready = check_zone_ready_impl(registry).unwrap();
        assert_eq!(not_ready["ready"], false);
        assert_eq!(not_ready["error_kind"], "not_ready");
        assert!(not_ready["detail"]
            .as_str()
            .is_some_and(|d| d.contains("bootstrapping")));

        // 5. Unreachable zone (no_provider) returns ready: false with provider_failure.
        crate::test_support::install_backend(fake::backend(
            FakeTree {
                roots: Some(serde_json::json!({ "kind": "no_provider", "error": "dial failed" })),
                proof: None,
            },
            FakeRegistry::default(),
            FakePayer::default(),
        ));
        let unreach = check_zone_ready_impl(registry).unwrap();
        assert_eq!(unreach["ready"], false);
        assert_eq!(unreach["error_kind"], "provider_failure");
        assert!(unreach["detail"]
            .as_str()
            .is_some_and(|d| d.contains("dial failed")));
    }
}
