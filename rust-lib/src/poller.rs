use std::time::Duration;

use crate::lifecycle::{
    self, confirmation_deadline, ErrorCertainty, ErrorOrigin, FailureDetails, MembershipRecord,
    MembershipState, PendingStage,
};
use crate::path_cache;
use crate::provider::{backend_for, ProviderMembership, Registry};
use crate::registry_id;
use crate::sealed_store::store as sealed;
use crate::worker;

const TICK: Duration = Duration::from_secs(15);
const DEFAULT_ALLOCATION_POLL: Duration = Duration::from_secs(2);
const REFRESH_EVERY: u32 = 4;

pub(crate) fn ensure_running() {
    worker::ensure(worker::Slot::Poller, "rln-poller", run_loop);
}

fn next_poll_wait() -> Option<Duration> {
    let store = sealed::current()?;
    let min_ms = store
        .pending_records()
        .into_iter()
        .filter_map(|r| {
            r.cache.pending_allocation.as_ref().map(|pa| {
                pa.poll_after_ms
                    .unwrap_or(DEFAULT_ALLOCATION_POLL.as_millis() as u64)
            })
        })
        .min()?;
    Some(Duration::from_millis(min_ms.clamp(1_000, 5_000)))
}

pub(crate) fn run_loop(my_gen: u64) {
    let mut tick_no: u32 = 0;
    let mut elapsed = Duration::ZERO;
    loop {
        let wait = next_poll_wait()
            .map(|fast| fast.min(TICK.saturating_sub(elapsed).max(Duration::from_secs(1))))
            .unwrap_or_else(|| TICK.saturating_sub(elapsed).max(Duration::from_secs(1)));
        if !worker::wait_tick(my_gen, wait) {
            return;
        }
        elapsed = elapsed.saturating_add(wait);
        if elapsed >= TICK {
            elapsed = Duration::ZERO;
            tick_no = tick_no.wrapping_add(1);
            let refresh = tick_no.is_multiple_of(REFRESH_EVERY);
            tick(refresh);
        } else {
            poll_pending_allocations();
        }
    }
}

fn observe(record: &MembershipRecord) -> Option<Option<ProviderMembership>> {
    let registry = match registry_id::parse(&record.identity.registry_id) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "membership poller: bad stored registry_id {}: {e}",
                record.identity.registry_id
            );
            return None;
        }
    };
    observe_with(
        record,
        &registry,
        backend_for(&registry.namespace)?.registry,
    )
}

fn observe_with(
    record: &MembershipRecord,
    registry: &registry_id::CanonicalRegistryId,
    source: &dyn Registry,
) -> Option<Option<ProviderMembership>> {
    match source.get_membership(registry, &record.identity.identity_commitment) {
        Ok(pm) => Some(pm),
        Err(e) => {
            eprintln!(
                "membership poller: {} read failed: {}",
                record.identity.registry_id, e.message
            );
            None
        }
    }
}

pub(crate) fn absent_verdict(record: &MembershipRecord) -> (MembershipState, &'static str) {
    if record.cache.state == MembershipState::Unknown && record.cache.first_active_at.is_none() {
        (MembershipState::Failed, "not_on_registry")
    } else {
        (MembershipState::Erased, "removed_from_registry")
    }
}

pub(crate) fn write_if_still(
    hash: &str,
    expected: MembershipState,
    f: impl FnOnce(&mut lifecycle::CacheState),
) -> Result<Option<MembershipState>, crate::error::ApiError> {
    let prior = sealed::current_or_uninit()?.update_cache(hash, |m| {
        if m.state == expected {
            f(m);
        }
    })?;
    Ok((prior == expected).then_some(prior))
}

fn apply_observed(
    hash: &str,
    expected: MembershipState,
    pm: &ProviderMembership,
) -> Result<Option<MembershipState>, crate::error::ApiError> {
    write_if_still(hash, expected, |m| {
        m.state = pm.state;
        if let Some(l) = pm.leaf_index {
            m.leaf_index = Some(l);
        }
        m.rate_limit = Some(pm.rate_limit);
        m.clear_failure();
        m.clear_pending_stage();
        m.pending_allocation = None;
    })
}

/// A pending membership the registry reports usable becomes usable only when
/// the RLN zone serves a checked path for its leaf: the path is published
/// first, then the state. Until then it stays pending, with the registry's
/// leaf index and rate limit recorded.
fn confirm_on_zone(record: &MembershipRecord, pm: &ProviderMembership) {
    let hash = &record.hash;
    let expected = record.cache.state;
    let Some(leaf_index) = pm.leaf_index.or(record.cache.leaf_index) else {
        eprintln!("membership poller: {hash} is registered but its leaf index is unknown");
        return;
    };
    let fetched = registry_id::parse(&record.identity.registry_id)
        .map_err(|e| crate::error::ApiError::internal(format!("stored registry_id: {e}")))
        .and_then(|registry| {
            let backend = crate::scope::backend_of(&registry)?;
            let leaf =
                path_cache::member_leaf(&record.identity.identity_commitment, pm.rate_limit)?;
            path_cache::fetch_path(&registry, hash, leaf_index, &leaf, backend.tree)
        });
    let prepared = match fetched {
        Ok(prepared) => prepared,
        Err(e) => {
            let recorded = (
                record.cache.leaf_index,
                record.cache.rate_limit,
                record.cache.pending_stage,
                record.cache.zone_detail.as_deref(),
            ) == (
                Some(leaf_index),
                Some(pm.rate_limit),
                Some(PendingStage::AwaitingZone),
                Some(e.message.as_str()),
            );
            if !recorded {
                if let Err(w) = write_if_still(hash, expected, |m| {
                    m.leaf_index = Some(leaf_index);
                    m.rate_limit = Some(pm.rate_limit);
                    m.pending_stage = Some(PendingStage::AwaitingZone);
                    m.zone_detail = Some(e.message.clone());
                }) {
                    eprintln!("membership poller: leaf update failed: {}", w.message);
                }
            }
            eprintln!(
                "membership poller: {hash} is registered at leaf {leaf_index}, pending until the \
                 RLN zone serves its path: {}",
                e.message
            );
            return;
        }
    };
    if let Some(store) = sealed::current() {
        if let Err(e) = crate::proof_api::warm_prepared(&store, hash, pm.rate_limit, &prepared) {
            eprintln!(
                "membership poller: {hash} partial proof build failed: {}",
                e.message
            );
        }
    }
    path_cache::publish_path(hash, prepared);
    match apply_observed(hash, expected, pm) {
        Err(e) => eprintln!("membership poller: confirm update failed: {}", e.message),
        Ok(Some(prior)) => {
            lifecycle::emit_transition(hash, record, prior, pm.state);
            eprintln!(
                "membership poller: {hash} confirmed {:?} at leaf {leaf_index}; the RLN zone serves its path",
                pm.state
            );
        }
        Ok(None) => {}
    }
}

pub(crate) fn poll_pending_allocations() {
    if crate::worker::is_stopped() {
        return;
    }
    let Some(store) = sealed::current() else {
        return;
    };
    for record in store.pending_records() {
        let Some(pa) = record.cache.pending_allocation.clone() else {
            continue;
        };
        let hash = &record.hash;
        lifecycle::note_granted_by_peer(hash, &pa.allocator_peer_id, pa.discovered);
        if pa.allocator_peer_id.is_empty() || pa.allocator_addrs.is_empty() {
            continue;
        }
        let Ok(registry) = registry_id::parse(&record.identity.registry_id) else {
            continue;
        };
        let bootstrap_peers = crate::config::allocator_for(&registry)
            .map(|d| d.bootstrap_peers)
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| crate::allocator_networks::bootstrap_peers(&registry));
        let mut args = serde_json::json!({
            "identityCommitment": record.identity.identity_commitment,
            "config": registry.account,
            "jobId": pa.job_id,
            "allocatorPeerId": pa.allocator_peer_id,
            "allocatorMultiaddrs": pa.allocator_addrs,
            "discovered": pa.discovered,
        });
        if let Some(rate) = record.cache.rate_limit.filter(|&r| r > 0) {
            args["rate"] = rate.into();
        }
        if !bootstrap_peers.is_empty() {
            args["bootstrapPeers"] = bootstrap_peers.into();
        }

        let raw = match crate::provider::allocation_status(&args) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "membership poller: allocation status for {hash} failed (will retry): {}",
                    e.message
                );
                continue;
            }
        };
        let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&raw) else {
            eprintln!("membership poller: unparseable allocation status for {hash}: {raw}");
            continue;
        };

        if v.get("kind").is_some() {
            let kind = v
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let reason = v.get("reason").and_then(serde_json::Value::as_str);
            // Transient inability to reach the allocator during a poll of an already-accepted
            // job leaves the record Pending so later polls or chain/zone observation settle it.
            if kind == "no_provider"
                || (kind == "unconfirmed" && matches!(reason, Some("timeout" | "read_failed")))
            {
                continue;
            }
            let Some(failure) = crate::register::AllocationFailure::of(&mut v) else {
                continue;
            };
            let is_unconfirmed = matches!(
                failure,
                crate::register::AllocationFailure::Unconfirmed { .. }
            );
            if let Ok(Some(prior)) = write_if_still(hash, MembershipState::Pending, |m| {
                crate::register::apply_allocation_failure(hash, m, failure);
            }) {
                if !is_unconfirmed {
                    lifecycle::emit_transition(hash, &record, prior, MembershipState::Failed);
                }
            }
            continue;
        }

        if v.get("status").and_then(|x| x.as_str()) == Some("accepted") {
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
            let _ = write_if_still(hash, MembershipState::Pending, |m| {
                if (stage.as_deref() == Some("submitted") || tx_hash.is_some())
                    && m.pending_stage != Some(PendingStage::AwaitingZone)
                {
                    m.pending_stage = Some(PendingStage::ConfirmingChain);
                }
                if let Some(tx) = &tx_hash {
                    m.tx_result = Some(crate::register::encode_delegated_tx_result(
                        m.leaf_index,
                        tx,
                    ));
                }
                if let Some(existing) = m.pending_allocation.as_mut() {
                    if poll_after_ms.is_some() {
                        existing.poll_after_ms = poll_after_ms;
                    }
                    if stage.is_some() {
                        existing.stage = stage;
                    }
                    if tx_hash.is_some() {
                        existing.tx_hash = tx_hash;
                    }
                }
            });
            continue;
        }

        if let Some(got) = v
            .get("config_account")
            .and_then(|x| x.as_str())
            .filter(|got| !got.eq_ignore_ascii_case(&registry.account))
        {
            let why = format!("registered on {got}, not {}", registry.account);
            if let Ok(Some(prior)) = write_if_still(hash, MembershipState::Pending, |m| {
                crate::register::apply_allocation_failure(
                    hash,
                    m,
                    crate::register::AllocationFailure::Failed {
                        error: why,
                        error_code: "config_account_mismatch".to_owned(),
                        error_origin: ErrorOrigin::Local,
                        certainty: ErrorCertainty::DefinitelyNotSubmitted,
                        retryable: false,
                        allocator_reason: None,
                    },
                );
            }) {
                lifecycle::emit_transition(hash, &record, prior, MembershipState::Failed);
            }
            continue;
        }

        lifecycle::note_granted_by(hash, &v);
        let leaf = v.get("leaf_index").and_then(|x| x.as_u64());
        let tx = v
            .get("tx_hash")
            .or_else(|| v.get("txHash"))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let _ = write_if_still(hash, MembershipState::Pending, |m| {
            if let Some(l) = leaf {
                m.leaf_index = Some(l);
            }
            if m.pending_stage != Some(PendingStage::AwaitingZone) {
                m.pending_stage = Some(PendingStage::ConfirmingChain);
                m.zone_detail = None;
            }
            m.tx_result = Some(crate::register::encode_delegated_tx_result(
                m.leaf_index,
                tx,
            ));
            m.pending_allocation = None;
        });
        if let Some(updated) = store.membership(hash) {
            if updated.cache.state == MembershipState::Pending {
                if let Some(Some(pm)) = observe(&updated) {
                    if pm.state.is_usable() {
                        confirm_on_zone(&updated, &pm);
                    }
                }
            }
        }
    }
}

fn tick(refresh_states: bool) {
    if crate::worker::is_stopped() {
        return;
    }
    poll_pending_allocations();
    let pending = match sealed::current() {
        Some(store) => store.pending_records(),
        None => return,
    };
    let now = crate::util::now_unix();
    for record in pending {
        let hash = &record.hash;
        let expected = record.cache.state;
        match observe(&record) {
            Some(Some(pm)) if pm.state.is_usable() => confirm_on_zone(&record, &pm),
            Some(Some(pm)) => match apply_observed(hash, expected, &pm) {
                Err(e) => {
                    eprintln!("membership poller: confirm update failed: {}", e.message)
                }
                Ok(Some(prior)) => {
                    lifecycle::emit_transition(hash, &record, prior, pm.state);
                    eprintln!(
                        "membership poller: {hash} confirmed {:?} at leaf {:?}",
                        pm.state, pm.leaf_index
                    )
                }
                Ok(None) => {}
            },
            Some(None) if now > confirmation_deadline(&record) => {
                let result = write_if_still(hash, expected, |m| {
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
                });
                match result {
                    Err(e) => eprintln!("membership poller: fail update failed: {}", e.message),
                    Ok(Some(prior)) => {
                        crate::lifecycle::forget_granted_by(hash);
                        lifecycle::emit_transition(hash, &record, prior, MembershipState::Failed);
                        eprintln!("membership poller: {hash} failed (window elapsed)");
                    }
                    Ok(None) => {}
                }
            }
            _ => {}
        }
    }

    let prepared = match sealed::current() {
        Some(store) => store.prepared_records(),
        None => return,
    };
    for record in prepared {
        let hash = &record.hash;
        if let Some(Some(pm)) = observe(&record) {
            if pm.state.is_usable() {
                match apply_observed(hash, MembershipState::Prepared, &pm) {
                    Err(e) => {
                        eprintln!("membership poller: prepared adopt failed: {}", e.message)
                    }
                    Ok(Some(prior)) => {
                        lifecycle::emit_transition(hash, &record, prior, pm.state);
                        eprintln!(
                            "membership poller: prepared {hash} confirmed {:?} at leaf {:?}",
                            pm.state, pm.leaf_index
                        );
                    }
                    Ok(None) => {}
                }
            }
        }
    }

    if !refresh_states {
        return;
    }
    let refreshable = match sealed::current() {
        Some(store) => store.refreshable_records(),
        None => return,
    };
    for record in refreshable {
        let hash = &record.hash;
        let expected = record.cache.state;
        match observe(&record) {
            Some(Some(pm)) => {
                if let Ok(Some(prior)) = apply_observed(hash, expected, &pm) {
                    lifecycle::emit_transition(hash, &record, prior, pm.state);
                }
            }
            Some(None) => {
                let (state, reason) = absent_verdict(&record);
                let updated = write_if_still(hash, expected, |m| {
                    if state == MembershipState::Failed {
                        let origin = if m.pending_stage == Some(PendingStage::AwaitingZone) {
                            ErrorOrigin::Zone
                        } else {
                            ErrorOrigin::Chain
                        };
                        m.set_failure(FailureDetails {
                            failed_reason: reason.to_string(),
                            retryable: Some(true),
                            error_code: Some(reason.to_string()),
                            error_origin: Some(origin),
                            certainty: Some(ErrorCertainty::OutcomeUnknown),
                            allocator_reason: None,
                        });
                    } else {
                        m.state = state;
                        m.failed_reason = Some(reason.to_string());
                        m.clear_pending_stage();
                    }
                });
                if let Ok(Some(prior)) = updated {
                    crate::lifecycle::forget_granted_by(hash);
                    lifecycle::emit_transition(hash, &record, prior, state);
                    eprintln!("membership poller: {hash} not on the registry — {reason}");
                }
            }
            None => {}
        }
    }

    let adoptable = match sealed::current() {
        Some(store) => store.adoptable_failed_records(),
        None => return,
    };
    for record in adoptable {
        let hash = &record.hash;
        let expected = record.cache.state;
        if let Some(Some(pm)) = observe(&record) {
            if pm.state.is_usable() {
                match apply_observed(hash, expected, &pm) {
                    Err(e) => {
                        eprintln!("membership poller: adopt update failed: {}", e.message)
                    }
                    Ok(Some(prior)) => {
                        lifecycle::emit_transition(hash, &record, prior, pm.state);
                        eprintln!(
                            "membership poller: adopted previously failed {hash} found {:?} at leaf {:?}",
                            pm.state, pm.leaf_index
                        );
                    }
                    Ok(None) => {}
                }
            }
        }
    }

    refresh_paths();
}

pub(crate) fn refresh_paths() {
    if crate::worker::is_stopped() {
        return;
    }
    let Some(store) = sealed::current() else {
        return;
    };
    let usable = store.refreshable_records();
    for record in usable.into_iter().filter(|r| r.cache.state.is_usable()) {
        let hash = &record.hash;
        let registry = match registry_id::parse(&record.identity.registry_id) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "membership poller: bad stored registry_id {}: {e}",
                    record.identity.registry_id
                );
                continue;
            }
        };
        let Some(backend) = backend_for(&registry.namespace) else {
            continue;
        };
        let Some(leaf_index) = record.cache.leaf_index else {
            eprintln!("membership poller: {hash} is usable but carries no leaf_index — path refresh skipped");
            continue;
        };
        let rate_limit = record.cache.rate_limit.unwrap_or(0);
        let prepared =
            match path_cache::member_leaf(&record.identity.identity_commitment, rate_limit)
                .and_then(|leaf| {
                    path_cache::fetch_path(&registry, hash, leaf_index, &leaf, backend.tree)
                }) {
                Ok(prepared) => prepared,
                Err(e) => {
                    eprintln!(
                        "membership poller: {hash} path refresh failed: {}",
                        e.message
                    );
                    if crate::worker::is_stopped() {
                        return;
                    }
                    continue;
                }
            };
        // Build the partial for the new path before that path is visible, so
        // proofs keep hitting the previous (still valid) partial during the
        // build. A skip or a failure still publishes the path.
        if !crate::worker::is_stopped() {
            match crate::proof_api::warm_prepared(&store, hash, rate_limit, &prepared) {
                Ok(true) => eprintln!("membership poller: {hash} partial proof rebuilt"),
                Ok(false) => {}
                Err(e) => eprintln!(
                    "membership poller: {hash} partial proof rebuild failed: {}",
                    e.message
                ),
            }
        }
        path_cache::publish_path(hash, prepared);
        if crate::worker::is_stopped() {
            return;
        }
    }
    log_partial_stats();
}

/// One line per poll cycle in which the partial-proof counters moved, so an
/// operator can see the cache working (mostly hits) or not (misses, fallbacks).
fn log_partial_stats() {
    static LAST: std::sync::Mutex<crate::proof::PartialStats> =
        std::sync::Mutex::new(crate::proof::PartialStats {
            hits: 0,
            misses: 0,
            refreshes: 0,
            fallbacks: 0,
        });
    let now = crate::proof::partial_stats();
    let mut last = crate::lock(&LAST);
    if *last != now {
        eprintln!(
            "rln proof: partial-proof cache hits={} misses={} refreshes={} fallbacks={}",
            now.hits, now.misses, now.refreshes, now.fallbacks
        );
        *last = now;
    }
}

#[cfg(test)]
mod tests {
    use crate::lifecycle::MembershipState;
    use crate::poller;
    use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
    use crate::test_support::{
        imp_with_store, roots_reply, seed_membership, TestTree, TEST_GLOBAL_LOCK,
    };

    /// A member: (commitment hex, secret hex, its leaf at rate 100).
    fn member(seed: u8) -> (String, String, [u8; 32]) {
        let (commitment, secret) = crate::proof::identity_for_test(&[seed; 32]);
        let leaf = crate::proof::rate_commitment(&commitment, 100).unwrap();
        (commitment, secret, leaf)
    }

    /// The registry reports `state` at `leaf_index`; the zone answers
    /// `proof_reply` and serves `tree`'s root as its newest valid root.
    fn serve(
        tree: &TestTree,
        proof_reply: serde_json::Value,
        state: MembershipState,
        leaf_index: Option<u64>,
    ) {
        crate::test_support::install_backend(fake::backend(
            FakeTree {
                proof: Some(proof_reply),
                roots: Some(roots_reply(&[(tree.root(), false)])),
            },
            FakeRegistry {
                membership: Some(Some((state, leaf_index, 100))),
                bounds: None,
            },
            FakePayer::default(),
        ));
    }

    #[test]
    fn a_registered_membership_stays_pending_until_the_zone_serves_its_leaf() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-poller-confirm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        crate::start_impl(r#"{"epoch_size_sec": 600, "provision": false}"#).unwrap();
        let registry = "fakens:local:confirm";
        let rln_id = "ef".repeat(32);
        let (commitment, secret, leaf) = member(71);
        seed_membership(
            &store,
            "conf",
            registry,
            &commitment,
            &rln_id,
            &secret,
            MembershipState::Pending,
            0,
            100,
        );
        store.update_cache("conf", |m| m.leaf_index = None).unwrap();
        let tree = TestTree::new(&[(4, leaf), (1, TestTree::leaf(3, 20))]);
        let now = || crate::util::now_unix().to_string();

        for refusal in [
            serde_json::json!({ "kind": "not_ready", "error": "no batch carries the leaf yet" }),
            serde_json::json!({ "kind": "unknown_membership", "error": "no membership at leaf 4" }),
        ] {
            serve(&tree, refusal, MembershipState::Active, Some(4));
            poller::tick(false);
            let rec = store.membership("conf").unwrap();
            assert_eq!(
                (rec.cache.state, rec.cache.leaf_index, rec.cache.rate_limit),
                (MembershipState::Pending, Some(4), Some(100)),
                "registered, the leaf recorded, still pending"
            );
            let view =
                crate::membership_api::get_membership_state_impl(imp.store(), registry, &rln_id)
                    .unwrap();
            assert_eq!(view["state"], "pending", "{view}");
            assert_eq!(view["leaf_index"], 4, "{view}");
            let err =
                crate::proof_api::generate_proof_impl(imp.store(), registry, &rln_id, "aa", &now())
                    .unwrap_err();
            assert_eq!(
                err.kind,
                crate::error::ErrorKind::NotReady,
                "{}",
                err.message
            );
        }

        serve(&tree, tree.proof_reply(4), MembershipState::Active, Some(4));
        poller::tick(false);
        let rec = store.membership("conf").unwrap();
        assert_eq!(
            (rec.cache.state, rec.cache.leaf_index),
            (MembershipState::Active, Some(4))
        );
        assert_eq!(
            crate::path_cache::hit("conf", 4).and_then(|p| p.root),
            Some(tree.root()),
            "the checked path is cached before the state turns active"
        );

        serve(&tree, tree.proof_reply(4), MembershipState::Active, None);
        store
            .update_cache("conf", |m| m.state = MembershipState::Pending)
            .unwrap();
        poller::tick(false);
        let rec = store.membership("conf").unwrap();
        assert_eq!(
            (rec.cache.state, rec.cache.leaf_index),
            (MembershipState::Active, Some(4)),
            "a registry read without a leaf keeps the recorded one"
        );

        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tree_change_rebuilds_the_partial_proof_and_an_unchanged_tree_keeps_it() {
        use crate::proof;
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-poller-partial-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = "fakens:local:partial";
        let hash = "poller-partial-slot";
        let (commitment, secret, leaf) = member(72);
        seed_membership(
            &store,
            hash,
            registry,
            &commitment,
            "",
            &secret,
            MembershipState::Active,
            3,
            100,
        );

        // The zone's tree: only the sibling at level 0 differs between the
        // two snapshots, like another member registering at leaf 2.
        let install = |tree: &TestTree| {
            serve(tree, tree.proof_reply(3), MembershipState::Active, Some(3));
        };
        let alone = TestTree::new(&[(3, leaf)]);
        let joined = TestTree::new(&[(3, leaf), (2, TestTree::leaf(5, 100))]);

        install(&alone);
        poller::refresh_paths();
        let first = proof::partial_slot_fingerprint(hash).expect("poller built the partial");
        assert_eq!(proof::partial_hits(hash), Some(0));

        proof::touch_partial_for_test(hash);
        poller::refresh_paths();
        assert_eq!(proof::partial_slot_fingerprint(hash), Some(first));
        assert_eq!(
            proof::partial_hits(hash),
            Some(1),
            "an unchanged tree keeps the slot (no rebuild)"
        );

        install(&joined);
        poller::refresh_paths();
        let second = proof::partial_slot_fingerprint(hash).expect("slot after tree change");
        assert_ne!(second, first, "the tree change reached the slot");
        assert_eq!(
            proof::partial_hits(hash),
            Some(0),
            "the poller rebuilt the partial for the new path"
        );

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn install_partial_tree(leaf: [u8; 32], state: MembershipState) {
        let tree = TestTree::new(&[(3, leaf)]);
        serve(&tree, tree.proof_reply(3), state, Some(3));
    }

    #[test]
    fn a_locked_keystore_skips_the_partial_rebuild() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-poller-locked-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let hash = "poller-locked-slot";
        let (commitment, secret, leaf) = member(73);
        seed_membership(
            &store,
            hash,
            "fakens:local:locked",
            &commitment,
            "",
            &secret,
            MembershipState::Active,
            3,
            100,
        );
        install_partial_tree(leaf, MembershipState::Active);
        store.lock();

        poller::refresh_paths();
        assert!(
            crate::path_cache::hit(hash, 3).is_some(),
            "a locked keystore still publishes the refreshed path"
        );
        assert_eq!(
            crate::proof::partial_slot_fingerprint(hash),
            None,
            "a locked keystore builds no partial"
        );

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locking_or_closing_the_keystore_drops_only_that_stores_partials() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-poller-evict-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let hash = "poller-evict-lock-slot";
        let bystander = "poller-evict-lock-bystander";
        let (commitment, secret, leaf) = member(74);
        seed_membership(
            &store,
            hash,
            "fakens:local:evictlock",
            &commitment,
            "",
            &secret,
            MembershipState::Active,
            3,
            100,
        );
        install_partial_tree(leaf, MembershipState::Active);
        poller::refresh_paths();
        assert!(crate::proof::partial_slot_fingerprint(hash).is_some());
        crate::proof::clone_slot_for_test(hash, bystander);

        store.lock();
        assert_eq!(
            crate::proof::partial_slot_fingerprint(hash),
            None,
            "lock drops the store's partial"
        );
        assert!(
            crate::proof::partial_slot_fingerprint(bystander).is_some(),
            "lock leaves slots that are not this store's"
        );

        crate::proof::clone_slot_for_test(bystander, hash);
        store.close();
        assert_eq!(
            crate::proof::partial_slot_fingerprint(hash),
            None,
            "close drops the store's partial"
        );
        assert!(crate::proof::partial_slot_fingerprint(bystander).is_some());

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaving_the_usable_states_drops_only_that_partial() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-poller-evict-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let hash = "poller-evict-state-slot";
        let bystander = "poller-evict-state-bystander";
        let (commitment, secret, leaf) = member(75);
        seed_membership(
            &store,
            hash,
            "fakens:local:evictstate",
            &commitment,
            "",
            &secret,
            MembershipState::Active,
            3,
            100,
        );
        install_partial_tree(leaf, MembershipState::Active);
        poller::refresh_paths();
        let fingerprint = crate::proof::partial_slot_fingerprint(hash).expect("warmed");
        crate::proof::clone_slot_for_test(hash, bystander);

        install_partial_tree(leaf, MembershipState::Expired);
        poller::tick(true);
        assert_eq!(
            store.membership(hash).unwrap().cache.state,
            MembershipState::Expired
        );
        assert_eq!(
            crate::proof::partial_slot_fingerprint(hash),
            None,
            "leaving usable drops the partial, got {fingerprint:?}"
        );
        assert!(
            crate::proof::partial_slot_fingerprint(bystander).is_some(),
            "another membership's slot stays"
        );

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_absent_record_is_erased_only_if_it_was_ever_on_the_registry() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let dir =
            std::env::temp_dir().join(format!("rln-absent-verdict-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let registry = format!("logos:local:{}", "7c".repeat(32));
        seed_membership(
            &store,
            "was",
            &registry,
            &"54".repeat(32),
            "",
            &"e4".repeat(32),
            MembershipState::Active,
            1,
            100,
        );
        seed_membership(
            &store,
            "never",
            &registry,
            &"55".repeat(32),
            "",
            &"e5".repeat(32),
            MembershipState::Unknown,
            0,
            100,
        );
        assert_eq!(
            poller::absent_verdict(&store.membership("was").unwrap()),
            (MembershipState::Erased, "removed_from_registry")
        );
        assert_eq!(
            poller::absent_verdict(&store.membership("never").unwrap()),
            (MembershipState::Failed, "not_on_registry")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poller_adopts_never_active_failed_record_found_on_chain_and_warms_path() {
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir = std::env::temp_dir().join(format!(
            "rln-poller-adopt-failed-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        let hash = "poller-adopt-failed-slot";
        let (commitment, secret, leaf) = member(74);
        seed_membership(
            &store,
            hash,
            "fakens:local:polleradopt",
            &commitment,
            "",
            &secret,
            MembershipState::Failed,
            0,
            100,
        );
        store
            .update_cache(hash, |m| {
                m.failed_reason = Some("allocation_failed: dial failed".into());
                m.retryable = Some(true);
            })
            .unwrap();

        // When still absent on-chain, failed_reason must stay intact.
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: None,
            },
            FakePayer::default(),
        ));
        poller::tick(true);
        let rec = store.membership(hash).unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.failed_reason.as_deref(),
            Some("allocation_failed: dial failed")
        );

        // Once the commitment lands on-chain, the refresh tick adopts it and warms its path.
        install_partial_tree(leaf, MembershipState::Active);
        poller::tick(true);
        let rec = store.membership(hash).unwrap();
        assert_eq!(rec.cache.state, MembershipState::Active);
        assert_eq!(rec.cache.leaf_index, Some(3));
        assert!(rec.cache.failed_reason.is_none());
        assert!(crate::proof::partial_slot_fingerprint(hash).is_some());

        // Another failed record on the same scope is skipped now that a live record exists.
        seed_membership(
            &store,
            "poller-adopt-second",
            "fakens:local:polleradopt",
            &"5c".repeat(32),
            "",
            &format!("02{}", "00".repeat(31)),
            MembershipState::Failed,
            0,
            100,
        );
        assert!(store.adoptable_failed_records().is_empty());

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn poller_watches_prepared_with_no_deadline_and_adopts_external_gift() {
        use crate::generated::RlnModule;
        use crate::provider::fake::{self, FakePayer, FakeRegistry, FakeTree};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir =
            std::env::temp_dir().join(format!("rln-poller-prepared-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let registry = "fakens:local:pollerprepared".to_string();
        let prep: serde_json::Value =
            serde_json::from_str(&imp.prepare_membership(registry, String::new())).unwrap();
        let hash = prep["membership_hash"].as_str().unwrap().to_string();
        assert_eq!(prep["state"], "prepared");

        // While absent on-chain, Prepared must never time out (even far past CONFIRMATION_WINDOW_SECS).
        let rec = store.membership(&hash).unwrap();
        assert_eq!(
            crate::lifecycle::merge_state(
                Some(&rec),
                None,
                rec.identity.submitted_at + crate::lifecycle::CONFIRMATION_WINDOW_SECS + 10_000
            ),
            MembershipState::Prepared
        );
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: None,
            },
            FakePayer::default(),
        ));
        poller::tick(false);
        let rec = store.membership(&hash).unwrap();
        assert_eq!(rec.cache.state, MembershipState::Prepared);
        assert!(rec.cache.failed_reason.is_none());

        // Once a friend registers the commitment on-chain, the very next tick adopts Prepared -> Active.
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(Some((MembershipState::Active, Some(7), 100))),
                bounds: None,
            },
            FakePayer::default(),
        ));
        poller::tick(false);
        let rec = store.membership(&hash).unwrap();
        assert_eq!(rec.cache.state, MembershipState::Active);
        assert_eq!(rec.cache.leaf_index, Some(7));
        assert_eq!(rec.cache.rate_limit, Some(100));
        assert!(rec.cache.first_active_at.is_some());
        assert!(store.prepared_records().is_empty());

        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_allocation_survives_restart_and_confirms_through_status_or_chain_fallback() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use crate::generated::RlnModule;
        use crate::lifecycle::{ErrorCertainty, ErrorOrigin, PendingStage};
        use crate::test_support::opts_arr;

        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir = std::env::temp_dir().join(format!(
            "rln-poller-async-alloc-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        assert!(imp
            .unlock_keystore("pw".into())
            .contains(r#""unlocked":true"#));

        let registry = "fakens:local:asyncalloc".to_string();
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: Some(serde_json::json!({
                    "price_per_unit": "1",
                    "min_rate_limit": 1,
                    "max_rate_limit": 1000,
                })),
            },
            FakePayer::default(),
        ));

        crate::test_support::install_allocator(Box::new(|method, args| match method {
            "submit" => Ok(serde_json::json!({
                "status": "accepted",
                "jobId": "job-123",
                "id_commitment": args["identityCommitment"],
                "config_account": args["config"],
                "allocatorPeerId": "12D3KooWAlloc",
                "addrs": ["/ip4/127.0.0.1/tcp/30310"],
                "discovered": true,
                "pollAfterMs": 1500,
                "stage": "queued",
            })
            .to_string()),
            other => panic!("unexpected method {other}"),
        }));

        let out: serde_json::Value = serde_json::from_str(&imp.register_membership(
            registry.clone(),
            "ef".repeat(32),
            opts_arr(&[("delegated", "true"), ("auth_type", "peer-any")]),
        ))
        .unwrap();
        let hash = out["membership_hash"].as_str().unwrap().to_string();
        assert_eq!(out["state"], "pending");
        let rec = store.membership(&hash).unwrap();
        assert_eq!(rec.cache.pending_stage, Some(PendingStage::Submitting));
        assert_eq!(
            rec.cache
                .pending_allocation
                .as_ref()
                .map(|p| (p.job_id.as_str(), p.allocator_peer_id.as_str())),
            Some(("job-123", "12D3KooWAlloc"))
        );

        // Simulate a logoscore restart: stop workers, clear in-memory attribution, reopen store.
        crate::worker::stop();
        crate::lifecycle::forget_granted_by(&hash);
        drop(store);
        drop(imp);
        crate::sealed_store::store::publish(None);
        crate::worker::reset_for_test();

        let (_imp2, store2) = imp_with_store(dir.clone());
        store2.unlock("pw").unwrap();
        let reopened = store2.membership(&hash).unwrap();
        let commitment = reopened.identity.identity_commitment.clone();
        let leaf = crate::proof::rate_commitment(&commitment, 100).unwrap();
        let tree = TestTree::new(&[(6, leaf)]);
        assert_eq!(
            reopened
                .cache
                .pending_allocation
                .as_ref()
                .map(|p| p.job_id.as_str()),
            Some("job-123")
        );

        // Poll 1: status reports stage=submitted with txHash; Poll 2: transient no_provider
        // leaves Pending intact; Poll 3: status reports granted and confirms on zone immediately.
        let status_calls = Arc::new(AtomicUsize::new(0));
        let status_cb = Arc::clone(&status_calls);
        let tree_for_grant = TestTree::new(&[(6, leaf)]);
        crate::test_support::install_allocator(Box::new(move |method, args| {
            assert_eq!(method, "status");
            assert_eq!(args["jobId"], "job-123");
            assert_eq!(args["allocatorPeerId"], "12D3KooWAlloc");
            assert_eq!(
                args["allocatorMultiaddrs"],
                serde_json::json!(["/ip4/127.0.0.1/tcp/30310"])
            );
            let n = status_cb.fetch_add(1, Ordering::SeqCst);
            match n {
                0 => Ok(serde_json::json!({
                    "status": "accepted",
                    "jobId": "job-123",
                    "allocatorPeerId": "12D3KooWAlloc",
                    "discovered": true,
                    "pollAfterMs": 1500,
                    "stage": "submitted",
                    "txHash": "deadbeef",
                })
                .to_string()),
                1 => Ok(serde_json::json!({
                    "kind": "no_provider",
                    "error": "protocolRequest: dial failed",
                })
                .to_string()),
                _ => {
                    serve(
                        &tree_for_grant,
                        tree_for_grant.proof_reply(6),
                        MembershipState::Active,
                        Some(6),
                    );
                    Ok(serde_json::json!({
                        "status": "granted",
                        "leaf_index": 6,
                        "id_commitment": args["identityCommitment"],
                        "config_account": args["config"],
                        "tx_hash": "deadbeef",
                        "allocatorPeerId": "12D3KooWAlloc",
                        "discovered": true,
                    })
                    .to_string())
                }
            }
        }));

        poller::poll_pending_allocations();
        let after_first = store2.membership(&hash).unwrap();
        assert_eq!(after_first.cache.state, MembershipState::Pending);
        assert_eq!(
            after_first.cache.pending_stage,
            Some(PendingStage::ConfirmingChain)
        );
        assert_eq!(
            after_first
                .cache
                .pending_allocation
                .as_ref()
                .and_then(|p| p.tx_hash.as_deref()),
            Some("deadbeef")
        );
        assert!(after_first
            .cache
            .tx_result
            .as_deref()
            .is_some_and(|t| t.contains("deadbeef")));
        assert_eq!(
            crate::lifecycle::granted_by(&hash).as_deref(),
            Some("12D3KooWAlloc (discovered)"),
            "attribution is restored from persisted PendingAllocation after restart"
        );

        poller::poll_pending_allocations();
        assert_eq!(
            store2.membership(&hash).unwrap().cache.state,
            MembershipState::Pending,
            "transient unreachable allocator during status poll keeps Pending intact"
        );

        poller::poll_pending_allocations();
        let settled = store2.membership(&hash).unwrap();
        assert_eq!(settled.cache.state, MembershipState::Active);
        assert_eq!(settled.cache.leaf_index, Some(6));
        assert!(settled.cache.pending_allocation.is_none());
        assert_eq!(settled.cache.pending_stage, None);
        assert_eq!(
            crate::path_cache::hit(&hash, 6).and_then(|p| p.root),
            Some(tree.root())
        );

        // Also verify terminal negative status (`not_submitted`) fails a pending job immediately
        // with structured failure fields.
        seed_membership(
            &store2,
            "neg-job",
            &registry,
            &"61".repeat(32),
            &"aa".repeat(32),
            &"03".repeat(32),
            MembershipState::Pending,
            0,
            100,
        );
        store2
            .update_cache("neg-job", |m| {
                m.pending_stage = Some(PendingStage::Submitting);
                m.pending_allocation = Some(crate::lifecycle::PendingAllocation {
                    job_id: "job-neg".into(),
                    allocator_peer_id: "12D3KooWAlloc".into(),
                    allocator_addrs: vec!["/ip4/127.0.0.1/tcp/30310".into()],
                    discovered: true,
                    poll_after_ms: Some(1_000),
                    stage: Some("queued".into()),
                    tx_hash: None,
                });
            })
            .unwrap();
        crate::test_support::install_allocator(Box::new(|method, _| {
            assert_eq!(method, "status");
            Ok(serde_json::json!({
                "kind": "not_submitted",
                "error": "register_member refused: insufficient_balance",
                "allocatorPeerId": "12D3KooWAlloc",
                "discovered": true,
            })
            .to_string())
        }));
        poller::poll_pending_allocations();
        let failed = store2.membership("neg-job").unwrap();
        assert_eq!(failed.cache.state, MembershipState::Failed);
        assert!(failed.cache.pending_allocation.is_none());
        assert_eq!(failed.cache.pending_stage, None);
        assert_eq!(failed.cache.error_code.as_deref(), Some("not_submitted"));
        assert_eq!(failed.cache.error_origin, Some(ErrorOrigin::Transport));
        assert_eq!(
            failed.cache.certainty,
            Some(ErrorCertainty::DefinitelyNotSubmitted)
        );
        assert!(failed
            .cache
            .failed_reason
            .as_deref()
            .is_some_and(|r| r.contains("insufficient_balance")));

        *crate::lock(&crate::test_support::INSTALLED_ALLOCATOR) = None;
        crate::worker::stop();
        crate::worker::reset_for_test();
        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_on_zone_tracks_awaiting_zone_stage_clears_on_active_and_attributes_zone_timeout() {
        use crate::lifecycle::{ErrorCertainty, ErrorOrigin, PendingStage};
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::worker::reset_for_test();
        let dir =
            std::env::temp_dir().join(format!("rln-poller-zone-stage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (imp, store) = imp_with_store(dir.clone());
        store.unlock("pw").unwrap();
        crate::start_impl(r#"{"epoch_size_sec": 600, "provision": false}"#).unwrap();

        let registry = "fakens:local:zonestage";
        let rln_id = "cd".repeat(32);
        let (commitment, secret, leaf) = member(76);
        seed_membership(
            &store,
            "zs",
            registry,
            &commitment,
            &rln_id,
            &secret,
            MembershipState::Pending,
            0,
            100,
        );
        store
            .update_cache("zs", |m| {
                m.leaf_index = None;
                m.pending_stage = Some(PendingStage::ConfirmingChain);
            })
            .unwrap();
        let tree = TestTree::new(&[(6, leaf)]);

        // Zone not ready yet: pending_stage transitions to awaiting_zone + zone_detail populated.
        serve(
            &tree,
            serde_json::json!({ "kind": "not_ready", "error": "zone still catching up" }),
            MembershipState::Active,
            Some(6),
        );
        poller::tick(false);
        let rec = store.membership("zs").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Pending);
        assert_eq!(rec.cache.pending_stage, Some(PendingStage::AwaitingZone));
        assert!(
            rec.cache
                .zone_detail
                .as_deref()
                .is_some_and(|d| d.contains("zone still catching up")),
            "got: {:?}",
            rec.cache.zone_detail
        );
        let view = crate::membership_api::get_membership_state_impl(imp.store(), registry, &rln_id)
            .unwrap();
        assert_eq!(view["pending_stage"], "awaiting_zone");
        assert!(view["zone_detail"]
            .as_str()
            .is_some_and(|d| d.contains("zone still catching up")));

        // Once zone serves the path, Active clears pending_stage and zone_detail.
        serve(&tree, tree.proof_reply(6), MembershipState::Active, Some(6));
        poller::tick(false);
        let rec = store.membership("zs").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Active);
        assert_eq!(rec.cache.pending_stage, None);
        assert_eq!(rec.cache.zone_detail, None);
        assert_eq!(rec.cache.error_code, None);
        assert_eq!(rec.cache.error_origin, None);

        // If confirmation window elapses while awaiting_zone, error_origin is Zone and pending_stage is cleared.
        let (c2, s2, _) = member(77);
        seed_membership(
            &store,
            "zs-timeout",
            registry,
            &c2,
            &"ce".repeat(32),
            &s2,
            MembershipState::Pending,
            8,
            100,
        );
        store
            .update_cache("zs-timeout", |m| {
                m.pending_stage = Some(PendingStage::AwaitingZone);
                m.zone_detail = Some("zone unreachable".to_string());
                m.confirm_deadline = Some(1);
            })
            .unwrap();
        crate::test_support::install_backend(fake::backend(
            FakeTree::default(),
            FakeRegistry {
                membership: Some(None),
                bounds: None,
            },
            FakePayer::default(),
        ));
        poller::tick(false);
        let rec = store.membership("zs-timeout").unwrap();
        assert_eq!(rec.cache.state, MembershipState::Failed);
        assert_eq!(
            rec.cache.failed_reason.as_deref(),
            Some("confirmation_window_elapsed")
        );
        assert_eq!(
            rec.cache.error_code.as_deref(),
            Some("confirmation_window_elapsed")
        );
        assert_eq!(rec.cache.error_origin, Some(ErrorOrigin::Zone));
        assert_eq!(rec.cache.certainty, Some(ErrorCertainty::OutcomeUnknown));
        assert_eq!(rec.cache.pending_stage, None);
        assert_eq!(rec.cache.zone_detail, None);

        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
        crate::sealed_store::store::publish(None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
