use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::error::{ApiError, ErrorKind};
use crate::provider;
use crate::registry_id::{bytes_to_hex, CanonicalRegistryId};
use crate::tree::{TreeSource, ZoneRoot};
use crate::util::lock;

const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

const STALE_AFTER_SECS: u64 = 60;

/// RLN-MEMBERSHIP-ZONE's window: the newest 5 valid roots.
pub(crate) const WINDOW_CAP: usize = 5;

struct Window {
    roots: Vec<[u8; 32]>,
    updated_at: u64,
}

static WINDOWS: Mutex<Option<HashMap<String, Window>>> = Mutex::new(None);
static TRACKED: Mutex<Option<HashMap<String, CanonicalRegistryId>>> = Mutex::new(None);

const NUDGE_MIN_INTERVAL_SECS: u64 = 2;

static LAST_NUDGE_UNIX: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn nudge() {
    use std::sync::atomic::Ordering;
    let now = crate::util::now_unix();
    let last = LAST_NUDGE_UNIX.load(Ordering::Relaxed);
    if now.saturating_sub(last) < NUDGE_MIN_INTERVAL_SECS {
        return;
    }
    if LAST_NUDGE_UNIX
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
    {
        crate::worker::nudge();
    }
}

/// The valid-root window from the zone's roots (newest first): the newest
/// `WINDOW_CAP`, cut after the newest root whose batch removed a leaf. That
/// root stays valid; the roots before it are the ones a removed member could
/// still prove under, so they are not.
pub(crate) fn cut_window(roots: &[ZoneRoot]) -> Vec<[u8; 32]> {
    let mut window = Vec::new();
    for r in roots.iter().take(WINDOW_CAP) {
        window.push(r.root);
        if r.has_removal {
            break;
        }
    }
    window
}

fn install(canonical: &str, roots: Vec<[u8; 32]>) {
    lock(&WINDOWS).get_or_insert_with(HashMap::new).insert(
        canonical.to_string(),
        Window {
            roots,
            updated_at: crate::util::now_unix(),
        },
    );
}

fn forget(canonical: &str) {
    if let Some(windows) = lock(&WINDOWS).as_mut() {
        windows.remove(canonical);
    }
}

pub(crate) fn track(registry: &CanonicalRegistryId) {
    {
        let mut guard = lock(&TRACKED);
        let tracked = guard.get_or_insert_with(HashMap::new);
        if !tracked.contains_key(&registry.canonical) {
            tracked.insert(registry.canonical.clone(), registry.clone());
        }
    }
    ensure_refresher();
}

pub(crate) fn window(canonical: &str) -> Option<Vec<[u8; 32]>> {
    let guard = lock(&WINDOWS);
    let w = guard.as_ref()?.get(canonical)?;
    if crate::util::now_unix().saturating_sub(w.updated_at) > STALE_AFTER_SECS {
        return None;
    }
    Some(w.roots.clone())
}

pub(crate) fn ensure_refresher() {
    crate::worker::ensure(crate::worker::Slot::Refresher, "rln-roots", run_loop);
}

pub(crate) fn run_loop(my_gen: u64) {
    loop {
        if !crate::worker::wait_tick_or_nudge(my_gen, REFRESH_INTERVAL) {
            return;
        }
        refresh_all();
    }
}

pub(crate) fn refresh_all() {
    if crate::worker::is_stopped() {
        return;
    }
    for registry in tracked_snapshot() {
        if let Err(e) = refresh_one(&registry) {
            eprintln!(
                "roots: refresh {} failed: {}",
                registry.canonical, e.message
            );
        }
        if crate::worker::is_stopped() {
            return;
        }
    }
}

#[cfg(test)]
pub(crate) fn tracked_contains(canonical: &str) -> bool {
    lock(&TRACKED)
        .as_ref()
        .is_some_and(|m| m.contains_key(canonical))
}

fn tracked_snapshot() -> Vec<CanonicalRegistryId> {
    lock(&TRACKED)
        .as_ref()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default()
}

fn refresh_one(registry: &CanonicalRegistryId) -> Result<(), ApiError> {
    let backend = provider::backend_for(&registry.namespace).ok_or_else(|| {
        ApiError::new(
            ErrorKind::UnknownRegistry,
            format!("no registry provider for namespace {}", registry.namespace),
        )
    })?;
    refresh_with(registry, backend.tree).map(|_| ())
}

/// Ask the zone for the registry's roots and install the window cut from
/// them. A zone that is not ready, or has no valid root, leaves the registry
/// cold at once; a zone that cannot be reached leaves the window in place
/// until it goes stale.
pub(crate) fn refresh_with(
    registry: &CanonicalRegistryId,
    tree: &dyn TreeSource,
) -> Result<Vec<[u8; 32]>, ApiError> {
    let window = match tree.roots(registry) {
        Ok(roots) => cut_window(&roots),
        Err(e) => {
            if e.kind == ErrorKind::NotReady {
                forget(&registry.canonical);
            }
            return Err(e);
        }
    };
    if window.is_empty() {
        forget(&registry.canonical);
        return Err(ApiError::new(
            ErrorKind::NotReady,
            format!(
                "the RLN zone serves no valid root for {}",
                registry.canonical
            ),
        ));
    }
    install(&registry.canonical, window.clone());
    Ok(window)
}

/// The fresh window when it holds `root`, else the window of one refresh when
/// that holds it; `not_ready` otherwise. A proof at a root outside the window
/// is neither cached nor used.
pub(crate) fn holding(
    registry: &CanonicalRegistryId,
    root: &[u8; 32],
    tree: &dyn TreeSource,
) -> Result<Vec<[u8; 32]>, ApiError> {
    track(registry);
    if let Some(window) = window(&registry.canonical).filter(|w| w.contains(root)) {
        return Ok(window);
    }
    let window = refresh_with(registry, tree)?;
    if window.contains(root) {
        return Ok(window);
    }
    Err(ApiError::new(
        ErrorKind::NotReady,
        format!(
            "the RLN zone's path is at root {}, which is not in the accepted-root window of {}; retry",
            bytes_to_hex(root),
            registry.canonical
        ),
    ))
}

#[cfg(test)]
pub(crate) fn reset_nudge_for_test() {
    LAST_NUDGE_UNIX.store(0, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) fn set_window_for_test(canonical: &str, roots: Vec<[u8; 32]>, updated_at: u64) {
    lock(&WINDOWS)
        .get_or_insert_with(HashMap::new)
        .insert(canonical.to_string(), Window { roots, updated_at });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_registry_has_no_window() {
        assert!(window("logos:local:never-refreshed").is_none());
    }

    fn roots(spec: &[(u8, bool)]) -> Vec<ZoneRoot> {
        spec.iter()
            .map(|&(n, has_removal)| ZoneRoot {
                root: [n; 32],
                has_removal,
            })
            .collect()
    }

    #[test]
    fn the_window_is_cut_at_the_newest_removal_and_capped_at_five() {
        assert_eq!(
            cut_window(&roots(&[(9, false), (8, true), (7, false), (6, true)])),
            vec![[9; 32], [8; 32]],
            "the removing root stays; older ones are invalid"
        );
        assert_eq!(cut_window(&roots(&[(9, true), (8, false)])), vec![[9; 32]]);
        assert_eq!(
            cut_window(&roots(&[
                (9, false),
                (8, false),
                (7, false),
                (6, false),
                (5, false),
                (4, true),
                (3, false)
            ])),
            (5..=9).rev().map(|n| [n; 32]).collect::<Vec<_>>(),
            "five at most, a removal past them changes nothing"
        );
        assert!(cut_window(&[]).is_empty());
    }

    #[test]
    fn a_refresh_installs_the_cut_window_and_not_ready_leaves_the_registry_cold() {
        use crate::provider::fake::FakeTree;
        use crate::test_support::roots_reply;
        let registry = crate::registry_id::parse("fakens:local:roots-cut").unwrap();
        let tree = |reply: serde_json::Value| FakeTree {
            proof: None,
            roots: Some(reply),
        };

        let window = refresh_with(
            &registry,
            &tree(roots_reply(&[
                ([3; 32], false),
                ([2; 32], true),
                ([1; 32], false),
            ])),
        )
        .expect("refreshed");
        assert_eq!(window, vec![[3; 32], [2; 32]]);
        assert_eq!(window_of(&registry), Some(vec![[3; 32], [2; 32]]));

        let unreachable =
            tree(serde_json::json!({ "kind": "no_provider", "error": "dial failed" }));
        assert_eq!(
            refresh_with(&registry, &unreachable).unwrap_err().kind,
            ErrorKind::ProviderFailure
        );
        assert_eq!(
            window_of(&registry),
            Some(vec![[3; 32], [2; 32]]),
            "an unreachable zone keeps the window until it goes stale"
        );

        let not_ready = tree(serde_json::json!({ "kind": "not_ready", "error": "zone is stale" }));
        assert_eq!(
            refresh_with(&registry, &not_ready).unwrap_err().kind,
            ErrorKind::NotReady
        );
        assert_eq!(
            window_of(&registry),
            None,
            "a zone that is not ready is cold now"
        );

        refresh_with(&registry, &tree(roots_reply(&[([3; 32], false)]))).unwrap();
        assert_eq!(
            refresh_with(&registry, &tree(roots_reply(&[])))
                .unwrap_err()
                .kind,
            ErrorKind::NotReady
        );
        assert_eq!(window_of(&registry), None, "no valid root is cold");
    }

    #[test]
    fn a_root_outside_the_window_is_refused_after_one_refresh() {
        use crate::provider::fake::FakeTree;
        use crate::test_support::roots_reply;
        let registry = crate::registry_id::parse("fakens:local:roots-holding").unwrap();
        set_window_for_test(&registry.canonical, vec![[1; 32]], crate::util::now_unix());
        let zone = FakeTree {
            proof: None,
            roots: Some(roots_reply(&[([2; 32], false), ([1; 32], true)])),
        };
        assert_eq!(
            holding(&registry, &[1; 32], &zone).unwrap(),
            vec![[1; 32]],
            "a held root needs no refresh"
        );
        assert_eq!(
            holding(&registry, &[2; 32], &zone).unwrap(),
            vec![[2; 32], [1; 32]],
            "a newer root is found by one refresh"
        );
        let err = holding(&registry, &[7; 32], &zone).unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotReady);
        assert!(
            err.message.contains("accepted-root window"),
            "{}",
            err.message
        );
    }

    fn window_of(registry: &CanonicalRegistryId) -> Option<Vec<[u8; 32]>> {
        window(&registry.canonical)
    }

    #[test]
    fn nudge_is_rate_limited() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        reset_nudge_for_test();
        let before = crate::worker::nudges_for_test();
        nudge();
        nudge();
        assert_eq!(
            crate::worker::nudges_for_test(),
            before + 1,
            "a second nudge inside the floor must be dropped"
        );
    }

    #[test]
    fn fresh_window_is_served_stale_window_is_cold() {
        let canonical = "logos:local:roots-test";
        let now = crate::util::now_unix();
        set_window_for_test(canonical, vec![[1u8; 32], [2u8; 32]], now);
        let served = window(canonical).expect("fresh window served");
        assert_eq!(served, vec![[1u8; 32], [2u8; 32]]);

        set_window_for_test(canonical, vec![[1u8; 32]], now - STALE_AFTER_SECS - 1);
        assert!(window(canonical).is_none());
    }

    #[test]
    fn prop_cut_window_respects_cap_and_removal_cutoff() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

        let strat = prop::collection::vec((any::<u8>(), any::<bool>()), 0..=24);
        let mut runner = TestRunner::new_with_rng(
            Config::with_cases(512),
            TestRng::deterministic_rng(RngAlgorithm::ChaCha),
        );
        runner
            .run(&strat, |spec| {
                let input: Vec<ZoneRoot> = spec
                    .iter()
                    .enumerate()
                    .map(|(idx, &(tag, has_removal))| {
                        let mut root = [tag; 32];
                        root[0] = idx as u8;
                        ZoneRoot { root, has_removal }
                    })
                    .collect();

                let win = cut_window(&input);
                prop_assert!(win.len() <= WINDOW_CAP);
                prop_assert!(win.len() <= input.len());

                let expected_prefix: Vec<[u8; 32]> =
                    input.iter().take(win.len()).map(|r| r.root).collect();
                prop_assert_eq!(&win, &expected_prefix);

                match input.iter().position(|r| r.has_removal) {
                    Some(first_removal) if first_removal < WINDOW_CAP => {
                        prop_assert_eq!(win.len(), first_removal + 1);
                        prop_assert_eq!(win.last().copied(), Some(input[first_removal].root));
                        for older in &input[(first_removal + 1)..] {
                            prop_assert!(!win.contains(&older.root));
                        }
                    }
                    _ => {
                        prop_assert_eq!(win.len(), input.len().min(WINDOW_CAP));
                        for r in input.iter().take(win.len()) {
                            prop_assert!(!r.has_removal);
                        }
                    }
                }

                // Applying cut_window again to the surviving prefix is idempotent.
                let surviving = &input[..win.len()];
                prop_assert_eq!(cut_window(surviving), win);
                Ok(())
            })
            .unwrap();
    }
}
