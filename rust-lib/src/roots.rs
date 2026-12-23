use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::error::{ApiError, ErrorKind};
use crate::provider;
use crate::registry_id::{bytes_to_hex, CanonicalRegistryId};
use crate::tree::{HistoricalRoot, TreeSource, ZoneRoot};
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

const MAX_SLASHED_SECRETS_PER_BUCKET: usize = 2048;
const HIST_CACHE_CAP: usize = 128;
pub(crate) const HIST_CACHE_TTL: Duration = Duration::from_secs(60);

static EMPTY_SLASHED: LazyLock<Arc<[[u8; 32]]>> = LazyLock::new(|| Arc::from([]));

struct SlashedSecrets {
    per_registry: HashMap<String, Vec<[u8; 32]>>,
    local: Vec<[u8; 32]>,
    snapshots: HashMap<String, Arc<[[u8; 32]]>>,
    local_snapshot: Arc<[[u8; 32]]>,
}

impl Default for SlashedSecrets {
    fn default() -> Self {
        Self {
            per_registry: HashMap::new(),
            local: Vec::new(),
            snapshots: HashMap::new(),
            local_snapshot: Arc::clone(&EMPTY_SLASHED),
        }
    }
}

impl SlashedSecrets {
    fn push_bounded(bucket: &mut Vec<[u8; 32]>, secret: [u8; 32]) -> bool {
        if secret == [0; 32] || bucket.contains(&secret) {
            return false;
        }
        if bucket.len() >= MAX_SLASHED_SECRETS_PER_BUCKET {
            bucket.remove(0);
        }
        bucket.push(secret);
        true
    }
}

static SLASHED_SECRETS: Mutex<Option<SlashedSecrets>> = Mutex::new(None);

struct HistoricalCacheEntry {
    registry: String,
    from_ms: u64,
    to_ms: u64,
    leading_window: u32,
    truncated: bool,
    roots: Vec<HistoricalRoot>,
    cached_at: Instant,
}

pub(crate) struct HistoricalFetch {
    pub roots: Vec<HistoricalRoot>,
    pub truncated: bool,
    pub fetched: bool,
}

static HIST_CACHE: Mutex<Option<VecDeque<HistoricalCacheEntry>>> = Mutex::new(None);

pub(crate) fn record_slashed_secrets(canonical: &str, secrets: &[[u8; 32]]) {
    if secrets.is_empty() {
        return;
    }
    let mut guard = lock(&SLASHED_SECRETS);
    let store = guard.get_or_insert_with(SlashedSecrets::default);
    let bucket = store.per_registry.entry(canonical.to_string()).or_default();
    let mut changed = false;
    for &s in secrets {
        if SlashedSecrets::push_bounded(bucket, s) {
            changed = true;
        }
    }
    if changed {
        store.snapshots.remove(canonical);
    }
}

pub(crate) fn record_local_slashed_secret(secret: [u8; 32]) {
    let mut guard = lock(&SLASHED_SECRETS);
    let store = guard.get_or_insert_with(SlashedSecrets::default);
    if SlashedSecrets::push_bounded(&mut store.local, secret) {
        store.snapshots.clear();
        store.local_snapshot = Arc::from(store.local.as_slice());
    }
}

pub(crate) fn slashed_secrets_for(canonical: &str) -> Arc<[[u8; 32]]> {
    let mut guard = lock(&SLASHED_SECRETS);
    let Some(store) = guard.as_mut() else {
        return Arc::clone(&EMPTY_SLASHED);
    };
    let Some(reg_secrets) = store.per_registry.get(canonical) else {
        return Arc::clone(&store.local_snapshot);
    };
    if let Some(cached) = store.snapshots.get(canonical) {
        return Arc::clone(cached);
    }
    let mut out = reg_secrets.clone();
    for &s in &store.local {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    let arc: Arc<[[u8; 32]]> = Arc::from(out);
    store
        .snapshots
        .insert(canonical.to_string(), Arc::clone(&arc));
    arc
}

/// Extract the valid root set for a message timestamp `ts_ms` with skew tolerance
/// `tol_ms` and leading window `window_size` from newest-first canonical `roots`:
/// - Roots that became active strictly after `ts_ms + tol_ms` are ignored
///   (removals after `T_msg + tol` do NOT invalidate earlier proofs).
/// - Roots overlapping `[ts_ms - tol_ms, ts_ms + tol_ms]` are included; a removal
///   inside `[ts_ms - tol_ms, ts_ms + tol_ms]` does NOT cut off earlier roots.
/// - A root overlapping `[ts_ms - tol_ms, ts_ms + tol_ms]` that started strictly
///   before `ts_ms - tol_ms` counts as 1 toward `window_size`, matching the zone's
///   `active_before_from` rule in `zone_roots_range`.
/// - A removal whose `from_timestamp_ms < ts_ms - tol_ms` cuts off all older roots.
/// - Up to the remaining `window_size` leading roots strictly prior to
///   `ts_ms - tol_ms` are included (stopping at the first removal).
pub(crate) fn valid_roots_for_timestamp(
    roots: &[HistoricalRoot],
    ts_ms: u64,
    tol_ms: u64,
    window_size: usize,
) -> Vec<[u8; 32]> {
    let win_start = ts_ms.saturating_sub(tol_ms);
    let win_end = ts_ms.saturating_add(tol_ms);
    let mut out = Vec::new();
    let mut leading_taken = 0usize;
    for r in roots {
        if r.from_timestamp_ms > win_end {
            continue;
        }
        let before_window = r.to_timestamp_ms < win_start;
        if before_window {
            if leading_taken >= window_size {
                break;
            }
            leading_taken += 1;
        } else if r.from_timestamp_ms < win_start {
            leading_taken += 1;
        }
        if !out.contains(&r.root) {
            out.push(r.root);
        }
        if r.has_removal && r.from_timestamp_ms < win_start {
            break;
        }
    }
    out
}

/// Fetch (or serve from the bounded-TTL finalized historical LRU cache)
/// canonical historical roots covering `[from_ms, to_ms]` with `leading_window`
/// prior valid roots. When `fetch_budget` is `Some`, a cache miss consumes 1
/// unit of budget and fails with `NotReady` if exhausted.
pub(crate) fn historical_roots_covering_budgeted(
    registry: &CanonicalRegistryId,
    tree: &dyn TreeSource,
    from_ms: u64,
    to_ms: u64,
    leading_window: u32,
    fetch_budget: Option<&mut usize>,
) -> Result<HistoricalFetch, ApiError> {
    {
        let mut guard = lock(&HIST_CACHE);
        if let Some(cache) = guard.as_mut() {
            let now = Instant::now();
            cache.retain(|e| now.saturating_duration_since(e.cached_at) < HIST_CACHE_TTL);
            if let Some(pos) = cache.iter().position(|e| {
                e.registry == registry.canonical
                    && e.from_ms <= from_ms
                    && e.to_ms >= to_ms
                    && e.leading_window >= leading_window
                    && !e.truncated
            }) {
                let entry = cache.remove(pos).expect("index valid");
                let roots = entry.roots.clone();
                cache.push_front(entry);
                return Ok(HistoricalFetch {
                    roots,
                    truncated: false,
                    fetched: false,
                });
            }
        }
    }

    if let Some(budget) = fetch_budget {
        if *budget == 0 {
            return Err(ApiError::new(
                ErrorKind::NotReady,
                "historical batch exceeded maximum fallback root queries",
            ));
        }
        *budget -= 1;
    }

    let reply = tree.roots_in_range(registry, from_ms, to_ms, leading_window)?;
    record_slashed_secrets(&registry.canonical, &reply.slashed_secrets);

    // Only cache non-empty, non-truncated, fully finalized intervals strictly
    // behind the zone's LEZ head timestamp so unfinalized/near-head/future
    // intervals cannot poison future queries. Entries also expire after
    // `HIST_CACHE_TTL` so `slashed_secrets` refreshes periodically.
    let cacheable = !reply.roots.is_empty()
        && !reply.truncated
        && reply.roots.iter().all(|r| r.finalized)
        && reply
            .head_timestamp_ms
            .is_some_and(|head_ms| to_ms < head_ms);
    if cacheable {
        let mut guard = lock(&HIST_CACHE);
        let cache = guard.get_or_insert_with(VecDeque::new);
        let now = Instant::now();
        cache.retain(|e| now.saturating_duration_since(e.cached_at) < HIST_CACHE_TTL);
        if cache.len() >= HIST_CACHE_CAP {
            cache.pop_back();
        }
        cache.push_front(HistoricalCacheEntry {
            registry: registry.canonical.clone(),
            from_ms,
            to_ms,
            leading_window,
            truncated: reply.truncated,
            roots: reply.roots.clone(),
            cached_at: now,
        });
    }
    Ok(HistoricalFetch {
        roots: reply.roots,
        truncated: reply.truncated,
        fetched: true,
    })
}

/// Fetch (or serve from the bounded-TTL finalized historical LRU cache)
/// canonical historical roots covering `[from_ms, to_ms]` with `leading_window`
/// prior valid roots.
pub(crate) fn historical_roots_covering(
    registry: &CanonicalRegistryId,
    tree: &dyn TreeSource,
    from_ms: u64,
    to_ms: u64,
    leading_window: u32,
) -> Result<HistoricalFetch, ApiError> {
    historical_roots_covering_budgeted(registry, tree, from_ms, to_ms, leading_window, None)
}

/// Resolve the valid root set for `(ts_ms, tol_ms, window_size)` using the
/// historical-interval cache backed by `zone_roots_range`, returning
/// `(valid_roots, fetched_from_network)`.
pub(crate) fn historical_roots_for_budgeted(
    registry: &CanonicalRegistryId,
    tree: &dyn TreeSource,
    ts_ms: u64,
    tol_ms: u64,
    window_size: u32,
    fetch_budget: Option<&mut usize>,
) -> Result<(Vec<[u8; 32]>, bool), ApiError> {
    let from_ms = ts_ms.saturating_sub(tol_ms);
    let to_ms = ts_ms.saturating_add(tol_ms);
    let res = historical_roots_covering_budgeted(
        registry,
        tree,
        from_ms,
        to_ms,
        window_size,
        fetch_budget,
    )?;
    Ok((
        valid_roots_for_timestamp(&res.roots, ts_ms, tol_ms, window_size as usize),
        res.fetched,
    ))
}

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
    let window = match tree.roots_with_slashed(registry) {
        Ok((roots, slashed)) => {
            record_slashed_secrets(&registry.canonical, &slashed);
            cut_window(&roots)
        }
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
pub(crate) fn clear_historical_and_slashed_for_test() {
    if let Some(cache) = lock(&HIST_CACHE).as_mut() {
        cache.clear();
    }
    if let Some(slashed) = lock(&SLASHED_SECRETS).as_mut() {
        slashed.per_registry.clear();
        slashed.local.clear();
        slashed.snapshots.clear();
        slashed.local_snapshot = Arc::clone(&EMPTY_SLASHED);
    }
}

#[cfg(test)]
pub(crate) fn hist_cache_len_for_test() -> usize {
    lock(&HIST_CACHE).as_ref().map_or(0, VecDeque::len)
}

#[cfg(test)]
pub(crate) fn backdate_hist_cache_for_test(age: Duration) {
    if let Some(cache) = lock(&HIST_CACHE).as_mut() {
        for entry in cache.iter_mut() {
            if let Some(earlier) = entry.cached_at.checked_sub(age) {
                entry.cached_at = earlier;
            }
        }
    }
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
    fn valid_roots_for_timestamp_respects_skew_band_and_removal_cutoffs() {
        let h = |n: u8, from: u64, to: u64, has_removal: bool| HistoricalRoot {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            from_timestamp_ms: from,
            to_timestamp_ms: to,
            has_removal,
            finalized: true,
        };
        // Timeline (newest first):
        // R5 [130k, 140k] has_removal=true  -> after T+tol (120k), MUST be ignored
        // R4 [105k, 130k] has_removal=true  -> inside [80k, 120k], MUST NOT cut off R3
        // R3 [70k, 105k]  has_removal=false -> overlaps [80k, 120k]
        // R2 [40k, 70k]   has_removal=true  -> before win_start (80k), MUST cut off R1
        // R1 [10k, 40k]   has_removal=false -> older than R2 removal, MUST be excluded
        let hist = vec![
            h(5, 130_000, 140_000, true),
            h(4, 105_000, 130_000, true),
            h(3, 70_000, 105_000, false),
            h(2, 40_000, 70_000, true),
            h(1, 10_000, 40_000, false),
        ];
        let got = valid_roots_for_timestamp(&hist, 100_000, 20_000, 5);
        assert_eq!(got, vec![[4; 32], [3; 32], [2; 32]]);
    }

    #[test]
    fn valid_roots_for_timestamp_invariants() {
        use rand_chacha::{
            rand_core::{RngCore, SeedableRng},
            ChaCha20Rng,
        };
        let mut rng = ChaCha20Rng::from_seed([0x5au8; 32]);
        for _ in 0..128 {
            let count = 1 + (rng.next_u32() as usize % 14);
            let ts_ms = rng.next_u64() % 100_000;
            let tol_ms = rng.next_u64() % 30_000;
            let window_size = 1 + (rng.next_u32() as usize % 7);

            // Build non-overlapping chronological spans, then reverse to newest-first.
            let mut t = 0u64;
            let mut asc = Vec::new();
            for i in 0..count {
                let dur = 1 + (rng.next_u64() % 10_000);
                let has_removal = (rng.next_u32() & 1) == 1;
                let from = t;
                let to = t.saturating_add(dur);
                t = to;
                let mut root = [0u8; 32];
                root[0] = (i as u8).saturating_add(1);
                asc.push(HistoricalRoot {
                    root,
                    to_lez_block_id: (i as u64) + 1,
                    from_timestamp_ms: from,
                    to_timestamp_ms: to,
                    has_removal,
                    finalized: true,
                });
            }
            asc.reverse();
            let win_start = ts_ms.saturating_sub(tol_ms);
            let win_end = ts_ms.saturating_add(tol_ms);
            let got = valid_roots_for_timestamp(&asc, ts_ms, tol_ms, window_size);

            // Invariant 1: no root starting strictly after win_end is included.
            for r in &asc {
                if r.from_timestamp_ms > win_end {
                    assert!(!got.contains(&r.root));
                }
            }
            // Invariant 2: no root strictly older than the newest pre-win_start removal is included.
            if let Some(cut_idx) = asc.iter().position(|r| {
                r.from_timestamp_ms <= win_end && r.has_removal && r.from_timestamp_ms < win_start
            }) {
                for older in &asc[(cut_idx + 1)..] {
                    assert!(!got.contains(&older.root));
                }
            }
            // Invariant 3: roots starting strictly before win_start never exceed window_size
            // (an overlapping root with from < win_start counts as 1 toward window_size).
            let leading_count = asc
                .iter()
                .filter(|r| r.from_timestamp_ms < win_start && got.contains(&r.root))
                .count();
            assert!(leading_count <= window_size);

            // Invariant 4: exact parity with zone_roots_range's active_before_from rule.
            let chrono: Vec<HistoricalRoot> = asc.iter().rev().copied().collect();
            let zone_selected =
                zone_roots_range_reference(&chrono, win_start, win_end, window_size);
            let mut expected_roots = Vec::new();
            for r in &zone_selected {
                if !expected_roots.contains(&r.root) {
                    expected_roots.push(r.root);
                }
            }
            assert_eq!(&got, &expected_roots);
        }
    }

    /// Mirror of `logos-rln-membership-zone/src/http.rs`'s `zone_roots_range`
    /// selection logic on chronological (oldest-first) `all` roots.
    fn zone_roots_range_reference(
        all: &[HistoricalRoot],
        from_ms: u64,
        to_ms: u64,
        window: usize,
    ) -> Vec<HistoricalRoot> {
        let n = all.len();
        let in_range: Vec<usize> = (0..n)
            .filter(|&i| all[i].to_timestamp_ms >= from_ms && all[i].from_timestamp_ms <= to_ms)
            .collect();
        let mut leading = Vec::new();
        if let Some(&first) = in_range.first() {
            let active_before_from = all[first].from_timestamp_ms < from_ms;
            if !(active_before_from && all[first].has_removal) {
                let need = if active_before_from {
                    window.saturating_sub(1)
                } else {
                    window
                };
                for p in (0..first).rev() {
                    if leading.len() >= need {
                        break;
                    }
                    leading.push(p);
                    if all[p].has_removal {
                        break;
                    }
                }
            }
        } else if let Some(last_before) = (0..n).rfind(|&i| all[i].to_timestamp_ms < from_ms) {
            for p in (0..=last_before).rev() {
                if leading.len() >= window {
                    break;
                }
                leading.push(p);
                if all[p].has_removal {
                    break;
                }
            }
        }
        leading.reverse();
        let mut selected: Vec<HistoricalRoot> = leading
            .into_iter()
            .chain(in_range)
            .map(|i| all[i])
            .collect();
        selected.reverse();
        selected
    }

    #[test]
    fn valid_roots_for_timestamp_matches_standalone_zone_query_at_window_boundary() {
        let h = |n: u8, from: u64, to: u64, has_removal: bool| HistoricalRoot {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            from_timestamp_ms: from,
            to_timestamp_ms: to,
            has_removal,
            finalized: true,
        };
        // Contiguous timeline (oldest-first): R1..R8, each 10s wide.
        let chrono = vec![
            h(1, 10_000, 20_000, false),
            h(2, 20_000, 30_000, false),
            h(3, 30_000, 40_000, false),
            h(4, 40_000, 50_000, false),
            h(5, 50_000, 60_000, false),
            h(6, 60_000, 70_000, false),
            h(7, 70_000, 100_000, false), // active_before_from for win_start=80k
            h(8, 100_000, 120_000, false),
        ];
        let mut cached_wider = chrono.clone();
        cached_wider.reverse(); // newest-first

        // Query ts=100k, tol=20k => [80k, 120k], window_size=5.
        // R7 starts at 70k < 80k, so it counts as 1 toward window_size=5;
        // only 4 strictly-older roots (R6, R5, R4, R3) are admitted (NOT R2).
        let standalone = zone_roots_range_reference(&chrono, 80_000, 120_000, 5);
        let standalone_roots: Vec<[u8; 32]> = standalone.iter().map(|r| r.root).collect();
        let from_standalone = valid_roots_for_timestamp(&standalone, 100_000, 20_000, 5);
        let from_wider_cache = valid_roots_for_timestamp(&cached_wider, 100_000, 20_000, 5);

        assert_eq!(
            from_wider_cache,
            vec![[8; 32], [7; 32], [6; 32], [5; 32], [4; 32], [3; 32]]
        );
        assert_eq!(from_wider_cache, standalone_roots);
        assert_eq!(from_wider_cache, from_standalone);
        assert!(!from_wider_cache.contains(&[2; 32]));
    }

    #[test]
    fn hist_cache_rejects_unfinalized_near_head_and_expires_after_ttl() {
        use crate::tree::{HistoricalRootsReply, MerkleProof};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct MockHistTree {
            calls: AtomicUsize,
            reply: Mutex<HistoricalRootsReply>,
        }

        impl TreeSource for MockHistTree {
            fn roots(&self, _: &CanonicalRegistryId) -> Result<Vec<ZoneRoot>, ApiError> {
                Ok(Vec::new())
            }
            fn merkle_proof(
                &self,
                _: &CanonicalRegistryId,
                _: u64,
            ) -> Result<MerkleProof, ApiError> {
                Err(ApiError::new(ErrorKind::NotReady, "unused"))
            }
            fn roots_in_range(
                &self,
                _: &CanonicalRegistryId,
                _: u64,
                _: u64,
                _: u32,
            ) -> Result<HistoricalRootsReply, ApiError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(lock(&self.reply).clone())
            }
        }

        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        clear_historical_and_slashed_for_test();
        let reg = crate::registry_id::parse("fakens:local:hist-cache-safety").unwrap();

        let make_root = |finalized: bool| HistoricalRoot {
            root: [0x11; 32],
            to_lez_block_id: 10,
            from_timestamp_ms: 100_000,
            to_timestamp_ms: 200_000,
            has_removal: false,
            finalized,
        };

        // 1. Unfinalized root is NOT cached.
        let tree = MockHistTree {
            calls: AtomicUsize::new(0),
            reply: Mutex::new(HistoricalRootsReply {
                roots: vec![make_root(false)],
                truncated: false,
                slashed_secrets: Vec::new(),
                head_timestamp_ms: Some(500_000),
            }),
        };
        let first = historical_roots_covering(&reg, &tree, 120_000, 180_000, 5).unwrap();
        assert!(first.fetched);
        assert_eq!(hist_cache_len_for_test(), 0);
        let second = historical_roots_covering(&reg, &tree, 120_000, 180_000, 5).unwrap();
        assert!(second.fetched);
        assert_eq!(tree.calls.load(Ordering::SeqCst), 2);

        // 2. Near-head (to_ms >= head_timestamp_ms) and missing head are NOT cached.
        *lock(&tree.reply) = HistoricalRootsReply {
            roots: vec![make_root(true)],
            truncated: false,
            slashed_secrets: Vec::new(),
            head_timestamp_ms: Some(180_000), // to_ms == head_ms
        };
        let _ = historical_roots_covering(&reg, &tree, 120_000, 180_000, 5).unwrap();
        assert_eq!(hist_cache_len_for_test(), 0);

        *lock(&tree.reply) = HistoricalRootsReply {
            roots: vec![make_root(true)],
            truncated: false,
            slashed_secrets: Vec::new(),
            head_timestamp_ms: None,
        };
        let _ = historical_roots_covering(&reg, &tree, 120_000, 180_000, 5).unwrap();
        assert_eq!(hist_cache_len_for_test(), 0);

        // 3. Finalized strictly-past (to_ms < head_timestamp_ms) IS cached...
        *lock(&tree.reply) = HistoricalRootsReply {
            roots: vec![make_root(true)],
            truncated: false,
            slashed_secrets: Vec::new(),
            head_timestamp_ms: Some(500_000),
        };
        let calls_before = tree.calls.load(Ordering::SeqCst);
        let r1 = historical_roots_covering(&reg, &tree, 120_000, 180_000, 5).unwrap();
        assert!(r1.fetched);
        assert_eq!(hist_cache_len_for_test(), 1);
        let r2 = historical_roots_covering(&reg, &tree, 130_000, 170_000, 5).unwrap();
        assert!(!r2.fetched);
        assert_eq!(tree.calls.load(Ordering::SeqCst), calls_before + 1);

        // 4. ...and expires after HIST_CACHE_TTL so fresh slashed_secrets are picked up.
        let new_slashed = [0xaa; 32];
        lock(&tree.reply).slashed_secrets = vec![new_slashed];
        backdate_hist_cache_for_test(HIST_CACHE_TTL + Duration::from_secs(1));
        let r3 = historical_roots_covering(&reg, &tree, 130_000, 170_000, 5).unwrap();
        assert!(r3.fetched);
        assert_eq!(tree.calls.load(Ordering::SeqCst), calls_before + 2);
        assert!(slashed_secrets_for(&reg.canonical).contains(&new_slashed));

        clear_historical_and_slashed_for_test();
    }
}
