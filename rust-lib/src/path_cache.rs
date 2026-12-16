use std::collections::HashMap;
use std::sync::Mutex;

use crate::error::ApiError;
use crate::registry_id::CanonicalRegistryId;
use crate::tree::TreeSource;
use crate::util::lock;

struct CachedPath {
    path_elements_hex: Vec<String>,
    path_indices: Vec<u8>,
    leaf_index: u64,
    version: u64,
    /// The root the zone's path hashes to. Absent when a test planted the
    /// path; generate_proof then skips the accepted-root check.
    root: Option<[u8; 32]>,
}

struct PathSlot {
    published: Option<CachedPath>,
    /// Highest generation claimed for this membership. A fetch claims one
    /// before it reads the tree, so a slow older fetch cannot publish over
    /// a newer one.
    next_version: u64,
}

static PATHS: Mutex<Option<HashMap<String, PathSlot>>> = Mutex::new(None);

pub(crate) struct ServedPath {
    pub(crate) path_elements_hex: Vec<String>,
    pub(crate) path_indices: Vec<u8>,
    pub(crate) version: u64,
    pub(crate) root: Option<[u8; 32]>,
}

pub(crate) struct PreparedPath {
    pub(crate) path_elements_hex: Vec<String>,
    pub(crate) path_indices: Vec<u8>,
    pub(crate) leaf_index: u64,
    pub(crate) version: u64,
    pub(crate) root: Option<[u8; 32]>,
}

pub(crate) fn hit(hash: &str, current_leaf_index: u64) -> Option<ServedPath> {
    let guard = lock(&PATHS);
    let entry = guard.as_ref()?.get(hash)?.published.as_ref()?;
    (entry.leaf_index == current_leaf_index).then(|| ServedPath {
        path_elements_hex: entry.path_elements_hex.clone(),
        path_indices: entry.path_indices.clone(),
        version: entry.version,
        root: entry.root,
    })
}

fn claim_version(hash: &str) -> u64 {
    let mut guard = lock(&PATHS);
    let map = guard.get_or_insert_with(HashMap::new);
    let slot = map.entry(hash.to_string()).or_insert(PathSlot {
        published: None,
        next_version: 0,
    });
    slot.next_version = slot.next_version.saturating_add(1);
    slot.next_version
}

/// Fetch the zone's path for `leaf_index` and check it, but do not publish.
/// A path is prepared only when it has the circuit's depth, its bits spell
/// the leaf index, its leaf is `leaf` (the membership's own rate
/// commitment), it hashes to its root, and that root is in the valid-root
/// window. The caller warms the partial against this path, then
/// `publish_path`, so proofs keep hitting the previous path during the build.
pub(crate) fn fetch_path(
    registry: &CanonicalRegistryId,
    hash: &str,
    leaf_index: u64,
    leaf: &[u8; 32],
    tree: &dyn TreeSource,
) -> Result<PreparedPath, ApiError> {
    let version = claim_version(hash);
    let proof = tree.merkle_proof(registry, leaf_index)?;
    proof.check(Some(leaf))?;
    crate::roots::holding(registry, &proof.root, tree)?;
    Ok(PreparedPath {
        path_elements_hex: proof.path_elements_hex(),
        path_indices: proof.path_indices,
        leaf_index,
        version,
        root: Some(proof.root),
    })
}

/// A membership's leaf, `poseidon(id_commitment, rate_limit)`.
pub(crate) fn member_leaf(id_commitment_hex: &str, rate_limit: u64) -> Result<[u8; 32], ApiError> {
    crate::proof::rate_commitment(id_commitment_hex, rate_limit)
        .map_err(|e| ApiError::internal(format!("membership's rate commitment: {e:?}")))
}

/// Publish `prepared` unless a newer generation is already visible.
pub(crate) fn publish_path(hash: &str, prepared: PreparedPath) -> bool {
    let mut guard = lock(&PATHS);
    let Some(slot) = guard.as_mut().and_then(|map| map.get_mut(hash)) else {
        return false;
    };
    if slot
        .published
        .as_ref()
        .is_some_and(|current| current.version > prepared.version)
    {
        return false;
    }
    slot.published = Some(CachedPath {
        path_elements_hex: prepared.path_elements_hex,
        path_indices: prepared.path_indices,
        leaf_index: prepared.leaf_index,
        version: prepared.version,
        root: prepared.root,
    });
    true
}

pub(crate) fn fill_path_cache(
    registry: &CanonicalRegistryId,
    hash: &str,
    leaf_index: u64,
    leaf: &[u8; 32],
    tree: &dyn TreeSource,
) -> Result<(), ApiError> {
    let prepared = fetch_path(registry, hash, leaf_index, leaf, tree)?;
    publish_path(hash, prepared);
    Ok(())
}

#[cfg(test)]
pub(crate) fn set_path_for_test(
    hash: &str,
    path_elements_hex: Vec<String>,
    path_indices: Vec<u8>,
    leaf_index: u64,
) {
    let version = claim_version(hash);
    publish_path(
        hash,
        PreparedPath {
            path_elements_hex,
            path_indices,
            leaf_index,
            version,
            root: None,
        },
    );
}

#[cfg(test)]
pub(crate) fn set_rooted_path_for_test(
    hash: &str,
    path_elements_hex: Vec<String>,
    path_indices: Vec<u8>,
    leaf_index: u64,
    root: [u8; 32],
) {
    let version = claim_version(hash);
    publish_path(
        hash,
        PreparedPath {
            path_elements_hex,
            path_indices,
            leaf_index,
            version,
            root: Some(root),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::provider::fake::FakeTree;
    use crate::test_support::{roots_reply, TestTree};

    fn zone(tree: &TestTree, index: u64, window: &[[u8; 32]]) -> FakeTree {
        let roots: Vec<([u8; 32], bool)> = window.iter().map(|r| (*r, false)).collect();
        FakeTree {
            proof: Some(tree.proof_reply(index)),
            roots: Some(roots_reply(&roots)),
        }
    }

    #[test]
    fn a_checked_path_is_cached_with_its_root() {
        let registry = crate::registry_id::parse("fakens:local:path-checked").unwrap();
        let leaf = TestTree::leaf(7, 100);
        let tree = TestTree::new(&[(3, leaf), (2, TestTree::leaf(8, 100))]);
        let older = TestTree::new(&[(3, leaf)]).root();

        fill_path_cache(
            &registry,
            "path-cache-test-checked",
            3,
            &leaf,
            &zone(&tree, 3, &[tree.root(), older]),
        )
        .expect("proof cached");

        let served = hit("path-cache-test-checked", 3).expect("path served");
        assert_eq!(served.root, Some(tree.root()));
        assert_eq!(served.path_indices, tree.path(3).1);
        assert_eq!(
            crate::roots::window(&registry.canonical),
            Some(vec![tree.root(), older]),
            "the root was looked up in the zone's window"
        );
    }

    #[test]
    fn a_path_that_fails_a_check_is_never_cached() {
        let registry = crate::registry_id::parse("fakens:local:path-refused").unwrap();
        let leaf = TestTree::leaf(7, 100);
        let tree = TestTree::new(&[(3, leaf), (2, TestTree::leaf(8, 100))]);
        let hash = "path-cache-test-refused";

        let mut bent = zone(&tree, 3, &[tree.root()]);
        bent.proof.as_mut().unwrap()["proof"]["path_elements"][0] =
            serde_json::json!(crate::registry_id::bytes_to_hex(&TestTree::leaf(9, 9)));
        let e = fill_path_cache(&registry, hash, 3, &leaf, &bent).unwrap_err();
        assert!(e.message.contains("not to its root"), "{}", e.message);

        let other_member =
            fill_path_cache(&registry, hash, 2, &leaf, &zone(&tree, 2, &[tree.root()]))
                .unwrap_err();
        assert!(
            other_member
                .message
                .contains("not this membership's rate commitment"),
            "{}",
            other_member.message
        );

        let outside = TestTree::new(&[(3, leaf)]).root();
        let e =
            fill_path_cache(&registry, hash, 3, &leaf, &zone(&tree, 3, &[outside])).unwrap_err();
        assert_eq!(e.kind, crate::error::ErrorKind::NotReady);
        assert!(e.message.contains("accepted-root window"), "{}", e.message);

        assert!(
            hit(hash, 3).is_none() && hit(hash, 2).is_none(),
            "nothing was cached"
        );
    }

    #[test]
    fn cold_hash_misses() {
        assert!(hit("path-cache-test-cold", 0).is_none());
    }

    #[test]
    fn fresh_entry_hits_leaf_mismatch_misses() {
        let hash = "path-cache-test-fresh";
        set_path_for_test(hash, vec!["ab".repeat(32)], vec![1], 5);
        let served = hit(hash, 5).expect("fresh entry served");
        assert_eq!(served.path_elements_hex, vec!["ab".repeat(32)]);
        assert_eq!(served.path_indices, vec![1]);

        assert!(
            hit(hash, 6).is_none(),
            "leaf_index mismatch must miss, never serve a stale path"
        );
    }

    #[test]
    fn refresh_overwrites_the_prior_entry() {
        let hash = "path-cache-test-refresh";
        set_path_for_test(hash, vec!["00".repeat(32)], vec![0], 1);
        set_path_for_test(hash, vec!["11".repeat(32)], vec![1], 2);

        let served = hit(hash, 2).expect("refreshed entry served");
        assert_eq!(served.path_elements_hex, vec!["11".repeat(32)]);
        assert_eq!(served.path_indices, vec![1]);
        assert!(
            hit(hash, 1).is_none(),
            "the old leaf_index's path is gone once the refresh overwrote it"
        );
    }

    #[test]
    fn an_older_publish_does_not_overwrite_a_newer_path() {
        let hash = "path-cache-test-version";
        let older = claim_version(hash);
        let newer = claim_version(hash);
        assert!(newer > older);
        assert!(publish_path(
            hash,
            PreparedPath {
                path_elements_hex: vec!["22".repeat(32)],
                path_indices: vec![1],
                leaf_index: 2,
                version: newer,
                root: Some([2; 32]),
            }
        ));
        assert!(
            !publish_path(
                hash,
                PreparedPath {
                    path_elements_hex: vec!["11".repeat(32)],
                    path_indices: vec![0],
                    leaf_index: 1,
                    version: older,
                    root: Some([1; 32]),
                }
            ),
            "a slow fetch must not publish over a newer generation"
        );
        let served = hit(hash, 2).expect("newer path stays visible");
        assert_eq!(served.path_elements_hex, vec!["22".repeat(32)]);
        assert_eq!(served.version, newer);
        assert_eq!(served.root, Some([2; 32]));
        assert!(hit(hash, 1).is_none());
    }

    #[test]
    fn prop_out_of_order_publish_never_overwrites_newer_version() {
        use proptest::prelude::*;
        use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
        use std::sync::atomic::{AtomicU64, Ordering};

        static CASE_ID: AtomicU64 = AtomicU64::new(0);

        #[derive(Clone, Debug)]
        enum Op {
            Claim { leaf_index: u64, tag: u8 },
            Publish(usize),
        }

        let op_strat = prop_oneof![
            2 => (0u64..8, any::<u8>()).prop_map(|(leaf_index, tag)| Op::Claim { leaf_index, tag }),
            3 => (0usize..32).prop_map(Op::Publish),
        ];
        let seq_strat = prop::collection::vec(op_strat, 1..=60);

        let mut runner = TestRunner::new_with_rng(
            Config::with_cases(512),
            TestRng::deterministic_rng(RngAlgorithm::ChaCha),
        );
        runner
            .run(&seq_strat, |ops| {
                let id = CASE_ID.fetch_add(1, Ordering::Relaxed);
                let hash = format!("path-cache-prop-{id}");

                // Publishing to an unclaimed hash is always rejected.
                let unclaimed_published = publish_path(
                    &hash,
                    PreparedPath {
                        path_elements_hex: vec!["00".repeat(32)],
                        path_indices: vec![0],
                        leaf_index: 0,
                        version: 1,
                        root: Some([0; 32]),
                    },
                );
                prop_assert!(!unclaimed_published);
                prop_assert!(hit(&hash, 0).is_none());

                let mut pending: Vec<(u64, u64, u8)> = Vec::new();
                let mut last_claimed = 0u64;
                let mut visible: Option<(u64, u64, u8)> = None;

                for op in ops {
                    match op {
                        Op::Claim { leaf_index, tag } => {
                            let v = claim_version(&hash);
                            prop_assert!(
                                v > last_claimed,
                                "claimed versions must strictly increase"
                            );
                            last_claimed = v;
                            pending.push((v, leaf_index, tag));
                        }
                        Op::Publish(pick) => {
                            if pending.is_empty() {
                                continue;
                            }
                            let idx = pick % pending.len();
                            let (version, leaf_index, tag) = pending.remove(idx);
                            let elem = format!("{tag:02x}").repeat(32);
                            let bit = tag & 1;
                            let root = [tag; 32];
                            let accepted = publish_path(
                                &hash,
                                PreparedPath {
                                    path_elements_hex: vec![elem],
                                    path_indices: vec![bit],
                                    leaf_index,
                                    version,
                                    root: Some(root),
                                },
                            );

                            let should_accept =
                                visible.is_none_or(|(cur_v, _, _)| version >= cur_v);
                            prop_assert_eq!(accepted, should_accept);
                            if should_accept {
                                visible = Some((version, leaf_index, tag));
                            }
                        }
                    }

                    match visible {
                        None => {
                            prop_assert!(hit(&hash, 0).is_none());
                        }
                        Some((exp_v, exp_leaf, exp_tag)) => {
                            let served = hit(&hash, exp_leaf).expect("published path visible");
                            prop_assert_eq!(served.version, exp_v);
                            prop_assert_eq!(served.root, Some([exp_tag; 32]));
                            prop_assert_eq!(served.path_indices, vec![exp_tag & 1]);
                            prop_assert_eq!(
                                served.path_elements_hex,
                                vec![format!("{exp_tag:02x}").repeat(32)]
                            );
                            prop_assert!(hit(&hash, exp_leaf.wrapping_add(1)).is_none());
                        }
                    }
                }
                Ok(())
            })
            .unwrap();
    }
}
