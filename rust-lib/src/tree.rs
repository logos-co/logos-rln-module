use serde_json::Value;

use crate::error::{ApiError, ErrorKind};
use crate::proof::{self, RLN_TREE_DEPTH};
#[cfg(test)]
use crate::registry_id::hex_to_bytes32;
use crate::registry_id::{bytes_to_hex, CanonicalRegistryId};

/// A valid root of a registry's tree as the RLN zone serves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ZoneRoot {
    pub root: [u8; 32],
    /// The batch that produced this root removed a leaf: every older root is
    /// invalid, this one stays valid.
    pub has_removal: bool,
}

/// One canonical historical root valid over `[from_timestamp_ms, to_timestamp_ms]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HistoricalRoot {
    pub root: [u8; 32],
    pub to_lez_block_id: u64,
    pub from_timestamp_ms: u64,
    pub to_timestamp_ms: u64,
    pub has_removal: bool,
    pub finalized: bool,
}

/// Parsed reply from `zone_roots_range`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HistoricalRootsReply {
    pub roots: Vec<HistoricalRoot>,
    pub truncated: bool,
    pub slashed_secrets: Vec<[u8; 32]>,
    pub head_timestamp_ms: Option<u64>,
}

/// One leaf's Merkle path as the RLN zone serves it. The zone and the
/// allocation client check its shape only; `check` is the hash check.
pub(crate) struct MerkleProof {
    pub leaf_index: u64,
    /// The zone's `rate_commitment`: `poseidon(id_commitment, rate_limit)`.
    pub leaf: [u8; 32],
    pub root: [u8; 32],
    /// Leaf level first.
    pub path_elements: Vec<[u8; 32]>,
    /// Leaf level first; bit i is bit i of `leaf_index` (1: the node is a right child).
    pub path_indices: Vec<u8>,
}

pub(crate) trait TreeSource: Send + Sync {
    /// The registry's newest valid roots, newest first.
    fn roots(&self, registry: &CanonicalRegistryId) -> Result<Vec<ZoneRoot>, ApiError>;

    /// The registry's newest valid roots along with any slashed identity secrets
    /// reported by the zone.
    fn roots_with_slashed(
        &self,
        registry: &CanonicalRegistryId,
    ) -> Result<(Vec<ZoneRoot>, Vec<[u8; 32]>), ApiError> {
        self.roots(registry).map(|roots| (roots, Vec::new()))
    }

    /// Canonical historical roots covering `[from_timestamp_ms, to_timestamp_ms]`
    /// plus `leading_window` prior valid roots active at `from_timestamp_ms`.
    fn roots_in_range(
        &self,
        registry: &CanonicalRegistryId,
        from_timestamp_ms: u64,
        to_timestamp_ms: u64,
        leading_window: u32,
    ) -> Result<HistoricalRootsReply, ApiError> {
        let _ = (registry, from_timestamp_ms, to_timestamp_ms, leading_window);
        Err(ApiError::new(
            ErrorKind::NotReady,
            "historical root queries are not supported by this tree source",
        ))
    }

    /// The path of `leaf_index` at one of the registry's newest valid roots.
    fn merkle_proof(
        &self,
        registry: &CanonicalRegistryId,
        leaf_index: u64,
    ) -> Result<MerkleProof, ApiError>;
}

fn fault(what: impl Into<String>) -> ApiError {
    ApiError::new(ErrorKind::ProviderFailure, what)
}

#[cfg(test)]
fn hex32(v: Option<&Value>, what: &str) -> Result<[u8; 32], ApiError> {
    v.and_then(Value::as_str)
        .and_then(hex_to_bytes32)
        .ok_or_else(|| fault(format!("{what} is not 32-byte hex")))
}

#[cfg(test)]
fn hex32_array(v: Option<&Value>, what: &str) -> Result<Vec<[u8; 32]>, ApiError> {
    v.and_then(Value::as_array)
        .ok_or_else(|| fault(format!("{what} is not an array")))?
        .iter()
        .map(|e| hex32(Some(e), what))
        .collect()
}

/// The zone's `roots` array: `[{root, to_lez_block_id, has_removal}]`, newest first.
#[cfg(test)]
pub(crate) fn roots_from_zone_json(v: &Value) -> Result<Vec<ZoneRoot>, ApiError> {
    v.get("roots")
        .and_then(Value::as_array)
        .ok_or_else(|| fault("zone roots reply has no roots array"))?
        .iter()
        .map(|r| {
            Ok(ZoneRoot {
                root: hex32(r.get("root"), "zone root")?,
                has_removal: r
                    .get("has_removal")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| fault("zone root has no has_removal flag"))?,
            })
        })
        .collect()
}

/// Optional `slashed_secrets` hex array from `zone_roots` / `zone_roots_range`.
#[cfg(test)]
pub(crate) fn slashed_secrets_from_zone_json(v: &Value) -> Result<Vec<[u8; 32]>, ApiError> {
    match v.get("slashed_secrets") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(arr) => hex32_array(Some(arr), "zone slashed_secrets"),
    }
}

/// The `zone_roots_range` reply: `{head?, roots: [...], truncated?, slashed_secrets?}`.
#[cfg(test)]
pub(crate) fn historical_roots_from_zone_json(v: &Value) -> Result<HistoricalRootsReply, ApiError> {
    let roots = v
        .get("roots")
        .and_then(Value::as_array)
        .ok_or_else(|| fault("zone historical roots reply has no roots array"))?
        .iter()
        .map(|r| {
            let from_timestamp_ms = r
                .get("from_timestamp_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| fault("historical root has no from_timestamp_ms"))?;
            let to_timestamp_ms = r
                .get("to_timestamp_ms")
                .and_then(Value::as_u64)
                .ok_or_else(|| fault("historical root has no to_timestamp_ms"))?;
            if from_timestamp_ms > to_timestamp_ms {
                return Err(fault("historical root has inverted timestamps"));
            }
            Ok(HistoricalRoot {
                root: hex32(r.get("root"), "historical root")?,
                to_lez_block_id: r
                    .get("to_lez_block_id")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| fault("historical root has no to_lez_block_id"))?,
                from_timestamp_ms,
                to_timestamp_ms,
                has_removal: r
                    .get("has_removal")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| fault("historical root has no has_removal flag"))?,
                finalized: r.get("finalized").and_then(Value::as_bool).unwrap_or(false),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let truncated = v.get("truncated").and_then(Value::as_bool).unwrap_or(false);
    let slashed_secrets = slashed_secrets_from_zone_json(v)?;
    let head_timestamp_ms = v
        .get("head")
        .and_then(Value::as_object)
        .and_then(|h| h.get("lez_timestamp_ms"))
        .and_then(Value::as_u64);
    Ok(HistoricalRootsReply {
        roots,
        truncated,
        slashed_secrets,
        head_timestamp_ms,
    })
}

impl MerkleProof {
    /// The zone's proof object `{root, to_lez_block_id, rate_commitment,
    /// path_elements, identity_path_index}` for the leaf that was asked.
    #[cfg(test)]
    pub(crate) fn from_zone_json(v: &Value, leaf_index: u64) -> Result<Self, ApiError> {
        let o = v
            .as_object()
            .ok_or_else(|| fault("zone proof is not an object"))?;
        let path_indices = o
            .get("identity_path_index")
            .and_then(Value::as_array)
            .ok_or_else(|| fault("zone proof identity_path_index is not an array"))?
            .iter()
            .map(|i| match i.as_u64() {
                Some(b @ (0 | 1)) => Ok(b as u8),
                _ => Err(fault(
                    "zone proof identity_path_index holds a value other than 0 or 1",
                )),
            })
            .collect::<Result<_, _>>()?;
        Ok(MerkleProof {
            leaf_index,
            leaf: hex32(o.get("rate_commitment"), "zone proof rate_commitment")?,
            root: hex32(o.get("root"), "zone proof root")?,
            path_elements: hex32_array(o.get("path_elements"), "zone proof path_elements")?,
            path_indices,
        })
    }

    /// The path has `RLN_TREE_DEPTH` levels, its bits spell `leaf_index`, its
    /// leaf is `expected_leaf` when one is given, and it hashes (zerokit
    /// Poseidon) to its root.
    pub(crate) fn check(&self, expected_leaf: Option<&[u8; 32]>) -> Result<(), ApiError> {
        let leaf_index = self.leaf_index;
        if self.path_elements.len() != RLN_TREE_DEPTH || self.path_indices.len() != RLN_TREE_DEPTH {
            return Err(fault(format!(
                "the zone's path for leaf {leaf_index} has {} elements and {} bits, not {RLN_TREE_DEPTH}",
                self.path_elements.len(),
                self.path_indices.len()
            )));
        }
        let spelled = self
            .path_indices
            .iter()
            .enumerate()
            .all(|(i, &bit)| u64::from(bit) == (leaf_index >> i) & 1);
        if !spelled || leaf_index >> RLN_TREE_DEPTH != 0 {
            return Err(fault(format!(
                "the zone's path bits do not spell leaf {leaf_index}"
            )));
        }
        if let Some(expected) = expected_leaf {
            if *expected != self.leaf {
                return Err(fault(format!(
                    "the zone's leaf {leaf_index} is {}, not this membership's rate commitment {}",
                    bytes_to_hex(&self.leaf),
                    bytes_to_hex(expected)
                )));
            }
        }
        let computed = proof::merkle_root(&self.leaf, &self.path_elements, &self.path_indices)
            .map_err(|e| fault(format!("the zone's path for leaf {leaf_index}: {e:?}")))?;
        if computed != self.root {
            return Err(fault(format!(
                "the zone's path for leaf {leaf_index} hashes to {}, not to its root {}",
                bytes_to_hex(&computed),
                bytes_to_hex(&self.root)
            )));
        }
        Ok(())
    }

    pub(crate) fn path_elements_hex(&self) -> Vec<String> {
        self.path_elements.iter().map(|e| bytes_to_hex(e)).collect()
    }

    /// `get_merkle_proof`'s reply: the path and the valid-root window holding its root.
    pub(crate) fn to_wire(&self, valid_roots: &[[u8; 32]]) -> Value {
        serde_json::json!({
            "depth": self.path_elements.len(),
            "leaf": bytes_to_hex(&self.leaf),
            "leaf_index": self.leaf_index,
            "path_elements": self.path_elements_hex(),
            "path_indices": self.path_indices,
            "root": bytes_to_hex(&self.root),
            "valid_roots": valid_roots.iter().map(|r| bytes_to_hex(r)).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTree;
    use serde_json::json;

    fn member_tree() -> (TestTree, [u8; 32]) {
        let leaf = TestTree::leaf(11, 100);
        let tree = TestTree::new(&[
            (2, TestTree::leaf(22, 300)),
            (5, leaf),
            (9, TestTree::leaf(33, 20)),
        ]);
        (tree, leaf)
    }

    #[test]
    fn a_zone_proof_of_a_test_tree_passes_every_check() {
        let (tree, leaf) = member_tree();
        let proof = MerkleProof::from_zone_json(&tree.zone_proof(5), 5).expect("decodes");
        assert_eq!(proof.root, tree.root());
        assert_eq!(proof.path_indices[..4], [1, 0, 1, 0]);
        proof.check(Some(&leaf)).expect("a sound path passes");
        proof.check(None).expect("the leaf check is optional");
    }

    #[test]
    fn a_path_that_does_not_hash_to_its_root_is_refused() {
        let (tree, leaf) = member_tree();
        let mut tampered = tree.zone_proof(5);
        tampered["path_elements"][7] = json!(bytes_to_hex(&TestTree::leaf(44, 1)));
        let err = MerkleProof::from_zone_json(&tampered, 5)
            .unwrap()
            .check(Some(&leaf))
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::ProviderFailure);
        assert!(err.message.contains("not to its root"), "{}", err.message);

        let mut other_root = tree.zone_proof(5);
        other_root["root"] = json!(bytes_to_hex(&TestTree::leaf(55, 1)));
        let err = MerkleProof::from_zone_json(&other_root, 5)
            .unwrap()
            .check(Some(&leaf))
            .unwrap_err();
        assert!(err.message.contains("not to its root"), "{}", err.message);
    }

    #[test]
    fn a_proof_for_another_leaf_is_refused() {
        let (tree, leaf) = member_tree();
        let err = MerkleProof::from_zone_json(&tree.zone_proof(2), 5)
            .unwrap()
            .check(Some(&leaf))
            .unwrap_err();
        assert!(
            err.message.contains("do not spell leaf 5"),
            "{}",
            err.message
        );

        let err = MerkleProof::from_zone_json(&tree.zone_proof(2), 2)
            .unwrap()
            .check(Some(&leaf))
            .unwrap_err();
        assert!(
            err.message
                .contains("not this membership's rate commitment"),
            "{}",
            err.message
        );
        assert_eq!(err.kind, ErrorKind::ProviderFailure);
    }

    #[test]
    fn a_path_of_another_depth_is_refused() {
        let (tree, leaf) = member_tree();
        let mut short = tree.zone_proof(5);
        short["path_elements"].as_array_mut().unwrap().pop();
        short["identity_path_index"].as_array_mut().unwrap().pop();
        let err = MerkleProof::from_zone_json(&short, 5)
            .unwrap()
            .check(Some(&leaf))
            .unwrap_err();
        assert!(err.message.contains("not 20"), "{}", err.message);
    }

    #[test]
    fn a_malformed_zone_proof_is_a_provider_failure() {
        let (tree, _) = member_tree();
        let good = tree.zone_proof(5);
        for (key, bad) in [
            ("identity_path_index", json!([2])),
            ("identity_path_index", json!("01")),
            ("path_elements", json!(["ab"])),
            ("path_elements", json!(7)),
            ("rate_commitment", json!("zz")),
            ("root", Value::Null),
        ] {
            let mut v = good.clone();
            v[key] = bad.clone();
            let err = MerkleProof::from_zone_json(&v, 5)
                .err()
                .unwrap_or_else(|| panic!("accepted {key}: {bad}"));
            assert_eq!(err.kind, ErrorKind::ProviderFailure);
        }
        assert!(MerkleProof::from_zone_json(&json!("proof"), 5).is_err());
    }

    #[test]
    fn zone_roots_decode_newest_first() {
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let roots = roots_from_zone_json(&json!({ "roots": [
            { "root": a, "to_lez_block_id": 9, "has_removal": false },
            { "root": b, "to_lez_block_id": 8, "has_removal": true },
        ] }))
        .unwrap();
        assert_eq!(
            roots,
            vec![
                ZoneRoot {
                    root: [0xaa; 32],
                    has_removal: false
                },
                ZoneRoot {
                    root: [0xbb; 32],
                    has_removal: true
                },
            ]
        );
        for bad in [
            json!({}),
            json!({ "roots": [{ "root": a }] }),
            json!({ "roots": [{ "root": "ab", "has_removal": false }] }),
        ] {
            assert_eq!(
                roots_from_zone_json(&bad).unwrap_err().kind,
                ErrorKind::ProviderFailure,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_wire_proof_names_its_window() {
        let (tree, _) = member_tree();
        let proof = MerkleProof::from_zone_json(&tree.zone_proof(5), 5).unwrap();
        let wire = proof.to_wire(&[tree.root()]);
        assert_eq!(wire["depth"], 20);
        assert_eq!(wire["leaf_index"], 5);
        assert_eq!(wire["root"], bytes_to_hex(&tree.root()));
        assert_eq!(wire["valid_roots"], json!([bytes_to_hex(&tree.root())]));
        assert_eq!(wire["path_indices"].as_array().unwrap().len(), 20);
    }

    #[test]
    fn historical_roots_decode_head_timestamp_and_defaults() {
        let root_hex = "ab".repeat(32);
        let secret_hex = "cd".repeat(32);
        let with_head = historical_roots_from_zone_json(&json!({
            "head": {
                "lez_block_id": 42,
                "lez_timestamp_ms": 999_000,
                "root": root_hex,
            },
            "roots": [{
                "root": root_hex,
                "to_lez_block_id": 40,
                "from_timestamp_ms": 100_000,
                "to_timestamp_ms": 200_000,
                "has_removal": false,
                "finalized": true,
            }],
            "truncated": false,
            "slashed_secrets": [secret_hex],
        }))
        .unwrap();
        assert_eq!(with_head.head_timestamp_ms, Some(999_000));
        assert!(!with_head.truncated);
        assert_eq!(with_head.slashed_secrets, vec![[0xcd; 32]]);
        assert_eq!(with_head.roots.len(), 1);
        assert!(with_head.roots[0].finalized);

        let without_head = historical_roots_from_zone_json(&json!({
            "roots": [{
                "root": root_hex,
                "to_lez_block_id": 40,
                "from_timestamp_ms": 100_000,
                "to_timestamp_ms": 200_000,
                "has_removal": true,
            }]
        }))
        .unwrap();
        assert_eq!(without_head.head_timestamp_ms, None);
        assert!(!without_head.roots[0].finalized);
    }
}
