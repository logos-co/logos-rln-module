//! The `logos` namespace's tree source: a registry's valid roots and one
//! leaf's Merkle path, asked of an RLN zone service
//! (`/logos/rln/zone-query/1.0.0`) through membership_allocation_client_module's
//! `zone_roots` and `zone_merkle_proof`, over that module's own libp2p node.

use serde_json::Value;

use crate::error::{ApiError, ErrorKind};
use crate::registry_id::CanonicalRegistryId;
use crate::tree::{
    historical_roots_from_zone_json, roots_from_zone_json, slashed_secrets_from_zone_json,
    HistoricalRootsReply, MerkleProof, TreeSource, ZoneRoot,
};

/// The roots asked of the zone: the RFC's window size.
pub(crate) const ROOTS_ASKED: u64 = 5;

/// A zone service named in `start()` for one registry: asked first, before
/// the services discovery finds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ZonePeer {
    pub(crate) peer_id: String,
    pub(crate) multiaddrs: Vec<String>,
}

impl ZonePeer {
    /// A registry entry's `"zone": {"peer_id", "multiaddrs": [..]}`; absent or
    /// null is none.
    pub(crate) fn from_block(v: Option<&Value>, what: &str) -> Result<Option<Self>, ApiError> {
        let invalid = |why: &str| {
            ApiError::new(
                ErrorKind::InvalidArgument,
                format!("{what} must be {{\"peer_id\": \"<PeerId>\", \"multiaddrs\": [\"<multiaddr>\", …]}}: {why}"),
            )
        };
        let o = match v {
            None | Some(Value::Null) => return Ok(None),
            Some(Value::Object(o)) => o,
            Some(_) => return Err(invalid("not an object")),
        };
        let peer_id = match o.get("peer_id").and_then(Value::as_str).map(str::trim) {
            Some(p) if !p.is_empty() => p.to_owned(),
            _ => return Err(invalid("peer_id is not a non-empty string")),
        };
        let multiaddrs: Vec<String> = o
            .get("multiaddrs")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("multiaddrs is not an array"))?
            .iter()
            .map(|m| match m.as_str().map(str::trim) {
                Some(m) if !m.is_empty() => Ok(m.to_owned()),
                _ => Err(invalid(
                    "multiaddrs holds a value that is not a multiaddr string",
                )),
            })
            .collect::<Result<_, _>>()?;
        if multiaddrs.is_empty() {
            return Err(invalid("multiaddrs is empty"));
        }
        Ok(Some(ZonePeer {
            peer_id,
            multiaddrs,
        }))
    }
}

/// The bootstrap peers allocation requests carry for this registry: its
/// allocator block's, else its network's.
fn bootstrap_peers(registry: &CanonicalRegistryId) -> Vec<String> {
    match crate::config::allocator_for(registry) {
        Some(a) if !a.bootstrap_peers.is_empty() => a.bootstrap_peers,
        _ => crate::allocator_networks::bootstrap_peers(registry),
    }
}

pub(crate) fn query_args(registry: &CanonicalRegistryId) -> Value {
    let mut args = serde_json::json!({ "config": registry.account });
    let peers = bootstrap_peers(registry);
    if !peers.is_empty() {
        args["bootstrapPeers"] = peers.into();
    }
    if let Some(zone) = crate::config::zone_peer_for(registry) {
        args["zonePeerId"] = zone.peer_id.into();
        args["zoneMultiaddrs"] = zone.multiaddrs.into();
    }
    args
}

/// A client reply carrying `kind` is a refusal: `not_ready` (the zone has no
/// valid root, is stale, or holds the leaf in no valid root yet) and
/// `unknown_membership` (no membership at the leaf) are `not_ready` here;
/// `no_provider` (no service answered) and anything else are provider failures.
fn refusal(method: &str, reply: &Value) -> Option<ApiError> {
    let kind = reply.get("kind")?.as_str().unwrap_or("");
    let error = reply.get("error").and_then(Value::as_str).unwrap_or("");
    let by = reply
        .get("peer_id")
        .and_then(Value::as_str)
        .map(|p| format!(" ({p})"))
        .unwrap_or_default();
    Some(match kind {
        "not_ready" => ApiError::new(
            ErrorKind::NotReady,
            format!("RLN zone{by} not ready: {error}"),
        ),
        "unknown_membership" => ApiError::new(
            ErrorKind::NotReady,
            format!("RLN zone{by} holds no membership at that leaf yet: {error}"),
        ),
        _ => ApiError::new(
            ErrorKind::ProviderFailure,
            format!("membership_allocation_client_module.{method}: {kind}: {error}"),
        ),
    })
}

/// `zone_roots`'s reply, refusal or roots.
#[cfg(test)]
pub(crate) fn read_roots_reply(reply: &Value) -> Result<Vec<ZoneRoot>, ApiError> {
    if let Some(e) = refusal("zone_roots", reply) {
        return Err(e);
    }
    roots_from_zone_json(reply)
}

/// `zone_roots`'s reply: roots and optional `slashed_secrets`.
pub(crate) fn read_roots_with_slashed_reply(
    reply: &Value,
) -> Result<(Vec<ZoneRoot>, Vec<[u8; 32]>), ApiError> {
    if let Some(e) = refusal("zone_roots", reply) {
        return Err(e);
    }
    Ok((
        roots_from_zone_json(reply)?,
        slashed_secrets_from_zone_json(reply)?,
    ))
}

/// `zone_roots_range`'s reply, refusal or historical roots + `slashed_secrets`.
pub(crate) fn read_roots_range_reply(reply: &Value) -> Result<HistoricalRootsReply, ApiError> {
    if let Some(e) = refusal("zone_roots_range", reply) {
        return Err(e);
    }
    historical_roots_from_zone_json(reply)
}

/// `zone_merkle_proof`'s reply, refusal or proof, for the leaf that was asked.
pub(crate) fn read_proof_reply(reply: &Value, leaf_index: u64) -> Result<MerkleProof, ApiError> {
    if let Some(e) = refusal("zone_merkle_proof", reply) {
        return Err(e);
    }
    let proof = reply.get("proof").ok_or_else(|| {
        ApiError::new(
            ErrorKind::ProviderFailure,
            "zone_merkle_proof reply has no proof",
        )
    })?;
    MerkleProof::from_zone_json(proof, leaf_index)
}

pub(crate) struct ZoneTree;

pub(crate) static ZONE: ZoneTree = ZoneTree;

impl TreeSource for ZoneTree {
    fn roots(&self, registry: &CanonicalRegistryId) -> Result<Vec<ZoneRoot>, ApiError> {
        self.roots_with_slashed(registry).map(|(roots, _)| roots)
    }

    fn roots_with_slashed(
        &self,
        registry: &CanonicalRegistryId,
    ) -> Result<(Vec<ZoneRoot>, Vec<[u8; 32]>), ApiError> {
        let mut args = query_args(registry);
        args["windowSize"] = ROOTS_ASKED.into();
        read_roots_with_slashed_reply(&crate::provider::zone_query(
            crate::provider::ZoneMethod::Roots,
            &args,
        )?)
    }

    fn roots_in_range(
        &self,
        registry: &CanonicalRegistryId,
        from_timestamp_ms: u64,
        to_timestamp_ms: u64,
        leading_window: u32,
    ) -> Result<HistoricalRootsReply, ApiError> {
        let mut args = query_args(registry);
        args["fromTimestampMs"] = from_timestamp_ms.into();
        args["toTimestampMs"] = to_timestamp_ms.into();
        args["leadingWindow"] = leading_window.into();
        read_roots_range_reply(&crate::provider::zone_query(
            crate::provider::ZoneMethod::RootsRange,
            &args,
        )?)
    }

    fn merkle_proof(
        &self,
        registry: &CanonicalRegistryId,
        leaf_index: u64,
    ) -> Result<MerkleProof, ApiError> {
        let mut args = query_args(registry);
        args["leafIndex"] = leaf_index.into();
        read_proof_reply(
            &crate::provider::zone_query(crate::provider::ZoneMethod::MerkleProof, &args)?,
            leaf_index,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;
    use crate::test_support::{install_zone, roots_reply, TestTree, TEST_GLOBAL_LOCK};

    type Calls = Arc<Mutex<Vec<(String, Value)>>>;

    /// A fake client module answering for `account` only; other registries
    /// (another test's background refresher) get no_provider.
    fn serve(account: &str, roots: Value, proof: Value) -> Calls {
        let calls: Calls = Arc::default();
        let seen = Arc::clone(&calls);
        let account = account.to_owned();
        install_zone(Some(Box::new(move |method, args| {
            if args["config"] != account.as_str() {
                return Ok(json!({ "kind": "no_provider", "error": "not this test's" }).to_string());
            }
            seen.lock().unwrap().push((method.to_owned(), args.clone()));
            Ok(match method {
                "zone_roots" => roots.clone(),
                _ => proof.clone(),
            }
            .to_string())
        })));
        calls
    }

    #[test]
    fn the_zone_is_asked_with_the_registry_its_peers_and_its_preset_service() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::config::reset_config_for_test();
        let account = "5a".repeat(32);
        let tree = TestTree::new(&[(3, TestTree::leaf(1, 100))]);
        let calls = serve(
            &account,
            roots_reply(&[(tree.root(), false)]),
            tree.proof_reply(3),
        );
        let testnet = crate::registry_id::parse(&format!("logos:testnet:{account}")).unwrap();

        let roots = ZONE.roots(&testnet).expect("roots");
        assert_eq!(
            roots,
            vec![ZoneRoot {
                root: tree.root(),
                has_removal: false
            }]
        );
        let proof = ZONE.merkle_proof(&testnet, 3).expect("proof");
        assert_eq!((proof.leaf_index, proof.root), (3, tree.root()));
        {
            let calls = calls.lock().unwrap();
            let (method, args) = &calls[0];
            assert_eq!(method, "zone_roots");
            assert_eq!(args["config"], account);
            assert_eq!(args["windowSize"], 5);
            assert_eq!(args["bootstrapPeers"].as_array().unwrap().len(), 6);
            assert!(args.get("zonePeerId").is_none());
            assert_eq!(calls[1].0, "zone_merkle_proof");
            assert_eq!(calls[1].1["leafIndex"], 3);
        }

        let local = format!("logos:local:{account}");
        crate::start_impl(
            &json!({
                "epoch_size_sec": 600, "provision": false,
                "registries": [{ "registry_id": local,
                    "allocator": { "bootstrap_peers": ["/ip4/127.0.0.1/tcp/9/p2p/Boot"] },
                    "zone": { "peer_id": "ZonePeer", "multiaddrs": ["/ip4/127.0.0.1/tcp/9100"] } }],
            })
            .to_string(),
        )
        .unwrap();
        calls.lock().unwrap().clear();
        ZONE.roots(&crate::registry_id::parse(&local).unwrap())
            .expect("roots");
        let asked = calls
            .lock()
            .unwrap()
            .iter()
            .find(|(m, _)| m == "zone_roots")
            .map(|(_, a)| a.clone())
            .expect("asked");
        assert_eq!(
            asked["bootstrapPeers"],
            json!(["/ip4/127.0.0.1/tcp/9/p2p/Boot"])
        );
        assert_eq!(asked["zonePeerId"], "ZonePeer");
        assert_eq!(asked["zoneMultiaddrs"], json!(["/ip4/127.0.0.1/tcp/9100"]));

        crate::stop_impl().unwrap();
        crate::worker::reset_for_test();
        install_zone(None);
        crate::config::reset_config_for_test();
    }

    #[test]
    fn a_refusal_is_not_ready_or_a_provider_failure_by_its_kind() {
        let not_ready = json!({ "kind": "not_ready", "error": "no batch carries the leaf yet", "peer_id": "Z" });
        let e = read_proof_reply(&not_ready, 3).err().unwrap();
        assert_eq!(e.kind, ErrorKind::NotReady);
        assert!(
            e.message.contains("(Z) not ready: no batch"),
            "{}",
            e.message
        );
        let e = read_roots_reply(&not_ready).unwrap_err();
        assert_eq!(e.kind, ErrorKind::NotReady);

        let unknown = json!({ "kind": "unknown_membership", "error": "leaf 3 was removed" });
        assert_eq!(
            read_proof_reply(&unknown, 3).err().unwrap().kind,
            ErrorKind::NotReady
        );

        for kind in ["no_provider", "invalid_request", "failed"] {
            let e = read_roots_reply(&json!({ "kind": kind, "error": "x" })).unwrap_err();
            assert_eq!(e.kind, ErrorKind::ProviderFailure, "{kind}");
            assert!(e.message.contains(kind), "{}", e.message);
        }
        assert_eq!(
            read_proof_reply(&json!({ "head": {} }), 3)
                .err()
                .unwrap()
                .kind,
            ErrorKind::ProviderFailure
        );
    }

    #[test]
    fn a_zone_block_needs_a_peer_and_its_addresses() {
        assert_eq!(ZonePeer::from_block(None, "z").unwrap(), None);
        assert_eq!(ZonePeer::from_block(Some(&Value::Null), "z").unwrap(), None);
        assert_eq!(
            ZonePeer::from_block(
                Some(&json!({ "peer_id": " P ", "multiaddrs": ["/m"] })),
                "z"
            )
            .unwrap(),
            Some(ZonePeer {
                peer_id: "P".into(),
                multiaddrs: vec!["/m".into()]
            })
        );
        for (bad, needle) in [
            (json!("P"), "not an object"),
            (json!({ "multiaddrs": ["/m"] }), "peer_id"),
            (json!({ "peer_id": "", "multiaddrs": ["/m"] }), "peer_id"),
            (json!({ "peer_id": "P" }), "multiaddrs is not an array"),
            (
                json!({ "peer_id": "P", "multiaddrs": [] }),
                "multiaddrs is empty",
            ),
            (
                json!({ "peer_id": "P", "multiaddrs": [7] }),
                "multiaddr string",
            ),
            (
                json!({ "peer_id": "P", "multiaddrs": "/m" }),
                "not an array",
            ),
        ] {
            let e = ZonePeer::from_block(Some(&bad), "registries[r].zone").unwrap_err();
            assert_eq!(e.kind, ErrorKind::InvalidArgument, "{bad}");
            assert!(e.message.contains(needle), "{bad}: {}", e.message);
            assert!(e.message.starts_with("registries[r].zone"), "{}", e.message);
        }
    }
}
