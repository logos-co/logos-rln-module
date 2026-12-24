//! The `logos` namespace's tree source: a registry's valid roots, historical roots,
//! and one leaf's Merkle path, asked directly of an RLN zone service
//! (`/logos/rln/zone-query/1.0.0`) over this module's embedded ephemeral loopback libp2p node.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use rln_zone_query::client::{query_with, Answer, Deadline, Node, QueryError, ServicePeer};
use rln_zone_query::{Query, Status, MAX_WINDOW_SIZE, TREE_DEPTH};
use serde_json::Value;

use crate::error::{ApiError, ErrorKind};
use crate::registry_id::{hex_to_bytes32, CanonicalRegistryId};
use crate::tree::{HistoricalRoot, HistoricalRootsReply, MerkleProof, TreeSource, ZoneRoot};

/// The roots asked of the zone: the RFC's window size.
pub(crate) const ROOTS_ASKED: u64 = 5;

/// A zone query replies within this long of the call.
const BUDGET: Duration = Duration::from_millis(8_000);

/// The deadline the query keeps itself, inside `BUDGET`, so that its answer reaches the call
/// before the guard gives up on it.
const QUERY_BUDGET: Duration = Duration::from_millis(7_500);

const LEAVES: u64 = 1 << TREE_DEPTH;

// The zone service that last answered each registry usably, by registry.
type Remembered = Mutex<HashMap<[u8; 32], ServicePeer>>;

#[cfg(not(test))]
fn remembered() -> &'static Remembered {
    static REMEMBERED: std::sync::OnceLock<Remembered> = std::sync::OnceLock::new();
    REMEMBERED.get_or_init(Remembered::default)
}

#[cfg(test)]
fn remembered() -> &'static Remembered {
    thread_local! {
        static REMEMBERED: &'static Remembered = Box::leak(Box::default());
    }
    REMEMBERED.with(|r| *r)
}

fn recall(registry: &[u8; 32]) -> Option<ServicePeer> {
    let held = remembered().lock().unwrap_or_else(|e| e.into_inner());
    held.get(registry).cloned()
}

// What `answer` teaches about `registry`'s services: the one that answered is remembered;
// a preset that did not answer is forgotten.
fn learn(registry: &[u8; 32], preset: Option<&ServicePeer>, answer: &Result<Answer, QueryError>) {
    let mut held = remembered().lock().unwrap_or_else(|e| e.into_inner());
    match answer {
        Ok(a) => {
            held.insert(*registry, a.service.clone());
        }
        Err(_) => {
            if let Some(peer) = preset {
                if held
                    .get(registry)
                    .is_some_and(|r| r.peer_id == peer.peer_id)
                {
                    held.remove(registry);
                }
            }
        }
    }
}

#[cfg(not(test))]
fn within<T: Send + 'static>(
    budget: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    on_worker(budget, f)
}

#[cfg(test)]
fn within<T>(_budget: Duration, f: impl FnOnce() -> T) -> Result<T, String> {
    Ok(f())
}

// `f` on a thread of its own; an error when it has not returned within `budget`. The query
// keeps its own deadline, inside the budget, for every wait it chooses. This guard is for
// the waits the node shim fixes itself (`src/zone_node.cpp`). A thread that overruns ends
// by itself, starting no node call after the query's deadline.
#[cfg_attr(
    test,
    allow(dead_code, reason = "used in production and tested directly")
)]
fn on_worker<T: Send + 'static>(
    budget: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Instant;

    let deadline = Instant::now() + budget;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("rln-zone-query".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| format!("zone query thread: {e}"))?;
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(v) => Ok(v),
        Err(RecvTimeoutError::Timeout) => Err(format!(
            "no zone service answered within {} ms",
            budget.as_millis()
        )),
        Err(RecvTimeoutError::Disconnected) => Err("the zone query ended without an answer".into()),
    }
}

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

/// The bootstrap peers zone queries carry for this registry: its allocator block's,
/// else its network's.
fn bootstrap_peers(registry: &CanonicalRegistryId) -> Vec<String> {
    match crate::config::allocator_for(registry) {
        Some(a) if !a.bootstrap_peers.is_empty() => a.bootstrap_peers,
        _ => crate::allocator_networks::bootstrap_peers(registry),
    }
}

#[cfg(test)]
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
#[cfg(test)]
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
            format!("zone.{method}: {kind}: {error}"),
        ),
    })
}

/// `zone_roots`'s reply, refusal or roots.
#[cfg(test)]
pub(crate) fn read_roots_reply(reply: &Value) -> Result<Vec<ZoneRoot>, ApiError> {
    if let Some(e) = refusal("zone_roots", reply) {
        return Err(e);
    }
    crate::tree::roots_from_zone_json(reply)
}

/// `zone_roots`'s reply: roots and optional `slashed_secrets`.
#[cfg(test)]
pub(crate) fn read_roots_with_slashed_reply(
    reply: &Value,
) -> Result<(Vec<ZoneRoot>, Vec<[u8; 32]>), ApiError> {
    if let Some(e) = refusal("zone_roots", reply) {
        return Err(e);
    }
    Ok((
        crate::tree::roots_from_zone_json(reply)?,
        crate::tree::slashed_secrets_from_zone_json(reply)?,
    ))
}

/// `zone_roots_range`'s reply, refusal or historical roots + `slashed_secrets`.
#[cfg(test)]
pub(crate) fn read_roots_range_reply(reply: &Value) -> Result<HistoricalRootsReply, ApiError> {
    if let Some(e) = refusal("zone_roots_range", reply) {
        return Err(e);
    }
    crate::tree::historical_roots_from_zone_json(reply)
}

/// `zone_merkle_proof`'s reply, refusal or proof, for the leaf that was asked.
#[cfg(test)]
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

#[cfg(test)]
fn installed_zone_query(method: &str, args: &Value) -> Option<Result<Value, ApiError>> {
    let guard = crate::util::lock(&crate::test_support::INSTALLED_ZONE);
    let zone = guard.as_ref()?;
    Some(zone(method, args).and_then(|raw| {
        serde_json::from_str(&raw).map_err(|e| {
            ApiError::new(
                ErrorKind::ProviderFailure,
                format!("zone.{method} reply parse: {e}"),
            )
        })
    }))
}

fn registry_bytes(registry: &CanonicalRegistryId) -> Result<[u8; 32], ApiError> {
    if let Some(bytes) = hex_to_bytes32(&registry.account) {
        return Ok(bytes);
    }
    let canonical = rln_zone_query::canonical_account(&registry.account).map_err(|e| {
        ApiError::new(
            ErrorKind::InvalidArgument,
            format!("zone registry config: {e}"),
        )
    })?;
    hex_to_bytes32(&canonical).ok_or_else(|| {
        ApiError::new(
            ErrorKind::InvalidArgument,
            format!(
                "zone registry config '{}' is not 32 bytes",
                registry.account
            ),
        )
    })
}

fn ask_direct(
    method: &str,
    registry: &CanonicalRegistryId,
    question: Query,
) -> Result<Answer, ApiError> {
    let reg_bytes = registry_bytes(registry)?;
    let peers = bootstrap_peers(registry);
    let configured_peer = crate::config::zone_peer_for(registry).map(|z| ServicePeer {
        peer_id: z.peer_id,
        multiaddrs: z.multiaddrs,
    });
    let answered = within(BUDGET, move || {
        let deadline = Deadline::after(QUERY_BUDGET);
        let preset = configured_peer.or_else(|| recall(&reg_bytes));
        let node = Node {
            bootstrap_peers: &peers,
        };
        let answer = query_with(
            &crate::zone_node::call,
            &node,
            &reg_bytes,
            &question,
            preset.as_ref(),
            deadline,
        );
        learn(&reg_bytes, preset.as_ref(), &answer);
        answer
    });
    match answered {
        Ok(Ok(answer)) => match answer.response.status {
            Status::Ok => Ok(answer),
            Status::NotReady => {
                let peer_id = &answer.service.peer_id;
                let msg = answer
                    .response
                    .message
                    .as_deref()
                    .unwrap_or("zone not ready");
                Err(ApiError::new(
                    ErrorKind::NotReady,
                    format!("RLN zone ({peer_id}) not ready: {msg}"),
                ))
            }
            Status::UnknownMembership => {
                let peer_id = &answer.service.peer_id;
                let msg = answer
                    .response
                    .message
                    .as_deref()
                    .unwrap_or("unknown membership");
                Err(ApiError::new(
                    ErrorKind::NotReady,
                    format!("RLN zone ({peer_id}) holds no membership at that leaf yet: {msg}"),
                ))
            }
            status => {
                let msg = answer.response.message.as_deref().unwrap_or("");
                Err(ApiError::new(
                    ErrorKind::ProviderFailure,
                    format!("zone.{method}: {}: {msg}", status.as_str()),
                ))
            }
        },
        Ok(Err(QueryError { error, .. })) => Err(ApiError::new(
            ErrorKind::ProviderFailure,
            format!("zone.{method}: no_provider: {error}"),
        )),
        Err(e) => Err(ApiError::new(
            ErrorKind::ProviderFailure,
            format!("zone.{method}: no_provider: {e}"),
        )),
    }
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
        #[cfg(test)]
        {
            let mut args = query_args(registry);
            args["windowSize"] = ROOTS_ASKED.into();
            if let Some(res) = installed_zone_query("zone_roots", &args) {
                return read_roots_with_slashed_reply(&res?);
            }
        }
        let window_size = u32::try_from(ROOTS_ASKED)
            .unwrap_or(MAX_WINDOW_SIZE)
            .min(MAX_WINDOW_SIZE);
        let answer = ask_direct("zone_roots", registry, Query::Roots { window_size })?;
        let roots = answer
            .response
            .roots
            .into_iter()
            .map(|r| ZoneRoot {
                root: r.root,
                has_removal: r.has_removal,
            })
            .collect();
        Ok((roots, answer.response.slashed_secrets))
    }

    fn roots_in_range(
        &self,
        registry: &CanonicalRegistryId,
        from_timestamp_ms: u64,
        to_timestamp_ms: u64,
        leading_window: u32,
    ) -> Result<HistoricalRootsReply, ApiError> {
        if from_timestamp_ms > to_timestamp_ms {
            return Err(ApiError::new(
                ErrorKind::InvalidArgument,
                "fromTimestampMs must be less than or equal to toTimestampMs",
            ));
        }
        #[cfg(test)]
        {
            let mut args = query_args(registry);
            args["fromTimestampMs"] = from_timestamp_ms.into();
            args["toTimestampMs"] = to_timestamp_ms.into();
            args["leadingWindow"] = leading_window.into();
            if let Some(res) = installed_zone_query("zone_roots_range", &args) {
                return read_roots_range_reply(&res?);
            }
        }
        let answer = ask_direct(
            "zone_roots_range",
            registry,
            Query::RootsInRange {
                from_timestamp_ms,
                to_timestamp_ms,
                leading_window: leading_window.min(MAX_WINDOW_SIZE),
            },
        )?;
        let resp = answer.response;
        let roots = resp
            .historical_roots
            .into_iter()
            .map(|r| HistoricalRoot {
                root: r.root,
                to_lez_block_id: r.to_lez_block_id,
                from_timestamp_ms: r.from_timestamp_ms,
                to_timestamp_ms: r.to_timestamp_ms,
                has_removal: r.has_removal,
                finalized: r.finalized,
            })
            .collect();
        Ok(HistoricalRootsReply {
            roots,
            truncated: resp.truncated,
            slashed_secrets: resp.slashed_secrets,
            head_timestamp_ms: resp.head.map(|h| h.lez_timestamp_ms),
        })
    }

    fn merkle_proof(
        &self,
        registry: &CanonicalRegistryId,
        leaf_index: u64,
    ) -> Result<MerkleProof, ApiError> {
        if leaf_index >= LEAVES {
            return Err(ApiError::new(
                ErrorKind::InvalidArgument,
                format!("leafIndex must be 0 to {}", LEAVES - 1),
            ));
        }
        #[cfg(test)]
        {
            let mut args = query_args(registry);
            args["leafIndex"] = leaf_index.into();
            if let Some(res) = installed_zone_query("zone_merkle_proof", &args) {
                return read_proof_reply(&res?, leaf_index);
            }
        }
        let answer = ask_direct(
            "zone_merkle_proof",
            registry,
            Query::MerkleProof { leaf_index },
        )?;
        let p = answer.response.proof.ok_or_else(|| {
            ApiError::new(
                ErrorKind::ProviderFailure,
                "zone_merkle_proof reply has no proof",
            )
        })?;
        Ok(MerkleProof {
            leaf_index,
            leaf: p.rate_commitment,
            root: p.root,
            path_elements: p.path_elements,
            path_indices: p.identity_path_index,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rln_zone_query::{
        handle_request, service_data, Head, HistoricalRoot as WireHistoricalRoot, Proof,
        Settlement, SourceError, ZoneHistoricalRoots, ZoneProof, ZoneRoot as WireZoneRoot,
        ZoneRoots, ZoneSource, PROTOCOL_ID,
    };
    use serde_json::json;

    use super::*;
    use crate::test_support::{install_zone, roots_reply, TestTree, TEST_GLOBAL_LOCK};
    use crate::zone_node;

    type Calls = Arc<Mutex<Vec<(String, Value)>>>;

    /// A fake zone hook answering for `account` only; other registries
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

    fn clear_remembered() {
        remembered().lock().unwrap().clear();
    }

    struct DirectZone {
        registry: [u8; 32],
        roots: Vec<WireZoneRoot>,
        historical_roots: Vec<WireHistoricalRoot>,
        slashed_secrets: Vec<[u8; 32]>,
        truncated: bool,
        proof: Result<Proof, SourceError>,
    }

    impl ZoneSource for DirectZone {
        fn registry(&self) -> [u8; 32] {
            self.registry
        }

        fn roots(&self, _window: u32) -> Result<ZoneRoots, SourceError> {
            Ok(ZoneRoots {
                roots: self.roots.clone(),
                slashed_secrets: self.slashed_secrets.clone(),
                head: Head {
                    lez_block_id: 90,
                    lez_timestamp_ms: 1_800_000_000_000,
                    root: [0xEE; 32],
                },
            })
        }

        fn merkle_proof(&self, _leaf_index: u64) -> Result<ZoneProof, SourceError> {
            self.proof.clone().map(|proof| ZoneProof {
                proof,
                head: Head {
                    lez_block_id: 90,
                    lez_timestamp_ms: 1_800_000_000_000,
                    root: [0xEE; 32],
                },
            })
        }

        fn roots_in_range(
            &self,
            _from_timestamp_ms: u64,
            _to_timestamp_ms: u64,
            _leading_window: u32,
            _limit: u32,
        ) -> Result<ZoneHistoricalRoots, SourceError> {
            Ok(ZoneHistoricalRoots {
                roots: self.historical_roots.clone(),
                truncated: self.truncated,
                slashed_secrets: self.slashed_secrets.clone(),
                head: Head {
                    lez_block_id: 90,
                    lez_timestamp_ms: 1_800_000_000_000,
                    root: [0xEE; 32],
                },
            })
        }
    }

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let a = u32::from(chunk[0]);
            let b = chunk.get(1).copied().map_or(0, u32::from);
            let c = chunk.get(2).copied().map_or(0, u32::from);
            let triple = (a << 16) | (b << 8) | c;
            out.push(TABLE[((triple >> 18) & 63) as usize] as char);
            out.push(TABLE[((triple >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn b64_decode(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0u32;
        for b in s.bytes() {
            if b == b'=' {
                break;
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("bad base64 byte {b}"),
            };
            buf = (buf << 6) | u32::from(val);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xff) as u8);
            }
        }
        out
    }

    fn install_direct_network(
        registry: [u8; 32],
        found: &[&str],
        serving: Vec<(&'static str, DirectZone)>,
    ) {
        let scope = crate::registry_id::bytes_to_hex(&registry);
        let data = service_data(&[(scope.as_str(), "")]).unwrap();
        let records: Value = found
            .iter()
            .map(|peer| {
                json!({
                    "peerId": peer,
                    "seqNo": 1,
                    "addrs": ["/ip4/127.0.0.1/tcp/9100"],
                    "services": [{ "id": PROTOCOL_ID, "data": b64_encode(data.as_bytes()) }],
                })
            })
            .collect();
        zone_node::fake::install(Box::new(move |method, args, _wait| match method {
            "createNode" | "start" | "discoRegisterInterest" => Ok(json!(true)),
            "connectedPeers" => Ok(json!(["P0"])),
            "discoLookup" => Ok(records.clone()),
            "protocolRequest" => {
                let a: Value = serde_json::from_str(args[0].as_str().unwrap()).unwrap();
                assert_eq!(a["proto"], PROTOCOL_ID);
                let peer = a["peerId"].as_str().unwrap();
                let Some((_, zone)) = serving.iter().find(|(p, _)| *p == peer) else {
                    return Err("protocolRequest: dial failed".into());
                };
                let frame = b64_decode(a["requestB64"].as_str().unwrap());
                let resp = handle_request(&frame, zone);
                Ok(json!({ "responseB64": b64_encode(&resp) }))
            }
            m => Err(format!("unscripted {m}")),
        }));
    }

    fn asked_peer_ids() -> Vec<String> {
        zone_node::fake::calls()
            .into_iter()
            .filter(|(m, _, _)| m == "protocolRequest")
            .map(|(_, args, _)| {
                let a: Value = serde_json::from_str(args[0].as_str().unwrap()).unwrap();
                a["peerId"].as_str().unwrap().to_owned()
            })
            .collect()
    }

    fn ready_direct_zone(registry: [u8; 32], root_byte: u8) -> DirectZone {
        let mut bits = vec![0u8; TREE_DEPTH];
        bits[0] = 1;
        bits[2] = 1;
        DirectZone {
            registry,
            roots: vec![
                WireZoneRoot {
                    root: [root_byte; 32],
                    to_lez_block_id: 20,
                    has_removal: false,
                    settlement: Settlement::Adopted,
                    superseded: false,
                },
                WireZoneRoot {
                    root: [root_byte - 1; 32],
                    to_lez_block_id: 19,
                    has_removal: true,
                    settlement: Settlement::Finalized,
                    superseded: false,
                },
            ],
            historical_roots: vec![
                WireHistoricalRoot {
                    root: [root_byte; 32],
                    to_lez_block_id: 20,
                    from_timestamp_ms: 5_000,
                    to_timestamp_ms: 10_000,
                    has_removal: false,
                    finalized: false,
                },
                WireHistoricalRoot {
                    root: [root_byte - 1; 32],
                    to_lez_block_id: 19,
                    from_timestamp_ms: 2_000,
                    to_timestamp_ms: 5_000,
                    has_removal: true,
                    finalized: true,
                },
            ],
            slashed_secrets: vec![[0x42; 32]],
            truncated: false,
            proof: Ok(Proof {
                root: [root_byte; 32],
                to_lez_block_id: 20,
                rate_commitment: [0x9E; 32],
                path_elements: (1..=TREE_DEPTH as u8).map(|i| [i; 32]).collect(),
                identity_path_index: bits,
            }),
        }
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
    fn direct_zone_query_remembers_peer_respects_preset_and_fails_over() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        install_zone(None);
        crate::config::reset_config_for_test();
        clear_remembered();

        let reg_bytes = [0x5Au8; 32];
        let account = crate::registry_id::bytes_to_hex(&reg_bytes);
        let testnet = crate::registry_id::parse(&format!("logos:testnet:{account}")).unwrap();

        // 1. First query discovers peer B (skipping unreachable A) and remembers B.
        install_direct_network(
            reg_bytes,
            &["A", "B"],
            vec![("B", ready_direct_zone(reg_bytes, 0x08))],
        );
        let (roots, slashed) = ZONE.roots_with_slashed(&testnet).expect("discovered roots");
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].root, [0x08; 32]);
        assert!(roots[1].has_removal);
        assert_eq!(slashed, vec![[0x42; 32]]);
        assert_eq!(asked_peer_ids(), ["A", "B"]);
        assert!(zone_node::fake::methods()
            .iter()
            .any(|m| m == "discoLookup"));

        // 2. Second query reuses remembered peer B directly without running discovery.
        install_direct_network(
            reg_bytes,
            &["A", "B"],
            vec![("B", ready_direct_zone(reg_bytes, 0x08))],
        );
        let proof = ZONE.merkle_proof(&testnet, 5).expect("remembered proof");
        assert_eq!(proof.root, [0x08; 32]);
        assert_eq!(asked_peer_ids(), ["B"]);
        assert!(!zone_node::fake::methods()
            .iter()
            .any(|m| m.starts_with("disco")));

        // 3. Configured preset peer takes precedence over remembered peer B.
        let local_id = format!("logos:local:{account}");
        let local = crate::registry_id::parse(&local_id).unwrap();
        crate::config::install(crate::config::ModuleConfig {
            epoch_size_sec: 600,
            max_epoch_gap: 1,
            registries: vec![local.canonical.clone()],
            per_registry: std::collections::BTreeMap::from([(
                local.canonical.clone(),
                crate::config::RegistryConfig {
                    epoch_size_sec: 600,
                    max_epoch_gap: 1,
                    rate_limit: 100,
                    provision: None,
                    allocator: crate::delegated::DelegatedOptions::from_allocator_block(
                        Some(&json!({ "bootstrap_peers": ["/ip4/127.0.0.1/tcp/9/p2p/Boot"] })),
                        "test",
                    )
                    .unwrap(),
                    zone: Some(ZonePeer {
                        peer_id: "Preset".into(),
                        multiaddrs: vec!["/ip4/127.0.0.1/tcp/9101".into()],
                    }),
                },
            )]),
        });
        install_direct_network(
            reg_bytes,
            &["B"],
            vec![
                ("Preset", ready_direct_zone(reg_bytes, 0x0A)),
                ("B", ready_direct_zone(reg_bytes, 0x08)),
            ],
        );
        let preset_roots = ZONE.roots(&local).expect("preset roots");
        assert_eq!(preset_roots[0].root, [0x0A; 32]);
        assert_eq!(asked_peer_ids(), ["Preset"]);

        // 4. Dead remembered peer fails over to discovery and replaces the remembered peer.
        crate::config::reset_config_for_test();
        install_direct_network(
            reg_bytes,
            &["C"],
            vec![("C", ready_direct_zone(reg_bytes, 0x0C))],
        );
        let failover_roots = ZONE.roots(&testnet).expect("failover roots");
        assert_eq!(failover_roots[0].root, [0x0C; 32]);
        assert_eq!(asked_peer_ids(), ["Preset", "C"]);

        // 5. If remembered peer dies and discovery finds nobody, it is forgotten.
        install_direct_network(reg_bytes, &[], vec![]);
        let err = ZONE.roots(&testnet).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ProviderFailure);
        assert_eq!(asked_peer_ids(), ["C"]);
        assert_eq!(recall(&reg_bytes), None);

        zone_node::fake::clear();
        clear_remembered();
        crate::config::reset_config_for_test();
    }

    #[test]
    fn direct_zone_roots_in_range_and_refusals_work_end_to_end() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        install_zone(None);
        crate::config::reset_config_for_test();
        clear_remembered();

        let reg_bytes = [0x6Bu8; 32];
        let account = crate::registry_id::bytes_to_hex(&reg_bytes);
        let testnet = crate::registry_id::parse(&format!("logos:testnet:{account}")).unwrap();

        install_direct_network(
            reg_bytes,
            &["H"],
            vec![("H", ready_direct_zone(reg_bytes, 0x09))],
        );
        let hist = ZONE
            .roots_in_range(&testnet, 2_000, 10_000, 5)
            .expect("roots_in_range");
        assert_eq!(hist.roots.len(), 2);
        assert_eq!(hist.roots[0].root, [0x09; 32]);
        assert!(!hist.roots[0].finalized);
        assert!(hist.roots[1].finalized);
        assert!(hist.roots[1].has_removal);
        assert!(!hist.truncated);
        assert_eq!(hist.slashed_secrets, vec![[0x42; 32]]);
        assert_eq!(hist.head_timestamp_ms, Some(1_800_000_000_000));

        // Unknown membership maps to NotReady.
        let mut missing = ready_direct_zone(reg_bytes, 0x09);
        missing.proof = Err(SourceError::UnknownMembership("leaf 5 was removed".into()));
        install_direct_network(reg_bytes, &["H"], vec![("H", missing)]);
        let err = ZONE.merkle_proof(&testnet, 5).err().unwrap();
        assert_eq!(err.kind, ErrorKind::NotReady);
        assert!(
            err.message.contains("leaf 5 was removed"),
            "{}",
            err.message
        );

        // Inverted range rejected locally before any I/O.
        let err = ZONE.roots_in_range(&testnet, 10_000, 2_000, 5).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);

        zone_node::fake::clear();
        clear_remembered();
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
