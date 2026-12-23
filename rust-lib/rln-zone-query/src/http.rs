//! The RLN zone's HTTP JSON API (logos-rln-membership-zone `src/http.rs`, zone v3 through
//! `40e1ded`) as a `ZoneSource`: `GET /roots/{window_size}?registry=<hex>`,
//! `GET /roots/history?...`, and `GET /merkle_proof/{leaf_index}?registry=<hex>`.
//! 32-byte values are little-endian hex; every key of a zone body is present, `null` when it
//! does not apply. Both bodies state the zone's tree `depth`; one other than `TREE_DEPTH` is
//! refused. The transport is a `HttpGet`; `UreqGet` (feature `http`) is the real one.

use std::time::Duration;

use serde_json::Value;

use crate::source::{
    Settlement, SourceError, ZoneHistoricalRoots, ZoneProof, ZoneRoot, ZoneRoots, ZoneSource,
};
use crate::wire::{Head, HistoricalRoot, Proof};
use crate::{MAX_HISTORY_ROOTS, MAX_SLASHED_SECRETS, TREE_DEPTH};

/// A zone whose head block is older than this is stale: `not_ready`.
pub const DEFAULT_MAX_HEAD_AGE_MS: u64 = 15 * 60 * 1000;

/// Per-request HTTP timeout used by `UreqGet`.
pub const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Roots asked of the zone beyond the window, for the pending ones the window skips.
pub const PENDING_SLACK: u32 = 16;

/// The most roots `/roots/{window_size}` serves on the zone (`MAX_ROOTS_WINDOW`).
pub const MAX_ROOTS_WINDOW: u32 = 100;

/// The largest zone reply read.
pub const MAX_REPLY_BYTES: u64 = 4 << 20;

pub trait HttpGet: Send + Sync {
    /// `GET <base><path>`: the status and body of any reply, or why none came.
    fn get(&self, path: &str) -> Result<(u16, Vec<u8>), String>;
}

impl<F> HttpGet for F
where
    F: Fn(&str) -> Result<(u16, Vec<u8>), String> + Send + Sync,
{
    fn get(&self, path: &str) -> Result<(u16, Vec<u8>), String> {
        self(path)
    }
}

pub struct HttpZone<G> {
    registry: [u8; 32],
    get: G,
    max_head_age_ms: Option<u64>,
    now_ms: fn() -> u64,
}

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn not_ready(message: String) -> SourceError {
    SourceError::NotReady(message)
}

impl<G: HttpGet> HttpZone<G> {
    pub fn with_transport(registry: [u8; 32], get: G) -> Self {
        HttpZone {
            registry,
            get,
            max_head_age_ms: Some(DEFAULT_MAX_HEAD_AGE_MS),
            now_ms: wall_clock_ms,
        }
    }

    /// `None` serves a zone however old its head.
    pub fn max_head_age_ms(mut self, max: Option<u64>) -> Self {
        self.max_head_age_ms = max;
        self
    }

    pub fn clock(mut self, now_ms: fn() -> u64) -> Self {
        self.now_ms = now_ms;
        self
    }

    fn get_json(&self, path: &str) -> Result<(u16, Option<Value>), SourceError> {
        let (status, body) = self
            .get
            .get(path)
            .map_err(|e| not_ready(format!("zone: GET {path}: {e}")))?;
        Ok((status, serde_json::from_slice(&body).ok()))
    }

    fn fresh(&self, head: &Head) -> Result<(), SourceError> {
        if head.lez_block_id == 0 {
            return Err(not_ready("the zone has applied no LEZ block yet".into()));
        }
        if let Some(max) = self.max_head_age_ms {
            let age = (self.now_ms)().saturating_sub(head.lez_timestamp_ms);
            if age > max {
                return Err(not_ready(format!(
                    "the zone's head, LEZ block {}, is {} s old (stale past {} s)",
                    head.lez_block_id,
                    age / 1000,
                    max / 1000
                )));
            }
        }
        Ok(())
    }
}

fn zone_error(body: Option<&Value>) -> Option<&str> {
    body?.get("error")?.as_str()
}

impl<G: HttpGet> ZoneSource for HttpZone<G> {
    fn registry(&self) -> [u8; 32] {
        self.registry
    }

    fn roots(&self, window: u32) -> Result<ZoneRoots, SourceError> {
        let count = window.saturating_add(PENDING_SLACK).min(MAX_ROOTS_WINDOW);
        let path = format!("/roots/{count}?registry={}", hex::encode(self.registry));
        let (status, body) = self.get_json(&path)?;
        let body = match (status, body) {
            (200, Some(body)) => body,
            (200, None) => return Err(not_ready(format!("zone: GET {path}: not JSON"))),
            (status, body) => {
                return Err(not_ready(format!(
                    "zone: GET {path}: HTTP {status}{}",
                    zone_error(body.as_ref())
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                )))
            }
        };
        let roots =
            roots_from_json(&body).map_err(|e| not_ready(format!("zone: GET {path}: {e}")))?;
        self.fresh(&roots.head)?;
        Ok(roots)
    }

    fn merkle_proof(&self, leaf_index: u64) -> Result<ZoneProof, SourceError> {
        let path = format!(
            "/merkle_proof/{leaf_index}?registry={}",
            hex::encode(self.registry)
        );
        let (status, body) = self.get_json(&path)?;
        let body = match (status, body) {
            (200, Some(body)) => body,
            (200, None) => return Err(not_ready(format!("zone: GET {path}: not JSON"))),
            (404, body) => {
                return Err(match zone_error(body.as_ref()) {
                    Some(e) => SourceError::UnknownMembership(format!("leaf {leaf_index}: {e}")),
                    None => not_ready(format!(
                        "zone: GET {path}: HTTP 404 without the zone's error body"
                    )),
                })
            }
            (status, body) => {
                return Err(not_ready(format!(
                    "zone: GET {path}: HTTP {status}{}",
                    zone_error(body.as_ref())
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                )))
            }
        };
        let (head, proof) = proof_from_json(&body, leaf_index)
            .map_err(|e| not_ready(format!("zone: GET {path}: {e}")))?;
        self.fresh(&head)?;
        Ok(ZoneProof {
            proof: proof?,
            head,
        })
    }

    fn roots_in_range(
        &self,
        from_timestamp_ms: u64,
        to_timestamp_ms: u64,
        leading_window: u32,
        limit: u32,
    ) -> Result<ZoneHistoricalRoots, SourceError> {
        let limit = limit.min(MAX_HISTORY_ROOTS);
        let path = format!(
            "/roots/history?registry={}&from_ms={from_timestamp_ms}&to_ms={to_timestamp_ms}&window={leading_window}&limit={limit}",
            hex::encode(self.registry)
        );
        let (status, body) = self.get_json(&path)?;
        let body = match (status, body) {
            (200, Some(body)) => body,
            (200, None) => return Err(not_ready(format!("zone: GET {path}: not JSON"))),
            (status, body) => {
                return Err(not_ready(format!(
                    "zone: GET {path}: HTTP {status}{}",
                    zone_error(body.as_ref())
                        .map(|e| format!(": {e}"))
                        .unwrap_or_default()
                )))
            }
        };
        let zone = roots_history_from_json(&body)
            .map_err(|e| not_ready(format!("zone: GET {path}: {e}")))?;
        self.fresh(&zone.head)?;
        Ok(zone)
    }
}

fn hex32(v: Option<&Value>, what: &str) -> Result<[u8; 32], String> {
    v.and_then(Value::as_str)
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| format!("{what}: expected 32-byte hex"))
}

fn uint(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{key}: expected an unsigned integer"))
}

/// The tree `depth` a zone body states, which must be this crate's.
fn depth(v: &Value, at: &str) -> Result<(), String> {
    let depth = uint(v, "depth").map_err(|e| format!("{at}{e}"))?;
    if depth != TREE_DEPTH as u64 {
        return Err(format!(
            "{at}depth: the zone's tree is depth {depth}; this release proves at depth {TREE_DEPTH}"
        ));
    }
    Ok(())
}

fn array<'a>(v: &'a Value, key: &str) -> Result<&'a [Value], String> {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| format!("{key}: expected an array"))
}

/// The `head` of a zone body.
pub fn head_from_json(body: &Value) -> Result<Head, String> {
    let head = body.get("head").ok_or("no head")?;
    Ok(Head {
        lez_block_id: uint(head, "lez_block_id").map_err(|e| format!("head.{e}"))?,
        lez_timestamp_ms: uint(head, "lez_timestamp_ms").map_err(|e| format!("head.{e}"))?,
        root: hex32(head.get("root"), "head.root")?,
    })
}

/// One entry of `/roots`: a run of batches carrying one root, the producing batch first.
/// The root is served from the batches that are adopted or finalized and not superseded;
/// its block is the newest such batch's.
fn root_from_run(run: &Value) -> Result<ZoneRoot, String> {
    let root = hex32(run.get("root"), "root")?;
    let batches = array(run, "batches")?;
    if batches.is_empty() {
        return Err("batches: empty".into());
    }
    let mut settlement = Settlement::Pending;
    let mut superseded = true;
    let mut has_removal = false;
    let mut to_valid: Option<u64> = None;
    for (j, b) in batches.iter().enumerate() {
        let at = |e: String| format!("batches[{j}].{e}");
        let status = match b.get("channel_status").and_then(Value::as_str) {
            Some("pending") => Settlement::Pending,
            Some("adopted") => Settlement::Adopted,
            Some("finalized") => Settlement::Finalized,
            Some(other) => return Err(at(format!("channel_status: unknown {other:?}"))),
            None => return Err(at("channel_status: expected a string".into())),
        };
        let batch_superseded = match b.get("superseded") {
            None => false,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| at("superseded: expected a boolean".into()))?,
        };
        if let Some(batch_root) = b.get("root") {
            if hex32(Some(batch_root), "root").map_err(at)? != root {
                return Err(at("root: not the root of its entry".into()));
            }
        }
        let to = uint(b, "to_lez_block_id").map_err(at)?;
        for (k, change) in array(b, "changes").map_err(at)?.iter().enumerate() {
            match change.get("kind").and_then(Value::as_str) {
                Some("insert") => {}
                Some("remove") => has_removal = true,
                _ => return Err(at(format!("changes[{k}].kind: expected insert or remove"))),
            }
        }
        if batch_superseded {
            continue;
        }
        superseded = false;
        settlement = settlement.max(status);
        if status != Settlement::Pending {
            to_valid = Some(to_valid.map_or(to, |t| t.max(to)));
        }
    }
    Ok(ZoneRoot {
        root,
        to_lez_block_id: match to_valid {
            Some(to) => to,
            None => uint(run, "to_lez_block_id")?,
        },
        has_removal,
        settlement,
        superseded,
    })
}

fn slashed_secrets_from_json(body: &Value) -> Result<Vec<[u8; 32]>, String> {
    let Some(slashed) = body.get("slashed") else {
        return Ok(Vec::new());
    };
    let entries = slashed
        .as_array()
        .ok_or_else(|| "slashed: expected an array".to_owned())?;
    let mut out = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let Some(secret_val) = entry.get("identity_secret") else {
            continue;
        };
        if secret_val.is_null() {
            continue;
        }
        let secret = hex32(Some(secret_val), &format!("slashed[{i}].identity_secret"))?;
        if secret == [0; 32] || out.contains(&secret) {
            continue;
        }
        if out.len() >= MAX_SLASHED_SECRETS {
            break;
        }
        out.push(secret);
    }
    Ok(out)
}

/// The `/roots/{window_size}` body.
pub fn roots_from_json(body: &Value) -> Result<ZoneRoots, String> {
    let head = head_from_json(body)?;
    depth(body, "")?;
    let roots = array(body, "roots")?
        .iter()
        .enumerate()
        .map(|(i, run)| root_from_run(run).map_err(|e| format!("roots[{i}].{e}")))
        .collect::<Result<_, _>>()?;
    let slashed_secrets = slashed_secrets_from_json(body)?;
    Ok(ZoneRoots {
        roots,
        slashed_secrets,
        head,
    })
}

fn historical_root_from_json(entry: &Value) -> Result<HistoricalRoot, String> {
    let root = hex32(entry.get("root"), "root")?;
    let to_lez_block_id = uint(entry, "to_lez_block_id")?;
    let from_timestamp_ms = uint(entry, "from_timestamp_ms")?;
    let to_timestamp_ms = uint(entry, "to_timestamp_ms")?;
    if from_timestamp_ms > to_timestamp_ms {
        return Err("from_timestamp_ms is after to_timestamp_ms".into());
    }
    let has_removal = entry
        .get("has_removal")
        .and_then(Value::as_bool)
        .ok_or_else(|| "has_removal: expected a boolean".to_owned())?;
    let finalized = match entry.get("channel_status").and_then(Value::as_str) {
        Some("finalized") => true,
        Some("adopted") => false,
        Some(other) => return Err(format!("channel_status: unexpected {other:?}")),
        None => return Err("channel_status: expected a string".into()),
    };
    Ok(HistoricalRoot {
        root,
        to_lez_block_id,
        from_timestamp_ms,
        to_timestamp_ms,
        has_removal,
        finalized,
    })
}

/// The `/roots/history` body.
pub fn roots_history_from_json(body: &Value) -> Result<ZoneHistoricalRoots, String> {
    let head = head_from_json(body)?;
    depth(body, "")?;
    let truncated = match body.get("truncated") {
        None => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| "truncated: expected a boolean".to_owned())?,
    };
    let roots = array(body, "roots")?
        .iter()
        .enumerate()
        .map(|(i, entry)| historical_root_from_json(entry).map_err(|e| format!("roots[{i}].{e}")))
        .collect::<Result<_, _>>()?;
    let slashed_secrets = slashed_secrets_from_json(body)?;
    Ok(ZoneHistoricalRoots {
        roots,
        truncated,
        slashed_secrets,
        head,
    })
}

/// Why a membership's leaf left the tree (`in_tree` false): its `ended` (`slash`, `erase`), or
/// the expiry step when it has none.
fn removed_by(body: &Value) -> Result<&str, String> {
    match body.get("ended") {
        Some(Value::Null) => Ok("expired"),
        Some(Value::String(why)) if why == "slash" || why == "erase" => Ok(why),
        _ => Err("ended: expected slash, erase or null".into()),
    }
}

/// The `/merkle_proof/{leaf_index}` body: the membership at the LEZ head with its path under
/// `proof`, `null` while no valid batch carries the leaf (`in_tree` true) or once the leaf left
/// the tree (`in_tree` false: slashed, erased or expired).
pub fn proof_from_json(
    body: &Value,
    leaf_index: u64,
) -> Result<(Head, Result<Proof, SourceError>), String> {
    let head = head_from_json(body)?;
    let at = body.get("leaf_index").and_then(Value::as_u64);
    if at != Some(leaf_index) {
        return Err(format!(
            "leaf_index: the body is of {}, not of leaf {leaf_index}",
            at.map_or("no leaf".to_string(), |at| format!("leaf {at}"))
        ));
    }
    let proof = match body.get("proof") {
        None => return Err("no proof".into()),
        Some(Value::Null) => {
            let in_tree = body
                .get("in_tree")
                .and_then(Value::as_bool)
                .ok_or("in_tree: expected a boolean")?;
            return Ok((
                head,
                Err(if in_tree {
                    not_ready(format!("leaf {leaf_index} is in no valid batch yet"))
                } else {
                    SourceError::UnknownMembership(format!(
                        "leaf {leaf_index} was removed ({})",
                        removed_by(body)?
                    ))
                }),
            ));
        }
        Some(p) => p,
    };
    depth(proof, "proof.")?;
    let path_elements = array(proof, "path_elements")
        .map_err(|e| format!("proof.{e}"))?
        .iter()
        .map(|e| hex32(Some(e), "proof.path_elements[]"))
        .collect::<Result<_, _>>()?;
    let identity_path_index = array(proof, "identity_path_index")
        .map_err(|e| format!("proof.{e}"))?
        .iter()
        .map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
        .collect::<Option<_>>()
        .ok_or("proof.identity_path_index: expected bytes")?;
    Ok((
        head,
        Ok(Proof {
            root: hex32(proof.get("root"), "proof.root")?,
            to_lez_block_id: uint(proof, "to_lez_block_id").map_err(|e| format!("proof.{e}"))?,
            rate_commitment: hex32(proof.get("rate_commitment"), "proof.rate_commitment")?,
            path_elements,
            identity_path_index,
        }),
    ))
}

#[cfg(feature = "http")]
pub use transport::UreqGet;

#[cfg(feature = "http")]
mod transport {
    use std::io::Read;

    use super::{HttpGet, HttpZone, HTTP_REQUEST_TIMEOUT, MAX_REPLY_BYTES};

    pub struct UreqGet {
        base: String,
        agent: ureq::Agent,
    }

    impl UreqGet {
        pub fn new(base_url: &str) -> Self {
            UreqGet {
                base: base_url.trim_end_matches('/').to_owned(),
                agent: ureq::AgentBuilder::new()
                    .timeout(HTTP_REQUEST_TIMEOUT)
                    .build(),
            }
        }
    }

    impl HttpGet for UreqGet {
        fn get(&self, path: &str) -> Result<(u16, Vec<u8>), String> {
            let reply = match self.agent.get(&format!("{}{path}", self.base)).call() {
                Ok(reply) | Err(ureq::Error::Status(_, reply)) => reply,
                Err(e) => return Err(e.to_string()),
            };
            let status = reply.status();
            let mut body = Vec::new();
            reply
                .into_reader()
                .take(MAX_REPLY_BYTES + 1)
                .read_to_end(&mut body)
                .map_err(|e| format!("read: {e}"))?;
            if body.len() as u64 > MAX_REPLY_BYTES {
                return Err(format!("the reply is over {MAX_REPLY_BYTES} bytes"));
            }
            Ok((status, body))
        }
    }

    impl HttpZone<UreqGet> {
        /// The zone at `base_url` (`http://host:port`), serving `registry`.
        pub fn new(base_url: &str, registry: [u8; 32]) -> Self {
            Self::with_transport(registry, UreqGet::new(base_url))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::source::tests::{path_of_5, REGISTRY};
    use crate::source::valid_window;
    use crate::wire::{Query, Request, Response, Status};
    use crate::{handle_request, PROTOCOL_VERSION};

    pub(crate) const ROOTS: &str = include_str!("../fixtures/roots.json");
    pub(crate) const PROOF: &str = include_str!("../fixtures/merkle_proof.json");
    const REMOVED: &str = include_str!("../fixtures/merkle_proof_removed.json");
    const EXPIRED: &str = include_str!("../fixtures/merkle_proof_expired.json");
    const UNBATCHED: &str = include_str!("../fixtures/merkle_proof_unbatched.json");
    const NOT_FOUND: &str = include_str!("../fixtures/not_found.json");

    // One minute after the fixtures' head block.
    pub(crate) fn now() -> u64 {
        1_801_000_180_000
    }

    fn json(s: &str) -> Value {
        serde_json::from_str(s).unwrap()
    }

    fn fixture_head() -> Head {
        Head {
            lez_block_id: 120,
            lez_timestamp_ms: 1_801_000_120_000,
            root: [0xE0; 32],
        }
    }

    type Get = Box<dyn Fn(&str) -> Result<(u16, Vec<u8>), String> + Send + Sync>;

    pub(crate) fn fixture_zone(roots: String, proofs: Vec<(u64, u16, String)>) -> HttpZone<Get> {
        let get: Get = Box::new(move |path: &str| {
            if path.starts_with("/roots/") {
                return Ok((200, roots.clone().into_bytes()));
            }
            let leaf = path
                .strip_prefix("/merkle_proof/")
                .unwrap_or("")
                .split('?')
                .next()
                .unwrap_or("");
            match proofs.iter().find(|(l, _, _)| l.to_string() == leaf) {
                Some((_, status, body)) => Ok((*status, body.clone().into_bytes())),
                None => Ok((404, NOT_FOUND.as_bytes().to_vec())),
            }
        });
        HttpZone::with_transport(REGISTRY, get).clock(now)
    }

    #[test]
    fn the_roots_body_reads_into_one_root_per_run() {
        let r = roots_from_json(&json(ROOTS)).unwrap();
        assert_eq!(r.head, fixture_head());
        let got: Vec<_> = r
            .roots
            .iter()
            .map(|z| {
                (
                    z.root[0],
                    z.settlement,
                    z.to_lez_block_id,
                    z.has_removal,
                    z.superseded,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (0x55, Settlement::Pending, 118, false, false),
                // The pending heartbeat over 116..=117 does not extend the root's block.
                (0x44, Settlement::Adopted, 115, false, false),
                (0x33, Settlement::Finalized, 109, true, false),
                (0x22, Settlement::Finalized, 99, false, false),
            ]
        );
        let window: Vec<u8> = valid_window(&r.roots, 5)
            .iter()
            .map(|r| r.root[0])
            .collect();
        assert_eq!(window, [0x44, 0x33]);
    }

    #[test]
    fn a_superseded_or_malformed_run_is_never_served() {
        let mut body = json(ROOTS);
        for b in body["roots"][1]["batches"].as_array_mut().unwrap() {
            b["superseded"] = Value::Bool(true);
        }
        let r = roots_from_json(&body).unwrap();
        assert!(r.roots[1].superseded);
        let window: Vec<u8> = valid_window(&r.roots, 5)
            .iter()
            .map(|r| r.root[0])
            .collect();
        assert_eq!(window, [0x33]);

        let broken = |pointer: &str, v: Value| {
            let mut body = json(ROOTS);
            *body.pointer_mut(pointer).unwrap() = v;
            roots_from_json(&body).unwrap_err()
        };
        assert_eq!(
            broken("/roots/1/batches/0/channel_status", "orphaned".into()),
            "roots[1].batches[0].channel_status: unknown \"orphaned\""
        );
        assert_eq!(
            broken("/roots/1/batches/0/channel_status", Value::Null),
            "roots[1].batches[0].channel_status: expected a string"
        );
        assert_eq!(
            broken("/depth", 9.into()),
            "depth: the zone's tree is depth 9; this release proves at depth 20"
        );
        assert_eq!(
            broken("/depth", Value::Null),
            "depth: expected an unsigned integer"
        );
        assert_eq!(
            broken("/roots/1/batches/2/superseded", Value::Null),
            "roots[1].batches[2].superseded: expected a boolean"
        );
        assert_eq!(
            broken("/roots/0/root", "zz".into()),
            "roots[0].root: expected 32-byte hex"
        );
        assert_eq!(
            broken("/roots/2/batches/0/root", "11".repeat(32).into()),
            "roots[2].batches[0].root: not the root of its entry"
        );
        assert_eq!(
            broken("/roots/2/batches/0/changes/0/kind", "move".into()),
            "roots[2].batches[0].changes[0].kind: expected insert or remove"
        );
        assert_eq!(
            broken("/roots/3/batches", Value::Array(vec![])),
            "roots[3].batches: empty"
        );
        assert_eq!(
            broken("/head", Value::Null),
            "head.lez_block_id: expected an unsigned integer"
        );
        assert_eq!(broken("/roots", Value::Null), "roots: expected an array");
    }

    #[test]
    fn the_proof_body_reads_into_a_path_or_why_there_is_none() {
        let (head, proof) = proof_from_json(&json(PROOF), 5).unwrap();
        assert_eq!(head, fixture_head());
        assert_eq!(proof, Ok(path_of_5([0x55; 32]).with_block(118)));

        let (_, removed) = proof_from_json(&json(REMOVED), 2).unwrap();
        assert_eq!(
            removed,
            Err(SourceError::UnknownMembership(
                "leaf 2 was removed (slash)".into()
            ))
        );
        // Out of the tree with no `ended`: the expiry step removed it.
        let (_, expired) = proof_from_json(&json(EXPIRED), 3).unwrap();
        assert_eq!(
            expired,
            Err(SourceError::UnknownMembership(
                "leaf 3 was removed (expired)".into()
            ))
        );
        // An Erase after the expiry ends it as erased.
        let mut erased = json(EXPIRED);
        erased["ended"] = "erase".into();
        erased["ended_at"] =
            serde_json::json!({ "lez_block_id": 119, "lez_tx_hash": "61".repeat(32) });
        assert_eq!(
            proof_from_json(&erased, 3).unwrap().1,
            Err(SourceError::UnknownMembership(
                "leaf 3 was removed (erase)".into()
            ))
        );
        let mut unsaid = json(EXPIRED);
        unsaid["in_tree"] = Value::Null;
        assert_eq!(
            proof_from_json(&unsaid, 3).unwrap_err(),
            "in_tree: expected a boolean"
        );
        let mut odd = json(EXPIRED);
        odd["ended"] = "slashed".into();
        assert_eq!(
            proof_from_json(&odd, 3).unwrap_err(),
            "ended: expected slash, erase or null"
        );
        let mut shallow = json(PROOF);
        shallow["proof"]["depth"] = 9.into();
        assert_eq!(
            proof_from_json(&shallow, 5).unwrap_err(),
            "proof.depth: the zone's tree is depth 9; this release proves at depth 20"
        );
        let (_, waiting) = proof_from_json(&json(UNBATCHED), 8).unwrap();
        assert_eq!(
            waiting,
            Err(SourceError::NotReady(
                "leaf 8 is in no valid batch yet".into()
            ))
        );
        assert_eq!(
            proof_from_json(&json(PROOF), 6).unwrap_err(),
            "leaf_index: the body is of leaf 5, not of leaf 6"
        );
        let mut bad = json(PROOF);
        bad["proof"]["identity_path_index"][3] = Value::from(256);
        assert_eq!(
            proof_from_json(&bad, 5).unwrap_err(),
            "proof.identity_path_index: expected bytes"
        );
        bad["proof"]["path_elements"][0] = Value::from("00");
        assert_eq!(
            proof_from_json(&bad, 5).unwrap_err(),
            "proof.path_elements[]: expected 32-byte hex"
        );
    }

    impl Proof {
        fn with_block(mut self, to_lez_block_id: u64) -> Self {
            self.to_lez_block_id = to_lez_block_id;
            self
        }
    }

    fn ask(zone: &dyn ZoneSource, query: Query) -> Response {
        let req = Request {
            version: PROTOCOL_VERSION,
            request_id: "h".into(),
            registry: REGISTRY,
            query,
        };
        Response::decode(&handle_request(&req.encode(), zone)).unwrap()
    }

    #[test]
    fn the_zone_is_served_without_its_pending_batches() {
        let at_adopted = PROOF.replace(&"55".repeat(32), &"44".repeat(32));
        let zone = fixture_zone(
            ROOTS.to_owned(),
            vec![
                (5, 200, PROOF.to_owned()),
                (
                    6,
                    200,
                    at_adopted.replace("\"leaf_index\": 5", "\"leaf_index\": 6"),
                ),
                (2, 200, REMOVED.to_owned()),
                (3, 200, EXPIRED.to_owned()),
                (8, 200, UNBATCHED.to_owned()),
            ],
        );
        let r = ask(&zone, Query::Roots { window_size: 5 });
        assert_eq!(r.status, Status::Ok);
        assert_eq!(r.head, Some(fixture_head()));
        let roots: Vec<_> = r
            .roots
            .iter()
            .map(|r| (r.root[0], r.to_lez_block_id, r.has_removal))
            .collect();
        assert_eq!(roots, [(0x44, 115, false), (0x33, 109, true)]);

        // The zone's path is at its newest root, still pending on Bedrock.
        let r = ask(&zone, Query::MerkleProof { leaf_index: 5 });
        assert_eq!(r.status, Status::NotReady);
        assert_eq!(
            r.message,
            Some(format!(
                "the path's root {} is not a valid root yet",
                "55".repeat(32)
            ))
        );
        // The same body at the adopted root, for leaf 6, is of leaf 5: not served.
        let r = ask(&zone, Query::MerkleProof { leaf_index: 6 });
        assert_eq!(r.status, Status::NotReady);
        assert_eq!(
            r.message.as_deref(),
            Some("the zone's path is unusable: the path is of leaf 5, not of leaf 6")
        );
        let adopted = fixture_zone(ROOTS.to_owned(), vec![(5, 200, at_adopted)]);
        let r = ask(&adopted, Query::MerkleProof { leaf_index: 5 });
        assert_eq!(r.status, Status::Ok, "{r:?}");
        assert_eq!(r.proof.unwrap().root, [0x44; 32]);

        let r = ask(&zone, Query::MerkleProof { leaf_index: 2 });
        assert_eq!(
            (r.status, r.message.as_deref()),
            (
                Status::UnknownMembership,
                Some("leaf 2 was removed (slash)")
            )
        );
        let r = ask(&zone, Query::MerkleProof { leaf_index: 3 });
        assert_eq!(
            (r.status, r.message.as_deref()),
            (
                Status::UnknownMembership,
                Some("leaf 3 was removed (expired)")
            )
        );
        let r = ask(&zone, Query::MerkleProof { leaf_index: 8 });
        assert_eq!(r.status, Status::NotReady);
        let r = ask(&zone, Query::MerkleProof { leaf_index: 9 });
        assert_eq!(
            (r.status, r.message.as_deref()),
            (
                Status::UnknownMembership,
                Some("leaf 9: no such membership")
            )
        );
    }

    #[test]
    fn a_zone_of_another_depth_is_not_served() {
        let shallow = |body: &str| body.replacen("\"depth\": 20", "\"depth\": 9", 1);
        let zone = fixture_zone(shallow(ROOTS), vec![(5, 200, shallow(PROOF))]);
        let reg = hex::encode(REGISTRY);
        assert_eq!(
            zone.roots(5).unwrap_err(),
            SourceError::NotReady(format!(
                "zone: GET /roots/21?registry={reg}: depth: the zone's tree is depth 9; this release proves at depth 20"
            ))
        );
        assert_eq!(
            zone.merkle_proof(5).unwrap_err(),
            SourceError::NotReady(format!(
                "zone: GET /merkle_proof/5?registry={reg}: proof.depth: the zone's tree is depth 9; this release proves at depth 20"
            ))
        );
        assert_eq!(
            ask(&zone, Query::Roots { window_size: 5 }).status,
            Status::NotReady
        );
    }

    #[test]
    fn a_stale_empty_or_unreachable_zone_is_not_ready() {
        let stale = fixture_zone(ROOTS.to_owned(), vec![(5, 200, PROOF.to_owned())])
            .clock(|| now() + DEFAULT_MAX_HEAD_AGE_MS);
        let msg = "the zone's head, LEZ block 120, is 960 s old (stale past 900 s)";
        assert_eq!(
            stale.roots(5).unwrap_err(),
            SourceError::NotReady(msg.into())
        );
        assert_eq!(
            stale.merkle_proof(5).unwrap_err(),
            SourceError::NotReady(msg.into())
        );
        let unbounded = fixture_zone(ROOTS.to_owned(), vec![])
            .clock(|| now() + DEFAULT_MAX_HEAD_AGE_MS)
            .max_head_age_ms(None);
        assert!(unbounded.roots(5).is_ok());

        let empty = json(
            r#"{"depth": 20, "roots": [], "head": {"lez_block_id": 0, "lez_timestamp_ms": 0,
            "root": "0000000000000000000000000000000000000000000000000000000000000000"}}"#,
        );
        let r = fixture_zone(empty.to_string(), vec![])
            .roots(5)
            .unwrap_err();
        assert_eq!(
            r,
            SourceError::NotReady("the zone has applied no LEZ block yet".into())
        );

        let reg = hex::encode(REGISTRY);
        let down =
            HttpZone::with_transport(REGISTRY, |_: &str| -> Result<(u16, Vec<u8>), String> {
                Err("connection refused".into())
            });
        assert_eq!(
            down.roots(5).unwrap_err(),
            SourceError::NotReady(format!(
                "zone: GET /roots/21?registry={reg}: connection refused"
            ))
        );
        let route_404 =
            HttpZone::with_transport(REGISTRY, |_: &str| -> Result<(u16, Vec<u8>), String> {
                Ok((404, Vec::new()))
            });
        assert_eq!(
            route_404.merkle_proof(5).unwrap_err(),
            SourceError::NotReady(format!(
                "zone: GET /merkle_proof/5?registry={reg}: HTTP 404 without the zone's error body"
            ))
        );
        assert_eq!(
            route_404.roots(5).unwrap_err(),
            SourceError::NotReady(format!("zone: GET /roots/21?registry={reg}: HTTP 404"))
        );
        let garbled = fixture_zone(
            "{\"roots\": 7}".into(),
            vec![(5, 500, r#"{"error":"lock"}"#.into())],
        );
        assert_eq!(
            garbled.roots(5).unwrap_err(),
            SourceError::NotReady(format!("zone: GET /roots/21?registry={reg}: no head"))
        );
        assert_eq!(
            garbled.merkle_proof(5).unwrap_err(),
            SourceError::NotReady(format!(
                "zone: GET /merkle_proof/5?registry={reg}: HTTP 500: lock"
            ))
        );
    }

    #[test]
    fn zone_40e1ded_omitted_batch_root_and_superseded_and_window_cap_parse_cleanly() {
        let mut body = json(ROOTS);
        for run in body["roots"].as_array_mut().unwrap() {
            let count = run["batches"].as_array().unwrap().len();
            run["batch_count"] = Value::from(count);
            for b in run["batches"].as_array_mut().unwrap() {
                let obj = b.as_object_mut().unwrap();
                obj.remove("root");
                obj.remove("superseded");
            }
        }
        let parsed = roots_from_json(&body).expect("zone 40e1ded RootWindowEntry parses");
        assert_eq!(parsed.roots.len(), 4);
        assert!(parsed.roots.iter().all(|r| !r.superseded));

        // Window requests clamp at MAX_ROOTS_WINDOW (100) and pass ?registry=<hex>.
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_cb = std::sync::Arc::clone(&seen);
        let body_str = body.to_string();
        let zone = HttpZone::with_transport(REGISTRY, move |path: &str| {
            seen_cb.lock().unwrap().push(path.to_owned());
            Ok((200, body_str.as_bytes().to_vec()))
        })
        .clock(now);
        assert_eq!(zone.roots(500).unwrap().roots.len(), 4);
        assert_eq!(
            *seen.lock().unwrap(),
            [format!("/roots/100?registry={}", hex::encode(REGISTRY))]
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn the_ureq_transport_reads_any_status_with_its_body() {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut paths = Vec::new();
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
                loop {
                    let mut header = String::new();
                    reader.read_line(&mut header).unwrap();
                    if header.trim_end().is_empty() {
                        break;
                    }
                }
                let (code, body) = if path.starts_with("/roots/") {
                    (200, ROOTS)
                } else {
                    (404, NOT_FOUND)
                };
                write!(
                    stream,
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                paths.push(path);
            }
            paths
        });
        let zone = HttpZone::new(&base, REGISTRY).clock(now);
        assert_eq!(zone.roots(5).unwrap().roots.len(), 4);
        assert_eq!(
            zone.merkle_proof(3).unwrap_err(),
            SourceError::UnknownMembership("leaf 3: no such membership".into())
        );
        let reg = hex::encode(REGISTRY);
        assert_eq!(
            server.join().unwrap(),
            [
                format!("/roots/21?registry={reg}"),
                format!("/merkle_proof/3?registry={reg}")
            ]
        );
    }

    #[cfg(feature = "http")]
    #[test]
    fn the_ureq_transport_initiates_tls_for_https_urls() {
        use std::io::Read;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut prefix = [0u8; 3];
            let n = stream.read(&mut prefix).unwrap_or(0);
            // Closing without a TLS ServerHello forces a clean handshake failure.
            drop(stream);
            (n, prefix)
        });

        let client = UreqGet::new(&format!("https://{addr}"));
        let err = client
            .get("/health")
            .expect_err("loopback socket does not speak TLS");
        assert!(
            !err.to_lowercase().contains("unknown scheme"),
            "https scheme must be supported by ureq TLS: {err}"
        );

        let (n, prefix) = server.join().unwrap();
        assert!(n >= 1, "expected TLS ClientHello bytes over loopback");
        assert_eq!(
            prefix[0], 0x16,
            "expected TLS Handshake record (0x16), got {prefix:?}"
        );
    }

    #[test]
    fn roots_in_range_queries_zone_history_and_validates_entries() {
        let reg = hex::encode(REGISTRY);
        let head_ts = 1_800_000_000_000u64;
        let zone = HttpZone::with_transport(REGISTRY, move |path: &str| {
            assert_eq!(
                path,
                format!(
                    "/roots/history?registry={reg}&from_ms=1799990000000&to_ms=1799999000000&window=5&limit=500"
                )
            );
            let body = serde_json::json!({
                "tree_id": "11".repeat(32),
                "depth": TREE_DEPTH,
                "from_ms": 1_799_990_000_000u64,
                "to_ms": 1_799_999_000_000u64,
                "window": 5,
                "truncated": false,
                "roots": [
                    {
                        "root": "aa".repeat(32),
                        "from_lez_block_id": 101,
                        "to_lez_block_id": 120,
                        "from_timestamp_ms": 1_799_995_000_000u64,
                        "to_timestamp_ms": 1_800_000_000_000u64,
                        "has_removal": true,
                        "channel_status": "adopted",
                        "l1_slot": null
                    },
                    {
                        "root": "bb".repeat(32),
                        "from_lez_block_id": 50,
                        "to_lez_block_id": 100,
                        "from_timestamp_ms": 1_799_985_000_000u64,
                        "to_timestamp_ms": 1_799_995_000_000u64,
                        "has_removal": false,
                        "channel_status": "finalized",
                        "l1_slot": 5000
                    }
                ],
                "slashed": [
                    { "id_commitment": "cc".repeat(32), "identity_secret": "12".repeat(32), "leaf_index": 1 },
                    { "id_commitment": "dd".repeat(32), "identity_secret": null, "leaf_index": 2 },
                    { "id_commitment": "ee".repeat(32), "identity_secret": "12".repeat(32), "leaf_index": 3 },
                    { "id_commitment": "ff".repeat(32), "identity_secret": "34".repeat(32), "leaf_index": 4 }
                ],
                "head": {
                    "lez_block_id": 125,
                    "lez_timestamp_ms": head_ts,
                    "root": "aa".repeat(32)
                }
            });
            Ok((200, serde_json::to_vec(&body).unwrap()))
        })
        .clock(|| 1_800_000_000_000u64);

        let resp = ask(
            &zone,
            Query::RootsInRange {
                from_timestamp_ms: 1_799_990_000_000,
                to_timestamp_ms: 1_799_999_000_000,
                leading_window: 5,
            },
        );
        assert_eq!(resp.status, Status::Ok);
        assert!(!resp.truncated);
        assert_eq!(resp.historical_roots.len(), 2);
        assert_eq!(resp.historical_roots[0].root, [0xAA; 32]);
        assert!(resp.historical_roots[0].has_removal);
        assert!(!resp.historical_roots[0].finalized);
        assert_eq!(resp.historical_roots[1].root, [0xBB; 32]);
        assert!(!resp.historical_roots[1].has_removal);
        assert!(resp.historical_roots[1].finalized);
        assert_eq!(resp.slashed_secrets, vec![[0x12; 32], [0x34; 32]]);

        // Inverted range is rejected with BadRequest before hitting HTTP.
        let bad = ask(
            &zone,
            Query::RootsInRange {
                from_timestamp_ms: 2_000,
                to_timestamp_ms: 1_000,
                leading_window: 5,
            },
        );
        assert_eq!(bad.status, Status::BadRequest);

        // HTTP 503 (e.g. pre-upgrade zone needing REBUILD_TREE=true) maps to NotReady.
        let rebuilding = HttpZone::with_transport(REGISTRY, |_: &str| {
            Ok((
                503,
                serde_json::to_vec(&serde_json::json!({"error": "REBUILD_TREE=true"})).unwrap(),
            ))
        });
        let not_ready = ask(
            &rebuilding,
            Query::RootsInRange {
                from_timestamp_ms: 1_000,
                to_timestamp_ms: 2_000,
                leading_window: 5,
            },
        );
        assert_eq!(not_ready.status, Status::NotReady);
        assert!(not_ready
            .message
            .as_deref()
            .unwrap()
            .contains("REBUILD_TREE=true"));
    }
}
