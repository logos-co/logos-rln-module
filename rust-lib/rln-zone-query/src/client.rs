//! Self-contained libp2p zone-query client: one question to a zone service over a caller-supplied
//! libp2p node transport, held to a deadline. The preset peer is asked first; then the services
//! that discovery finds advertising the registry.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine;
use serde_json::{json, Value};

use crate::wire::{Query, Request, Response, Status};
use crate::{MAX_HISTORY_ROOTS, MAX_SLASHED_SECRETS, PROTOCOL_ID, PROTOCOL_VERSION};

pub use crate::{service_data, service_data_lists};

const REQUEST_TIMEOUT_MS: i32 = 20_000;
const REQUEST_CALL_TIMEOUT_MS: i32 = 30_000;
const DISCO_TIMEOUT_MS: i32 = 30_000;
const NODE_TIMEOUT_MS: i32 = 30_000;
const PEERS_TIMEOUT_MS: i32 = 10_000;
const PEER_DIRECTION_OUTBOUND: i64 = 1;
const PROVIDER: &str = "zone service";

pub const NO_BOOTSTRAP_PEER: &str = "no bootstrap peer to look for a provider through";

/// What a node call refused by its deadline fails with, after the method's name.
pub const TIME_UP: &str = "not started, the time is up";

/// `QueryError::discovery` when discovery found services and neither they nor the preset
/// answered usably.
pub const NONE_ANSWERED: &str = "none_answered";

/// Wall-clock + sleep abstraction so tests can drive deadlines and retries deterministically
/// with zero global state.
pub trait Clock {
    fn now_ms(&self) -> u64;
    fn sleep_ms(&self, ms: u64);
}

/// Real system clock backed by `SystemTime` and `std::thread::sleep`.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }

    fn sleep_ms(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// How a look for providers spends its time: it waits up to `join_wait_ms` for an outbound
/// peer, asking every `join_poll_ms`; then it looks up after each of `lookup_waits_ms` in
/// turn (each wait counted from the end of the lookup before), none starting
/// `lookup_budget_ms` or more after the first, each waiting at most `lookup_timeout_ms`.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    pub join_wait_ms: u64,
    pub join_poll_ms: u64,
    pub lookup_waits_ms: &'static [u64],
    pub lookup_budget_ms: u64,
    pub lookup_timeout_ms: i32,
}

/// Discovery under a query's deadline of a few seconds: the node's join is waited for up to
/// 3 s, asked every 250 ms; lookups start at once, then 0.5 s and 1 s after the one before
/// ends, none 5 s or more after the first. The deadline cuts every wait and every lookup.
pub const DISCOVERY: Schedule = Schedule {
    join_wait_ms: 3_000,
    join_poll_ms: 250,
    lookup_waits_ms: &[0, 500, 1_000],
    lookup_budget_ms: 5_000,
    lookup_timeout_ms: DISCO_TIMEOUT_MS,
};

/// A service that another could follow (discovery after a preset, the next candidate after
/// a discovered one) is given this share of the time left to answer.
pub const ASK_SHARE: (u64, u64) = (1, 2);

/// Discovery is given this share of the time left when it starts; the rest is kept for
/// asking the services it finds.
pub const DISCOVERY_SHARE: (u64, u64) = (3, 4);

/// The instant, in ms on the query's clock, by which a piece of work must be over: no
/// node call of it starts at or after it, and each waits at most the time left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadline {
    pub at_ms: u64,
}

impl Deadline {
    pub fn after(wait: Duration) -> Self {
        Self::after_with(&SystemClock, wait)
    }

    pub fn after_with(clock: &dyn Clock, wait: Duration) -> Self {
        let wait = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        Deadline {
            at_ms: clock.now_ms().saturating_add(wait),
        }
    }

    pub fn left_ms_at(self, now_ms: u64) -> u64 {
        self.at_ms.saturating_sub(now_ms)
    }

    pub fn left_ms(self) -> u64 {
        self.left_ms_at(SystemClock.now_ms())
    }

    pub fn passed_at(self, now_ms: u64) -> bool {
        self.left_ms_at(now_ms) == 0
    }

    pub fn passed(self) -> bool {
        self.passed_at(SystemClock.now_ms())
    }

    /// The deadline `numerator / denominator` of the time left from `now_ms`, at most this one.
    pub fn share_at(self, now_ms: u64, numerator: u64, denominator: u64) -> Self {
        let left = u128::from(self.at_ms.saturating_sub(now_ms));
        let part = left * u128::from(numerator.min(denominator)) / u128::from(denominator.max(1));
        Deadline {
            at_ms: now_ms.saturating_add(u64::try_from(part).unwrap_or(0)),
        }
    }

    /// The deadline `numerator / denominator` of the time left from now, at most this one.
    pub fn share(self, numerator: u64, denominator: u64) -> Self {
        self.share_at(SystemClock.now_ms(), numerator, denominator)
    }

    /// `timeout_ms` cut to the time left at `now_ms`; an error naming `method` once the time is up.
    pub fn cap_at(self, now_ms: u64, method: &str, timeout_ms: i32) -> Result<i32, String> {
        match self.left_ms_at(now_ms) {
            0 => Err(format!("{method}: {TIME_UP}")),
            left => Ok(timeout_ms.min(i32::try_from(left).unwrap_or(i32::MAX))),
        }
    }

    /// `timeout_ms` cut to the time left; an error naming `method` once the time is up.
    pub fn cap(self, method: &str, timeout_ms: i32) -> Result<i32, String> {
        self.cap_at(SystemClock.now_ms(), method, timeout_ms)
    }
}

/// A discovered service candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub peer_id: String,
    pub addrs: Vec<String>,
}

impl Candidate {
    pub fn json(&self) -> Value {
        json!({ "peerId": self.peer_id, "addrs": self.addrs })
    }

    /// The inverse of `json`: a non-empty `peerId` and a non-empty `addrs` array of
    /// non-empty strings.
    pub fn from_json(v: &Value) -> Option<Candidate> {
        let peer_id = v.get("peerId")?.as_str()?.trim();
        let addrs = v
            .get("addrs")?
            .as_array()?
            .iter()
            .map(|a| a.as_str().map(str::trim).filter(|a| !a.is_empty()))
            .collect::<Option<Vec<_>>>()?;
        if peer_id.is_empty() || addrs.is_empty() {
            return None;
        }
        Some(Candidate {
            peer_id: peer_id.to_owned(),
            addrs: addrs.into_iter().map(str::to_owned).collect(),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Discovery {
    Unavailable(String),
    NotJoined,
    NoneAdvertising,
    /// No lookup answered (each failed, most often by timing out on a slow DHT walk).
    LookupFailed(String),
    Found(Vec<Candidate>),
}

impl Discovery {
    pub fn message(&self, provider: &str, scope: &str, auth_type: &str) -> String {
        match self {
            Discovery::Unavailable(e) => format!("discovery unavailable: {e}"),
            Discovery::NotJoined => "discovery not joined: no connected peer yet".to_owned(),
            Discovery::NoneAdvertising => {
                format!("no {provider} advertises {scope}/{auth_type}")
            }
            Discovery::LookupFailed(e) => {
                format!("no {provider} found for {scope}/{auth_type}: every lookup failed: {e}")
            }
            Discovery::Found(_) => String::new(),
        }
    }

    pub fn code(&self) -> Option<&'static str> {
        match self {
            Discovery::Unavailable(_) => Some("unavailable"),
            Discovery::NotJoined => Some("not_joined"),
            Discovery::NoneAdvertising | Discovery::LookupFailed(_) => Some("none_advertising"),
            Discovery::Found(_) => None,
        }
    }
}

/// A zone service: its peer id and the multiaddrs it is dialled at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePeer {
    pub peer_id: String,
    pub multiaddrs: Vec<String>,
}

/// The node a query goes through. Given bootstrap peers it is brought up on them; with none,
/// discovery is unavailable and only a preset peer is asked.
#[derive(Clone, Copy, Debug)]
pub struct Node<'a> {
    pub bootstrap_peers: &'a [String],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Checked against the question: `Ok`, `NotReady`, or `UnknownMembership` to a proof query.
    pub response: Response,
    /// The service that answered, at the multiaddrs it was asked at: the preset's, or those
    /// of its discovery record.
    pub service: ServicePeer,
    pub discovered: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct QueryError {
    pub error: String,
    /// `Discovery::code` when discovery found no service to ask; `NONE_ANSWERED` when it found
    /// some and none answered usably; `None` when discovery could not follow the preset.
    pub discovery: Option<&'static str>,
    /// The services tried that gave no usable answer, in order: the preset, then those
    /// discovery found. A service discovery finds again after it failed as the preset is not
    /// tried twice.
    pub failed_peers: Vec<String>,
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| format!("base64 decode: {e}"))
}

pub fn candidates_in(
    reply: &Value,
    service_id: &str,
    scope: &str,
    auth_type: &str,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    for rec in reply.as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let Some(peer_id) = rec.get("peerId").and_then(Value::as_str) else {
            continue;
        };
        let listed = rec
            .get("services")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter(|svc| svc.get("id").and_then(Value::as_str) == Some(service_id))
            .filter_map(|svc| svc.get("data").and_then(Value::as_str))
            .filter_map(|d| b64_decode(d).ok())
            .any(|data| service_data_lists(&data, scope, auth_type));
        if !listed {
            continue;
        }
        let addrs: Vec<String> = rec
            .get("addrs")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if addrs.is_empty() || out.iter().any(|c: &Candidate| c.peer_id == peer_id) {
            continue;
        }
        out.push(Candidate {
            peer_id: peer_id.to_string(),
            addrs,
        });
    }
    out
}

fn bootstrap_node(multiaddr: &str) -> Result<Value, String> {
    let (addr, peer_id) = multiaddr
        .rsplit_once("/p2p/")
        .filter(|(addr, peer_id)| !addr.is_empty() && !peer_id.is_empty() && !peer_id.contains('/'))
        .ok_or_else(|| format!("bootstrap peer is not a /p2p/ multiaddr: {multiaddr}"))?;
    Ok(json!({ "peerId": peer_id, "addrs": [addr] }))
}

pub fn node_config(bootstrap_peers: &[String]) -> Result<Value, String> {
    let mut nodes: Vec<Value> = Vec::new();
    for peer in bootstrap_peers {
        let node = bootstrap_node(peer)?;
        if !nodes.iter().any(|seen| seen["peerId"] == node["peerId"]) {
            nodes.push(node);
        }
    }
    Ok(json!({ "bootstrapNodes": nodes }))
}

fn call_node_by(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    clock: &dyn Clock,
    method: &str,
    args: &Value,
    timeout_ms: i32,
    deadline: Deadline,
) -> Result<Value, String> {
    let wait = deadline.cap_at(clock.now_ms(), method, timeout_ms)?;
    call_node(method, args, wait)
}

pub fn bring_node_up_by(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    clock: &dyn Clock,
    bootstrap_peers: &[String],
    deadline: Deadline,
) -> Result<(), String> {
    let config = node_config(bootstrap_peers)?;
    let create = json!([config.to_string()]);
    match call_node_by(
        call_node,
        clock,
        "createNode",
        &create,
        NODE_TIMEOUT_MS,
        deadline,
    ) {
        Ok(_) => {}
        Err(e) if e.contains("already created") => {}
        Err(e) => return Err(e),
    }
    match call_node_by(
        call_node,
        clock,
        "start",
        &json!([]),
        NODE_TIMEOUT_MS,
        deadline,
    ) {
        Err(e) if !e.to_lowercase().contains("timeout") => Err(e),
        _ => Ok(()),
    }
}

fn outbound_peers_within(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    timeout_ms: i32,
) -> Result<usize, String> {
    let v = call_node(
        "connectedPeers",
        &json!([PEER_DIRECTION_OUTBOUND]),
        timeout_ms.min(PEERS_TIMEOUT_MS),
    )?;
    v.as_array()
        .map(Vec::len)
        .ok_or_else(|| format!("connectedPeers: not a peer list: {v}"))
}

fn wait_joined(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    clock: &dyn Clock,
    schedule: &Schedule,
    deadline: Deadline,
) -> Result<usize, String> {
    let until = clock
        .now_ms()
        .saturating_add(schedule.join_wait_ms)
        .min(deadline.at_ms);
    loop {
        let n = match deadline.cap_at(clock.now_ms(), "connectedPeers", PEERS_TIMEOUT_MS) {
            Ok(wait) => outbound_peers_within(call_node, wait)?,
            Err(_) => return Ok(0),
        };
        let now = clock.now_ms();
        if n > 0 || now >= until {
            return Ok(n);
        }
        clock.sleep_ms(schedule.join_poll_ms.min(until - now));
    }
}

/// The providers advertising `(scope, auth_type)` under `service_id`, looked for on a node
/// that is up (`bring_node_up_by`) as `schedule` says, held to `deadline`. A look the
/// deadline cut short before any lookup answered is `LookupFailed`, its error ending in
/// `TIME_UP` or the lookup's own timeout.
pub fn look_by(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    clock: &dyn Clock,
    service_id: &str,
    scope: &str,
    auth_type: &str,
    schedule: &Schedule,
    deadline: Deadline,
) -> (Discovery, usize) {
    let register = "discoRegisterInterest";
    let register_wait = match deadline.cap_at(clock.now_ms(), register, DISCO_TIMEOUT_MS) {
        Ok(wait) => wait,
        Err(e) => return (Discovery::LookupFailed(e), 0),
    };
    if let Err(e) = call_node(register, &json!([service_id]), register_wait) {
        return (Discovery::Unavailable(e), 0);
    }
    if let Err(e) = deadline.cap_at(clock.now_ms(), "connectedPeers", PEERS_TIMEOUT_MS) {
        return (Discovery::LookupFailed(e), 0);
    }
    let peers = match wait_joined(call_node, clock, schedule, deadline) {
        Ok(0) => return (Discovery::NotJoined, 0),
        Ok(n) => n,
        Err(e) => return (Discovery::Unavailable(e), 0),
    };
    let first = clock.now_ms();
    let mut failed: Option<String> = None;
    let mut answered = false;
    for &wait in schedule.lookup_waits_ms {
        if wait > 0 {
            if clock.now_ms().saturating_add(wait) >= deadline.at_ms {
                break;
            }
            clock.sleep_ms(wait);
            if clock.now_ms() >= first.saturating_add(schedule.lookup_budget_ms) {
                break;
            }
        }
        let wait = match deadline.cap_at(clock.now_ms(), "discoLookup", schedule.lookup_timeout_ms)
        {
            Ok(wait) => wait,
            Err(e) => {
                failed = Some(e);
                break;
            }
        };
        let reply = match call_node("discoLookup", &json!([service_id, ""]), wait) {
            Ok(r) => r,
            Err(e) => {
                failed = Some(e);
                continue;
            }
        };
        answered = true;
        let found = candidates_in(&reply, service_id, scope, auth_type);
        if !found.is_empty() {
            return (Discovery::Found(found), peers);
        }
    }
    match failed {
        Some(e) if !answered => (Discovery::LookupFailed(e), peers),
        _ => (Discovery::NoneAdvertising, peers),
    }
}

static NEXT_REQUEST: AtomicU64 = AtomicU64::new(0);

fn next_request_id() -> String {
    format!(
        "zq-{}-{}",
        std::process::id(),
        NEXT_REQUEST.fetch_add(1, Ordering::Relaxed)
    )
}

/// Ask `request` of `registry`'s zone by `deadline` using `call_node` and `SystemClock`.
pub fn query_with(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    node: &Node<'_>,
    registry: &[u8; 32],
    request: &Query,
    preset_peer: Option<&ServicePeer>,
    deadline: Deadline,
) -> Result<Answer, QueryError> {
    query_with_clock(
        call_node,
        &SystemClock,
        node,
        registry,
        request,
        preset_peer,
        deadline,
    )
}

/// Ask `request` of `registry`'s zone by `deadline` using an explicit `call_node` transport
/// and `clock`.
///
/// No node call starts at or after `deadline`, each waits at most the time left, and a service
/// is given at most the time left to answer (`ASK_SHARE` of it when another could follow).
/// A preset peer is asked first; its checked answer is the answer. Discovery then runs as
/// `DISCOVERY` says within `DISCOVERY_SHARE` of the time left. Of the services it finds, the
/// first `Ok` is the answer; failing one, the first checked refusal. A service that cannot be
/// reached, answers something unusable, or refuses the request as bad or of another version is
/// passed over.
pub fn query_with_clock(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    clock: &dyn Clock,
    node: &Node<'_>,
    registry: &[u8; 32],
    request: &Query,
    preset_peer: Option<&ServicePeer>,
    deadline: Deadline,
) -> Result<Answer, QueryError> {
    let req = Request {
        version: PROTOCOL_VERSION,
        request_id: next_request_id(),
        registry: *registry,
        query: request.clone(),
    };
    let request_b64 = b64(&req.encode());
    let can_discover = !node.bootstrap_peers.is_empty();
    let mut tried: Vec<String> = Vec::new();
    let mut failed_peers: Vec<String> = Vec::new();
    let mut up: Option<Result<(), String>> = None;
    if let Some(peer) = preset_peer {
        let by = if can_discover {
            deadline.share_at(clock.now_ms(), ASK_SHARE.0, ASK_SHARE.1)
        } else {
            deadline
        };
        let node_up = bring_node_up_by(call_node, clock, node.bootstrap_peers, deadline);
        up = Some(node_up.clone());
        match node_up.and_then(|()| ask(call_node, clock, peer, &req, &request_b64, by)) {
            Ok(response) => {
                return Ok(Answer {
                    response,
                    service: peer.clone(),
                    discovered: false,
                })
            }
            Err(e) => {
                tried.push(format!("{}: {e}", peer.peer_id));
                failed_peers.push(peer.peer_id.clone());
            }
        }
    }
    let scope = hex::encode(registry);
    let outcome = if can_discover {
        match up
            .unwrap_or_else(|| bring_node_up_by(call_node, clock, node.bootstrap_peers, deadline))
        {
            Ok(()) => {
                let by = deadline.share_at(clock.now_ms(), DISCOVERY_SHARE.0, DISCOVERY_SHARE.1);
                look_by(call_node, clock, PROTOCOL_ID, &scope, "", &DISCOVERY, by).0
            }
            Err(e) => Discovery::Unavailable(e),
        }
    } else {
        Discovery::Unavailable(NO_BOOTSTRAP_PEER.to_owned())
    };
    let found = match outcome {
        Discovery::Found(found) => found,
        outcome => {
            tried.push(outcome.message(PROVIDER, &scope, ""));
            return Err(QueryError {
                error: tried.join("; "),
                discovery: outcome.code(),
                failed_peers,
            });
        }
    };
    let found: Vec<ServicePeer> = found
        .into_iter()
        .filter(|c| preset_peer.is_none_or(|p| p.peer_id != c.peer_id))
        .map(|c| ServicePeer {
            peer_id: c.peer_id,
            multiaddrs: c.addrs,
        })
        .collect();
    let last = found.len().saturating_sub(1);
    let mut held: Option<Answer> = None;
    for (i, service) in found.into_iter().enumerate() {
        let by = if i < last {
            deadline.share_at(clock.now_ms(), ASK_SHARE.0, ASK_SHARE.1)
        } else {
            deadline
        };
        match ask(call_node, clock, &service, &req, &request_b64, by) {
            Ok(response) if response.status == Status::Ok => {
                return Ok(Answer {
                    response,
                    service,
                    discovered: true,
                })
            }
            Ok(response) => {
                tried.push(format!("{}: {}", service.peer_id, response.status.as_str()));
                if held.is_none() {
                    held = Some(Answer {
                        response,
                        service,
                        discovered: true,
                    });
                }
            }
            Err(e) => {
                tried.push(format!("{}: {e}", service.peer_id));
                failed_peers.push(service.peer_id);
                if deadline.passed_at(clock.now_ms()) {
                    break;
                }
            }
        }
    }
    held.ok_or_else(|| QueryError {
        error: format!("no {PROVIDER} answered: {}", tried.join("; ")),
        discovery: Some(NONE_ANSWERED),
        failed_peers,
    })
}

fn ask(
    call_node: &dyn Fn(&str, &Value, i32) -> Result<Value, String>,
    clock: &dyn Clock,
    service: &ServicePeer,
    req: &Request,
    request_b64: &str,
    deadline: Deadline,
) -> Result<Response, String> {
    let wait = deadline.cap_at(clock.now_ms(), "protocolRequest", REQUEST_CALL_TIMEOUT_MS)?;
    let args = json!({
        "peerId": service.peer_id,
        "multiaddrs": service.multiaddrs,
        "proto": PROTOCOL_ID,
        "requestB64": request_b64,
        "timeoutMs": wait.min(REQUEST_TIMEOUT_MS),
    });
    let reply = call_node("protocolRequest", &json!([args.to_string()]), wait)?;
    let response_b64 = reply
        .get("responseB64")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("protocolRequest: no responseB64 in {reply}"))?;
    let response =
        Response::decode(&b64_decode(response_b64)?).map_err(|e| format!("response: {e}"))?;
    check(req, &response)?;
    Ok(response)
}

/// `response` answers `req`: its version and id, a status that fits the question, and a body
/// that fits the status. An `Ok` roots answer lists at most the asked number of distinct
/// non-zero roots and none past one that removes a leaf; an `Ok` proof answer is a
/// depth-20 path of the asked leaf.
pub fn check(req: &Request, response: &Response) -> Result<(), String> {
    if matches!(
        response.status,
        Status::BadRequest | Status::UnsupportedVersion
    ) {
        return Err(format!(
            "{}: {}",
            response.status.as_str(),
            response.message.as_deref().unwrap_or("no reason given")
        ));
    }
    if response.version != req.version {
        return Err(format!(
            "answered in version {}, asked in {}",
            response.version, req.version
        ));
    }
    if response.request_id != req.request_id {
        return Err("the response's request_id is not the request's".into());
    }
    match (&req.query, response.status) {
        (Query::Roots { window_size }, Status::Ok) => check_roots(response, *window_size),
        (Query::MerkleProof { leaf_index }, Status::Ok) => check_proof(response, *leaf_index),
        (
            Query::RootsInRange {
                from_timestamp_ms,
                to_timestamp_ms,
                ..
            },
            Status::Ok,
        ) => check_roots_in_range(response, *from_timestamp_ms, *to_timestamp_ms),
        (Query::Roots { .. }, Status::UnknownMembership) => {
            Err("unknown_membership answers a roots query".into())
        }
        (Query::RootsInRange { .. }, Status::UnknownMembership) => {
            Err("unknown_membership answers a roots_in_range query".into())
        }
        (_, status) => {
            if response.truncated {
                Err(format!("a {} answer is marked truncated", status.as_str()))
            } else if response.roots.is_empty()
                && response.historical_roots.is_empty()
                && response.slashed_secrets.is_empty()
                && response.proof.is_none()
            {
                Ok(())
            } else {
                Err(format!("a {} answer carries a body", status.as_str()))
            }
        }
    }
}

fn check_slashed_secrets(secrets: &[[u8; 32]]) -> Result<(), String> {
    if secrets.len() > MAX_SLASHED_SECRETS {
        return Err(format!(
            "{} slashed secrets answered, at most {MAX_SLASHED_SECRETS} allowed",
            secrets.len()
        ));
    }
    for (i, s) in secrets.iter().enumerate() {
        if *s == [0; 32] {
            return Err(format!("slashed_secrets[{i}] is zero"));
        }
    }
    Ok(())
}

fn check_roots(response: &Response, window_size: u32) -> Result<(), String> {
    if response.proof.is_some() {
        return Err("a roots answer carries a proof".into());
    }
    if !response.historical_roots.is_empty() {
        return Err("a roots answer carries historical roots".into());
    }
    if response.truncated {
        return Err("a roots answer is marked truncated".into());
    }
    if response.head.is_none() {
        return Err("an ok answer without the zone's head".into());
    }
    check_slashed_secrets(&response.slashed_secrets)?;
    let roots = &response.roots;
    if roots.is_empty() {
        return Err("an ok roots answer without a root".into());
    }
    if roots.len() > window_size as usize {
        return Err(format!(
            "{} roots answered, at most {window_size} asked",
            roots.len()
        ));
    }
    for (i, r) in roots.iter().enumerate() {
        if r.root == [0; 32] {
            return Err(format!("roots[{i}] is zero"));
        }
        if roots[..i].iter().any(|o| o.root == r.root) {
            return Err(format!("roots[{i}] is listed twice"));
        }
        if r.has_removal && i + 1 < roots.len() {
            return Err(format!(
                "roots listed past roots[{i}], which removes a leaf"
            ));
        }
    }
    Ok(())
}

fn check_proof(response: &Response, leaf_index: u64) -> Result<(), String> {
    if !response.roots.is_empty()
        || !response.historical_roots.is_empty()
        || !response.slashed_secrets.is_empty()
    {
        return Err("a proof answer carries roots".into());
    }
    if response.truncated {
        return Err("a proof answer is marked truncated".into());
    }
    if response.head.is_none() {
        return Err("an ok answer without the zone's head".into());
    }
    response
        .proof
        .as_ref()
        .ok_or("an ok proof answer without a proof")?
        .check(leaf_index)
}

fn check_roots_in_range(
    response: &Response,
    from_timestamp_ms: u64,
    to_timestamp_ms: u64,
) -> Result<(), String> {
    if response.proof.is_some() {
        return Err("a roots_in_range answer carries a proof".into());
    }
    if !response.roots.is_empty() {
        return Err("a roots_in_range answer carries live roots".into());
    }
    if response.head.is_none() {
        return Err("an ok answer without the zone's head".into());
    }
    check_slashed_secrets(&response.slashed_secrets)?;
    let roots = &response.historical_roots;
    if roots.len() > MAX_HISTORY_ROOTS as usize {
        return Err(format!(
            "{} historical roots answered, at most {MAX_HISTORY_ROOTS} allowed",
            roots.len()
        ));
    }
    for (i, r) in roots.iter().enumerate() {
        if r.root == [0; 32] {
            return Err(format!("historical_roots[{i}] is zero"));
        }
        if r.from_timestamp_ms > r.to_timestamp_ms {
            return Err(format!(
                "historical_roots[{i}] has inverted timestamps ({} > {})",
                r.from_timestamp_ms, r.to_timestamp_ms
            ));
        }
        if r.from_timestamp_ms > to_timestamp_ms {
            return Err(format!(
                "historical_roots[{i}] starts after to_timestamp_ms ({} > {to_timestamp_ms})",
                r.from_timestamp_ms
            ));
        }
        if i > 0 && roots[i - 1].to_lez_block_id <= r.to_lez_block_id {
            return Err(format!(
                "historical_roots[{i}] is not in strictly descending block order ({} after {})",
                r.to_lez_block_id,
                roots[i - 1].to_lez_block_id
            ));
        }
        // Removals inside [from_timestamp_ms, to_timestamp_ms] are permitted to have earlier
        // roots after them; removals strictly before from_timestamp_ms must cut off older roots.
        if r.has_removal && r.from_timestamp_ms < from_timestamp_ms && i + 1 < roots.len() {
            return Err(format!(
                "historical roots listed past historical_roots[{i}], which removes a leaf before from_timestamp_ms"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::*;
    use crate::source::tests::{head, path_of_5, zone_root, Fake, REGISTRY};
    use crate::source::Settlement::{Adopted, Finalized, Pending};
    use crate::wire::Root;
    use crate::{handle_request, service_data, ZoneSource};

    const START_MS: u64 = 1_700_000_000_000;
    const BUDGET_MS: u64 = 8_000;
    const ROOTS: Query = Query::Roots { window_size: 5 };

    struct FakeClock(Cell<u64>);

    impl FakeClock {
        fn new() -> Self {
            FakeClock(Cell::new(START_MS))
        }

        fn advance(&self, ms: u64) {
            self.0.set(self.0.get().saturating_add(ms));
        }
    }

    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.get()
        }

        fn sleep_ms(&self, ms: u64) {
            self.advance(ms);
        }
    }

    fn peers() -> Vec<String> {
        vec!["/ip4/10.0.0.2/tcp/1/p2p/Boot".to_string()]
    }

    fn ready_zone() -> Fake {
        Fake::new(vec![
            zone_root(8, Adopted, false),
            zone_root(7, Finalized, false),
        ])
        .proof(5, Ok(path_of_5([8; 32])))
    }

    fn pending_zone() -> Fake {
        Fake::new(vec![zone_root(9, Pending, false)])
    }

    enum Peer {
        Serves(Fake),
        Dial,
        WrongId(Fake),
        Rogue(Box<Response>),
        Hangs,
    }

    fn advertising(peers: &[&str]) -> Value {
        let data = service_data(&[(hex::encode(REGISTRY).as_str(), "")]).unwrap();
        peers
            .iter()
            .map(|peer| {
                json!({
                    "peerId": peer,
                    "seqNo": 1,
                    "addrs": [format!("/ip4/127.0.0.1/tcp/{}", peer.len())],
                    "services": [{ "id": PROTOCOL_ID, "data": b64(data.as_bytes()) }],
                })
            })
            .collect()
    }

    // One node call: method, args, clock ms at start, wait_ms passed, optional timeoutMs.
    type Log = Arc<Mutex<Vec<(String, Value, u64, i32, Option<i64>)>>>;

    struct Harness {
        clock: FakeClock,
        log: Log,
        records: Value,
        behaviour: Vec<(&'static str, Peer)>,
        hung: &'static str,
        joined: bool,
    }

    impl Harness {
        fn new(found: &[&str], behaviour: Vec<(&'static str, Peer)>) -> Self {
            Self::timed(found, behaviour, "", true)
        }

        fn timed(
            found: &[&str],
            behaviour: Vec<(&'static str, Peer)>,
            hung: &'static str,
            joined: bool,
        ) -> Self {
            Harness {
                clock: FakeClock::new(),
                log: Log::default(),
                records: advertising(found),
                behaviour,
                hung,
                joined,
            }
        }

        fn soon(&self) -> Deadline {
            Deadline::after_with(&self.clock, Duration::from_millis(BUDGET_MS))
        }

        fn call(&self, method: &str, args: &Value, wait_ms: i32) -> Result<Value, String> {
            let asked = (method == "protocolRequest").then(|| {
                let a: Value = serde_json::from_str(args[0].as_str().unwrap()).unwrap();
                a["timeoutMs"].as_i64().unwrap()
            });
            self.log.lock().unwrap().push((
                method.to_owned(),
                args.clone(),
                self.clock.now_ms(),
                wait_ms,
                asked,
            ));
            if method == self.hung {
                self.clock.advance(u64::try_from(wait_ms).unwrap());
                return Err(format!("{method}: timeout"));
            }
            match method {
                "createNode" | "start" | "discoRegisterInterest" => Ok(json!(true)),
                "connectedPeers" => {
                    if self.joined {
                        Ok(json!(["P0"]))
                    } else {
                        Ok(json!([]))
                    }
                }
                "discoLookup" => Ok(self.records.clone()),
                "protocolRequest" => {
                    let a: Value = serde_json::from_str(args[0].as_str().unwrap()).unwrap();
                    assert_eq!(a["proto"], PROTOCOL_ID);
                    let frame = b64_decode(a["requestB64"].as_str().unwrap()).unwrap();
                    let peer = a["peerId"].as_str().unwrap();
                    let answer = match self.behaviour.iter().find(|(p, _)| *p == peer) {
                        None | Some((_, Peer::Dial)) => {
                            return Err("protocolRequest: dial failed".into())
                        }
                        Some((_, Peer::Hangs)) => {
                            self.clock.advance(u64::try_from(wait_ms).unwrap());
                            return Err("protocolRequest: read failed: timeout".into());
                        }
                        Some((_, Peer::Serves(zone))) => {
                            handle_request(&frame, zone as &dyn ZoneSource)
                        }
                        Some((_, Peer::WrongId(zone))) => {
                            let mut r = Response::decode(&handle_request(&frame, zone)).unwrap();
                            r.request_id.push('x');
                            r.encode()
                        }
                        Some((_, Peer::Rogue(r))) => Response {
                            request_id: Request::peek(&frame).1,
                            ..(**r).clone()
                        }
                        .encode(),
                    };
                    Ok(json!({ "responseB64": b64(&answer) }))
                }
                m => Err(format!("unscripted {m}")),
            }
        }

        fn run(
            &self,
            node: &Node<'_>,
            request: &Query,
            preset: Option<&ServicePeer>,
            deadline: Deadline,
        ) -> Result<Answer, QueryError> {
            query_with_clock(
                &|m, a, w| self.call(m, a, w),
                &self.clock,
                node,
                &REGISTRY,
                request,
                preset,
                deadline,
            )
        }

        fn kept(&self, deadline: Deadline) {
            assert!(
                self.clock.now_ms() <= deadline.at_ms,
                "over {} ms late",
                self.clock.now_ms() - deadline.at_ms
            );
            for (method, _, at, wait, asked) in self.log.lock().unwrap().iter() {
                assert!(*at < deadline.at_ms, "{method} started at the deadline");
                let left = deadline.at_ms - at;
                assert!(
                    u64::try_from(*wait).unwrap() <= left,
                    "{method} waits {wait}"
                );
                if let Some(t) = asked {
                    assert!(u64::try_from(*t).unwrap() <= left, "{method} asks {t}");
                }
            }
        }

        fn methods(&self) -> Vec<String> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.0.clone())
                .collect()
        }

        fn calls(&self) -> Vec<(String, Value)> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .map(|c| (c.0.clone(), c.1.clone()))
                .collect()
        }

        fn asked_peers(&self) -> Vec<String> {
            self.calls()
                .into_iter()
                .filter(|(m, _)| m == "protocolRequest")
                .map(|(_, a)| {
                    let args: Value = serde_json::from_str(a[0].as_str().unwrap()).unwrap();
                    args["peerId"].as_str().unwrap().to_string()
                })
                .collect()
        }

        fn started(&self, method: &str) -> Vec<u64> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.0 == method)
                .map(|c| c.2 - START_MS)
                .collect()
        }

        fn waits(&self, method: &str) -> Vec<i32> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.0 == method)
                .map(|c| c.3)
                .collect()
        }
    }

    fn preset(peer: &str) -> ServicePeer {
        ServicePeer {
            peer_id: peer.into(),
            multiaddrs: vec!["/ip4/192.0.2.1/tcp/9100".into()],
        }
    }

    #[test]
    fn a_preset_peer_is_asked_first_and_its_answer_ends_the_query() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let h = Harness::new(&["D"], vec![("G", Peer::Serves(ready_zone()))]);
        let a = h.run(&node, &ROOTS, Some(&preset("G")), h.soon()).unwrap();
        assert_eq!((&a.service, a.discovered), (&preset("G"), false));
        assert_eq!(a.response.status, Status::Ok);
        assert_eq!(a.response.head, Some(head()));
        assert_eq!(
            a.response
                .roots
                .iter()
                .map(|r| r.root[0])
                .collect::<Vec<_>>(),
            [8, 7]
        );
        assert_eq!(h.methods(), ["createNode", "start", "protocolRequest"]);
        let args: Value = serde_json::from_str(h.calls()[2].1[0].as_str().unwrap()).unwrap();
        assert_eq!(args["multiaddrs"], json!(["/ip4/192.0.2.1/tcp/9100"]));
        let sent =
            Request::decode(&b64_decode(args["requestB64"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(
            (sent.version, sent.registry, sent.query),
            (PROTOCOL_VERSION, REGISTRY, ROOTS)
        );

        // A refusal that fits the question is an answer too.
        let h = Harness::new(&["D"], vec![("G", Peer::Serves(pending_zone()))]);
        let a = h.run(&node, &ROOTS, Some(&preset("G")), h.soon()).unwrap();
        assert_eq!(a.response.status, Status::NotReady);
        assert_eq!(h.asked_peers(), ["G"]);

        // Without bootstrap peers the node comes up bare and only the preset is asked.
        let h = Harness::new(&[], vec![("G", Peer::Serves(ready_zone()))]);
        let bare = Node {
            bootstrap_peers: &[],
        };
        let a = h
            .run(
                &bare,
                &Query::MerkleProof { leaf_index: 5 },
                Some(&preset("G")),
                h.soon(),
            )
            .unwrap();
        assert_eq!(a.response.proof, Some(path_of_5([8; 32])));
        let config: Value = serde_json::from_str(h.calls()[0].1[0].as_str().unwrap()).unwrap();
        assert_eq!(config, json!({ "bootstrapNodes": [] }));
    }

    #[test]
    fn discovery_follows_a_failed_preset_and_skips_unusable_answers() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let h = Harness::new(
            &["G", "A", "B"],
            vec![
                ("G", Peer::Dial),
                ("A", Peer::WrongId(ready_zone())),
                ("B", Peer::Serves(ready_zone())),
            ],
        );
        let a = h.run(&node, &ROOTS, Some(&preset("G")), h.soon()).unwrap();
        assert_eq!((a.service.peer_id.as_str(), a.discovered), ("B", true));
        assert_eq!(a.service.multiaddrs, ["/ip4/127.0.0.1/tcp/1"]);
        assert_eq!(h.asked_peers(), ["G", "A", "B"]);
        let disco: Vec<_> = h
            .calls()
            .into_iter()
            .filter(|(m, _)| m.starts_with("disco"))
            .collect();
        assert_eq!(
            disco[0],
            ("discoRegisterInterest".to_string(), json!([PROTOCOL_ID]))
        );

        // The first discovered Ok wins over an earlier not_ready; failing one, the not_ready.
        let h = Harness::new(
            &["A", "B"],
            vec![
                ("A", Peer::Serves(pending_zone())),
                ("B", Peer::Serves(ready_zone())),
            ],
        );
        let a = h.run(&node, &ROOTS, None, h.soon()).unwrap();
        assert_eq!(
            (a.service.peer_id.as_str(), a.response.status),
            ("B", Status::Ok)
        );
        let h = Harness::new(
            &["A", "B"],
            vec![("A", Peer::Serves(pending_zone())), ("B", Peer::Dial)],
        );
        let a = h.run(&node, &ROOTS, None, h.soon()).unwrap();
        assert_eq!(
            (a.service.peer_id.as_str(), a.response.status),
            ("A", Status::NotReady)
        );

        let h = Harness::new(&["A"], vec![("A", Peer::Dial)]);
        let e = h
            .run(&node, &ROOTS, Some(&preset("G")), h.soon())
            .unwrap_err();
        assert_eq!(
            e.error,
            "no zone service answered: G: protocolRequest: dial failed; A: protocolRequest: dial failed"
        );
        assert_eq!(
            (e.discovery, e.failed_peers),
            (Some(NONE_ANSWERED), vec!["G".to_string(), "A".to_string()])
        );
    }

    #[test]
    fn a_service_that_fails_as_the_preset_or_as_found_is_named_alike() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let h = Harness::new(&["G"], vec![("G", Peer::Dial)]);
        let e = h
            .run(&node, &ROOTS, Some(&preset("G")), h.soon())
            .unwrap_err();
        assert_eq!(h.asked_peers(), ["G"]);
        assert_eq!(
            (e.discovery, e.failed_peers),
            (Some(NONE_ANSWERED), vec!["G".to_string()])
        );

        let h = Harness::new(&["G"], vec![("G", Peer::Dial)]);
        let e = h.run(&node, &ROOTS, None, h.soon()).unwrap_err();
        assert_eq!(
            (e.discovery, e.failed_peers),
            (Some(NONE_ANSWERED), vec!["G".to_string()])
        );
    }

    #[test]
    fn without_a_service_to_ask_the_query_says_why() {
        let h = Harness::new(&[], vec![]);
        let e = h
            .run(
                &Node {
                    bootstrap_peers: &[],
                },
                &ROOTS,
                None,
                h.soon(),
            )
            .unwrap_err();
        assert_eq!(
            e,
            QueryError {
                error: format!("discovery unavailable: {NO_BOOTSTRAP_PEER}"),
                discovery: Some("unavailable"),
                failed_peers: vec![],
            }
        );
        let peers = peers();
        let h = Harness::new(&[], vec![]);
        let e = h
            .run(
                &Node {
                    bootstrap_peers: &peers,
                },
                &ROOTS,
                None,
                h.soon(),
            )
            .unwrap_err();
        assert_eq!(e.discovery, Some("none_advertising"));
    }

    #[test]
    fn a_rogue_answer_is_passed_over() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let mut other_leaf = path_of_5([8; 32]);
        other_leaf.identity_path_index[1] = 1;
        let rogue = Response {
            version: PROTOCOL_VERSION,
            request_id: String::new(),
            status: Status::Ok,
            roots: Vec::new(),
            historical_roots: Vec::new(),
            truncated: false,
            slashed_secrets: Vec::new(),
            proof: Some(other_leaf),
            head: Some(head()),
            message: None,
        };
        let h = Harness::new(
            &["R", "B"],
            vec![
                ("R", Peer::Rogue(Box::new(rogue))),
                ("B", Peer::Serves(ready_zone())),
            ],
        );
        let a = h
            .run(&node, &Query::MerkleProof { leaf_index: 5 }, None, h.soon())
            .unwrap();
        assert_eq!(a.service.peer_id, "B");
        assert_eq!(h.asked_peers(), ["R", "B"]);
    }

    #[test]
    fn the_deadline_holds_while_the_node_comes_up_and_discovery_looks() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };
        let served = || vec![("B", Peer::Serves(ready_zone()))];
        let scope = hex::encode(REGISTRY);
        let at = |ms: u64| START_MS + ms;

        let h = Harness::timed(&["B"], served(), "createNode", true);
        let d = h.soon();
        let e = h.run(&node, &ROOTS, Some(&preset("G")), d).unwrap_err();
        h.kept(d);
        assert_eq!(
            e,
            QueryError {
                error: "G: createNode: timeout; discovery unavailable: createNode: timeout".into(),
                discovery: Some("unavailable"),
                failed_peers: vec!["G".to_string()],
            }
        );
        assert_eq!(h.methods(), ["createNode"]);

        let h = Harness::timed(&["B"], served(), "start", true);
        let d = h.soon();
        let e = h.run(&node, &ROOTS, Some(&preset("G")), d).unwrap_err();
        h.kept(d);
        assert_eq!(h.methods(), ["createNode", "start"]);
        assert_eq!(
            e.error,
            format!(
                "G: protocolRequest: {TIME_UP}; no zone service found for {scope}/: every lookup failed: discoRegisterInterest: {TIME_UP}"
            )
        );
        assert_eq!(e.discovery, Some("none_advertising"));

        for hung in ["discoRegisterInterest", "connectedPeers"] {
            let h = Harness::timed(&["B"], served(), hung, true);
            let d = h.soon();
            let e = h.run(&node, &ROOTS, None, d).unwrap_err();
            h.kept(d);
            assert_eq!(e.discovery, Some("unavailable"));
            assert_eq!(h.waits(hung), [6_000]);
            assert_eq!(h.clock.now_ms(), at(6_000));
        }

        let h = Harness::timed(&["B"], served(), "", false);
        let d = h.soon();
        let e = h.run(&node, &ROOTS, None, d).unwrap_err();
        h.kept(d);
        assert_eq!(
            e,
            QueryError {
                error: "discovery not joined: no connected peer yet".into(),
                discovery: Some("not_joined"),
                failed_peers: vec![],
            }
        );
        assert_eq!(
            h.started("connectedPeers"),
            (0..=12).map(|i| i * 250).collect::<Vec<_>>()
        );
        assert_eq!(h.clock.now_ms(), at(3_000));

        let h = Harness::timed(&["B"], served(), "discoLookup", true);
        let d = h.soon();
        let e = h.run(&node, &ROOTS, None, d).unwrap_err();
        h.kept(d);
        assert_eq!(e.discovery, Some("none_advertising"));
        assert!(e
            .error
            .ends_with("every lookup failed: discoLookup: timeout"));
        assert_eq!(h.waits("discoLookup"), [6_000]);
        assert_eq!(h.clock.now_ms(), at(6_000));

        let h = Harness::timed(&[], vec![], "", true);
        let d = h.soon();
        let e = h.run(&node, &ROOTS, None, d).unwrap_err();
        h.kept(d);
        assert_eq!(e.discovery, Some("none_advertising"));
        assert_eq!(h.started("discoLookup"), [0, 500, 1_500]);
    }

    #[test]
    fn the_deadline_holds_while_services_are_asked() {
        let peers = peers();
        let node = Node {
            bootstrap_peers: &peers,
        };

        let h = Harness::timed(
            &["B"],
            vec![("G", Peer::Hangs), ("B", Peer::Serves(ready_zone()))],
            "",
            true,
        );
        let d = h.soon();
        let a = h.run(&node, &ROOTS, Some(&preset("G")), d).unwrap();
        h.kept(d);
        assert_eq!((a.service.peer_id.as_str(), a.discovered), ("B", true));
        assert_eq!(h.waits("protocolRequest"), [4_000, 4_000]);
        assert_eq!(h.waits("discoLookup"), [3_000]);

        let h = Harness::timed(
            &["A", "B"],
            vec![("A", Peer::Hangs), ("B", Peer::Serves(ready_zone()))],
            "",
            true,
        );
        let d = h.soon();
        let a = h.run(&node, &ROOTS, None, d).unwrap();
        h.kept(d);
        assert_eq!(a.service.peer_id, "B");
        assert_eq!(h.waits("protocolRequest"), [4_000, 4_000]);

        let h = Harness::timed(
            &["A", "B"],
            vec![("A", Peer::Hangs), ("B", Peer::Hangs)],
            "",
            true,
        );
        let d = h.soon();
        let e = h.run(&node, &ROOTS, None, d).unwrap_err();
        h.kept(d);
        assert_eq!(h.clock.now_ms(), d.at_ms);
        assert_eq!(
            e.error,
            "no zone service answered: A: protocolRequest: read failed: timeout; B: protocolRequest: read failed: timeout"
        );

        let h = Harness::timed(&[], vec![("G", Peer::Hangs)], "", true);
        let d = h.soon();
        let bare = Node {
            bootstrap_peers: &[],
        };
        h.run(&bare, &ROOTS, Some(&preset("G")), d).unwrap_err();
        h.kept(d);
        assert_eq!(h.waits("protocolRequest"), [8_000]);
        assert_eq!(h.log.lock().unwrap()[2].4, Some(8_000));
    }

    fn req(query: Query) -> Request {
        Request {
            version: PROTOCOL_VERSION,
            request_id: "c".into(),
            registry: REGISTRY,
            query,
        }
    }

    fn ok(roots: Vec<Root>, proof: Option<crate::Proof>) -> Response {
        Response {
            version: PROTOCOL_VERSION,
            request_id: "c".into(),
            status: Status::Ok,
            roots,
            historical_roots: Vec::new(),
            truncated: false,
            slashed_secrets: Vec::new(),
            proof,
            head: Some(head()),
            message: None,
        }
    }

    fn root(n: u8, has_removal: bool) -> Root {
        Root {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            has_removal,
        }
    }

    #[test]
    fn an_answer_must_fit_its_question() {
        let roots = req(Query::Roots { window_size: 2 });
        let proof = req(Query::MerkleProof { leaf_index: 5 });
        let fits = |q: &Request, r: Response| check(q, &r);

        assert_eq!(
            fits(&roots, ok(vec![root(2, false), root(1, true)], None)),
            Ok(())
        );
        for (r, why) in [
            (
                ok(vec![root(3, false), root(2, false), root(1, false)], None),
                "3 roots answered, at most 2 asked",
            ),
            (
                ok(vec![root(2, true), root(1, false)], None),
                "roots listed past roots[0], which removes a leaf",
            ),
            (
                ok(vec![root(2, false), root(2, false)], None),
                "roots[1] is listed twice",
            ),
            (ok(vec![root(0, false)], None), "roots[0] is zero"),
            (ok(vec![], None), "an ok roots answer without a root"),
            (
                ok(vec![root(2, false)], Some(path_of_5([2; 32]))),
                "a roots answer carries a proof",
            ),
            (
                Response {
                    head: None,
                    ..ok(vec![root(2, false)], None)
                },
                "an ok answer without the zone's head",
            ),
            (
                Response {
                    request_id: "d".into(),
                    ..ok(vec![root(2, false)], None)
                },
                "the response's request_id is not the request's",
            ),
            (
                Response {
                    version: 2,
                    ..ok(vec![root(2, false)], None)
                },
                "answered in version 2, asked in 1",
            ),
            (
                Response {
                    status: Status::UnknownMembership,
                    ..ok(vec![], None)
                },
                "unknown_membership answers a roots query",
            ),
            (
                Response {
                    status: Status::NotReady,
                    ..ok(vec![root(2, false)], None)
                },
                "a not_ready answer carries a body",
            ),
            (
                Response {
                    status: Status::UnsupportedVersion,
                    message: Some("version 1 asked, this service speaks version 2".into()),
                    version: 2,
                    ..ok(vec![], None)
                },
                "unsupported_version: version 1 asked, this service speaks version 2",
            ),
            (
                Response {
                    status: Status::BadRequest,
                    ..ok(vec![], None)
                },
                "bad_request: no reason given",
            ),
        ] {
            assert_eq!(fits(&roots, r).unwrap_err(), why);
        }

        assert_eq!(fits(&proof, ok(vec![], Some(path_of_5([8; 32])))), Ok(()));
        let unknown = Response {
            status: Status::UnknownMembership,
            ..ok(vec![], None)
        };
        assert_eq!(fits(&proof, unknown), Ok(()));
        let mut short = path_of_5([8; 32]);
        short.identity_path_index.truncate(19);
        for (r, why) in [
            (
                ok(vec![], Some(path_of_5([8; 32]))),
                "the path is of leaf 5, not of leaf 13",
            ),
            (ok(vec![], None), "an ok proof answer without a proof"),
            (
                ok(vec![root(8, false)], Some(path_of_5([8; 32]))),
                "a proof answer carries roots",
            ),
        ] {
            assert_eq!(
                fits(&req(Query::MerkleProof { leaf_index: 13 }), r).unwrap_err(),
                why
            );
        }
        assert_eq!(
            fits(&proof, ok(vec![], Some(short))).unwrap_err(),
            "19 path index bits, a depth-20 path has 20"
        );

        let hist_req = req(Query::RootsInRange {
            from_timestamp_ms: 5_000,
            to_timestamp_ms: 10_000,
            leading_window: 5,
        });
        let hroot = |n: u8, from_ts: u64, to_ts: u64, has_removal: bool| crate::HistoricalRoot {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            from_timestamp_ms: from_ts,
            to_timestamp_ms: to_ts,
            has_removal,
            finalized: true,
        };
        let hist_ok = |historical_roots: Vec<crate::HistoricalRoot>| Response {
            historical_roots,
            ..ok(vec![], None)
        };
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![
                    hroot(3, 6_000, 10_000, true),
                    hroot(2, 4_000, 6_000, true),
                ])
            ),
            Ok(())
        );
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![
                    hroot(3, 6_000, 10_000, false),
                    hroot(2, 4_000, 6_000, true),
                    hroot(1, 2_000, 4_000, false),
                ])
            )
            .unwrap_err(),
            "historical roots listed past historical_roots[1], which removes a leaf before from_timestamp_ms"
        );
        assert_eq!(
            fits(&hist_req, hist_ok(vec![hroot(0, 5_000, 6_000, false)])).unwrap_err(),
            "historical_roots[0] is zero"
        );
        assert_eq!(
            fits(&hist_req, hist_ok(vec![hroot(2, 7_000, 6_000, false)])).unwrap_err(),
            "historical_roots[0] has inverted timestamps (7000 > 6000)"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    slashed_secrets: vec![[0x77; 32]],
                    ..hist_ok(vec![hroot(2, 5_000, 6_000, false)])
                }
            ),
            Ok(())
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    slashed_secrets: vec![[0; 32]],
                    ..hist_ok(vec![hroot(2, 5_000, 6_000, false)])
                }
            )
            .unwrap_err(),
            "slashed_secrets[0] is zero"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    slashed_secrets: vec![[0x77; 32]; MAX_SLASHED_SECRETS + 1],
                    ..hist_ok(vec![hroot(2, 5_000, 6_000, false)])
                }
            )
            .unwrap_err(),
            format!(
                "{} slashed secrets answered, at most {MAX_SLASHED_SECRETS} allowed",
                MAX_SLASHED_SECRETS + 1
            )
        );
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![
                    hroot(1, 5_000, 6_000, false),
                    hroot(2, 6_000, 10_000, false),
                ])
            )
            .unwrap_err(),
            "historical_roots[1] is not in strictly descending block order (2 after 1)"
        );
        let mut dup_block = hroot(3, 5_000, 6_000, false);
        dup_block.to_lez_block_id = 2;
        assert_eq!(
            fits(
                &hist_req,
                hist_ok(vec![hroot(2, 6_000, 10_000, false), dup_block])
            )
            .unwrap_err(),
            "historical_roots[1] is not in strictly descending block order (2 after 2)"
        );
        assert_eq!(
            fits(&hist_req, hist_ok(vec![hroot(4, 10_001, 12_000, false)])).unwrap_err(),
            "historical_roots[0] starts after to_timestamp_ms (10001 > 10000)"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    truncated: true,
                    ..hist_ok(vec![hroot(4, 10_000, 12_000, false)])
                }
            ),
            Ok(())
        );
        assert_eq!(
            fits(
                &roots,
                Response {
                    truncated: true,
                    ..ok(vec![root(2, false)], None)
                }
            )
            .unwrap_err(),
            "a roots answer is marked truncated"
        );
        assert_eq!(
            fits(
                &proof,
                Response {
                    truncated: true,
                    ..ok(vec![], Some(path_of_5([8; 32])))
                }
            )
            .unwrap_err(),
            "a proof answer is marked truncated"
        );
        assert_eq!(
            fits(
                &roots,
                Response {
                    status: Status::NotReady,
                    truncated: true,
                    ..ok(vec![], None)
                }
            )
            .unwrap_err(),
            "a not_ready answer is marked truncated"
        );
        assert_eq!(
            fits(
                &hist_req,
                Response {
                    status: Status::NotReady,
                    truncated: true,
                    ..ok(vec![], None)
                }
            )
            .unwrap_err(),
            "a not_ready answer is marked truncated"
        );
        assert_eq!(
            fits(
                &proof,
                Response {
                    status: Status::UnknownMembership,
                    truncated: true,
                    ..ok(vec![], None)
                }
            )
            .unwrap_err(),
            "a unknown_membership answer is marked truncated"
        );
    }
}
