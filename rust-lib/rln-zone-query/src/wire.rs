//! The messages of `/logos/rln/zone-query/1.0.0`, hand-rolled protobuf through `crate::proto`.
//! Scalar fields of a written message are written even when zero (leaf 0 and block 0 are real
//! values); a decoder reads an absent one as zero. Unknown fields are skipped; a known field
//! of the wrong wire type is an error.

use crate::proto::{put_len_field, put_varint_field, walk_fields, FieldVal};
use crate::TREE_DEPTH;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Query {
    /// The newest valid roots, newest first, at most `window_size`.
    Roots { window_size: u32 },
    /// The Merkle path of one leaf at a valid root.
    MerkleProof { leaf_index: u64 },
    /// Canonical, non-superseded roots valid over `[from_timestamp_ms, to_timestamp_ms]` plus
    /// the leading `leading_window` prior valid roots active at `from_timestamp_ms`.
    RootsInRange {
        from_timestamp_ms: u64,
        to_timestamp_ms: u64,
        leading_window: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u32,
    /// Echoed unchanged in the response.
    pub request_id: String,
    /// The registry's config account id: the anchor of its `logos` registry id.
    pub registry: [u8; 32],
    pub query: Query,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestPeek {
    pub version: u64,
    pub request_id: String,
}

pub fn peek_request(buf: &[u8]) -> RequestPeek {
    let (version, request_id) = Request::peek(buf);
    RequestPeek {
        version,
        request_id,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Ok,
    /// The service cannot answer now: the zone is unreachable, empty or stale, or the leaf is
    /// in no valid root yet.
    NotReady,
    /// The zone holds no membership at the leaf, or its leaf was removed.
    UnknownMembership,
    BadRequest,
    UnsupportedVersion,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::NotReady => "not_ready",
            Status::UnknownMembership => "unknown_membership",
            Status::BadRequest => "bad_request",
            Status::UnsupportedVersion => "unsupported_version",
        }
    }

    fn to_wire(self) -> u64 {
        match self {
            Status::Ok => 1,
            Status::NotReady => 2,
            Status::UnknownMembership => 3,
            Status::BadRequest => 4,
            Status::UnsupportedVersion => 5,
        }
    }

    fn from_wire(v: u64) -> Option<Status> {
        Some(match v {
            1 => Status::Ok,
            2 => Status::NotReady,
            3 => Status::UnknownMembership,
            4 => Status::BadRequest,
            5 => Status::UnsupportedVersion,
            _ => return None,
        })
    }
}

/// A valid root: the root of a batch that is adopted or finalized on Bedrock and superseded
/// by no correction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Root {
    /// 32 bytes, little-endian.
    pub root: [u8; 32],
    /// The newest LEZ block a valid batch carrying this root covers.
    pub to_lez_block_id: u64,
    /// The batch that produced this root removed a leaf.
    pub has_removal: bool,
}

/// One canonical, non-superseded historical root valid over
/// `[from_timestamp_ms, to_timestamp_ms]` (LEZ block timestamps in ms).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalRoot {
    /// 32 bytes, little-endian.
    pub root: [u8; 32],
    /// The newest LEZ block a valid batch carrying this root covers.
    pub to_lez_block_id: u64,
    pub from_timestamp_ms: u64,
    pub to_timestamp_ms: u64,
    /// The batch that produced this root removed a leaf.
    pub has_removal: bool,
    /// Whether the producing batch is finalized on Bedrock (`false` = adopted).
    pub finalized: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// The root the path hashes to.
    pub root: [u8; 32],
    pub to_lez_block_id: u64,
    /// The leaf: `poseidon(id_commitment, rate_limit)`, little-endian.
    pub rate_commitment: [u8; 32],
    /// The siblings, leaf level first, one per level.
    pub path_elements: Vec<[u8; 32]>,
    /// One byte per level, leaf level first: 1 where the path's node is a right child.
    /// Bit `i` is bit `i` of the leaf index.
    pub identity_path_index: Vec<u8>,
}

impl Proof {
    /// The leaf index the path bits spell, or `None` when a bit is not 0 or 1 or the path is
    /// longer than 64 levels.
    pub fn leaf_index(&self) -> Option<u64> {
        if self.identity_path_index.len() > 64 {
            return None;
        }
        self.identity_path_index
            .iter()
            .enumerate()
            .try_fold(0u64, |acc, (i, bit)| match bit {
                0 => Some(acc),
                1 => Some(acc | (1 << i)),
                _ => None,
            })
    }

    /// The path is of `leaf_index` in a depth-`TREE_DEPTH` tree.
    pub fn check(&self, leaf_index: u64) -> Result<(), String> {
        if self.path_elements.len() != TREE_DEPTH {
            return Err(format!(
                "{} path elements, a depth-{TREE_DEPTH} path has {TREE_DEPTH}",
                self.path_elements.len()
            ));
        }
        if self.identity_path_index.len() != TREE_DEPTH {
            return Err(format!(
                "{} path index bits, a depth-{TREE_DEPTH} path has {TREE_DEPTH}",
                self.identity_path_index.len()
            ));
        }
        match self.leaf_index() {
            None => return Err("a path index bit is neither 0 nor 1".into()),
            Some(at) if at != leaf_index => {
                return Err(format!(
                    "the path is of leaf {at}, not of leaf {leaf_index}"
                ))
            }
            Some(_) => {}
        }
        if self.rate_commitment == [0; 32] {
            return Err("the leaf is zero".into());
        }
        if self.root == [0; 32] {
            return Err("the root is zero".into());
        }
        Ok(())
    }
}

/// Where the zone's tree is: the LEZ block it applied last, that block's timestamp, and the
/// tree's root there (which may be ahead of every valid root).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub lez_block_id: u64,
    pub lez_timestamp_ms: u64,
    pub root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub version: u32,
    pub request_id: String,
    pub status: Status,
    /// `Ok` to a roots query: newest first, cut after the newest root whose batch removes a
    /// leaf. Empty otherwise.
    pub roots: Vec<Root>,
    /// `Ok` to a `RootsInRange` query: newest first. Empty otherwise.
    pub historical_roots: Vec<HistoricalRoot>,
    /// `true` when `historical_roots` was capped at `MAX_HISTORY_ROOTS`.
    pub truncated: bool,
    /// Revealed identity secrets of memberships slashed after the oldest served root.
    /// Forwarded from `/roots/{window_size}` and `/roots/history` so validators can
    /// reject proofs from slashed keys before running Groth16.
    pub slashed_secrets: Vec<[u8; 32]>,
    /// `Ok` to a proof query. `None` otherwise.
    pub proof: Option<Proof>,
    /// Set on every `Ok`, and on a refusal when the service knows it.
    pub head: Option<Head>,
    /// Why, for a status other than `Ok`.
    pub message: Option<String>,
}

fn fields<'a>(
    buf: &'a [u8],
    mut f: impl FnMut(u64, FieldVal<'a>) -> Result<(), String>,
) -> Result<(), String> {
    let mut first = None;
    walk_fields(buf, |field, v| {
        if first.is_none() {
            if let Err(e) = f(field, v) {
                first = Some(e);
            }
        }
    })?;
    first.map_or(Ok(()), Err)
}

fn varint(v: FieldVal<'_>, what: &str) -> Result<u64, String> {
    match v {
        FieldVal::Varint(n) => Ok(n),
        FieldVal::Bytes(_) => Err(format!("{what}: expected a varint")),
    }
}

fn varint32(v: FieldVal<'_>, what: &str) -> Result<u32, String> {
    u32::try_from(varint(v, what)?).map_err(|_| format!("{what}: out of range"))
}

fn bytes<'a>(v: FieldVal<'a>, what: &str) -> Result<&'a [u8], String> {
    match v {
        FieldVal::Bytes(b) => Ok(b),
        FieldVal::Varint(_) => Err(format!("{what}: expected bytes")),
    }
}

fn bytes32(v: FieldVal<'_>, what: &str) -> Result<[u8; 32], String> {
    bytes(v, what)?
        .try_into()
        .map_err(|_| format!("{what}: expected 32 bytes"))
}

fn string(v: FieldVal<'_>, what: &str) -> Result<String, String> {
    String::from_utf8(bytes(v, what)?.to_vec()).map_err(|_| format!("{what}: not UTF-8"))
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint_field(&mut out, 1, u64::from(self.version));
        put_len_field(&mut out, 2, self.request_id.as_bytes());
        put_len_field(&mut out, 3, &self.registry);
        let mut inner = Vec::new();
        match self.query {
            Query::Roots { window_size } => {
                put_varint_field(&mut inner, 1, u64::from(window_size));
                put_len_field(&mut out, 4, &inner);
            }
            Query::MerkleProof { leaf_index } => {
                put_varint_field(&mut inner, 1, leaf_index);
                put_len_field(&mut out, 5, &inner);
            }
            Query::RootsInRange {
                from_timestamp_ms,
                to_timestamp_ms,
                leading_window,
            } => {
                put_varint_field(&mut inner, 1, from_timestamp_ms);
                put_varint_field(&mut inner, 2, to_timestamp_ms);
                put_varint_field(&mut inner, 3, u64::from(leading_window));
                put_len_field(&mut out, 6, &inner);
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Request, String> {
        let mut version = 0;
        let mut request_id = String::new();
        let mut registry = None;
        let mut query = None;
        fields(buf, |field, v| {
            match field {
                1 => version = varint32(v, "version")?,
                2 => request_id = string(v, "request_id")?,
                3 => registry = Some(bytes32(v, "registry")?),
                4 => {
                    let mut window_size = 0;
                    fields(bytes(v, "roots")?, |f, v| {
                        if f == 1 {
                            window_size = varint32(v, "window_size")?;
                        }
                        Ok(())
                    })?;
                    query = Some(Query::Roots { window_size });
                }
                5 => {
                    let mut leaf_index = 0;
                    fields(bytes(v, "merkle_proof")?, |f, v| {
                        if f == 1 {
                            leaf_index = varint(v, "leaf_index")?;
                        }
                        Ok(())
                    })?;
                    query = Some(Query::MerkleProof { leaf_index });
                }
                6 => {
                    let mut from_timestamp_ms = 0;
                    let mut to_timestamp_ms = 0;
                    let mut leading_window = 0;
                    fields(bytes(v, "roots_in_range")?, |f, v| {
                        match f {
                            1 => from_timestamp_ms = varint(v, "from_timestamp_ms")?,
                            2 => to_timestamp_ms = varint(v, "to_timestamp_ms")?,
                            3 => leading_window = varint32(v, "leading_window")?,
                            _ => {}
                        }
                        Ok(())
                    })?;
                    query = Some(Query::RootsInRange {
                        from_timestamp_ms,
                        to_timestamp_ms,
                        leading_window,
                    });
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(Request {
            version,
            request_id,
            registry: registry.ok_or("missing registry")?,
            query: query.ok_or("missing query")?,
        })
    }

    /// The version and request id of a frame, read past any error after them, so a refusal
    /// of an undecodable or newer request can still echo its id.
    pub fn peek(buf: &[u8]) -> (u64, String) {
        let (mut version, mut request_id) = (0, String::new());
        let _ = walk_fields(buf, |field, v| match (field, v) {
            (1, FieldVal::Varint(n)) => version = n,
            (2, FieldVal::Bytes(b)) => request_id = String::from_utf8_lossy(b).into_owned(),
            _ => {}
        });
        (version, request_id)
    }
}

impl Root {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_len_field(&mut out, 1, &self.root);
        put_varint_field(&mut out, 2, self.to_lez_block_id);
        put_varint_field(&mut out, 3, u64::from(self.has_removal));
        out
    }

    fn decode(buf: &[u8]) -> Result<Root, String> {
        let mut m = Root {
            root: [0; 32],
            to_lez_block_id: 0,
            has_removal: false,
        };
        let mut have_root = false;
        fields(buf, |field, v| {
            match field {
                1 => {
                    m.root = bytes32(v, "root")?;
                    have_root = true;
                }
                2 => m.to_lez_block_id = varint(v, "to_lez_block_id")?,
                3 => m.has_removal = varint(v, "has_removal")? != 0,
                _ => {}
            }
            Ok(())
        })?;
        if !have_root {
            return Err("roots[]: missing root".into());
        }
        Ok(m)
    }
}

impl HistoricalRoot {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_len_field(&mut out, 1, &self.root);
        put_varint_field(&mut out, 2, self.to_lez_block_id);
        put_varint_field(&mut out, 3, self.from_timestamp_ms);
        put_varint_field(&mut out, 4, self.to_timestamp_ms);
        put_varint_field(&mut out, 5, u64::from(self.has_removal));
        put_varint_field(&mut out, 6, u64::from(self.finalized));
        out
    }

    fn decode(buf: &[u8]) -> Result<HistoricalRoot, String> {
        let mut m = HistoricalRoot {
            root: [0; 32],
            to_lez_block_id: 0,
            from_timestamp_ms: 0,
            to_timestamp_ms: 0,
            has_removal: false,
            finalized: false,
        };
        let mut have_root = false;
        fields(buf, |field, v| {
            match field {
                1 => {
                    m.root = bytes32(v, "historical_roots.root")?;
                    have_root = true;
                }
                2 => m.to_lez_block_id = varint(v, "historical_roots.to_lez_block_id")?,
                3 => m.from_timestamp_ms = varint(v, "historical_roots.from_timestamp_ms")?,
                4 => m.to_timestamp_ms = varint(v, "historical_roots.to_timestamp_ms")?,
                5 => m.has_removal = varint(v, "historical_roots.has_removal")? != 0,
                6 => m.finalized = varint(v, "historical_roots.finalized")? != 0,
                _ => {}
            }
            Ok(())
        })?;
        if !have_root {
            return Err("historical_roots[]: missing root".into());
        }
        Ok(m)
    }
}

impl Proof {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_len_field(&mut out, 1, &self.root);
        put_varint_field(&mut out, 2, self.to_lez_block_id);
        put_len_field(&mut out, 3, &self.rate_commitment);
        for e in &self.path_elements {
            put_len_field(&mut out, 4, e);
        }
        put_len_field(&mut out, 5, &self.identity_path_index);
        out
    }

    fn decode(buf: &[u8]) -> Result<Proof, String> {
        let mut m = Proof {
            root: [0; 32],
            to_lez_block_id: 0,
            rate_commitment: [0; 32],
            path_elements: Vec::new(),
            identity_path_index: Vec::new(),
        };
        fields(buf, |field, v| {
            match field {
                1 => m.root = bytes32(v, "proof.root")?,
                2 => m.to_lez_block_id = varint(v, "proof.to_lez_block_id")?,
                3 => m.rate_commitment = bytes32(v, "proof.rate_commitment")?,
                4 => m.path_elements.push(bytes32(v, "proof.path_elements")?),
                5 => m.identity_path_index = bytes(v, "proof.identity_path_index")?.to_vec(),
                _ => {}
            }
            Ok(())
        })?;
        Ok(m)
    }
}

impl Head {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint_field(&mut out, 1, self.lez_block_id);
        put_varint_field(&mut out, 2, self.lez_timestamp_ms);
        put_len_field(&mut out, 3, &self.root);
        out
    }

    fn decode(buf: &[u8]) -> Result<Head, String> {
        let mut m = Head {
            lez_block_id: 0,
            lez_timestamp_ms: 0,
            root: [0; 32],
        };
        fields(buf, |field, v| {
            match field {
                1 => m.lez_block_id = varint(v, "head.lez_block_id")?,
                2 => m.lez_timestamp_ms = varint(v, "head.lez_timestamp_ms")?,
                3 => m.root = bytes32(v, "head.root")?,
                _ => {}
            }
            Ok(())
        })?;
        Ok(m)
    }
}

impl Response {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_varint_field(&mut out, 1, u64::from(self.version));
        put_len_field(&mut out, 2, self.request_id.as_bytes());
        put_varint_field(&mut out, 3, self.status.to_wire());
        for r in &self.roots {
            put_len_field(&mut out, 4, &r.encode());
        }
        if let Some(p) = &self.proof {
            put_len_field(&mut out, 5, &p.encode());
        }
        if let Some(h) = &self.head {
            put_len_field(&mut out, 6, &h.encode());
        }
        if let Some(m) = &self.message {
            put_len_field(&mut out, 7, m.as_bytes());
        }
        for r in &self.historical_roots {
            put_len_field(&mut out, 8, &r.encode());
        }
        if self.truncated {
            put_varint_field(&mut out, 9, 1);
        }
        for s in &self.slashed_secrets {
            put_len_field(&mut out, 10, s);
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Response, String> {
        let mut version = 0;
        let mut request_id = String::new();
        let mut status = None;
        let mut roots = Vec::new();
        let mut historical_roots = Vec::new();
        let mut truncated = false;
        let mut slashed_secrets = Vec::new();
        let (mut proof, mut head, mut message) = (None, None, None);
        fields(buf, |field, v| {
            match field {
                1 => version = varint32(v, "version")?,
                2 => request_id = string(v, "request_id")?,
                3 => status = Some(varint(v, "status")?),
                4 => roots.push(Root::decode(bytes(v, "roots")?)?),
                5 => proof = Some(Proof::decode(bytes(v, "proof")?)?),
                6 => head = Some(Head::decode(bytes(v, "head")?)?),
                7 => message = Some(string(v, "message")?),
                8 => historical_roots.push(HistoricalRoot::decode(bytes(v, "historical_roots")?)?),
                9 => truncated = varint(v, "truncated")? != 0,
                10 => slashed_secrets.push(bytes32(v, "slashed_secrets")?),
                _ => {}
            }
            Ok(())
        })?;
        let status = status.ok_or("missing status")?;
        Ok(Response {
            version,
            request_id,
            status: Status::from_wire(status).ok_or_else(|| format!("unknown status {status}"))?,
            roots,
            historical_roots,
            truncated,
            slashed_secrets,
            proof,
            head,
            message,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::proto::put_varint;

    use super::*;

    fn bytes_of(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn request(query: Query) -> Request {
        Request {
            version: 1,
            request_id: "a".into(),
            registry: [0x11; 32],
            query,
        }
    }

    fn head() -> Head {
        Head {
            lez_block_id: 9,
            lez_timestamp_ms: 1000,
            root: [0xBB; 32],
        }
    }

    fn proof() -> Proof {
        Proof {
            root: [0x01; 32],
            to_lez_block_id: 5,
            rate_commitment: [0x02; 32],
            path_elements: vec![[0x03; 32], [0x04; 32]],
            identity_path_index: vec![1, 0],
        }
    }

    fn response(status: Status) -> Response {
        Response {
            version: 1,
            request_id: "a".into(),
            status,
            roots: Vec::new(),
            historical_roots: Vec::new(),
            truncated: false,
            slashed_secrets: Vec::new(),
            proof: None,
            head: None,
            message: None,
        }
    }

    // The bytes are what another implementation must produce and parse: pinned as literals.
    #[test]
    fn request_bytes_are_pinned() {
        let head = bytes_of(&[&[0x08, 0x01, 0x12, 0x01, b'a', 0x1A, 0x20], &[0x11; 32]]);
        let roots = request(Query::Roots { window_size: 5 });
        assert_eq!(
            roots.encode(),
            bytes_of(&[&head, &[0x22, 0x02, 0x08, 0x05]])
        );
        let proof = request(Query::MerkleProof { leaf_index: 300 });
        assert_eq!(
            proof.encode(),
            bytes_of(&[&head, &[0x2A, 0x03, 0x08, 0xAC, 0x02]])
        );
        // Leaf 0 is written: the proof query is never an empty message.
        let leaf0 = request(Query::MerkleProof { leaf_index: 0 });
        assert_eq!(
            leaf0.encode(),
            bytes_of(&[&head, &[0x2A, 0x02, 0x08, 0x00]])
        );
        for r in [roots, proof, leaf0] {
            assert_eq!(Request::decode(&r.encode()).unwrap(), r);
        }
    }

    #[test]
    fn roots_response_bytes_are_pinned() {
        let r = Response {
            roots: vec![Root {
                root: [0xAA; 32],
                to_lez_block_id: 7,
                has_removal: true,
            }],
            head: Some(head()),
            ..response(Status::Ok)
        };
        let expected = bytes_of(&[
            &[0x08, 0x01, 0x12, 0x01, b'a', 0x18, 0x01],
            &[0x22, 0x26, 0x0A, 0x20],
            &[0xAA; 32],
            &[0x10, 0x07, 0x18, 0x01],
            &[0x32, 0x27, 0x08, 0x09, 0x10, 0xE8, 0x07, 0x1A, 0x20],
            &[0xBB; 32],
        ]);
        assert_eq!(r.encode(), expected);
        assert_eq!(Response::decode(&expected).unwrap(), r);
    }

    #[test]
    fn proof_response_bytes_are_pinned() {
        let r = Response {
            proof: Some(proof()),
            ..response(Status::Ok)
        };
        let expected = bytes_of(&[
            &[0x08, 0x01, 0x12, 0x01, b'a', 0x18, 0x01],
            &[0x2A, 0x8E, 0x01, 0x0A, 0x20],
            &[0x01; 32],
            &[0x10, 0x05, 0x1A, 0x20],
            &[0x02; 32],
            &[0x22, 0x20],
            &[0x03; 32],
            &[0x22, 0x20],
            &[0x04; 32],
            &[0x2A, 0x02, 0x01, 0x00],
        ]);
        assert_eq!(r.encode(), expected);
        assert_eq!(Response::decode(&expected).unwrap(), r);
    }

    #[test]
    fn refusal_bytes_are_pinned_for_every_status() {
        for (status, wire) in [
            (Status::NotReady, 0x02),
            (Status::UnknownMembership, 0x03),
            (Status::BadRequest, 0x04),
            (Status::UnsupportedVersion, 0x05),
        ] {
            let r = Response {
                message: Some("x".into()),
                ..response(status)
            };
            let expected = vec![0x08, 0x01, 0x12, 0x01, b'a', 0x18, wire, 0x3A, 0x01, b'x'];
            assert_eq!(r.encode(), expected, "{status:?}");
            assert_eq!(Response::decode(&expected).unwrap(), r);
        }
        let with_head = Response {
            head: Some(Head {
                lez_block_id: 0,
                lez_timestamp_ms: 0,
                root: [0; 32],
            }),
            ..response(Status::NotReady)
        };
        assert_eq!(
            with_head.encode(),
            bytes_of(&[
                &[0x08, 0x01, 0x12, 0x01, b'a', 0x18, 0x02],
                &[0x32, 0x26, 0x08, 0x00, 0x10, 0x00, 0x1A, 0x20],
                &[0; 32],
            ])
        );
        assert_eq!(Response::decode(&with_head.encode()).unwrap(), with_head);
    }

    #[test]
    fn absent_scalars_read_as_zero_and_unknown_fields_are_skipped() {
        // A roots entry carrying only its root.
        let mut root = vec![0x0A, 0x20];
        root.extend_from_slice(&[0x77; 32]);
        let mut buf = vec![0x18, 0x01, 0x22, root.len() as u8];
        buf.extend_from_slice(&root);
        let r = Response::decode(&buf).unwrap();
        assert_eq!((r.version, r.request_id.as_str()), (0, ""));
        assert_eq!(
            r.roots,
            [Root {
                root: [0x77; 32],
                to_lez_block_id: 0,
                has_removal: false
            }]
        );

        let mut buf = Response {
            proof: Some(proof()),
            ..response(Status::Ok)
        }
        .encode();
        put_varint_field(&mut buf, 99, 7);
        put_len_field(&mut buf, 98, b"future");
        assert_eq!(Response::decode(&buf).unwrap().proof, Some(proof()));

        let mut req = request(Query::Roots { window_size: 5 }).encode();
        put_len_field(&mut req, 15, b"later");
        assert_eq!(
            Request::decode(&req).unwrap(),
            request(Query::Roots { window_size: 5 })
        );
    }

    #[test]
    fn malformed_frames_are_refused() {
        let good = Response {
            proof: Some(proof()),
            ..response(Status::Ok)
        }
        .encode();
        assert!(Response::decode(&good[..good.len() - 1]).is_err());
        assert_eq!(
            Response::decode(&[0x12, 0x01, b'a']).unwrap_err(),
            "missing status"
        );
        assert_eq!(
            Response::decode(&[0x18, 0x09]).unwrap_err(),
            "unknown status 9"
        );
        assert_eq!(
            Response::decode(&[0x18, 0x01, 0x22, 0x02, 0x10, 0x01]).unwrap_err(),
            "roots[]: missing root"
        );
        assert_eq!(
            Response::decode(&[0x18, 0x01, 0x2A, 0x03, 0x0A, 0x01, 0x00]).unwrap_err(),
            "proof.root: expected 32 bytes"
        );
        assert_eq!(
            Response::decode(&[0x18, 0x01, 0x30, 0x01]).unwrap_err(),
            "head: expected bytes"
        );
        assert_eq!(
            Response::decode(&[0x0D, 0, 0, 0, 0]).unwrap_err(),
            "unsupported wire type 5"
        );
        let mut big = vec![0x08];
        put_varint(&mut big, u64::from(u32::MAX) + 1);
        big.extend_from_slice(&[0x18, 0x01]);
        assert_eq!(Response::decode(&big).unwrap_err(), "version: out of range");

        let no_query = &request(Query::Roots { window_size: 5 }).encode()[..39];
        assert_eq!(Request::decode(no_query).unwrap_err(), "missing query");
        assert_eq!(
            Request::decode(&[0x08, 0x01]).unwrap_err(),
            "missing registry"
        );
        assert_eq!(
            Request::decode(&[0x1A, 0x01, 0x00]).unwrap_err(),
            "registry: expected 32 bytes"
        );
        assert_eq!(
            Request::decode(&[0x22, 0x01]).unwrap_err(),
            "length exceeds buffer"
        );
    }

    #[test]
    fn a_peek_reads_the_version_and_id_of_any_frame() {
        let encoded = request(Query::Roots { window_size: 5 }).encode();
        assert_eq!(Request::peek(&encoded), (1, "a".to_string()));
        assert_eq!(
            peek_request(&encoded),
            RequestPeek {
                version: 1,
                request_id: "a".to_string(),
            }
        );
        assert_eq!(
            Request::peek(&[0x08, 0x02, 0x12, 0x01, b'z', 0xFF]),
            (2, "z".to_string())
        );
        assert_eq!(Request::peek(&[0xFF]), (0, String::new()));
    }

    #[test]
    fn a_path_spells_its_leaf_index() {
        let path = |bits: Vec<u8>| Proof {
            path_elements: vec![[9; 32]; bits.len()],
            identity_path_index: bits,
            ..proof()
        };
        let mut bits = vec![0u8; TREE_DEPTH];
        bits[0] = 1;
        bits[2] = 1;
        assert_eq!(path(bits.clone()).leaf_index(), Some(5));
        assert_eq!(path(bits.clone()).check(5), Ok(()));
        assert_eq!(
            path(bits.clone()).check(4).unwrap_err(),
            "the path is of leaf 5, not of leaf 4"
        );
        let mut two = bits.clone();
        two[3] = 2;
        assert_eq!(path(two.clone()).leaf_index(), None);
        assert_eq!(
            path(two).check(5).unwrap_err(),
            "a path index bit is neither 0 nor 1"
        );
        assert_eq!(
            path(bits[..19].to_vec()).check(5).unwrap_err(),
            "19 path elements, a depth-20 path has 20"
        );
        let mut short_bits = path(bits.clone());
        short_bits.identity_path_index.pop();
        assert_eq!(
            short_bits.check(5).unwrap_err(),
            "19 path index bits, a depth-20 path has 20"
        );
        let mut zero = path(bits.clone());
        zero.rate_commitment = [0; 32];
        assert_eq!(zero.check(5).unwrap_err(), "the leaf is zero");
        assert_eq!(path(vec![1; 65]).leaf_index(), None);
    }

    #[test]
    fn roots_in_range_request_and_response_round_trip() {
        let req = request(Query::RootsInRange {
            from_timestamp_ms: 1_700_000_000_000,
            to_timestamp_ms: 1_700_003_600_000,
            leading_window: 5,
        });
        assert_eq!(Request::decode(&req.encode()).unwrap(), req);

        let r = Response {
            historical_roots: vec![
                HistoricalRoot {
                    root: [0xAA; 32],
                    to_lez_block_id: 250,
                    from_timestamp_ms: 1_700_000_000_000,
                    to_timestamp_ms: 1_700_002_000_000,
                    has_removal: true,
                    finalized: false,
                },
                HistoricalRoot {
                    root: [0xBB; 32],
                    to_lez_block_id: 100,
                    from_timestamp_ms: 1_699_999_000_000,
                    to_timestamp_ms: 1_700_000_000_000,
                    has_removal: false,
                    finalized: true,
                },
            ],
            truncated: true,
            slashed_secrets: vec![[0x12; 32], [0x34; 32]],
            head: Some(head()),
            ..response(Status::Ok)
        };
        assert_eq!(Response::decode(&r.encode()).unwrap(), r);
    }

    #[test]
    fn roots_in_range_and_slashed_secrets_round_trip() {
        fn next_u64(seed: &mut u64) -> u64 {
            *seed ^= *seed << 13;
            *seed ^= *seed >> 7;
            *seed ^= *seed << 17;
            *seed
        }
        fn next_bytes32(seed: &mut u64) -> [u8; 32] {
            let mut out = [0u8; 32];
            for chunk in out.chunks_exact_mut(8) {
                chunk.copy_from_slice(&next_u64(seed).to_le_bytes());
            }
            out
        }

        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..128 {
            let from_ms = next_u64(&mut seed);
            let to_ms = next_u64(&mut seed);
            let leading = next_u64(&mut seed) as u32;
            let req = request(Query::RootsInRange {
                from_timestamp_ms: from_ms,
                to_timestamp_ms: to_ms,
                leading_window: leading,
            });
            assert_eq!(Request::decode(&req.encode()).unwrap(), req);

            let root_count = (next_u64(&mut seed) % 6) as usize;
            let historical_roots = (0..root_count)
                .map(|_| HistoricalRoot {
                    root: next_bytes32(&mut seed),
                    to_lez_block_id: next_u64(&mut seed),
                    from_timestamp_ms: next_u64(&mut seed),
                    to_timestamp_ms: next_u64(&mut seed),
                    has_removal: (next_u64(&mut seed) & 1) == 1,
                    finalized: (next_u64(&mut seed) & 1) == 1,
                })
                .collect();
            let secret_count = (next_u64(&mut seed) % 6) as usize;
            let secrets = (0..secret_count).map(|_| next_bytes32(&mut seed)).collect();
            let truncated = (next_u64(&mut seed) & 1) == 1;
            let resp = Response {
                historical_roots,
                truncated,
                slashed_secrets: secrets,
                head: Some(head()),
                ..response(Status::Ok)
            };
            assert_eq!(Response::decode(&resp.encode()).unwrap(), resp);
        }
    }
}
