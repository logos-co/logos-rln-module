//! The service side: a `ZoneSource` is the zone's tree data; `handle_request` answers one
//! request frame from it.

use crate::wire::{Head, HistoricalRoot, Proof, Query, Request, Response, Root, Status};
use crate::{
    MAX_HISTORY_ROOTS, MAX_REQUEST_BYTES, MAX_SLASHED_SECRETS, MAX_WINDOW_SIZE, PROOF_ROOT_WINDOW,
    PROTOCOL_VERSION, TREE_DEPTH,
};

/// Where a batch stands on Bedrock, the zone's `channel_status`, least settled first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Settlement {
    /// Published, in no Bedrock block yet.
    Pending,
    /// In a Bedrock block on the current branch.
    Adopted,
    Finalized,
}

/// One root as the zone holds it, before the service picks the valid ones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneRoot {
    pub root: [u8; 32],
    pub to_lez_block_id: u64,
    /// The batch that produced the root removed a leaf.
    pub has_removal: bool,
    /// The most settled of the batches carrying the root that no correction superseded.
    pub settlement: Settlement,
    /// Every batch carrying the root was superseded by a correction.
    pub superseded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneRoots {
    /// Newest first.
    pub roots: Vec<ZoneRoot>,
    /// Revealed identity secrets of memberships slashed after the oldest served root.
    pub slashed_secrets: Vec<[u8; 32]>,
    pub head: Head,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneHistoricalRoots {
    /// Newest first.
    pub roots: Vec<HistoricalRoot>,
    pub truncated: bool,
    /// Revealed identity secrets of memberships slashed after the oldest served root.
    pub slashed_secrets: Vec<[u8; 32]>,
    pub head: Head,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneProof {
    pub proof: Proof,
    pub head: Head,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceError {
    NotReady(String),
    UnknownMembership(String),
}

impl SourceError {
    fn status(&self) -> (Status, &str) {
        match self {
            SourceError::NotReady(m) => (Status::NotReady, m),
            SourceError::UnknownMembership(m) => (Status::UnknownMembership, m),
        }
    }
}

/// The tree data of one registry's zone.
pub trait ZoneSource: Send + Sync {
    /// The registry's config account id.
    fn registry(&self) -> [u8; 32];
    /// The newest roots, newest first: at least the newest `window` adopted or finalized
    /// ones when the zone has that many. Pending and superseded ones may be among them.
    fn roots(&self, window: u32) -> Result<ZoneRoots, SourceError>;
    /// The path of `leaf_index` at the zone's newest root.
    fn merkle_proof(&self, leaf_index: u64) -> Result<ZoneProof, SourceError>;
    /// Canonical, non-superseded `adopted`/`finalized` roots covering
    /// `[from_timestamp_ms, to_timestamp_ms]` plus the leading `leading_window` prior valid
    /// roots active at `from_timestamp_ms`, newest first, capped at `limit`.
    fn roots_in_range(
        &self,
        from_timestamp_ms: u64,
        to_timestamp_ms: u64,
        leading_window: u32,
        limit: u32,
    ) -> Result<ZoneHistoricalRoots, SourceError> {
        let _ = (from_timestamp_ms, to_timestamp_ms, leading_window, limit);
        Err(SourceError::NotReady(
            "historical root queries are not supported by this zone source".into(),
        ))
    }
}

/// The valid-root window: the newest roots of batches that are adopted or finalized and not
/// superseded, at most `window`, ending at the newest one whose batch removes a leaf.
pub fn valid_window(roots: &[ZoneRoot], window: u32) -> Vec<Root> {
    let mut out = Vec::new();
    for r in roots
        .iter()
        .filter(|r| r.settlement != Settlement::Pending && !r.superseded)
    {
        if out.len() >= window as usize {
            break;
        }
        out.push(Root {
            root: r.root,
            to_lez_block_id: r.to_lez_block_id,
            has_removal: r.has_removal,
        });
        if r.has_removal {
            break;
        }
    }
    out
}

fn refusal(request_id: String, status: Status, message: String, head: Option<Head>) -> Response {
    Response {
        version: PROTOCOL_VERSION,
        request_id,
        status,
        roots: Vec::new(),
        historical_roots: Vec::new(),
        truncated: false,
        slashed_secrets: Vec::new(),
        proof: None,
        head,
        message: Some(message),
    }
}

/// One response frame for one request frame, from the source of the registry it names.
pub fn handle_request(buf: &[u8], source: &dyn ZoneSource) -> Vec<u8> {
    respond(buf, |registry| {
        (source.registry() == *registry).then_some(source)
    })
    .encode()
}

/// `handle_request` for a service of several registries.
pub fn handle_request_among(buf: &[u8], sources: &[Box<dyn ZoneSource>]) -> Vec<u8> {
    respond(buf, |registry| {
        sources
            .iter()
            .find(|s| s.registry() == *registry)
            .map(|s| s.as_ref())
    })
    .encode()
}

fn respond<'a>(buf: &[u8], find: impl Fn(&[u8; 32]) -> Option<&'a dyn ZoneSource>) -> Response {
    if buf.len() > MAX_REQUEST_BYTES {
        return refusal(
            String::new(),
            Status::BadRequest,
            format!(
                "a request is at most {MAX_REQUEST_BYTES} bytes, this one is {}",
                buf.len()
            ),
            None,
        );
    }
    let (version, request_id) = Request::peek(buf);
    if version != u64::from(PROTOCOL_VERSION) {
        return refusal(
            request_id,
            Status::UnsupportedVersion,
            format!("version {version} asked, this service speaks version {PROTOCOL_VERSION}"),
            None,
        );
    }
    let req = match Request::decode(buf) {
        Ok(req) => req,
        Err(e) => return refusal(request_id, Status::BadRequest, format!("decode: {e}"), None),
    };
    let Some(source) = find(&req.registry) else {
        return refusal(
            req.request_id,
            Status::BadRequest,
            format!("registry {} is not served here", hex::encode(req.registry)),
            None,
        );
    };
    let answered = match req.query {
        Query::Roots { window_size } => roots_answer(source, window_size),
        Query::MerkleProof { leaf_index } => proof_answer(source, leaf_index),
        Query::RootsInRange {
            from_timestamp_ms,
            to_timestamp_ms,
            leading_window,
        } => roots_in_range_answer(source, from_timestamp_ms, to_timestamp_ms, leading_window),
    };
    match answered {
        Ok(ok) => Response {
            version: PROTOCOL_VERSION,
            request_id: req.request_id,
            status: Status::Ok,
            roots: ok.roots,
            historical_roots: ok.historical_roots,
            truncated: ok.truncated,
            slashed_secrets: ok.slashed_secrets,
            proof: ok.proof,
            head: Some(ok.head),
            message: None,
        },
        Err((status, message, head)) => refusal(req.request_id, status, message, head),
    }
}

struct OkAnswer {
    roots: Vec<Root>,
    historical_roots: Vec<HistoricalRoot>,
    truncated: bool,
    slashed_secrets: Vec<[u8; 32]>,
    proof: Option<Proof>,
    head: Head,
}

fn sanitize_slashed_secrets(secrets: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(secrets.len().min(MAX_SLASHED_SECRETS));
    for secret in secrets {
        if secret == [0; 32] || out.contains(&secret) {
            continue;
        }
        if out.len() >= MAX_SLASHED_SECRETS {
            break;
        }
        out.push(secret);
    }
    out
}

type Answered = Result<OkAnswer, (Status, String, Option<Head>)>;

fn from_source(e: &SourceError) -> (Status, String, Option<Head>) {
    let (status, message) = e.status();
    (status, message.to_owned(), None)
}

fn roots_answer(source: &dyn ZoneSource, window_size: u32) -> Answered {
    if window_size == 0 {
        return Err((Status::BadRequest, "window_size is 0".into(), None));
    }
    let window = window_size.min(MAX_WINDOW_SIZE);
    let zone = source.roots(window).map_err(|e| from_source(&e))?;
    let roots = valid_window(&zone.roots, window);
    if roots.is_empty() {
        return Err((
            Status::NotReady,
            "the zone has no adopted root yet".into(),
            Some(zone.head),
        ));
    }
    Ok(OkAnswer {
        roots,
        historical_roots: Vec::new(),
        truncated: false,
        slashed_secrets: sanitize_slashed_secrets(zone.slashed_secrets),
        proof: None,
        head: zone.head,
    })
}

fn roots_in_range_answer(
    source: &dyn ZoneSource,
    from_timestamp_ms: u64,
    to_timestamp_ms: u64,
    leading_window: u32,
) -> Answered {
    if from_timestamp_ms > to_timestamp_ms {
        return Err((
            Status::BadRequest,
            "from_timestamp_ms must be less than or equal to to_timestamp_ms".into(),
            None,
        ));
    }
    let window = leading_window.min(MAX_WINDOW_SIZE);
    let mut zone = source
        .roots_in_range(
            from_timestamp_ms,
            to_timestamp_ms,
            window,
            MAX_HISTORY_ROOTS,
        )
        .map_err(|e| from_source(&e))?;
    let max_roots = MAX_HISTORY_ROOTS as usize;
    if zone.roots.len() > max_roots {
        zone.roots.truncate(max_roots);
        zone.truncated = true;
    }
    Ok(OkAnswer {
        roots: Vec::new(),
        historical_roots: zone.roots,
        truncated: zone.truncated,
        slashed_secrets: sanitize_slashed_secrets(zone.slashed_secrets),
        proof: None,
        head: zone.head,
    })
}

fn proof_answer(source: &dyn ZoneSource, leaf_index: u64) -> Answered {
    if leaf_index >= 1 << TREE_DEPTH {
        return Err((
            Status::BadRequest,
            format!("leaf {leaf_index} is beyond a depth-{TREE_DEPTH} tree"),
            None,
        ));
    }
    let zone = source
        .merkle_proof(leaf_index)
        .map_err(|e| from_source(&e))?;
    if let Err(e) = zone.proof.check(leaf_index) {
        return Err((
            Status::NotReady,
            format!("the zone's path is unusable: {e}"),
            Some(zone.head),
        ));
    }
    let roots = source
        .roots(PROOF_ROOT_WINDOW)
        .map_err(|e| from_source(&e))?;
    if !valid_window(&roots.roots, PROOF_ROOT_WINDOW)
        .iter()
        .any(|r| r.root == zone.proof.root)
    {
        return Err((
            Status::NotReady,
            format!(
                "the path's root {} is not a valid root yet",
                hex::encode(zone.proof.root)
            ),
            Some(zone.head),
        ));
    }
    Ok(OkAnswer {
        roots: Vec::new(),
        historical_roots: Vec::new(),
        truncated: false,
        slashed_secrets: Vec::new(),
        proof: Some(zone.proof),
        head: zone.head,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use crate::proto::put_len_field;

    use super::*;

    pub(crate) const REGISTRY: [u8; 32] = [0x5A; 32];

    pub(crate) fn head() -> Head {
        Head {
            lez_block_id: 90,
            lez_timestamp_ms: 1_800_000_000_000,
            root: [0xEE; 32],
        }
    }

    pub(crate) fn zone_root(n: u8, settlement: Settlement, has_removal: bool) -> ZoneRoot {
        ZoneRoot {
            root: [n; 32],
            to_lez_block_id: u64::from(n),
            has_removal,
            settlement,
            superseded: false,
        }
    }

    // The path of leaf 5 (bits 1, 0, 1, 0…) at root `root`.
    pub(crate) fn path_of_5(root: [u8; 32]) -> Proof {
        let mut bits = vec![0u8; TREE_DEPTH];
        bits[0] = 1;
        bits[2] = 1;
        Proof {
            root,
            to_lez_block_id: 80,
            rate_commitment: [0x9E; 32],
            path_elements: (1..=TREE_DEPTH as u8).map(|i| [i; 32]).collect(),
            identity_path_index: bits,
        }
    }

    pub(crate) struct Fake {
        pub(crate) roots: Vec<ZoneRoot>,
        pub(crate) proofs: Vec<(u64, Result<Proof, SourceError>)>,
        pub(crate) down: bool,
        pub(crate) asked: Mutex<Vec<String>>,
    }

    impl Fake {
        pub(crate) fn new(roots: Vec<ZoneRoot>) -> Self {
            Fake {
                roots,
                proofs: Vec::new(),
                down: false,
                asked: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn proof(mut self, leaf: u64, proof: Result<Proof, SourceError>) -> Self {
            self.proofs.push((leaf, proof));
            self
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl ZoneSource for Fake {
        fn registry(&self) -> [u8; 32] {
            REGISTRY
        }

        fn roots(&self, window: u32) -> Result<ZoneRoots, SourceError> {
            self.asked.lock().unwrap().push(format!("roots {window}"));
            if self.down {
                return Err(SourceError::NotReady("zone: connection refused".into()));
            }
            Ok(ZoneRoots {
                roots: self.roots.clone(),
                slashed_secrets: Vec::new(),
                head: head(),
            })
        }

        fn merkle_proof(&self, leaf_index: u64) -> Result<ZoneProof, SourceError> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("merkle_proof {leaf_index}"));
            match self.proofs.iter().find(|(leaf, _)| *leaf == leaf_index) {
                Some((_, Ok(proof))) => Ok(ZoneProof {
                    proof: proof.clone(),
                    head: head(),
                }),
                Some((_, Err(e))) => Err(e.clone()),
                None => Err(SourceError::UnknownMembership("no such membership".into())),
            }
        }
    }

    pub(crate) fn ask_with(source: &dyn ZoneSource, id: &str, query: Query) -> Response {
        let req = Request {
            version: PROTOCOL_VERSION,
            request_id: id.into(),
            registry: REGISTRY,
            query,
        };
        Response::decode(&handle_request(&req.encode(), source)).unwrap()
    }

    fn roots_of(r: &Response) -> Vec<(u8, bool)> {
        assert_eq!(r.status, Status::Ok, "{r:?}");
        assert_eq!(r.head, Some(head()));
        r.roots.iter().map(|r| (r.root[0], r.has_removal)).collect()
    }

    #[test]
    fn the_window_is_the_newest_valid_roots_cut_at_the_newest_removal() {
        use Settlement::*;
        let zone = Fake::new(vec![
            zone_root(9, Pending, true),
            zone_root(8, Adopted, false),
            ZoneRoot {
                superseded: true,
                ..zone_root(7, Adopted, true)
            },
            zone_root(6, Adopted, false),
            zone_root(5, Finalized, true),
            zone_root(4, Finalized, false),
            zone_root(3, Finalized, false),
        ]);
        let ask = |window_size| ask_with(&zone, "r1", Query::Roots { window_size });

        let r = ask(5);
        assert_eq!(r.request_id, "r1");
        assert_eq!(r.version, PROTOCOL_VERSION);
        assert_eq!(roots_of(&r), [(8, false), (6, false), (5, true)]);
        assert_eq!(r.roots[0].to_lez_block_id, 8);
        assert_eq!(r.proof, None);
        assert_eq!(roots_of(&ask(2)), [(8, false), (6, false)]);
        assert_eq!(roots_of(&ask(1)), [(8, false)]);

        let no_removal = Fake::new(vec![
            zone_root(4, Adopted, false),
            zone_root(3, Finalized, false),
            zone_root(2, Finalized, false),
        ]);
        let r = ask_with(&no_removal, "r2", Query::Roots { window_size: 2 });
        assert_eq!(roots_of(&r), [(4, false), (3, false)]);

        let huge = ask_with(&zone, "r3", Query::Roots { window_size: 1000 });
        assert_eq!(roots_of(&huge).len(), 3);
        assert_eq!(
            zone.asked().last().unwrap(),
            &format!("roots {MAX_WINDOW_SIZE}")
        );
    }

    #[test]
    fn a_zone_with_only_pending_roots_or_none_is_not_ready() {
        use Settlement::*;
        for roots in [vec![], vec![zone_root(9, Pending, false)]] {
            let r = ask_with(&Fake::new(roots), "r", Query::Roots { window_size: 5 });
            assert_eq!(r.status, Status::NotReady);
            assert_eq!(
                r.message.as_deref(),
                Some("the zone has no adopted root yet")
            );
            assert_eq!(r.head, Some(head()));
            assert!(r.roots.is_empty());
        }
        let mut down = Fake::new(vec![zone_root(8, Adopted, false)]);
        down.down = true;
        let r = ask_with(&down, "r", Query::Roots { window_size: 5 });
        assert_eq!(
            (r.status, r.message.as_deref(), r.head),
            (Status::NotReady, Some("zone: connection refused"), None)
        );
    }

    #[test]
    fn a_proof_is_served_only_at_a_valid_root() {
        use Settlement::*;
        let roots = vec![
            zone_root(9, Pending, false),
            zone_root(8, Adopted, false),
            zone_root(7, Finalized, true),
            zone_root(6, Finalized, false),
        ];
        let zone = Fake::new(roots)
            .proof(5, Ok(path_of_5([8; 32])))
            .proof(13, Ok(path_of_5([9; 32])));
        let ask = |leaf_index| ask_with(&zone, "p", Query::MerkleProof { leaf_index });

        let r = ask(5);
        assert_eq!(r.status, Status::Ok, "{r:?}");
        assert_eq!(r.proof, Some(path_of_5([8; 32])));
        assert_eq!(r.head, Some(head()));
        assert!(r.roots.is_empty());
        assert_eq!(
            zone.asked(),
            [
                "merkle_proof 5".to_string(),
                format!("roots {PROOF_ROOT_WINDOW}")
            ]
        );

        // The served paths below are of leaf 5, so asked as another leaf they are refused
        // before their root is looked at.
        let r = ask(13);
        assert_eq!(r.status, Status::NotReady);
        assert_eq!(
            r.message.as_deref(),
            Some("the zone's path is unusable: the path is of leaf 5, not of leaf 13")
        );

        let pending = Fake::new(zone.roots.clone()).proof(5, Ok(path_of_5([9; 32])));
        let r = ask_with(&pending, "p", Query::MerkleProof { leaf_index: 5 });
        assert_eq!(r.status, Status::NotReady);
        assert_eq!(
            r.message,
            Some(format!(
                "the path's root {} is not a valid root yet",
                hex::encode([9; 32])
            ))
        );
        assert_eq!((r.proof, r.head), (None, Some(head())));

        // Older than the newest removal: no validator holds it.
        let cut = Fake::new(zone.roots.clone()).proof(5, Ok(path_of_5([6; 32])));
        let r = ask_with(&cut, "p", Query::MerkleProof { leaf_index: 5 });
        assert_eq!(r.status, Status::NotReady);
        let at_removal = Fake::new(zone.roots.clone()).proof(5, Ok(path_of_5([7; 32])));
        let r = ask_with(&at_removal, "p", Query::MerkleProof { leaf_index: 5 });
        assert_eq!(r.status, Status::Ok);
    }

    #[test]
    fn an_unknown_or_unbatched_leaf_and_a_malformed_path_are_refused() {
        use Settlement::*;
        let mut short = path_of_5([8; 32]);
        short.path_elements.pop();
        let zone = Fake::new(vec![zone_root(8, Adopted, false)])
            .proof(
                1,
                Err(SourceError::NotReady("leaf 1 is in no batch yet".into())),
            )
            .proof(
                2,
                Err(SourceError::UnknownMembership("leaf 2 was slashed".into())),
            )
            .proof(5, Ok(short));
        let ask = |leaf_index| ask_with(&zone, "u", Query::MerkleProof { leaf_index });

        let r = ask(99);
        assert_eq!(
            (r.status, r.message.as_deref()),
            (Status::UnknownMembership, Some("no such membership"))
        );
        assert_eq!(r.request_id, "u");
        assert_eq!((r.proof, r.head), (None, None));
        let r = ask(2);
        assert_eq!(
            (r.status, r.message.as_deref()),
            (Status::UnknownMembership, Some("leaf 2 was slashed"))
        );
        let r = ask(1);
        assert_eq!(
            (r.status, r.message.as_deref()),
            (Status::NotReady, Some("leaf 1 is in no batch yet"))
        );
        let r = ask(5);
        assert_eq!(r.status, Status::NotReady);
        assert_eq!(
            r.message.as_deref(),
            Some("the zone's path is unusable: 19 path elements, a depth-20 path has 20")
        );
        let r = ask(1 << TREE_DEPTH);
        assert_eq!(
            (r.status, r.message.as_deref()),
            (
                Status::BadRequest,
                Some("leaf 1048576 is beyond a depth-20 tree")
            )
        );
        assert!(!zone.asked().contains(&"merkle_proof 1048576".to_string()));
    }

    #[test]
    fn a_request_of_another_version_registry_or_size_is_refused_before_the_zone_is_asked() {
        let zone = Fake::new(vec![zone_root(8, Settlement::Adopted, false)]);
        let req = |version, registry, query| Request {
            version,
            request_id: "v".into(),
            registry,
            query,
        };
        let send = |buf: &[u8]| Response::decode(&handle_request(buf, &zone)).unwrap();

        let r = send(&req(2, REGISTRY, Query::Roots { window_size: 5 }).encode());
        assert_eq!(r.status, Status::UnsupportedVersion);
        assert_eq!(r.version, PROTOCOL_VERSION);
        assert_eq!(r.request_id, "v");
        assert_eq!(
            r.message.as_deref(),
            Some("version 2 asked, this service speaks version 1")
        );
        // A newer request may carry a shape this version cannot decode.
        let mut newer = req(2, REGISTRY, Query::Roots { window_size: 5 }).encode();
        newer.extend_from_slice(&[0x5D, 0, 0, 0, 0]);
        assert_eq!(send(&newer).status, Status::UnsupportedVersion);
        let r = send(&req(0, REGISTRY, Query::Roots { window_size: 5 }).encode());
        assert_eq!(r.status, Status::UnsupportedVersion);

        let r = send(&req(1, [0x11; 32], Query::Roots { window_size: 5 }).encode());
        assert_eq!(r.status, Status::BadRequest);
        assert_eq!(
            r.message,
            Some(format!(
                "registry {} is not served here",
                hex::encode([0x11; 32])
            ))
        );

        let r = send(&req(1, REGISTRY, Query::Roots { window_size: 0 }).encode());
        assert_eq!(
            (r.status, r.message.as_deref()),
            (Status::BadRequest, Some("window_size is 0"))
        );

        let mut oversized = req(1, REGISTRY, Query::Roots { window_size: 5 }).encode();
        put_len_field(&mut oversized, 30, &[0; MAX_REQUEST_BYTES]);
        let r = send(&oversized);
        assert_eq!(r.status, Status::BadRequest);
        assert_eq!(r.request_id, "");
        assert_eq!(
            r.message,
            Some(format!(
                "a request is at most {MAX_REQUEST_BYTES} bytes, this one is {}",
                oversized.len()
            ))
        );

        let r = send(&[0x08, 0x01, 0x12, 0x01, b'd', 0x1A, 0x01, 0x00]);
        assert_eq!(r.status, Status::BadRequest);
        assert_eq!(r.request_id, "d");
        assert_eq!(
            r.message.as_deref(),
            Some("decode: registry: expected 32 bytes")
        );
        assert!(zone.asked().is_empty(), "{:?}", zone.asked());
    }

    #[test]
    fn a_service_of_several_registries_answers_each_from_its_own_zone() {
        struct Other;
        impl ZoneSource for Other {
            fn registry(&self) -> [u8; 32] {
                [0x22; 32]
            }
            fn roots(&self, _: u32) -> Result<ZoneRoots, SourceError> {
                Err(SourceError::NotReady("other zone".into()))
            }
            fn merkle_proof(&self, _: u64) -> Result<ZoneProof, SourceError> {
                Err(SourceError::NotReady("other zone".into()))
            }
        }
        let sources: Vec<Box<dyn ZoneSource>> = vec![
            Box::new(Other),
            Box::new(Fake::new(vec![zone_root(8, Settlement::Adopted, false)])),
        ];
        let ask = |registry| {
            let req = Request {
                version: PROTOCOL_VERSION,
                request_id: "m".into(),
                registry,
                query: Query::Roots { window_size: 5 },
            };
            Response::decode(&handle_request_among(&req.encode(), &sources)).unwrap()
        };
        assert_eq!(ask(REGISTRY).status, Status::Ok);
        assert_eq!(ask([0x22; 32]).message.as_deref(), Some("other zone"));
        assert_eq!(ask([0x33; 32]).status, Status::BadRequest);
        let none = Response::decode(&handle_request_among(
            &Request {
                version: PROTOCOL_VERSION,
                request_id: "m".into(),
                registry: REGISTRY,
                query: Query::Roots { window_size: 5 },
            }
            .encode(),
            &[],
        ))
        .unwrap();
        assert_eq!(none.status, Status::BadRequest);
    }

    #[test]
    fn roots_in_range_clamps_excess_roots_and_sets_truncated() {
        struct ExcessSource {
            roots: Vec<HistoricalRoot>,
            truncated: bool,
        }
        impl ZoneSource for ExcessSource {
            fn registry(&self) -> [u8; 32] {
                REGISTRY
            }
            fn roots(&self, _: u32) -> Result<ZoneRoots, SourceError> {
                Err(SourceError::NotReady("unused".into()))
            }
            fn merkle_proof(&self, _: u64) -> Result<ZoneProof, SourceError> {
                Err(SourceError::NotReady("unused".into()))
            }
            fn roots_in_range(
                &self,
                _: u64,
                _: u64,
                _: u32,
                _: u32,
            ) -> Result<ZoneHistoricalRoots, SourceError> {
                Ok(ZoneHistoricalRoots {
                    roots: self.roots.clone(),
                    truncated: self.truncated,
                    slashed_secrets: Vec::new(),
                    head: head(),
                })
            }
        }

        let total = MAX_HISTORY_ROOTS as usize + 5;
        let all_roots: Vec<HistoricalRoot> = (0..total)
            .map(|i| {
                let block = (total - i) as u64;
                let mut root = [0u8; 32];
                root[..8].copy_from_slice(&block.to_le_bytes());
                HistoricalRoot {
                    root,
                    to_lez_block_id: block,
                    from_timestamp_ms: 1_000 + block,
                    to_timestamp_ms: 2_000 + block,
                    has_removal: false,
                    finalized: true,
                }
            })
            .collect();

        let query = Query::RootsInRange {
            from_timestamp_ms: 1_000,
            to_timestamp_ms: 10_000,
            leading_window: 5,
        };

        // Exceeds MAX_HISTORY_ROOTS with source truncated=false -> clamped and truncated=true.
        let excess = ExcessSource {
            roots: all_roots.clone(),
            truncated: false,
        };
        let resp = ask_with(&excess, "clamp", query.clone());
        assert_eq!(resp.status, Status::Ok);
        assert!(resp.truncated);
        assert_eq!(resp.historical_roots.len(), MAX_HISTORY_ROOTS as usize);
        assert_eq!(
            resp.historical_roots,
            all_roots[..MAX_HISTORY_ROOTS as usize]
        );

        // Within bound: preserves source's truncated flag (false and true).
        for truncated in [false, true] {
            let within = ExcessSource {
                roots: all_roots[..2].to_vec(),
                truncated,
            };
            let resp = ask_with(&within, "within", query.clone());
            assert_eq!(resp.status, Status::Ok);
            assert_eq!(resp.truncated, truncated);
            assert_eq!(resp.historical_roots.len(), 2);
        }
    }
}
