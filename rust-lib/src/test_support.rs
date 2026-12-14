use std::sync::{Arc, Mutex};

use crate::error::ApiError;
use crate::lifecycle::{MembershipState, StoredCredential};
use crate::provider::Backend;
use crate::sealed_store::{self, store::Store};
use crate::util::now_unix;
use crate::RlnModuleImpl;

pub(crate) static TEST_GLOBAL_LOCK: Mutex<()> = Mutex::new(());

pub(crate) static INSTALLED_BACKEND: Mutex<Option<Backend>> = Mutex::new(None);

pub(crate) fn install_backend(backend: Backend) {
    *crate::util::lock(&INSTALLED_BACKEND) = Some(backend);
}

pub(crate) type FakeAllocator =
    Box<dyn Fn(&str, &serde_json::Value) -> Result<String, ApiError> + Send + Sync>;

pub(crate) static INSTALLED_ALLOCATOR: Mutex<Option<FakeAllocator>> = Mutex::new(None);

pub(crate) fn install_allocator(allocator: FakeAllocator) {
    *crate::util::lock(&INSTALLED_ALLOCATOR) = Some(allocator);
}

/// The allocation client's zone methods (`zone_roots`, `zone_merkle_proof`):
/// method and args in, the client's reply text out. Kept apart from
/// `INSTALLED_ALLOCATOR` because the roots refresher of any test's `start()`
/// queries the zone in the background.
pub(crate) static INSTALLED_ZONE: Mutex<Option<FakeAllocator>> = Mutex::new(None);

pub(crate) fn install_zone(zone: Option<FakeAllocator>) {
    *crate::util::lock(&INSTALLED_ZONE) = zone;
}

/// A depth-`RLN_TREE_DEPTH` Poseidon tree with a few leaves, zero elsewhere,
/// as the RLN zone builds it.
pub(crate) struct TestTree {
    levels: Vec<std::collections::HashMap<u64, rln::prelude::Fr>>,
    zeros: Vec<rln::prelude::Fr>,
}

impl TestTree {
    pub(crate) fn new(leaves: &[(u64, [u8; 32])]) -> Self {
        use rln::prelude::{CanonicalDeserialize, Fr, Hasher, PoseidonHash};
        let depth = crate::proof::RLN_TREE_DEPTH;
        let mut zeros = vec![Fr::from(0u64)];
        for d in 0..depth {
            zeros.push(Hasher::<PoseidonHash>::hash_pair(zeros[d], zeros[d]));
        }
        let mut level: std::collections::HashMap<u64, Fr> = leaves
            .iter()
            .map(|(i, leaf)| (*i, Fr::deserialize_compressed(&leaf[..]).expect("leaf")))
            .collect();
        let mut levels = vec![level.clone()];
        for zero in zeros.iter().take(depth) {
            let mut up = std::collections::HashMap::new();
            for &i in level.keys() {
                let node = |j: u64| level.get(&j).copied().unwrap_or(*zero);
                up.insert(
                    i / 2,
                    Hasher::<PoseidonHash>::hash_pair(node(i & !1), node(i | 1)),
                );
            }
            levels.push(up.clone());
            level = up;
        }
        TestTree { levels, zeros }
    }

    fn node(&self, depth: usize, index: u64) -> [u8; 32] {
        use rln::prelude::CanonicalSerialize;
        let fr = self.levels[depth]
            .get(&index)
            .copied()
            .unwrap_or(self.zeros[depth]);
        let mut out = [0u8; 32];
        fr.serialize_compressed(&mut out[..]).expect("32 bytes");
        out
    }

    /// Some other member's leaf, `poseidon(seed, rate_limit)`.
    pub(crate) fn leaf(seed: u64, rate_limit: u64) -> [u8; 32] {
        crate::proof::poseidon_pair_for_test(seed, rate_limit)
    }

    pub(crate) fn root(&self) -> [u8; 32] {
        self.node(crate::proof::RLN_TREE_DEPTH, 0)
    }

    pub(crate) fn path(&self, index: u64) -> (Vec<[u8; 32]>, Vec<u8>) {
        (0..crate::proof::RLN_TREE_DEPTH)
            .map(|d| {
                let at = index >> d;
                (self.node(d, at ^ 1), (at & 1) as u8)
            })
            .unzip()
    }

    /// The zone's proof object for `index`.
    pub(crate) fn zone_proof(&self, index: u64) -> serde_json::Value {
        let (path, bits) = self.path(index);
        serde_json::json!({
            "root": crate::registry_id::bytes_to_hex(&self.root()),
            "to_lez_block_id": 40,
            "rate_commitment": crate::registry_id::bytes_to_hex(&self.node(0, index)),
            "path_elements": path.iter().map(|e| crate::registry_id::bytes_to_hex(e)).collect::<Vec<_>>(),
            "identity_path_index": bits,
        })
    }

    /// The allocation client's `zone_merkle_proof` reply for `index`.
    pub(crate) fn proof_reply(&self, index: u64) -> serde_json::Value {
        serde_json::json!({
            "proof": self.zone_proof(index),
            "head": { "lez_block_id": 41, "lez_timestamp_ms": 1, "root": crate::registry_id::bytes_to_hex(&self.root()) },
            "peer_id": "Zone",
            "discovered": false,
        })
    }
}

/// The allocation client's `zone_roots` reply, newest first.
pub(crate) fn roots_reply(roots: &[([u8; 32], bool)]) -> serde_json::Value {
    serde_json::json!({
        "roots": roots.iter().enumerate().map(|(i, (root, has_removal))| serde_json::json!({
            "root": crate::registry_id::bytes_to_hex(root),
            "to_lez_block_id": 40 - i as u64,
            "has_removal": has_removal,
        })).collect::<Vec<_>>(),
        "head": { "lez_block_id": 41, "lez_timestamp_ms": 1, "root": "00".repeat(32) },
        "peer_id": "Zone",
        "discovered": false,
    })
}

pub(crate) struct PublishedStore(Arc<Store>);

impl std::ops::Deref for PublishedStore {
    type Target = Arc<Store>;
    fn deref(&self) -> &Arc<Store> {
        &self.0
    }
}

impl Drop for PublishedStore {
    fn drop(&mut self) {
        sealed_store::store::withdraw(&self.0);
    }
}

pub(crate) fn publish_test_store(dir: std::path::PathBuf) -> PublishedStore {
    sealed_store::store::publish(None);
    let store = Store::open(dir).expect("test store open");
    sealed_store::store::publish(Some(&store));
    PublishedStore(store)
}

pub(crate) fn no_store() -> Result<Arc<Store>, ApiError> {
    Err(ApiError::internal(sealed_store::store::UNINIT_MSG))
}

pub(crate) fn opts_arr(pairs: &[(&str, &str)]) -> String {
    serde_json::Value::Array(
        pairs
            .iter()
            .map(|(k, v)| serde_json::json!({"key": k, "value": v}))
            .collect(),
    )
    .to_string()
}

#[expect(
    clippy::too_many_arguments,
    reason = "test seeding helper: each argument is one persisted field of the row"
)]
pub(crate) fn seed_membership(
    store: &Store,
    hash: &str,
    registry: &str,
    commitment_hex: &str,
    rln_identifier: &str,
    secret_hex: &str,
    state: MembershipState,
    leaf_index: u64,
    rate_limit: u64,
) {
    let identity = sealed_store::format::IdentityBlock {
        registry_id: registry.to_string(),
        rln_identifier: rln_identifier.to_string(),
        identity_commitment: commitment_hex.to_string(),
        submitted_at: now_unix(),
    };
    let credential = StoredCredential {
        identity_commitment: commitment_hex.to_string(),
        identity_secret_hash: secret_hex.to_string(),
        registry_id: registry.to_string(),
    };
    store
        .insert(hash, identity, &credential, 100)
        .expect("seed insert");
    store
        .update_cache(hash, |m| {
            m.state = state;
            m.leaf_index = Some(leaf_index);
            m.rate_limit = Some(rate_limit);
        })
        .expect("seed cache");
}

pub(crate) struct TestImp {
    imp: RlnModuleImpl,
    _store: PublishedStore,
}

impl std::ops::Deref for TestImp {
    type Target = RlnModuleImpl;
    fn deref(&self) -> &RlnModuleImpl {
        &self.imp
    }
}

pub(crate) fn imp_with_store(dir: std::path::PathBuf) -> (TestImp, Arc<Store>) {
    let imp = RlnModuleImpl::default();
    sealed_store::store::open_current(dir);
    let store = imp.store().expect("test store open");
    let guard = PublishedStore(Arc::clone(&store));
    (TestImp { imp, _store: guard }, store)
}
