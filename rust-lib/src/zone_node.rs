//! Embedded ephemeral loopback libp2p node keeper for RLN zone queries.
//!
//! Brings up the module's own loopback-only nim-libp2p client on the union of requested
//! bootstrap peers, tracks in-flight calls so a running lookup or protocol request never
//! triggers teardown beneath it, and uses an ephemeral identity (never reads or writes any
//! key file on disk).

use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};

// The last argument is how long the caller waits, in ms; 0 leaves it to the shim.
pub(crate) type Shim = Arc<dyn Fn(&str, &Value, i32) -> Result<Value, String> + Send + Sync>;

pub(crate) struct Keeper {
    shim: Shim,
    // The bootstrap nodes of the node that is up. Once up it stays up unless a call asks
    // for a bootstrap peer it lacks while no calls are in flight.
    live: Option<Vec<Value>>,
    calls_in_flight: usize,
}

fn lock(keeper: &Mutex<Keeper>) -> MutexGuard<'_, Keeper> {
    keeper.lock().unwrap_or_else(|e| e.into_inner())
}

fn wanted_nodes(args: &Value) -> Result<Vec<Value>, String> {
    let config = match args.get(0) {
        Some(Value::String(text)) => {
            serde_json::from_str(text).map_err(|e| format!("createNode: config: {e}"))?
        }
        Some(other) => other.clone(),
        None => json!({}),
    };
    Ok(config
        .get("bootstrapNodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

impl Keeper {
    pub(crate) fn new(shim: Shim) -> Self {
        Keeper {
            shim,
            live: None,
            calls_in_flight: 0,
        }
    }

    fn spawn(&mut self, bootstrap_nodes: Vec<Value>) -> Result<Value, String> {
        let config = json!({ "bootstrapNodes": bootstrap_nodes });
        match (self.shim)("createNode", &json!([config.to_string()]), 0) {
            Ok(_) => {}
            Err(e) if e.contains("already created") => {}
            Err(e) => return Err(e),
        }
        self.live = Some(bootstrap_nodes);
        Ok(Value::Null)
    }

    fn create(&mut self, wanted: Vec<Value>) -> Result<Value, String> {
        let Some(live) = &self.live else {
            return self.spawn(wanted);
        };
        let mut all = live.clone();
        for node in wanted {
            if !all.iter().any(|known| known["peerId"] == node["peerId"]) {
                all.push(node);
            }
        }
        if all.len() == live.len() || self.calls_in_flight > 0 {
            return Ok(Value::Null);
        }
        self.retire();
        self.spawn(all)
    }

    // The shim drops its node at destroyNode whatever the library answers: a failed
    // teardown means nim-ffi's threads did not stop in time, not that the node is
    // still there. So the keeper drops it too, and the next call creates one again.
    fn retire(&mut self) {
        if let Err(e) = (self.shim)("destroyNode", &json!([]), 0) {
            eprintln!("rln_module(zone_node): the zone node did not stop cleanly: {e}");
        }
        self.live = None;
    }
}

struct InFlight<'a>(&'a Mutex<Keeper>);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        let mut keeper = lock(self.0);
        keeper.calls_in_flight = keeper.calls_in_flight.saturating_sub(1);
    }
}

pub(crate) fn call_keeper(
    keeper: &Mutex<Keeper>,
    method: &str,
    args: &Value,
    timeout_ms: i32,
) -> Result<Value, String> {
    if method == "createNode" {
        let wanted = wanted_nodes(args)?;
        return lock(keeper).create(wanted);
    }
    let shim = {
        let mut keeper = lock(keeper);
        keeper.calls_in_flight += 1;
        Arc::clone(&keeper.shim)
    };
    let _guard = InFlight(keeper);
    shim(method, args, timeout_ms)
}

#[cfg(not(test))]
#[allow(
    unsafe_code,
    reason = "FFI calls to the module's embedded C++ libp2p zone_node shim"
)]
mod own {
    use std::ffi::{c_char, CStr, CString};
    use std::sync::{Arc, Mutex, OnceLock};

    use serde_json::Value;

    use super::{call_keeper, Keeper};

    extern "C" {
        fn rln_zone_node_call(
            method: *const c_char,
            args_json: *const c_char,
            wait_ms: i64,
        ) -> *mut c_char;
        fn rln_zone_node_free(reply: *mut c_char);
    }

    static KEEPER: OnceLock<Mutex<Keeper>> = OnceLock::new();

    fn shim(method: &str, args: &Value, wait_ms: i32) -> Result<Value, String> {
        let (Ok(method_c), Ok(args_c)) = (CString::new(method), CString::new(args.to_string()))
        else {
            return Err(format!("{method}: args not CString-safe"));
        };
        // SAFETY: both arguments are NUL-terminated and outlive the call, which copies what
        // it keeps; the reply is a heap-allocated NUL-terminated string freed below.
        let raw =
            unsafe { rln_zone_node_call(method_c.as_ptr(), args_c.as_ptr(), i64::from(wait_ms)) };
        if raw.is_null() {
            return Err(format!("{method}: no reply"));
        }
        // SAFETY: a non-null reply is a NUL-terminated string valid until `rln_zone_node_free`.
        let text = unsafe { CStr::from_ptr(raw) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: `raw` came from `rln_zone_node_call` and is freed exactly once.
        unsafe { rln_zone_node_free(raw) };
        let mut envelope: Value =
            serde_json::from_str(&text).map_err(|e| format!("{method}: reply parse: {e}"))?;
        if envelope.get("success").and_then(Value::as_bool) == Some(true) {
            return Ok(envelope
                .get_mut("value")
                .map(Value::take)
                .unwrap_or(Value::Null));
        }
        let error = envelope
            .get("error")
            .and_then(Value::as_str)
            .filter(|e| !e.is_empty())
            .unwrap_or("libp2p call failed");
        Err(format!("{method}: {error}"))
    }

    pub(crate) fn call(method: &str, args: &Value, timeout_ms: i32) -> Result<Value, String> {
        let keeper = KEEPER.get_or_init(|| Mutex::new(Keeper::new(Arc::new(shim))));
        call_keeper(keeper, method, args, timeout_ms)
    }
}

#[cfg(not(test))]
pub(crate) use own::call;

#[cfg(test)]
pub(crate) mod fake {
    use std::cell::RefCell;

    use serde_json::Value;

    pub(crate) type Handler = Box<dyn Fn(&str, &Value, i32) -> Result<Value, String> + Send>;

    struct State {
        handler: Handler,
        calls: Vec<(String, Value, i32)>,
    }

    thread_local! {
        static FAKE: RefCell<Option<State>> = const { RefCell::new(None) };
    }

    pub(crate) fn install(handler: Handler) {
        FAKE.with(|f| {
            *f.borrow_mut() = Some(State {
                handler,
                calls: Vec::new(),
            });
        });
    }

    pub(crate) fn clear() {
        FAKE.with(|f| *f.borrow_mut() = None);
    }

    pub(crate) fn calls() -> Vec<(String, Value, i32)> {
        FAKE.with(|f| {
            f.borrow()
                .as_ref()
                .map(|s| s.calls.clone())
                .unwrap_or_default()
        })
    }

    pub(crate) fn methods() -> Vec<String> {
        calls().into_iter().map(|(m, _, _)| m).collect()
    }

    pub(crate) fn dispatch(method: &str, args: &Value, timeout_ms: i32) -> Result<Value, String> {
        FAKE.with(|f| {
            let mut slot = f.borrow_mut();
            let Some(state) = slot.as_mut() else {
                return Err(format!("{method}: no zone_node test handler installed"));
            };
            state
                .calls
                .push((method.to_owned(), args.clone(), timeout_ms));
            (state.handler)(method, args, timeout_ms)
        })
    }
}

#[cfg(test)]
pub(crate) fn call(method: &str, args: &Value, timeout_ms: i32) -> Result<Value, String> {
    fake::dispatch(method, args, timeout_ms)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::*;

    type Calls = Arc<StdMutex<Vec<(String, Value, i32)>>>;

    fn recording(teardown_fails: bool) -> (Mutex<Keeper>, Calls) {
        let calls = Arc::new(StdMutex::new(Vec::new()));
        let seen = Arc::clone(&calls);
        let shim: Shim = Arc::new(move |method, args, wait_ms| {
            seen.lock()
                .unwrap()
                .push((method.to_owned(), args.clone(), wait_ms));
            match method {
                "destroyNode" if teardown_fails => {
                    Err("destroyNode: libp2p_ctx_destroy failed (rc=1)".to_owned())
                }
                _ => Ok(Value::Null),
            }
        });
        (Mutex::new(Keeper::new(shim)), calls)
    }

    fn methods(calls: &StdMutex<Vec<(String, Value, i32)>>) -> Vec<String> {
        calls
            .lock()
            .unwrap()
            .iter()
            .map(|(m, _, _)| m.clone())
            .collect()
    }

    fn config_of(calls: &StdMutex<Vec<(String, Value, i32)>>, at: usize) -> Value {
        let text = calls.lock().unwrap()[at].1[0].as_str().unwrap().to_owned();
        serde_json::from_str(&text).unwrap()
    }

    fn create_with(keeper: &Mutex<Keeper>, peers: &[&str]) -> Result<Value, String> {
        let nodes: Vec<Value> = peers
            .iter()
            .map(|p| json!({ "peerId": p, "addrs": ["/ip4/10.0.0.1/tcp/1"] }))
            .collect();
        call_keeper(
            keeper,
            "createNode",
            &json!([json!({ "bootstrapNodes": nodes }).to_string()]),
            30_000,
        )
    }

    #[test]
    fn a_node_is_created_once_ephemeral_and_recreated_only_for_a_peer_it_lacks() {
        let (keeper, calls) = recording(false);
        create_with(&keeper, &["A"]).unwrap();
        create_with(&keeper, &["A"]).unwrap();
        assert_eq!(methods(&calls), ["createNode"]);
        assert_eq!(config_of(&calls, 0).get("privKey"), None);

        create_with(&keeper, &["B", "A"]).unwrap();
        assert_eq!(methods(&calls), ["createNode", "destroyNode", "createNode"]);
        let recreated = config_of(&calls, 2);
        let peers: Vec<&str> = recreated["bootstrapNodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["peerId"].as_str().unwrap())
            .collect();
        assert_eq!(peers, ["A", "B"]);
        assert_eq!(recreated.get("privKey"), None);
    }

    #[test]
    fn a_node_is_kept_between_calls_and_not_recreated_under_one() {
        let (keeper, calls) = recording(false);
        create_with(&keeper, &["A"]).unwrap();
        for _ in 0..2 {
            call_keeper(&keeper, "discoLookup", &json!(["s", ""]), 0).unwrap();
            create_with(&keeper, &["A"]).unwrap();
        }
        assert_eq!(
            methods(&calls),
            ["createNode", "discoLookup", "discoLookup"]
        );

        lock(&keeper).calls_in_flight = 1;
        create_with(&keeper, &["B"]).unwrap();
        assert_eq!(methods(&calls).len(), 3);
        lock(&keeper).calls_in_flight = 0;
        create_with(&keeper, &["B"]).unwrap();
        assert_eq!(methods(&calls)[3..], ["destroyNode", "createNode"]);
    }

    #[test]
    fn a_call_held_in_the_node_neither_blocks_another_nor_lets_the_node_be_recreated() {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let (entered_tx, release_rx) = (StdMutex::new(entered_tx), StdMutex::new(release_rx));
        let calls: Calls = Arc::default();
        let seen = Arc::clone(&calls);
        let shim: Shim = Arc::new(move |method, args, wait_ms| {
            seen.lock()
                .unwrap()
                .push((method.to_owned(), args.clone(), wait_ms));
            if method == "discoLookup" {
                entered_tx.lock().unwrap().send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
            }
            Ok(Value::Null)
        });
        let keeper = Arc::new(Mutex::new(Keeper::new(shim)));
        create_with(&keeper, &["A"]).unwrap();

        let walking = {
            let keeper = Arc::clone(&keeper);
            std::thread::spawn(move || call_keeper(&keeper, "discoLookup", &json!(["s", ""]), 0))
        };
        entered_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        call_keeper(&keeper, "peerInfo", &json!([]), 0).unwrap();
        create_with(&keeper, &["B"]).unwrap();
        assert_eq!(methods(&calls), ["createNode", "discoLookup", "peerInfo"]);

        release_tx.send(()).unwrap();
        walking.join().unwrap().unwrap();
        create_with(&keeper, &["B"]).unwrap();
        assert_eq!(methods(&calls)[3..], ["destroyNode", "createNode"]);
    }

    #[test]
    fn a_node_whose_teardown_failed_is_created_again() {
        let (keeper, calls) = recording(true);
        create_with(&keeper, &["A"]).unwrap();
        create_with(&keeper, &["A", "B"]).unwrap();
        create_with(&keeper, &["A", "B"]).unwrap();
        assert_eq!(methods(&calls), ["createNode", "destroyNode", "createNode"]);
    }

    #[test]
    fn a_call_reaches_the_node_with_its_callers_wait() {
        let (keeper, calls) = recording(false);
        create_with(&keeper, &["A"]).unwrap();
        call_keeper(&keeper, "discoLookup", &json!(["s", ""]), 30_000).unwrap();
        let waits: Vec<(String, i32)> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|(m, _, w)| (m.clone(), *w))
            .collect();
        assert_eq!(
            waits,
            [
                ("createNode".to_owned(), 0),
                ("discoLookup".to_owned(), 30_000)
            ]
        );
    }
}
