#![deny(unsafe_code)]

use std::sync::{Arc, Mutex};

mod allocator_networks;
mod config;
mod delegated;
mod ensure;
mod error;
mod keychain;
mod lifecycle;
mod membership_api;
mod nullifier_log;
mod panic_hook;
mod path_cache;
mod poller;
mod proof;
mod proof_api;
mod provider;
mod rate_limit;
mod register;
mod registry_id;
mod roots;
mod scope;
mod sealed_store;
mod select;
#[cfg(test)]
mod test_support;
mod tree;
mod util;
mod views;
mod wallet_home;
mod worker;
mod zone;
mod zone_node;

mod generated {
    #![allow(warnings)]
    #![allow(clippy::all)]
    #![allow(unsafe_code)]
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/generated/provider_gen.rs"
    ));
}
use generated::*;
pub(crate) use util::lock;

use config::{
    epoch_binding_warning, ModuleConfig, RegistryConfig, DEFAULT_MAX_EPOCH_GAP, DEFAULT_RATE_LIMIT,
};
use delegated::DelegatedOptions;
use error::{ApiError, ErrorKind};
use membership_api::{
    ensure_membership_impl, get_membership_state_impl, get_memberships_impl, select_membership_impl,
};
use proof_api::{
    generate_proof_impl, generate_proof_with, get_epoch_quota_impl, get_registry_parameters_impl,
    recover_secret_impl, release_message_id_impl, validate_proof_with_options,
    validate_proofs_batch_impl, SignalArg,
};
use register::{prepare_impl, register_impl};
use scope::{backend_of, parse_registry, records_for_registry};
use sealed_store::store::Store;
use zeroize::Zeroize;

pub(crate) fn reply(result: Result<serde_json::Value, ApiError>) -> String {
    match result {
        Ok(value) => value.to_string(),
        Err(e) => e.to_json(),
    }
}

pub(crate) fn reply_result(
    result: Result<serde_json::Value, ApiError>,
) -> Result<serde_json::Value, String> {
    result.map_err(|e| e.body().to_string())
}

fn ok_json<T: serde::Serialize>(v: T) -> Result<serde_json::Value, ApiError> {
    serde_json::to_value(v).map_err(|e| ApiError::internal(format!("serialize reply: {e}")))
}

const MAX_EPOCH_SIZE_SEC: u64 = 86_400;
const MAX_EPOCH_GAP: u64 = 128;

fn caller_from_sdk() -> Option<logos_rust_sdk::LogosCaller> {
    logos_rust_sdk::current_caller_json().map(|doc| logos_rust_sdk::LogosCaller::from_json(&doc))
}

fn require_caller(allowed: &[&str], method: &str) -> Result<(), ApiError> {
    use logos_rust_sdk::LogosCaller;
    let caller = match caller_from_sdk() {
        Some(caller) => caller,
        None => {
            #[cfg(test)]
            {
                return Ok(());
            }
            #[cfg(not(test))]
            {
                LogosCaller::Unknown
            }
        }
    };
    let permitted = match &caller {
        LogosCaller::HostAnchor => true,
        LogosCaller::Module { name, .. } => allowed.contains(&name.as_str()),
        LogosCaller::Unknown | LogosCaller::Derived { .. } | LogosCaller::Operator { .. } => false,
    };
    if permitted {
        Ok(())
    } else {
        Err(ApiError::new(
            ErrorKind::Permanent,
            format!(
                "caller '{}' is not allowed to call {method}",
                caller.identity()
            ),
        ))
    }
}

fn parse_optional_bounded_u64(
    value: Option<&serde_json::Value>,
    field: &str,
    max: u64,
    default: u64,
) -> Result<u64, ApiError> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .filter(|&n| (1..=max).contains(&n))
            .ok_or_else(|| {
                ApiError::new(
                    ErrorKind::InvalidArgument,
                    format!("{field} must be an integer in 1..={max}"),
                )
            }),
    }
}

fn parse_optional_bool(
    value: Option<&serde_json::Value>,
    field: &str,
    default: bool,
) -> Result<bool, ApiError> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(other) => Err(ApiError::new(
            ErrorKind::InvalidArgument,
            format!("{field} must be a boolean, got {other}"),
        )),
    }
}

fn parse_optional_bool_override(
    value: Option<&serde_json::Value>,
    field: &str,
) -> Result<Option<bool>, ApiError> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Bool(b)) => Ok(Some(*b)),
        Some(other) => Err(ApiError::new(
            ErrorKind::InvalidArgument,
            format!("{field} must be a boolean, got {other}"),
        )),
    }
}

#[cfg(test)]
static LAST_PROVISIONED: Mutex<Vec<String>> = Mutex::new(Vec::new());

static LIFECYCLE: Mutex<()> = Mutex::new(());

fn start_impl(config_json: &str) -> Result<serde_json::Value, ApiError> {
    let _lifecycle = lock(&LIFECYCLE);
    panic_hook::install_once();
    let cfg: serde_json::Value = if config_json.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(config_json)
            .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("config_json: {e}")))?
    };

    let epoch_size_sec = cfg
        .get("epoch_size_sec")
        .and_then(|x| x.as_u64())
        .filter(|&n| (1..=MAX_EPOCH_SIZE_SEC).contains(&n))
        .ok_or_else(|| {
            ApiError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "config_json.epoch_size_sec is required (an integer in \
                     1..={MAX_EPOCH_SIZE_SEC} all validators of the application share)"
                ),
            )
        })?;
    let max_epoch_gap = parse_optional_bounded_u64(
        cfg.get("max_epoch_gap"),
        "config_json.max_epoch_gap",
        MAX_EPOCH_GAP,
        DEFAULT_MAX_EPOCH_GAP,
    )?;

    let default_rate = cfg
        .get("rate_limit")
        .and_then(serde_json::Value::as_u64)
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_RATE_LIMIT);
    let allocation_in = |v: Option<&serde_json::Value>, what: &str| match v {
        None => Ok(None),
        Some(v) => DelegatedOptions::from_allocator_block(Some(v), what).map(Some),
    };
    let allocator_on = |stated: &Option<Option<DelegatedOptions>>,
                        registry: &registry_id::CanonicalRegistryId| {
        match stated {
            None => Some(DelegatedOptions::default_for(registry)),
            Some(None) => None,
            Some(Some(block)) => Some(block.clone().on_network(registry)),
        }
    };
    let default_provision =
        parse_optional_bool(cfg.get("provision"), "config_json.provision", true)?;
    let default_allocation = allocation_in(cfg.get("allocator"), "config_json.allocator")?;

    struct Entry {
        epoch_size_sec: u64,
        max_epoch_gap: u64,
        rate_limit: u64,
        provision: Option<bool>,
        allocation: Option<Option<DelegatedOptions>>,
        zone: Option<zone::ZonePeer>,
    }

    let (mut registries, mut per_registry) = config::registries_snapshot();
    let mut tracked_registries = Vec::new();
    let mut configured_registries: Vec<(registry_id::CanonicalRegistryId, u64)> = Vec::new();
    let mut track = |raw: &str, entry: Option<Entry>| {
        if let Ok(registry) = registry_id::parse(raw) {
            let entry = match entry {
                Some(entry) => Some(entry),
                None if per_registry.contains_key(&registry.canonical) => None,
                None => Some(Entry {
                    epoch_size_sec,
                    max_epoch_gap,
                    rate_limit: default_rate,
                    provision: None,
                    allocation: default_allocation.clone(),
                    zone: None,
                }),
            };
            if let Some(entry) = entry {
                let new_epoch_size_sec = entry.epoch_size_sec;
                per_registry.insert(
                    registry.canonical.clone(),
                    RegistryConfig {
                        epoch_size_sec: entry.epoch_size_sec,
                        max_epoch_gap: entry.max_epoch_gap,
                        rate_limit: entry.rate_limit,
                        provision: entry.provision,
                        allocator: allocator_on(&entry.allocation, &registry),
                        zone: entry.zone,
                    },
                );
                if let Some((_, size)) = configured_registries
                    .iter_mut()
                    .find(|(r, _)| r.canonical == registry.canonical)
                {
                    *size = new_epoch_size_sec;
                } else {
                    configured_registries.push((registry.clone(), new_epoch_size_sec));
                }
            } else {
                // Keep existing per-registry overrides on a bare-string entry,
                // but still validate the caller's top-level epoch_size_sec
                // against any bound live membership so in-process and
                // post-restart calls refuse conflicting changes consistently.
                if let Some((_, size)) = configured_registries
                    .iter_mut()
                    .find(|(r, _)| r.canonical == registry.canonical)
                {
                    *size = epoch_size_sec;
                } else {
                    configured_registries.push((registry.clone(), epoch_size_sec));
                }
            }
            if !registries.contains(&registry.canonical) {
                registries.push(registry.canonical.clone());
            }
            tracked_registries.push(registry);
        }
    };
    if let Some(arr) = cfg.get("registries").and_then(|x| x.as_array()) {
        for entry in arr {
            match entry {
                serde_json::Value::String(raw) => track(raw, None),
                serde_json::Value::Object(o) => {
                    let raw = o
                        .get("registry_id")
                        .and_then(|x| x.as_str())
                        .unwrap_or_default();
                    let positive =
                        |key: &str| o.get(key).and_then(|x| x.as_u64()).filter(|n| *n > 0);
                    let reg_epoch_size = parse_optional_bounded_u64(
                        o.get("epoch_size_sec"),
                        &format!("registries[{raw}].epoch_size_sec"),
                        MAX_EPOCH_SIZE_SEC,
                        epoch_size_sec,
                    )?;
                    let reg_max_gap = parse_optional_bounded_u64(
                        o.get("max_epoch_gap"),
                        &format!("registries[{raw}].max_epoch_gap"),
                        MAX_EPOCH_GAP,
                        max_epoch_gap,
                    )?;
                    let reg_provision = parse_optional_bool_override(
                        o.get("provision"),
                        &format!("registries[{raw}].provision"),
                    )?;
                    let allocation = match o.get("allocator") {
                        None => default_allocation.clone(),
                        stated => allocation_in(stated, &format!("registries[{raw}].allocator"))?,
                    };
                    let zone = zone::ZonePeer::from_block(
                        o.get("zone"),
                        &format!("registries[{raw}].zone"),
                    )?;
                    track(
                        raw,
                        Some(Entry {
                            epoch_size_sec: reg_epoch_size,
                            max_epoch_gap: reg_max_gap,
                            rate_limit: positive("rate_limit").unwrap_or(default_rate),
                            provision: reg_provision,
                            allocation,
                            zone,
                        }),
                    );
                }
                _ => {}
            }
        }
    }

    let overrides_view = (!per_registry.is_empty())
        .then(|| serde_json::to_value(&per_registry).unwrap_or(serde_json::Value::Null));
    if let Some(store) = sealed_store::store::current() {
        for (parsed, new_epoch_size_sec) in &configured_registries {
            for r in records_for_registry(&store, parsed) {
                if !r.quarantined
                    && r.cache.state.is_live()
                    && r.alloc.epoch_size_sec != 0
                    && r.alloc.epoch_size_sec != *new_epoch_size_sec
                {
                    return Err(ApiError::new(
                        ErrorKind::InvalidArgument,
                        format!(
                            "cannot change epoch_size_sec for {} from {} to {new_epoch_size_sec} while a bound live membership exists",
                            parsed.canonical, r.alloc.epoch_size_sec
                        ),
                    ));
                }
            }
        }
        for record in store.epoch_size_bindings() {
            let registry = &record.identity.registry_id;
            let parsed = registry_id::parse(registry);
            let canonical = parsed.as_ref().map_or(registry, |r| &r.canonical);
            let bound = record.alloc.epoch_size_sec;
            let configured = per_registry
                .get(canonical)
                .map(|c| c.epoch_size_sec)
                .unwrap_or(epoch_size_sec);
            if bound != 0 && bound != configured {
                eprintln!(
                    "{}",
                    epoch_binding_warning(&record.hash, canonical, bound, configured)
                );
            }
        }
    }
    for registry in &tracked_registries {
        roots::track(registry);
    }
    let warm_roots = !registries.is_empty();
    let provision_registries: Vec<ensure::Provision> = registries
        .iter()
        .filter(|r| {
            per_registry
                .get(*r)
                .and_then(|c| c.provision)
                .unwrap_or(default_provision)
        })
        .map(|r| {
            let c = per_registry.get(r);
            ensure::Provision {
                registry: r.clone(),
                rate_limit: c.map(|c| c.rate_limit).unwrap_or(default_rate),
                allocator: c.and_then(|c| c.allocator.clone()),
            }
        })
        .collect();
    #[cfg(test)]
    {
        *lock(&LAST_PROVISIONED) = provision_registries
            .iter()
            .map(|p| p.registry.clone())
            .collect();
    }
    let selection_order = registries.clone();
    let reply = ok_json(views::StartReply::new(
        epoch_size_sec,
        max_epoch_gap,
        overrides_view,
        &registries,
    ));
    config::install(ModuleConfig {
        epoch_size_sec,
        max_epoch_gap,
        registries,
        per_registry,
    });
    let ticket = ensure::supersede();
    worker::start(
        move || {
            provider::select_networks(&selection_order);
            if warm_roots {
                roots::refresh_all();
            }
            poller::refresh_paths();
            if !provision_registries.is_empty() {
                ensure::run_with(provision_registries, ticket);
            }
        },
        &[poller::ensure_running, roots::ensure_refresher],
    );

    reply
}

fn stop_impl() -> Result<serde_json::Value, ApiError> {
    let _lifecycle = lock(&LIFECYCLE);
    worker::stop();
    ensure::supersede();
    ok_json(views::StopReply::new())
}

#[derive(Default)]
struct RlnModuleImpl {}

impl RlnModuleImpl {
    fn store(&self) -> Result<Arc<Store>, ApiError> {
        sealed_store::store::current_or_cause()
    }
}

impl RlnModule for RlnModuleImpl {
    fn on_context_ready(&self, ctx: &RustModuleContext) {
        panic_hook::install_once();
        provider::init_client();
        if ctx.instance_persistence_path.is_empty() {
            eprintln!(
                "membership module: host provided no instance_persistence_path — keystore ops will fail"
            );
            sealed_store::store::close_current(
                "no instance persistence path from the host — keystore ops are \
                 disabled (no silent cwd fallback; see README)"
                    .to_string(),
            );
        } else {
            sealed_store::store::open_current(std::path::PathBuf::from(
                &ctx.instance_persistence_path,
            ));
            if let Some(store) = sealed_store::store::current() {
                if store.has_pending() || store.has_prepared() {
                    poller::ensure_running();
                }
                keychain::lazy_auto_unlock();
            }
        }
    }

    fn unlock_keystore(&self, mut password: String) -> String {
        let result = self
            .store()
            .and_then(|s| s.unlock(&password))
            .and_then(|count| ok_json(views::UnlockKeystoreReply::new(count as u64)));
        password.zeroize();
        reply(result)
    }

    fn lock_keystore(&self) -> String {
        reply(self.store().map(|s| {
            s.lock();
            serde_json::json!({ "locked": true })
        }))
    }

    fn provision_wallet_home(&self, options_json: String) -> String {
        reply(wallet_home::provision_impl(&options_json))
    }

    fn unlock_keystore_auto(&self) -> String {
        reply(keychain::auto_unlock_impl())
    }

    fn remember_keystore_password(&self) -> String {
        reply(keychain::remember_impl())
    }

    fn register_membership(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        options_json: String,
    ) -> String {
        reply(register_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
            &options_json,
        ))
    }

    fn prepare_membership(&self, registry_id: String, rln_identifier_hex: String) -> String {
        reply(prepare_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
        ))
    }

    fn ensure_membership(&self, registry_id: String, options_json: String) -> String {
        reply(ensure_membership_impl(
            self.store(),
            &registry_id,
            &options_json,
        ))
    }

    fn get_membership_state(&self, registry_id: String, rln_identifier_hex: String) -> String {
        reply(get_membership_state_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
        ))
    }

    fn get_memberships(&self, registry_id: String) -> String {
        reply(get_memberships_impl(self.store(), &registry_id))
    }

    fn select_membership(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        selector_json: String,
    ) -> String {
        reply(select_membership_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
            &selector_json,
        ))
    }

    fn get_merkle_proof(&self, registry_id: String, leaf_index: i64) -> String {
        reply((|| {
            let registry = parse_registry(&registry_id)?;
            let backend = backend_of(&registry)?;
            if leaf_index < 0 {
                return Err(ApiError::new(
                    ErrorKind::InvalidArgument,
                    "leaf_index must be non-negative",
                ));
            }
            let proof = backend.tree.merkle_proof(&registry, leaf_index as u64)?;
            proof.check(None)?;
            let window = roots::holding(&registry, &proof.root, backend.tree)?;
            Ok(proof.to_wire(&window))
        })())
    }

    fn get_valid_roots(&self, registry_id: String) -> String {
        reply((|| {
            let registry = parse_registry(&registry_id)?;
            let backend = backend_of(&registry)?;
            roots::track(&registry);
            let roots: Vec<String> = roots::refresh_with(&registry, backend.tree)?
                .iter()
                .map(|r| registry_id::bytes_to_hex(r))
                .collect();
            Ok(serde_json::json!({ "valid_roots": roots }))
        })())
    }

    fn generate_proof(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        signal_hex: String,
        timestamp: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(generate_proof_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
            &signal_hex,
            &timestamp,
        ))
    }

    fn validate_proof(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        signal_hex: String,
        timestamp: String,
        proof_json: String,
        options_json: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(validate_proof_with_options(
            &registry_id,
            &rln_identifier_hex,
            SignalArg::Raw(&signal_hex),
            &timestamp,
            &proof_json,
            &options_json,
        ))
    }

    fn generate_proof_prehashed(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        signal_hash_hex: String,
        timestamp: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(generate_proof_with(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
            SignalArg::Prehashed(&signal_hash_hex),
            &timestamp,
        ))
    }

    fn validate_proof_prehashed(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        signal_hash_hex: String,
        timestamp: String,
        proof_json: String,
        options_json: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(validate_proof_with_options(
            &registry_id,
            &rln_identifier_hex,
            SignalArg::Prehashed(&signal_hash_hex),
            &timestamp,
            &proof_json,
            &options_json,
        ))
    }

    fn validate_proofs_batch(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        items_json: String,
        options_json: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(validate_proofs_batch_impl(
            &registry_id,
            &rln_identifier_hex,
            &items_json,
            &options_json,
        ))
    }

    fn recover_secret(
        &self,
        proof_a_json: String,
        proof_b_json: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(recover_secret_impl(&proof_a_json, &proof_b_json))
    }

    fn get_epoch_quota(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        timestamp: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(get_epoch_quota_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
            &timestamp,
        ))
    }

    fn release_message_id(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
        epoch: i64,
        message_id: i64,
    ) -> Result<serde_json::Value, String> {
        reply_result(release_message_id_impl(
            self.store(),
            &registry_id,
            &rln_identifier_hex,
            epoch,
            message_id,
        ))
    }

    fn get_registry_parameters(
        &self,
        registry_id: String,
        rln_identifier_hex: String,
    ) -> Result<serde_json::Value, String> {
        reply_result(get_registry_parameters_impl(
            &registry_id,
            &rln_identifier_hex,
        ))
    }

    fn start(&self, config_json: String) -> Result<serde_json::Value, String> {
        reply_result((|| {
            require_caller(&["delivery_module", "rln_module"], "start")?;
            start_impl(&config_json)
        })())
    }

    fn stop(&self) -> Result<serde_json::Value, String> {
        reply_result((|| {
            require_caller(&["delivery_module", "rln_module"], "stop")?;
            stop_impl()
        })())
    }
}

#[allow(
    unsafe_code,
    reason = "the scaffold contract's one #[no_mangle] install symbol"
)]
#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    install::<RlnModuleImpl>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{allocator_for, epoch_params_for, reset_config_for_test};
    use crate::register::parse_registry_options;
    use crate::test_support::TEST_GLOBAL_LOCK;

    #[test]
    fn error_envelope_shape() {
        let e = ApiError::new(ErrorKind::UnknownRegistry, "no provider for namespace");
        assert_eq!(
            e.to_json(),
            r#"{"error":{"class":"permanent","kind":"unknown_registry","message":"no provider for namespace"}}"#
        );
        assert_eq!(ErrorKind::Locked.class(), "not_ready");
        assert_eq!(ErrorKind::NotReady.class(), "not_ready");
        assert_eq!(ErrorKind::ProviderFailure.class(), "transient");
        assert_eq!(ErrorKind::BudgetExhausted.class(), "budget_exhausted");
        assert_eq!(ErrorKind::InvalidArgument.class(), "permanent");
    }

    #[test]
    fn result_dialect_error_carries_typed_body() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let imp = RlnModuleImpl::default();
        let err = imp
            .validate_proof(
                "not-caip10".into(),
                "ef".repeat(32),
                "00".into(),
                "0".into(),
                "{}".into(),
                String::new(),
            )
            .unwrap_err();
        assert_eq!(
            err,
            r#"{"class":"permanent","kind":"invalid_argument","message":"registry_id must be namespace:reference:account_address (CAIP-10), got 1 segment(s)"}"#
        );
        let ok = imp.stop().unwrap();
        assert_eq!(ok, serde_json::json!({ "stopped": true }));
        worker::reset_for_test();
    }

    #[test]
    fn start_configures_epoch_and_stop_tears_down() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let out = start_impl(r#"{"epoch_size_sec": 600, "max_epoch_gap": 3}"#).unwrap();
        assert_eq!(out["started"], serde_json::json!(true));
        assert_eq!(out["epoch_size_sec"], serde_json::json!(600));
        assert_eq!(out["max_epoch_gap"], serde_json::json!(3));
        assert_eq!(epoch_params_for("").unwrap(), (600, 3));
        assert!(!worker::is_stopped());

        let out = stop_impl().unwrap();
        assert_eq!(out["stopped"], serde_json::json!(true));
        assert!(worker::is_stopped());

        let out = start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        assert!(!worker::is_stopped());
        assert_eq!(out["epoch_size_sec"], serde_json::json!(600));
        assert_eq!(
            out["max_epoch_gap"],
            serde_json::json!(DEFAULT_MAX_EPOCH_GAP)
        );
        let err = start_impl(r#"{"max_epoch_gap": 2}"#).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidArgument);
        assert!(
            err.message.contains("epoch_size_sec"),
            "got: {}",
            err.message
        );
    }

    #[test]
    fn start_per_registry_overrides_select_epoch_config() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        let reg_a = format!("logos:local:{}", "ab".repeat(32));
        let reg_b = format!("logos:local:{}", "cd".repeat(32));
        let cfg = serde_json::json!({
            "epoch_size_sec": 600,
            "max_epoch_gap": 2,
            "registries": [
                reg_a,
                {"registry_id": reg_b, "epoch_size_sec": 60, "max_epoch_gap": 5},
            ],
        })
        .to_string();
        let out = start_impl(&cfg).unwrap();
        assert_eq!(
            out["overrides"].to_string(),
            format!(
                r#"{{"{reg_a}":{{"epoch_size_sec":600,"max_epoch_gap":2}},"{reg_b}":{{"epoch_size_sec":60,"max_epoch_gap":5}}}}"#
            ),
            "got: {out}"
        );
        assert_eq!(out["registries"], serde_json::json!([reg_a, reg_b]));
        assert_eq!(epoch_params_for(&reg_a).unwrap(), (600, 2));
        assert_eq!(epoch_params_for(&reg_b).unwrap(), (60, 5));
        assert_eq!(epoch_params_for("logos:local:other").unwrap(), (600, 2));

        reset_config_for_test();
        let out = start_impl(r#"{"epoch_size_sec": 600}"#).unwrap();
        assert!(
            out.get("overrides").is_none(),
            "no overrides key when none are set: {out}"
        );
        reset_config_for_test();
    }

    #[test]
    fn start_keeps_registries_it_does_not_name() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        let deliv = format!("logos:local:{}", "ab".repeat(32));
        let mix = format!("logos:local:{}", "cd".repeat(32));
        let host = serde_json::json!({
            "epoch_size_sec": 600,
            "registries": [deliv, {"registry_id": mix, "epoch_size_sec": 10, "max_epoch_gap": 3}],
        })
        .to_string();
        start_impl(&host).unwrap();
        assert_eq!(epoch_params_for(&mix).unwrap(), (10, 3));

        let out = start_impl(
            &serde_json::json!({"epoch_size_sec": 600, "registries": [deliv]}).to_string(),
        )
        .unwrap();
        assert_eq!(
            epoch_params_for(&mix).unwrap(),
            (10, 3),
            "the mix registry lost its epoch: {out}"
        );
        assert_eq!(
            epoch_params_for(&deliv).unwrap(),
            (600, DEFAULT_MAX_EPOCH_GAP)
        );
        assert_eq!(
            out["registries"],
            serde_json::json!([deliv, mix]),
            "every registry in force is reported"
        );

        start_impl(
            &serde_json::json!({"epoch_size_sec": 10, "max_epoch_gap": 3, "registries": [mix]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(epoch_params_for(&mix).unwrap(), (10, 3));
        assert_eq!(
            epoch_params_for(&deliv).unwrap(),
            (600, DEFAULT_MAX_EPOCH_GAP)
        );
        assert_eq!(epoch_params_for("logos:local:other").unwrap(), (10, 3));

        start_impl(
            &serde_json::json!({"epoch_size_sec": 600, "registries": [{"registry_id": mix}]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            epoch_params_for(&mix).unwrap(),
            (600, DEFAULT_MAX_EPOCH_GAP)
        );
        reset_config_for_test();
    }

    #[test]
    fn keystore_ops_without_store_report_internal() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let imp = RlnModuleImpl::default();
        let out = imp.lock_keystore();
        assert!(out.contains(r#""kind":"internal""#), "got: {out}");
    }

    #[test]
    fn start_configures_the_allocator_per_registry() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        let (a, b, c) = (
            format!("logos:local:{}", "a7".repeat(32)),
            format!("logos:local:{}", "b7".repeat(32)),
            format!("logos:local:{}", "c7".repeat(32)),
        );
        let cfg = serde_json::json!({
            "epoch_size_sec": 600, "provision": false,
            "allocator": { "peer_id": "16Uiu2Peer", "multiaddr": "/ip4/127.0.0.1/tcp/1",
                           "auth_type": "peer-any", "auth_payload": "026400000000000000" },
            "registries": [
                a,
                { "registry_id": b, "epoch_size_sec": 10,
                  "allocator": { "peer_id": "16Uiu2Other", "multiaddr": "/ip4/127.0.0.1/tcp/2" } },
                { "registry_id": c, "allocator": null },
            ],
        });
        let out = start_impl(&cfg.to_string()).unwrap();
        assert_eq!(out["started"], serde_json::json!(true), "got: {out}");
        let canonical = |r: &str| registry_id::parse(r).unwrap();
        let a_alloc = allocator_for(&canonical(&a)).expect("a takes the global allocator");
        assert_eq!(a_alloc.allocator_peer_id, "16Uiu2Peer");
        assert_eq!(a_alloc.auth_type.as_deref(), Some("peer-any"));
        assert_eq!(a_alloc.auth_payload.as_deref(), Some("026400000000000000"));
        let b_alloc = allocator_for(&canonical(&b)).expect("b has its own");
        assert_eq!(b_alloc.allocator_peer_id, "16Uiu2Other");
        assert!(
            b_alloc.auth_type.is_none(),
            "an own block does not inherit the global auth"
        );
        assert!(allocator_for(&canonical(&c)).is_none(), "null opts out");

        let (rate, flat) = parse_registry_options(
            &serde_json::json!([
                { "key": "rate_limit", "value": "42" },
                { "key": "delegated", "value": "true" },
                { "key": "allocator_peer_id", "value": "16Uiu2Peer" },
                { "key": "allocator_multiaddr", "value": "/ip4/127.0.0.1/tcp/1" },
                { "key": "auth_type", "value": "peer-any" },
                { "key": "auth_payload", "value": "026400000000000000" },
            ])
            .to_string(),
        )
        .unwrap();
        assert_eq!(rate, 42);
        assert_eq!(
            DelegatedOptions::from_registry_options(flat).unwrap(),
            Some(a_alloc)
        );

        for (bad, needle) in [
            (
                serde_json::json!({ "multiaddr": "/ip4/1/tcp/1" }),
                "go together",
            ),
            (
                serde_json::json!({ "discover": false }),
                "needs discover or peer_id and multiaddr",
            ),
            (
                serde_json::json!({ "discover": "yes" }),
                "discover must be a boolean",
            ),
            (
                serde_json::json!({ "peer_id": "p", "multiaddr": "/m", "auth_payload": "00" }),
                "need auth_type",
            ),
            (
                serde_json::json!({ "peer_id": "p", "multiaddr": "/m", "auth_type": "t", "auth_payload": "aa", "auth_provider": "m" }),
                "mutually exclusive",
            ),
            (
                serde_json::json!({ "peer_id": "p", "multiaddr": "/m", "auth_type": "t", "auth_payload": "zz" }),
                "hex",
            ),
            (
                serde_json::json!({ "peer_id": 7, "multiaddr": "/m" }),
                "must be a string",
            ),
            (serde_json::json!("16Uiu2Peer"), "must be an object"),
        ] {
            let cfg = serde_json::json!({ "epoch_size_sec": 600, "provision": false, "allocator": bad, "registries": [a] });
            let e = start_impl(&cfg.to_string()).unwrap_err();
            assert_eq!(e.kind, ErrorKind::InvalidArgument, "{bad}: {}", e.message);
            assert!(e.message.contains(needle), "{bad}: {}", e.message);
            assert!(
                e.message.starts_with("config_json.allocator"),
                "{bad}: {}",
                e.message
            );
        }
        stop_impl().unwrap();
    }

    #[test]
    fn start_gives_a_registry_the_default_allocator_unless_told_otherwise() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        crate::config::reset_config_for_test();
        let id = |network: &str, byte: &str| format!("logos:{network}:{}", byte.repeat(32));
        let (plain, entry, off, own, unnamed) = (
            id("testnet", "a8"),
            id("local", "b8"),
            id("testnet", "c8"),
            id("testnet", "d8"),
            id("testnet", "e8"),
        );
        let on = |r: &str| allocator_for(&registry_id::parse(r).unwrap());
        let cfg = serde_json::json!({
            "epoch_size_sec": 600, "provision": false,
            "registries": [
                plain,
                { "registry_id": entry, "rate_limit": 20 },
                { "registry_id": off, "allocator": null },
                { "registry_id": own, "allocator": { "auth_type": "peer-allowlist" } },
            ],
        });
        start_impl(&cfg.to_string()).unwrap();

        let default = on(&plain).expect("a named registry delegates by default");
        assert!(default.discover && default.probe_first);
        assert_eq!(default.auth_type.as_deref(), Some("peer-any"));
        assert_eq!(default.bootstrap_peers.len(), 6);
        let local = on(&entry).expect("an entry without the key delegates too");
        assert!(local.probe_first && local.bootstrap_peers.is_empty());
        assert!(on(&off).is_none(), "null opts the registry out");
        let stated = on(&own).expect("a block is taken as written");
        assert!(!stated.probe_first);
        assert_eq!(stated.auth_type.as_deref(), Some("peer-allowlist"));
        assert_eq!(stated.bootstrap_peers.len(), 6);
        assert_eq!(
            on(&unnamed),
            Some(DelegatedOptions::default_for(
                &registry_id::parse(&unnamed).unwrap()
            ))
        );
        stop_impl().unwrap();

        crate::config::reset_config_for_test();
        let cfg = serde_json::json!({
            "epoch_size_sec": 600, "provision": false, "allocator": null,
            "registries": [plain, { "registry_id": own, "allocator": {} }],
        });
        start_impl(&cfg.to_string()).unwrap();
        assert!(on(&plain).is_none(), "a top-level null is funded only");
        assert!(on(&own).is_some_and(|a| !a.probe_first && a.auth_type.is_none()));
        stop_impl().unwrap();
        crate::config::reset_config_for_test();
        worker::reset_for_test();
    }

    #[allow(
        unsafe_code,
        reason = "test-only RAII push/pop around logos_rust_sdk::set_call_caller C ABI helper"
    )]
    struct CallerGuard;

    impl CallerGuard {
        #[allow(
            unsafe_code,
            reason = "test-only push around logos_rust_sdk::set_call_caller"
        )]
        fn push(doc: &str) -> Self {
            let c = std::ffi::CString::new(doc).unwrap();
            // SAFETY: `c.as_ptr()` is a valid NUL-terminated C string for the call duration.
            unsafe { logos_rust_sdk::set_call_caller(c.as_ptr()) };
            Self
        }
    }

    impl Drop for CallerGuard {
        #[allow(
            unsafe_code,
            reason = "test-only pop around logos_rust_sdk::set_call_caller"
        )]
        fn drop(&mut self) {
            // SAFETY: Passing NULL pops the innermost caller frame on this thread.
            unsafe { logos_rust_sdk::set_call_caller(std::ptr::null()) };
        }
    }

    #[test]
    fn start_and_stop_enforce_caller_allowlist() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let imp = RlnModuleImpl::default();
        let cfg = r#"{"epoch_size_sec": 600, "provision": false}"#.to_string();

        for allowed in [
            r#"{"kind":"module","name":"delivery_module"}"#,
            r#"{"kind":"module","name":"rln_module"}"#,
            r#"{"kind":"host"}"#,
        ] {
            let _caller = CallerGuard::push(allowed);
            let started = imp.start(cfg.clone()).unwrap();
            assert_eq!(started["started"], serde_json::json!(true), "{allowed}");
            assert!(!worker::is_stopped(), "{allowed}");
            let stopped = imp.stop().unwrap();
            assert_eq!(stopped["stopped"], serde_json::json!(true), "{allowed}");
            assert!(worker::is_stopped(), "{allowed}");
        }

        for denied in [
            r#"{"kind":"unknown"}"#,
            r#"{"kind":"module","name":"evil_module"}"#,
            r#"{"kind":"derived","parent":"delivery_module","leaf":"ui"}"#,
            r#"{"kind":"operator","name":"ops"}"#,
        ] {
            let _caller = CallerGuard::push(denied);
            let err = imp.start(cfg.clone()).unwrap_err();
            assert!(err.contains(r#""kind":"permanent""#), "{denied}: {err}");
            assert!(
                err.contains("is not allowed to call start"),
                "{denied}: {err}"
            );
            assert!(worker::is_stopped(), "{denied} must not start workers");

            let err = imp.stop().unwrap_err();
            assert!(err.contains(r#""kind":"permanent""#), "{denied}: {err}");
            assert!(
                err.contains("is not allowed to call stop"),
                "{denied}: {err}"
            );
        }

        {
            let _allowed = CallerGuard::push(r#"{"kind":"module","name":"delivery_module"}"#);
            imp.start(cfg).unwrap();
        }
        {
            let _denied = CallerGuard::push(r#"{"kind":"module","name":"evil_module"}"#);
            let err = imp.stop().unwrap_err();
            assert!(err.contains("is not allowed to call stop"), "{err}");
            assert!(
                !worker::is_stopped(),
                "a refused stop must leave running workers active"
            );
        }

        stop_impl().unwrap();
        reset_config_for_test();
        worker::reset_for_test();
    }

    #[test]
    fn start_rejects_out_of_bounds_and_non_integer_epoch_config() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let reg = format!("logos:local:{}", "e1".repeat(32));

        for bad in [
            serde_json::json!({"epoch_size_sec": 0}),
            serde_json::json!({"epoch_size_sec": MAX_EPOCH_SIZE_SEC + 1}),
            serde_json::json!({"epoch_size_sec": -1}),
            serde_json::json!({"epoch_size_sec": 600.5}),
            serde_json::json!({"epoch_size_sec": "600"}),
            serde_json::json!({"epoch_size_sec": null}),
            serde_json::json!({"epoch_size_sec": 600, "max_epoch_gap": 0}),
            serde_json::json!({"epoch_size_sec": 600, "max_epoch_gap": MAX_EPOCH_GAP + 1}),
            serde_json::json!({"epoch_size_sec": 600, "max_epoch_gap": -1}),
            serde_json::json!({"epoch_size_sec": 600, "max_epoch_gap": 1.5}),
            serde_json::json!({"epoch_size_sec": 600, "max_epoch_gap": "2"}),
            serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [{"registry_id": reg, "epoch_size_sec": 0}],
            }),
            serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [{"registry_id": reg, "epoch_size_sec": MAX_EPOCH_SIZE_SEC + 1}],
            }),
            serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [{"registry_id": reg, "epoch_size_sec": "60"}],
            }),
            serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [{"registry_id": reg, "max_epoch_gap": 0}],
            }),
            serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [{"registry_id": reg, "max_epoch_gap": MAX_EPOCH_GAP + 1}],
            }),
            serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [{"registry_id": reg, "max_epoch_gap": 1.5}],
            }),
        ] {
            let err = start_impl(&bad.to_string()).unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::InvalidArgument,
                "{bad}: {}",
                err.message
            );
        }

        let ok = start_impl(
            &serde_json::json!({
                "epoch_size_sec": MAX_EPOCH_SIZE_SEC,
                "max_epoch_gap": MAX_EPOCH_GAP,
                "provision": false,
                "registries": [{"registry_id": reg, "epoch_size_sec": null, "max_epoch_gap": null}],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(ok["epoch_size_sec"], MAX_EPOCH_SIZE_SEC);
        assert_eq!(ok["max_epoch_gap"], MAX_EPOCH_GAP);
        assert_eq!(
            epoch_params_for(&reg).unwrap(),
            (MAX_EPOCH_SIZE_SEC, MAX_EPOCH_GAP)
        );

        stop_impl().unwrap();
        reset_config_for_test();
        worker::reset_for_test();
    }

    #[test]
    fn start_refuses_changing_epoch_size_sec_with_bound_live_membership() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let dir = std::env::temp_dir().join(format!("rln-epoch-guard-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (_imp, store) = crate::test_support::imp_with_store(dir.clone());
        store.unlock("pw").unwrap();

        let reg_live = format!("logos:local:{}", "aa".repeat(32));
        let reg_expired = format!("logos:local:{}", "bb".repeat(32));
        let reg_other = format!("logos:local:{}", "cc".repeat(32));

        start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "provision": false,
                "registries": [reg_live, reg_expired],
            })
            .to_string(),
        )
        .unwrap();

        let live_hash = registry_id::membership_hash(&reg_live, &[0x11u8; 32]);
        crate::test_support::seed_membership(
            &store,
            &live_hash,
            &reg_live,
            &"11".repeat(32),
            &"aa".repeat(32),
            &"f1".repeat(32),
            crate::lifecycle::MembershipState::Active,
            1,
            100,
        );
        store
            .reserve_message_id(&live_hash, &"aa".repeat(32), 10, 9, 5, 600)
            .unwrap();

        let expired_hash = registry_id::membership_hash(&reg_expired, &[0x22u8; 32]);
        crate::test_support::seed_membership(
            &store,
            &expired_hash,
            &reg_expired,
            &"22".repeat(32),
            &"bb".repeat(32),
            &"f2".repeat(32),
            crate::lifecycle::MembershipState::Active,
            2,
            100,
        );
        store
            .reserve_message_id(&expired_hash, &"bb".repeat(32), 10, 9, 5, 600)
            .unwrap();
        store
            .update_cache(&expired_hash, |c| {
                c.state = crate::lifecycle::MembershipState::Expired
            })
            .unwrap();

        let same = start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "provision": false,
                "registries": [{"registry_id": reg_live, "epoch_size_sec": 600, "max_epoch_gap": 2}],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(same["started"], serde_json::json!(true));
        assert_eq!(epoch_params_for(&reg_live).unwrap(), (600, 2));

        for cfg in [
            serde_json::json!({
                "epoch_size_sec": 300,
                "provision": false,
                "registries": [{"registry_id": reg_live, "epoch_size_sec": 300}],
            }),
            serde_json::json!({
                "epoch_size_sec": 300,
                "provision": false,
                "registries": [{"registry_id": reg_live}],
            }),
            serde_json::json!({
                "epoch_size_sec": 300,
                "provision": false,
                "registries": [reg_live],
            }),
        ] {
            let err = start_impl(&cfg.to_string()).unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidArgument);
            assert!(
                err.message.contains(&format!(
                    "cannot change epoch_size_sec for {reg_live} from 600 to 300"
                )),
                "got: {}",
                err.message
            );
            assert_eq!(
                epoch_params_for(&reg_live).unwrap(),
                (600, 2),
                "refused start must not commit config changes"
            );
        }

        let other_ok = start_impl(
            &serde_json::json!({
                "epoch_size_sec": 120,
                "provision": false,
                "registries": [
                    {"registry_id": reg_expired, "epoch_size_sec": 120},
                    {"registry_id": reg_other, "epoch_size_sec": 30},
                ],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(other_ok["started"], serde_json::json!(true));
        assert_eq!(epoch_params_for(&reg_live).unwrap(), (600, 2));
        assert_eq!(epoch_params_for(&reg_expired).unwrap(), (120, 1));
        assert_eq!(epoch_params_for(&reg_other).unwrap(), (30, 1));

        stop_impl().unwrap();
        sealed_store::store::publish(None);
        reset_config_for_test();
        worker::reset_for_test();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_per_registry_provision_false_skips_only_that_registry() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let relay = format!("logos:local:{}", "1a".repeat(32));
        let mix = format!("logos:local:{}", "2b".repeat(32));

        let out = start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [
                    relay,
                    {"registry_id": mix, "epoch_size_sec": 10, "provision": false},
                ],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(out["registries"], serde_json::json!([relay, mix]));
        assert_eq!(
            out["overrides"].to_string(),
            format!(
                r#"{{"{relay}":{{"epoch_size_sec":600,"max_epoch_gap":1}},"{mix}":{{"epoch_size_sec":10,"max_epoch_gap":1}}}}"#
            )
        );
        assert!(roots::tracked_contains(&relay));
        assert!(roots::tracked_contains(&mix));
        let (tracked, per_reg) = config::registries_snapshot();
        assert_eq!(tracked, vec![relay.clone(), mix.clone()]);
        assert_eq!(per_reg[&relay].provision, None);
        assert_eq!(per_reg[&mix].provision, Some(false));
        assert_eq!(*lock(&LAST_PROVISIONED), vec![relay.clone()]);

        // A follow-up bare-string start for relay preserves mix's provision: false override.
        start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [relay],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(*lock(&LAST_PROVISIONED), vec![relay]);

        stop_impl().unwrap();
        reset_config_for_test();
        worker::reset_for_test();
    }

    #[test]
    fn start_per_registry_provision_true_overrides_top_level_false() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let relay = format!("logos:local:{}", "3c".repeat(32));
        let mix = format!("logos:local:{}", "4d".repeat(32));

        let out = start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "provision": false,
                "registries": [
                    {"registry_id": relay, "provision": true},
                    mix,
                ],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(out["registries"], serde_json::json!([relay, mix]));
        assert!(roots::tracked_contains(&relay));
        assert!(roots::tracked_contains(&mix));
        let (_, per_reg) = config::registries_snapshot();
        assert_eq!(per_reg[&relay].provision, Some(true));
        assert_eq!(per_reg[&mix].provision, None);
        assert_eq!(*lock(&LAST_PROVISIONED), vec![relay]);

        stop_impl().unwrap();
        reset_config_for_test();
        worker::reset_for_test();
    }

    #[test]
    fn start_omitting_per_registry_provision_inherits_top_level() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let relay = format!("logos:local:{}", "5e".repeat(32));
        let mix = format!("logos:local:{}", "6f".repeat(32));

        start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "registries": [
                    relay,
                    {"registry_id": mix, "epoch_size_sec": 10},
                ],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(*lock(&LAST_PROVISIONED), vec![relay.clone(), mix.clone()]);

        start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "provision": false,
                "registries": [
                    relay,
                    {"registry_id": mix, "epoch_size_sec": 10},
                ],
            })
            .to_string(),
        )
        .unwrap();
        assert!(lock(&LAST_PROVISIONED).is_empty());

        stop_impl().unwrap();
        reset_config_for_test();
        worker::reset_for_test();
    }

    #[test]
    fn start_rejects_non_boolean_provision() {
        let _serial = crate::lock(&TEST_GLOBAL_LOCK);
        reset_config_for_test();
        worker::reset_for_test();
        let reg = format!("logos:local:{}", "7a".repeat(32));

        for (bad, prefix) in [
            (
                serde_json::json!({"epoch_size_sec": 600, "provision": "true"}),
                "config_json.provision",
            ),
            (
                serde_json::json!({"epoch_size_sec": 600, "provision": 1}),
                "config_json.provision",
            ),
            (
                serde_json::json!({"epoch_size_sec": 600, "provision": {}}),
                "config_json.provision",
            ),
            (
                serde_json::json!({
                    "epoch_size_sec": 600,
                    "registries": [{"registry_id": reg, "provision": "false"}],
                }),
                "registries[",
            ),
            (
                serde_json::json!({
                    "epoch_size_sec": 600,
                    "registries": [{"registry_id": reg, "provision": 0}],
                }),
                "registries[",
            ),
            (
                serde_json::json!({
                    "epoch_size_sec": 600,
                    "registries": [{"registry_id": reg, "provision": []}],
                }),
                "registries[",
            ),
        ] {
            let err = start_impl(&bad.to_string()).unwrap_err();
            assert_eq!(
                err.kind,
                ErrorKind::InvalidArgument,
                "{bad}: {}",
                err.message
            );
            assert!(
                err.message.starts_with(prefix) && err.message.contains("must be a boolean"),
                "{bad}: {}",
                err.message
            );
        }

        // null is treated as omitted (inherits default).
        let ok = start_impl(
            &serde_json::json!({
                "epoch_size_sec": 600,
                "provision": null,
                "registries": [{"registry_id": reg, "provision": null}],
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(ok["started"], serde_json::json!(true));
        assert_eq!(*lock(&LAST_PROVISIONED), vec![reg]);

        stop_impl().unwrap();
        reset_config_for_test();
        worker::reset_for_test();
    }
}
