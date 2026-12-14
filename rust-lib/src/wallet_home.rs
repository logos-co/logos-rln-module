use crate::error::{ApiError, ErrorKind};
use crate::sealed_store::store as sealed;

pub(crate) fn provision_impl(options_json: &str) -> Result<serde_json::Value, ApiError> {
    let raw = options_json.trim();
    let opts: serde_json::Value = serde_json::from_str(if raw.is_empty() { "{}" } else { raw })
        .map_err(|e| ApiError::new(ErrorKind::InvalidArgument, format!("options_json: {e}")))?;
    let sequencer = opts
        .get("sequencer_addr")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if sequencer.is_empty() {
        return Err(ApiError::new(
            ErrorKind::InvalidArgument,
            "options_json.sequencer_addr is required",
        ));
    }

    let home = sealed::current_or_uninit()?.base_dir().join("wallet-home");
    std::fs::create_dir_all(&home)
        .map_err(|e| ApiError::internal(format!("create {}: {e}", home.display())))?;

    let config_path = home.join("wallet_config.json");
    let storage_path = home.join("storage.json");
    let mut config_existed = config_path.exists();
    if !config_existed {
        let config = serde_json::json!({
            "sequencer": { "sequencer_addr": sequencer },
            "sequencer_addr": sequencer,
            "sequencers": [{ "sequencer_addr": sequencer }],
            "seq_poll_timeout": "30s",
            "seq_tx_poll_max_blocks": 15,
            "seq_poll_max_retries": 10,
            "seq_block_poll_max_amount": 100,
            "gas_limit": 2_000_000,
            "multi_sequencer_client_config": { "distribution_limit": 1, "calibration_limit": 3 },
        });
        let claim = home.join("wallet_config.json.claim");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&claim)
        {
            Ok(_) => {
                let tmp = home.join("wallet_config.json.tmp");
                let write = std::fs::write(&tmp, config.to_string())
                    .and_then(|()| std::fs::rename(&tmp, &config_path));
                let _ = std::fs::remove_file(&claim);
                write.map_err(|e| {
                    ApiError::internal(format!("write {}: {e}", config_path.display()))
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                config_existed = true;
            }
            Err(e) => {
                return Err(ApiError::internal(format!(
                    "claim {}: {e}",
                    claim.display()
                )))
            }
        }
    }

    Ok(serde_json::json!({
        "config_existed": config_existed,
        "config_path": config_path.to_string_lossy(),
        "storage_exists": storage_path.exists(),
        "storage_path": storage_path.to_string_lossy(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_dir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rln-ms-wallet-home-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn missing_sequencer_is_invalid_argument_before_any_io() {
        for options in ["", "{}", r#"{"sequencer_addr":""}"#] {
            let err = provision_impl(options).unwrap_err();
            assert!(
                err.to_json().contains(r#""kind":"invalid_argument""#),
                "options {options:?} got: {}",
                err.to_json()
            );
        }
        let err = provision_impl("not json").unwrap_err();
        assert!(err.to_json().contains(r#""kind":"invalid_argument""#));
    }

    #[test]
    fn no_persistence_path_reports_internal() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        sealed::publish(None);
        let err = provision_impl(r#"{"sequencer_addr":"https://seq.example/"}"#).unwrap_err();
        assert!(
            err.to_json().contains(r#""kind":"internal""#),
            "got: {}",
            err.to_json()
        );
    }

    #[test]
    fn provisions_once_and_never_rewrites_the_config() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        let dir = temp_store_dir("once");
        let _store = crate::test_support::publish_test_store(dir.clone());

        let first = provision_impl(r#"{"sequencer_addr":"https://seq.example/"}"#).unwrap();
        let text = first.to_string();
        assert!(
            text.starts_with(r#"{"config_existed":false,"config_path":"#),
            "got: {text}"
        );
        assert_eq!(first["storage_exists"], false);
        let config_path = std::path::PathBuf::from(first["config_path"].as_str().unwrap());
        let storage_path = std::path::PathBuf::from(first["storage_path"].as_str().unwrap());
        assert_eq!(
            config_path,
            dir.join("wallet-home").join("wallet_config.json")
        );
        assert_eq!(storage_path, dir.join("wallet-home").join("storage.json"));
        assert!(
            !storage_path.exists(),
            "provision must not create storage.json"
        );

        let on_disk: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&config_path).unwrap()).unwrap();
        assert_eq!(
            on_disk,
            serde_json::json!({
                "sequencer": { "sequencer_addr": "https://seq.example/" },
                "sequencer_addr": "https://seq.example/",
                "sequencers": [{ "sequencer_addr": "https://seq.example/" }],
                "seq_poll_timeout": "30s",
                "seq_tx_poll_max_blocks": 15,
                "seq_poll_max_retries": 10,
                "seq_block_poll_max_amount": 100,
                "gas_limit": 2_000_000,
                "multi_sequencer_client_config": { "distribution_limit": 1, "calibration_limit": 3 },
            })
        );

        let before = std::fs::read(&config_path).unwrap();
        let second = provision_impl(r#"{"sequencer_addr":"https://other.example/"}"#).unwrap();
        assert_eq!(second["config_existed"], true);
        assert_eq!(std::fs::read(&config_path).unwrap(), before);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn storage_exists_reflects_the_file() {
        let _serial = crate::util::lock(&crate::test_support::TEST_GLOBAL_LOCK);
        let dir = temp_store_dir("storage");
        let _store = crate::test_support::publish_test_store(dir.clone());

        let opts = r#"{"sequencer_addr":"https://seq.example/"}"#;
        assert_eq!(provision_impl(opts).unwrap()["storage_exists"], false);
        std::fs::write(dir.join("wallet-home").join("storage.json"), b"{}").unwrap();
        assert_eq!(provision_impl(opts).unwrap()["storage_exists"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
