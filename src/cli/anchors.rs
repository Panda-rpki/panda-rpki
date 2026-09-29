//! TAL-bound certificate refresh with a validated last-known certificate.
use super::config::Config;
use crate::model::{ta::TrustAnchor, tal::Tal};
use crate::repository::fetch::{
    http::{BlockingHttpFetcher, HttpFetcherConfig},
    rsync::RsyncFetcher,
    rsync_system::{SystemRsyncConfig, SystemRsyncFetcher},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};

pub(crate) fn validate_certificate(
    tal: &Tal,
    bytes: &[u8],
    strict_name: bool,
    validation_time: OffsetDateTime,
) -> Result<Value, String> {
    if strict_name {
        TrustAnchor::bind_der_with_strict_name(tal.clone(), bytes, None)
            .map_err(|e| e.to_string())?;
    } else {
        TrustAnchor::bind_der(tal.clone(), bytes, None).map_err(|e| e.to_string())?;
    }
    let (_, cert) = X509Certificate::from_der(bytes).map_err(|e| e.to_string())?;
    let not_before = cert.validity().not_before.to_datetime();
    let not_after = cert.validity().not_after.to_datetime();
    if validation_time < not_before || validation_time > not_after {
        return Err("TA certificate is expired or not yet valid".into());
    }
    Ok(
        json!({"certificateSha256":hex::encode(Sha256::digest(bytes)),"notBefore":cert.validity().not_before.to_rfc2822().map_err(|e|e.to_string())?,"notAfter":cert.validity().not_after.to_rfc2822().map_err(|e|e.to_string())?}),
    )
}
pub(crate) fn cache_root(state: &Path) -> PathBuf {
    let mut name = state.as_os_str().to_os_string();
    name.push(".ta-cache");
    PathBuf::from(name)
}

pub(crate) fn resolve_at(
    config: &Config,
    validation_time: OffsetDateTime,
) -> Result<(Vec<crate::scheduler::types::TalInputSpec>, Vec<Value>), String> {
    let http = BlockingHttpFetcher::new(HttpFetcherConfig {
        timeout: Duration::from_secs(config.http_timeout_secs),
        extra_root_certificates_pem: config
            .http_root_cert
            .iter()
            .map(fs::read)
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?,
        ..Default::default()
    })?;
    let rsync = SystemRsyncFetcher::new(SystemRsyncConfig {
        rsync_bin: config
            .rsync_command
            .clone()
            .unwrap_or_else(|| PathBuf::from("rsync")),
        timeout: Duration::from_secs(config.rsync_timeout_secs.max(1)),
        mirror_root: config.rsync_mirror_root.clone(),
        scope_policy: config.rsync_scope,
        ..Default::default()
    });
    resolve_with_at(
        config,
        validation_time,
        config.strict.name,
        |uri| match url::Url::parse(uri).map_err(|e| e.to_string())?.scheme() {
            "https" => http.fetch_bytes(uri),
            "rsync" => rsync.fetch_object(uri).map_err(|e| e.to_string()),
            _ => Err("unsupported TA URI scheme".into()),
        },
    )
}

#[cfg(test)]
pub(crate) fn resolve_with(
    config: &Config,
    fetch: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<(Vec<crate::scheduler::types::TalInputSpec>, Vec<Value>), String> {
    let validation_time = config.effective_validation_time()?;
    resolve_with_at(config, validation_time, config.strict.name, fetch)
}

fn resolve_with_at(
    config: &Config,
    validation_time: OffsetDateTime,
    strict_name: bool,
    mut fetch: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<(Vec<crate::scheduler::types::TalInputSpec>, Vec<Value>), String> {
    let root = cache_root(config.rrdp_state_dir.as_ref().ok_or("state path missing")?);
    let mut inputs = Vec::new();
    let mut records = Vec::new();
    for anchor in &config.anchors {
        let mut record = json!({"id":anchor.id,"mode":if anchor.ta.is_some(){"fixed"}else{"auto"},"source":Value::Null,"certificateSha256":Value::Null,"fetchedAt":Value::Null,"notBefore":Value::Null,"notAfter":Value::Null,"refreshFailed":false,"errorCode":Value::Null});
        let attempt = (|| -> Result<PathBuf, String> {
            let tal = Tal::decode_bytes(&fs::read(&anchor.tal).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            if let Some(path) = &anchor.ta {
                let info = validate_certificate(
                    &tal,
                    &fs::read(path).map_err(|e| e.to_string())?,
                    strict_name,
                    validation_time,
                )?;
                record
                    .as_object_mut()
                    .unwrap()
                    .extend(info.as_object().unwrap().clone());
                record["source"] = json!("file");
                return Ok(path.clone());
            }
            let key = hex::encode(Sha256::digest(&tal.subject_public_key_info_der));
            let path = root.join(format!("{key}.json"));
            let der_path = root.join(format!("{key}.cer"));
            let mut last_error = "no usable TA URI".to_string();
            let mut error_code = "download_failed";
            for uri in &tal.ta_uris {
                match fetch(uri.as_str()) {
                    Ok(bytes) => {
                        match validate_certificate(&tal, &bytes, strict_name, validation_time) {
                            Ok(info) => {
                                record
                                    .as_object_mut()
                                    .unwrap()
                                    .extend(info.as_object().unwrap().clone());
                                record["source"] = json!("download");
                                record["fetchedAt"] = json!(super::publication::now());
                                // Certificate and metadata are one atomic cache record; the .cer is a runtime projection.
                                super::publication::write_json(
                                    &path,
                                    &json!({"der":hex::encode(&bytes),"record":record}),
                                )?;
                                super::publication::write_atomic(&der_path, &bytes)?;
                                return Ok(der_path);
                            }
                            Err(e) => {
                                last_error = e;
                                error_code = "certificate_invalid";
                            }
                        }
                    }
                    Err(e) => {
                        last_error = e;
                    }
                }
            }
            record["refreshFailed"] = json!(true);
            record["errorCode"] = json!(error_code);
            if config.ta_refresh_policy == "allow-valid-cache" && path.exists() {
                let cached: Value = match fs::read(&path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| serde_json::from_slice(&bytes).map_err(|e| e.to_string()))
                {
                    Ok(value) => value,
                    Err(error) => {
                        record["errorCode"] = json!("cache_unusable");
                        return Err(format!("read cached TA metadata failed: {error}"));
                    }
                };
                let bytes = match cached["der"].as_str() {
                    Some(encoded) => match hex::decode(encoded) {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            record["errorCode"] = json!("cache_unusable");
                            return Err(format!("decode cached TA failed: {error}"));
                        }
                    },
                    None => {
                        record["errorCode"] = json!("cache_unusable");
                        return Err("cached TA metadata has no DER value".into());
                    }
                };
                let info = validate_certificate(&tal, &bytes, strict_name, validation_time)
                    .inspect_err(|_| {
                        record["errorCode"] = json!("cache_unusable");
                    })?;
                record
                    .as_object_mut()
                    .unwrap()
                    .extend(info.as_object().unwrap().clone());
                record["source"] = json!("cache");
                record["fetchedAt"] = cached["record"]["fetchedAt"].clone();
                super::publication::write_atomic(&der_path, &bytes)?;
                crate::logging::emit(
                    crate::logging::Level::Warn,
                    "ta_refresh_failed",
                    || json!({"tal_id":anchor.id,"error":last_error,"fallback":"valid_cache"}),
                );
                return Ok(der_path);
            }
            Err(last_error)
        })();
        match attempt {
            Ok(path) => inputs.push(anchor.input(&path)),
            Err(e) => {
                if record["errorCode"].is_null() {
                    record["errorCode"] = json!("input_invalid");
                }
                record["error"] = json!(e);
                crate::logging::emit(
                    crate::logging::Level::Warn,
                    "trust_anchor_failed",
                    || json!({"tal_id":anchor.id,"error":e}),
                );
            }
        }
        records.push(record);
    }
    Ok((inputs, records))
}

#[cfg(test)]
mod tests {
    use super::{cache_root, resolve_with};
    use crate::cli::config::{Anchor, Config};
    use std::fs;

    fn config(state: &std::path::Path) -> Config {
        let fixture = crate::test_support::synthetic_repository();
        Config {
            config_version: 1,
            mode: "validate".into(),
            rrdp_state_dir: Some(state.to_path_buf()),
            anchors: vec![Anchor {
                id: "custom".into(),
                tal: fixture.tal(),
                ta: None,
                constraints: None,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn automatic_ta_download_is_bound_and_cached() {
        let fixture = crate::test_support::synthetic_repository();
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path().join("state").as_path());
        let ta = fs::read(fixture.trust_anchor()).unwrap();
        let (inputs, records) = resolve_with(&config, |_| Ok(ta.clone())).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(records[0]["mode"], "auto");
        assert_eq!(records[0]["source"], "download");
        let mut cached = fs::read_dir(cache_root(config.rrdp_state_dir.as_ref().unwrap()))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        cached.sort();
        assert!(
            cached
                .iter()
                .any(|path| path.extension().is_some_and(|x| x == "json"))
        );
        assert!(
            cached
                .iter()
                .any(|path| path.extension().is_some_and(|x| x == "cer"))
        );
    }

    #[test]
    fn valid_cache_fallback_is_partial_and_bad_cache_is_rejected() {
        let fixture = crate::test_support::synthetic_repository();
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path().join("state").as_path());
        let ta = fs::read(fixture.trust_anchor()).unwrap();
        resolve_with(&config, |_| Ok(ta.clone())).unwrap();
        let (inputs, records) = resolve_with(&config, |_| Err("offline".into())).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(records[0]["source"], "cache");
        assert_eq!(records[0]["refreshFailed"], true);

        let cache = fs::read_dir(cache_root(config.rrdp_state_dir.as_ref().unwrap()))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|x| x == "json"))
            .unwrap();
        fs::write(cache, br#"{"der":"00"}"#).unwrap();
        let (inputs, records) = resolve_with(&config, |_| Err("offline".into())).unwrap();
        assert!(inputs.is_empty());
        assert_eq!(records[0]["errorCode"], "cache_unusable");
    }
}
