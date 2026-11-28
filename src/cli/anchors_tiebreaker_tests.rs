use super::*;
use crate::cli::config::Anchor;

fn auto_config(state: &Path) -> Config {
    Config {
        config_version: 1,
        rrdp_state_dir: Some(state.to_path_buf()),
        validation_time: Some("2026-06-01T00:00:00Z".into()),
        anchors: vec![Anchor {
            id: "custom".into(),
            tal: crate::test_support::synthetic_repository().tal(),
            ta: None,
            constraints: None,
        }],
        ..Default::default()
    }
}

fn variant(name: &str) -> Vec<u8> {
    let fixture = crate::test_support::synthetic_repository();
    fs::read(if name == "base" {
        fixture.trust_anchor()
    } else {
        fixture.ta_variant(name)
    })
    .unwrap()
}

fn cache_path(config: &Config, extension: &str) -> PathBuf {
    let tal = Tal::decode_bytes(&fs::read(&config.anchors[0].tal).unwrap()).unwrap();
    cache_root(config.rrdp_state_dir.as_ref().unwrap()).join(format!(
        "{}.{}",
        hex::encode(Sha256::digest(&tal.subject_public_key_info_der)),
        extension
    ))
}

#[test]
fn tiebreaker_older_download_cannot_replace_newer_cached_ta() {
    let temp = tempfile::tempdir().unwrap();
    let config = auto_config(&temp.path().join("state"));
    let cached = variant("newer");
    resolve_with(&config, |_| Ok(cached.clone())).unwrap();
    let cache_before = fs::read(cache_path(&config, "json")).unwrap();
    let (inputs, records) = resolve_with(&config, |_| Ok(variant("base"))).unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(fs::read(cache_path(&config, "cer")).unwrap(), cached);
    assert_eq!(fs::read(cache_path(&config, "json")).unwrap(), cache_before);
    assert_eq!(records[0]["source"], "cache");
    assert_eq!(records[0]["refreshFailed"], false);
}

#[test]
fn tiebreaker_equal_start_keeps_shorter_cached_validity() {
    let temp = tempfile::tempdir().unwrap();
    let config = auto_config(&temp.path().join("state"));
    let cached = variant("shorter");
    resolve_with(&config, |_| Ok(cached.clone())).unwrap();
    resolve_with(&config, |_| Ok(variant("base"))).unwrap();
    assert_eq!(fs::read(cache_path(&config, "cer")).unwrap(), cached);
}

#[test]
fn tiebreaker_download_wins_each_precedence_level() {
    for (old, new, reason) in [
        ("shorter", "newer", "newer_not_before"),
        ("longer", "base", "shorter_validity"),
        ("base", "equal-period", "most_recently_fetched"),
        ("base", "base", "most_recently_fetched"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let config = auto_config(&temp.path().join("state"));
        resolve_with(&config, |_| Ok(variant(old))).unwrap();
        let selected = variant(new);
        let (inputs, records) = resolve_with(&config, |_| Ok(selected.clone())).unwrap();
        assert_eq!(inputs.len(), 1, "{old} -> {new}");
        assert_eq!(records[0]["source"], "download");
        assert_eq!(records[0]["selectionReason"], reason);
        assert_eq!(records[0]["refreshFailed"], false);
        assert_eq!(fs::read(cache_path(&config, "cer")).unwrap(), selected);
        let saved: Value =
            serde_json::from_slice(&fs::read(cache_path(&config, "json")).unwrap()).unwrap();
        assert_eq!(saved["der"], hex::encode(selected));
    }
}

#[test]
fn tiebreaker_revalidates_cache_and_ignores_display_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let config = auto_config(&temp.path().join("state"));
    resolve_with(&config, |_| Ok(variant("newer"))).unwrap();
    let path = cache_path(&config, "json");
    let mut saved: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    saved["record"]["notBefore"] = json!("1900-01-01T00:00:00Z");
    saved["record"]["notAfter"] = json!("1901-01-01T00:00:00Z");
    saved["record"]["certificateSha256"] = json!("not-the-certificate-hash");
    fs::write(&path, serde_json::to_vec(&saved).unwrap()).unwrap();
    fs::write(cache_path(&config, "cer"), b"broken projection").unwrap();
    let (_, records) = resolve_with(&config, |_| Ok(variant("base"))).unwrap();
    assert_eq!(records[0]["selectionReason"], "cached_newer_not_before");
    assert_eq!(
        records[0]["certificateSha256"],
        hex::encode(Sha256::digest(variant("newer")))
    );
    assert_ne!(records[0]["notBefore"], saved["record"]["notBefore"]);
    assert_eq!(
        fs::read(cache_path(&config, "cer")).unwrap(),
        variant("newer")
    );
}

#[test]
fn tiebreaker_invalid_cached_candidates_cannot_veto_valid_download() {
    let mut bad_signature = variant("newer");
    *bad_signature.last_mut().unwrap() ^= 1;
    let candidates = [
        variant("expired"),
        variant("future"),
        variant("wrong-key"),
        bad_signature,
        b"corrupt DER".to_vec(),
    ];
    for bytes in candidates {
        let temp = tempfile::tempdir().unwrap();
        let config = auto_config(&temp.path().join("state"));
        let path = cache_path(&config, "json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            serde_json::to_vec(&json!({"der":hex::encode(bytes), "record":{}})).unwrap(),
        )
        .unwrap();
        let (inputs, records) = resolve_with(&config, |_| Ok(variant("base"))).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(records[0]["selectionReason"], "no_valid_cache");
        assert_eq!(
            fs::read(cache_path(&config, "cer")).unwrap(),
            variant("base")
        );
    }
}

#[test]
fn tiebreaker_invalid_downloads_obey_refresh_policy() {
    for candidate in ["expired", "future", "wrong-key"] {
        let temp = tempfile::tempdir().unwrap();
        let mut config = auto_config(&temp.path().join("state"));
        resolve_with(&config, |_| Ok(variant("base"))).unwrap();
        let before = fs::read(cache_path(&config, "json")).unwrap();
        let (inputs, records) = resolve_with(&config, |_| Ok(variant(candidate))).unwrap();
        assert_eq!(inputs.len(), 1);
        assert_eq!(records[0]["source"], "cache");
        assert_eq!(records[0]["refreshFailed"], true);
        assert_eq!(records[0]["errorCode"], "certificate_invalid");
        assert_eq!(records[0]["selectionReason"], "refresh_failed_valid_cache");
        assert_eq!(fs::read(cache_path(&config, "json")).unwrap(), before);
        config.ta_refresh_policy = "require-fresh".into();
        let (inputs, records) = resolve_with(&config, |_| Ok(variant(candidate))).unwrap();
        assert!(inputs.is_empty());
        assert_eq!(records[0]["refreshFailed"], true);
        assert!(records[0]["source"].is_null());
        assert_eq!(fs::read(cache_path(&config, "json")).unwrap(), before);
    }
}

#[test]
fn tiebreaker_healthy_cached_choice_works_with_require_fresh() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = auto_config(&temp.path().join("state"));
    config.ta_refresh_policy = "require-fresh".into();
    resolve_with(&config, |_| Ok(variant("newer"))).unwrap();
    let (inputs, records) = resolve_with(&config, |_| Ok(variant("base"))).unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(records[0]["source"], "cache");
    assert_eq!(records[0]["refreshFailed"], false);
    let (inputs, records) = resolve_with(&config, |_| Err("offline".into())).unwrap();
    assert!(inputs.is_empty());
    assert_eq!(records[0]["errorCode"], "download_failed");
}

#[test]
fn tiebreaker_retries_uri_and_preserves_fixed_ta_mode() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = auto_config(&temp.path().join("state"));
    let mut attempts = 0;
    let (inputs, records) = resolve_with(&config, |_| {
        attempts += 1;
        if attempts == 1 {
            Err("unavailable first URI".into())
        } else {
            Ok(variant("newer"))
        }
    })
    .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(inputs.len(), 1);
    assert_eq!(records[0]["source"], "download");
    config.anchors[0].ta = Some(crate::test_support::synthetic_repository().trust_anchor());
    let (inputs, records) = resolve_with(&config, |_| panic!("fixed TA must not fetch")).unwrap();
    assert_eq!(inputs.len(), 1);
    assert_eq!(records[0]["source"], "file");
    assert_eq!(records[0]["selectionReason"], "fixed_input");
    assert_eq!(
        fs::read(cache_path(&config, "cer")).unwrap(),
        variant("newer")
    );
}
