use super::*;

#[test]
fn original_historical_paths_and_negative_bindings() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tak");
    let cases: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("cases.json")).unwrap()).unwrap();
    for case in cases.as_array().unwrap() {
        let Some(hist) = case.get("historical") else {
            continue;
        };
        let ta = std::fs::read(root.join(hist["root"].as_str().unwrap())).unwrap();
        let tal = TalForTest::load(&root.join(format!("{}.tal", case["id"].as_str().unwrap())));
        let time = time::OffsetDateTime::parse(
            case["validation_time"].as_str().unwrap(),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        crate::cli::anchors::validate_certificate(&tal, &ta, false, time).unwrap();
        let pp = hist["mirror_pp"].as_str().unwrap();
        let files: Vec<PackFile> = hist["members"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, path)| {
                PackFile::from_bytes_compute_sha256(
                    format!("rsync://{pp}/{name}"),
                    std::fs::read(root.join(path.as_str().unwrap())).unwrap(),
                )
            })
            .collect();
        let issuer_uri = tal.ta_uris[0].as_str();
        let accepted =
            validate_root_tak(&ta, Some(issuer_uri), &files, time, StrictPolicy::default())
                .unwrap()
                .unwrap();
        assert_eq!(
            accepted.current.subject_public_key_info_der,
            tal.subject_public_key_info_der
        );
        let mut duplicate = files.clone();
        duplicate.push(
            files
                .iter()
                .find(|f| f.rsync_uri.ends_with(".tak"))
                .unwrap()
                .clone(),
        );
        assert!(
            validate_root_tak(
                &ta,
                Some(issuer_uri),
                &duplicate,
                time,
                StrictPolicy::default()
            )
            .unwrap_err()
            .contains("exactly one")
        );
        let no_crl: Vec<_> = files
            .iter()
            .filter(|f| !f.rsync_uri.ends_with(".crl"))
            .cloned()
            .collect();
        assert!(
            validate_root_tak(
                &ta,
                Some(issuer_uri),
                &no_crl,
                time,
                StrictPolicy::default()
            )
            .unwrap_err()
            .contains("CRL")
        );
        let expired = time + time::Duration::days(10);
        assert!(
            validate_root_tak(
                &ta,
                Some(issuer_uri),
                &files,
                expired,
                StrictPolicy::default()
            )
            .is_err()
        );
        assert!(
            validate_root_tak(&ta, Some(issuer_uri), &[], time, StrictPolicy::default())
                .unwrap()
                .is_none()
        );
    }
}

struct TalForTest;
impl TalForTest {
    fn load(path: &std::path::Path) -> crate::model::tal::Tal {
        crate::model::tal::Tal::decode_bytes(&std::fs::read(path).unwrap()).unwrap()
    }
}
