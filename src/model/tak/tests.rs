use super::*;

fn historical(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/tak/objects")
            .join(name),
    )
    .unwrap()
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else {
        let len = (value.len() as u32).to_be_bytes();
        let bytes = &len[len.iter().position(|v| *v != 0).unwrap()..];
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend(value);
    out
}

fn key_der(key: &TaKey) -> Vec<u8> {
    let comments: Vec<u8> = key
        .comments
        .iter()
        .flat_map(|s| tlv(0x0c, s.as_bytes()))
        .collect();
    let uris: Vec<u8> = key
        .certificate_uris
        .iter()
        .flat_map(|s| tlv(0x16, s.as_bytes()))
        .collect();
    tlv(
        0x30,
        &[
            tlv(0x30, &comments),
            tlv(0x30, &uris),
            key.subject_public_key_info_der.clone(),
        ]
        .concat(),
    )
}

fn example() -> TakObject {
    TakObject::decode_der_with_strict_options(
        &historical("42AE70A64DA711EDB37796549E174E93.tak"),
        true,
        false,
    )
    .unwrap()
}

#[test]
fn three_authentic_objects_decode_and_verify() {
    for (name, successor) in [
        ("42AE70A64DA711EDB37796549E174E93.tak", false),
        ("B7C2334E4DA911EDAF862D5A9E174E93.tak", true),
        ("05F53BCE4DAA11EDB9AC0C5B9E174E93.tak", true),
    ] {
        let der = historical(name);
        let tak = TakObject::decode_der_with_strict_options(&der, true, false).unwrap();
        tak.signed_object.verify().unwrap();
        assert_eq!(tak.content.successor.is_some(), successor);
        let mut damaged = der;
        *damaged.last_mut().unwrap() ^= 1;
        let decoded = TakObject::decode_der_with_strict_options(&damaged, true, false).unwrap();
        assert!(decoded.signed_object.verify().is_err());
    }
}

#[test]
fn strict_content_tags_versions_lengths_and_order() {
    let key = key_der(&example().content.current);
    let good = tlv(0x30, &key);
    assert!(TakContent::decode_der(&good).is_ok());
    for v in [0, 1, 255] {
        assert!(TakContent::decode_der(&tlv(0x30, &[tlv(2, &[v]), key.clone()].concat())).is_err());
    }
    assert!(TakContent::decode_der(&[good.clone(), vec![0]].concat()).is_err());
    for fields in [
        vec![tlv(0xa1, &key), tlv(0xa0, &key)],
        vec![tlv(0xa1, &key), tlv(0xa1, &key)],
        vec![tlv(0xa2, &key)],
        vec![tlv(0xa0, &[key.clone(), key.clone()].concat())],
    ] {
        assert!(
            TakContent::decode_der(&tlv(0x30, &[key.clone(), fields.concat()].concat())).is_err()
        );
    }
    assert!(TakContent::decode_der(&[0x30, 0x80, 0, 0]).is_err());
    assert!(
        TakContent::decode_der(&[
            0x30, 0x89, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        ])
        .is_err()
    );
    assert!(TakContent::decode_der(&[0x30, 0x81, 0]).is_err());
    let both = tlv(
        0x30,
        &[key.clone(), tlv(0xa0, &key), tlv(0xa1, &key)].concat(),
    );
    assert!(TakContent::decode_der(&both).unwrap().predecessor.is_some());
}

#[test]
fn key_comments_uris_spki_and_candidate_identity() {
    let mut key = example().content.current;
    key.comments = vec!["密钥迁移 café".into()];
    let decoded = TakContent::decode_der(&tlv(0x30, &key_der(&key))).unwrap();
    assert_eq!(decoded.current, key);
    for comment in ["\u{feff}bad", "\u{85}", "bare\rCR"] {
        let mut bad = key.clone();
        bad.comments = vec![comment.into()];
        assert!(bad.validate().is_err());
    }
    for uris in [
        vec![],
        vec!["http://example.net/root.cer"],
        vec!["rsync://example.net/"],
        vec!["rsync://example.net/a\n.cer"],
        vec!["https://例子.test/root.cer"],
    ] {
        let mut bad = key.clone();
        bad.certificate_uris = uris.into_iter().map(str::to_owned).collect();
        assert!(bad.validate().is_err());
    }
    let mut bad = key.clone();
    bad.subject_public_key_info_der = vec![0x30, 0];
    assert!(bad.validate().is_err());
    let mut other = key.clone();
    other.comments.clear();
    assert!(key.same_candidate(&other));
    other.certificate_uris = vec!["rsync://example.net/new.cer".into()];
    assert!(!key.same_candidate(&other));
    key.certificate_uris = vec![
        "HTTPS://EXAMPLE.NET:443/root.cer".into(),
        "RSYNC://EXAMPLE.NET:873/root.cer".into(),
    ];
    other.certificate_uris = vec![
        "rsync://example.net/root.cer".into(),
        "https://example.net/root.cer".into(),
        "https://example.net/root.cer".into(),
    ];
    assert!(key.same_candidate(&other));
    other.certificate_uris[0] = "rsync://example.net/Root.cer".into();
    assert!(!key.same_candidate(&other));
}
