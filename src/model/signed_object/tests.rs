// Signed-object CMS compatibility and profile tests.

use super::*;

#[test]
fn strict_cms_der_rejects_constructed_octet_string_fixture() {
    let der = std::fs::read(
        crate::test_support::synthetic_repository()
            .case_repository("baseline-v1")
            .join("child/child.mft"),
    )
    .expect("read synthetic manifest");
    let parsed = RpkiSignedObject::parse_der(&der).expect("parse fixture");
    let econtent = parsed
        .signed_data
        .encap_content_info
        .econtent
        .clone()
        .expect("fixture eContent");
    assert_eq!(
        parsed.signed_data.encap_content_info.econtent.as_deref(),
        Some(econtent.as_slice())
    );

    let primitive_octets = der_tlv(0x04, &econtent);
    let constructed_octets = same_size_constructed_octet_string(&primitive_octets, &econtent);
    let mutated = replace_first_subslice(&der, &primitive_octets, &constructed_octets)
        .expect("replace eContent OCTET STRING");
    let compatible = RpkiSignedObject::parse_der(&mutated).expect("BER-compatible parse");
    assert!(
        econtent.starts_with(
            compatible
                .signed_data
                .encap_content_info
                .econtent
                .as_deref()
                .expect("compatible eContent")
        )
    );
    let err = RpkiSignedObject::parse_der_strict_cms(&mutated)
        .expect_err("DER strict rejects constructed OCTET STRING");
    assert!(err.to_string().contains("DER"), "{err}");
    let compatibility_error = RpkiSignedObject::strict_cms_der_error(&mutated)
        .expect("BER-compatible fixture must report strict-DER incompatibility");
    assert_eq!(compatibility_error.to_string(), err.to_string());
    assert!(RpkiSignedObject::strict_cms_der_error(&der).is_none());
}

fn replace_first_subslice(input: &[u8], from: &[u8], to: &[u8]) -> Option<Vec<u8>> {
    let pos = input
        .windows(from.len())
        .position(|candidate| candidate == from)?;
    let mut out = Vec::with_capacity(input.len() - from.len() + to.len());
    out.extend_from_slice(&input[..pos]);
    out.extend_from_slice(to);
    out.extend_from_slice(&input[pos + from.len()..]);
    Some(out)
}

fn same_size_constructed_octet_string(primitive: &[u8], content: &[u8]) -> Vec<u8> {
    assert_eq!(primitive[0], 0x04);
    let header_len = tlv_header_len(primitive);
    let outer_value_len = primitive.len() - header_len;
    let child_len = (0..=outer_value_len)
        .rev()
        .find(|candidate| 1 + len_len(*candidate) + *candidate == outer_value_len)
        .expect("find child length");
    let mut out = primitive[..header_len].to_vec();
    out[0] = 0x24;
    out.extend(der_tlv(0x04, &content[..child_len]));
    assert_eq!(out.len(), primitive.len());
    out
}

fn tlv_header_len(tlv: &[u8]) -> usize {
    if tlv[1] & 0x80 == 0 {
        2
    } else {
        2 + (tlv[1] & 0x7F) as usize
    }
}

fn len_len(len: usize) -> usize {
    if len < 0x80 {
        return 1;
    }
    let mut value = len;
    let mut n = 0usize;
    while value > 0 {
        n += 1;
        value >>= 8;
    }
    1 + n
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_len(value.len(), &mut out);
    out.extend_from_slice(value);
    out
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let mut bytes = Vec::new();
    let mut value = len;
    while value > 0 {
        bytes.push((value & 0xFF) as u8);
        value >>= 8;
    }
    bytes.reverse();
    out.push(0x80 | bytes.len() as u8);
    out.extend(bytes);
}
