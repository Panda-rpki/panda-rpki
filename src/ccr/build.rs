use std::collections::{BTreeMap, BTreeSet};

use crate::ccr::encode::{
    encode_aspa_payload_state_payload_der, encode_roa_payload_state_payload_der,
    encode_router_key_state_payload_der, encode_trust_anchor_state_payload_der,
};
use crate::ccr::hash::compute_state_hash;
use crate::ccr::model::{
    AspaPayloadSet, AspaPayloadState, RoaPayloadSet, RoaPayloadState, RouterKey, RouterKeySet,
    RouterKeyState, TrustAnchorState,
};
use crate::model::roa::RoaAfi;
use crate::model::router_cert::BgpsecRouterCertificate;
use crate::model::ta::TrustAnchor;
use crate::validation::objects::{AspaAttestation, RouterKeyPayload, Vrp};

#[derive(Debug, thiserror::Error)]
pub enum CcrBuildError {
    #[error("trust anchor set must not be empty")]
    EmptyTrustAnchors,
    #[error("trust anchor certificate missing SubjectKeyIdentifier")]
    MissingTrustAnchorSki,
    #[error("ROA payload state encoding failed: {0}")]
    RoaEncode(String),
    #[error("ASPA payload state encoding failed: {0}")]
    AspaEncode(String),
    #[error("TrustAnchor state encoding failed: {0}")]
    TrustAnchorEncode(String),
    #[error("router key state encoding failed: {0}")]
    RouterKeyEncode(String),
}

pub fn build_roa_payload_state(vrps: &[Vrp]) -> Result<RoaPayloadState, CcrBuildError> {
    let mut grouped: BTreeMap<u32, BTreeSet<RoaPayloadKey>> = BTreeMap::new();
    for vrp in vrps {
        grouped
            .entry(vrp.asn)
            .or_default()
            .insert(RoaPayloadKey::from_vrp(vrp));
    }
    let rps = grouped
        .into_iter()
        .map(|(asn, entries)| {
            let mut families: BTreeMap<u16, Vec<RoaPayloadKey>> = BTreeMap::new();
            for entry in entries {
                families.entry(entry.afi).or_default().push(entry);
            }
            RoaPayloadSet {
                as_id: asn,
                ip_addr_blocks: families
                    .into_iter()
                    .map(|(afi, entries)| encode_roa_ip_address_family(afi, &entries))
                    .collect(),
            }
        })
        .collect::<Vec<_>>();
    let payload_der = encode_roa_payload_state_payload_der(&rps)
        .map_err(|e| CcrBuildError::RoaEncode(e.to_string()))?;
    Ok(RoaPayloadState {
        rps,
        hash: compute_state_hash(&payload_der),
    })
}

pub fn build_aspa_payload_state(
    attestations: &[AspaAttestation],
) -> Result<AspaPayloadState, CcrBuildError> {
    let mut grouped: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for attestation in attestations {
        grouped
            .entry(attestation.customer_as_id)
            .or_default()
            .extend(attestation.provider_as_ids.iter().copied());
    }
    let aps = grouped
        .into_iter()
        .map(|(customer_as_id, providers)| AspaPayloadSet {
            customer_as_id,
            providers: providers.into_iter().collect(),
        })
        .collect::<Vec<_>>();
    let payload_der = encode_aspa_payload_state_payload_der(&aps)
        .map_err(|e| CcrBuildError::AspaEncode(e.to_string()))?;
    Ok(AspaPayloadState {
        aps,
        hash: compute_state_hash(&payload_der),
    })
}

pub fn build_trust_anchor_state(
    trust_anchors: &[TrustAnchor],
) -> Result<TrustAnchorState, CcrBuildError> {
    if trust_anchors.is_empty() {
        return Err(CcrBuildError::EmptyTrustAnchors);
    }
    let mut skis = BTreeSet::new();
    for ta in trust_anchors {
        let ski = ta
            .ta_certificate
            .rc_ca
            .tbs
            .extensions
            .subject_key_identifier
            .clone()
            .ok_or(CcrBuildError::MissingTrustAnchorSki)?;
        skis.insert(ski);
    }
    let skis = skis.into_iter().collect::<Vec<_>>();
    let payload_der = encode_trust_anchor_state_payload_der(&skis)
        .map_err(|e| CcrBuildError::TrustAnchorEncode(e.to_string()))?;
    Ok(TrustAnchorState {
        skis,
        hash: compute_state_hash(&payload_der),
    })
}

pub fn build_router_key_state(
    router_certs: &[BgpsecRouterCertificate],
) -> Result<RouterKeyState, CcrBuildError> {
    let mut grouped: BTreeMap<u32, BTreeSet<RouterKey>> = BTreeMap::new();
    for cert in router_certs {
        let key = RouterKey {
            ski: cert.subject_key_identifier.clone(),
            spki_der: cert.spki_der.clone(),
        };
        for asn in &cert.asns {
            grouped.entry(*asn).or_default().insert(key.clone());
        }
    }
    build_router_key_sets(grouped)
}

pub fn build_router_key_state_from_runtime(
    router_keys: &[RouterKeyPayload],
) -> Result<RouterKeyState, CcrBuildError> {
    let mut grouped: BTreeMap<u32, BTreeSet<RouterKey>> = BTreeMap::new();
    for key in router_keys {
        grouped.entry(key.as_id).or_default().insert(RouterKey {
            ski: key.ski.clone(),
            spki_der: key.spki_der.clone(),
        });
    }
    build_router_key_sets(grouped)
}

fn build_router_key_sets(
    grouped: BTreeMap<u32, BTreeSet<RouterKey>>,
) -> Result<RouterKeyState, CcrBuildError> {
    let rksets = grouped
        .into_iter()
        .map(|(as_id, router_keys)| RouterKeySet {
            as_id,
            router_keys: router_keys.into_iter().collect(),
        })
        .collect::<Vec<_>>();
    let payload_der = encode_router_key_state_payload_der(&rksets)
        .map_err(|e| CcrBuildError::RouterKeyEncode(e.to_string()))?;
    Ok(RouterKeyState {
        rksets,
        hash: compute_state_hash(&payload_der),
    })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RoaPayloadKey {
    afi: u16,
    addr: Vec<u8>,
    prefix_len: u8,
    max_length: u8,
}
impl RoaPayloadKey {
    fn from_vrp(vrp: &Vrp) -> Self {
        Self {
            afi: match vrp.prefix.afi {
                RoaAfi::Ipv4 => 1,
                RoaAfi::Ipv6 => 2,
            },
            addr: vrp.prefix.addr.to_vec(),
            prefix_len: vrp.prefix.prefix_len as u8,
            max_length: vrp.max_length as u8,
        }
    }
}
fn encode_roa_ip_address_family(afi: u16, entries: &[RoaPayloadKey]) -> Vec<u8> {
    encode_sequence(&[
        encode_octet_string(&afi.to_be_bytes()),
        encode_sequence(
            &entries
                .iter()
                .map(encode_roa_ip_address)
                .collect::<Vec<_>>(),
        ),
    ])
}
fn encode_roa_ip_address(entry: &RoaPayloadKey) -> Vec<u8> {
    let (unused, content) = encode_prefix_bit_string(&entry.addr, entry.prefix_len);
    let mut fields = vec![encode_bit_string(unused, &content)];
    if entry.max_length != entry.prefix_len {
        fields.push(encode_integer_u8(entry.max_length));
    }
    encode_sequence(&fields)
}
fn encode_prefix_bit_string(addr: &[u8], prefix_len: u8) -> (u8, Vec<u8>) {
    if prefix_len == 0 {
        return (0, Vec::new());
    }
    let octets = (prefix_len as usize).div_ceil(8);
    let mut content = addr[..octets].to_vec();
    let rem = prefix_len % 8;
    let unused = if rem == 0 { 0 } else { 8 - rem };
    if unused > 0 {
        *content.last_mut().expect("prefix has an octet") &= 0xff << unused;
    }
    (unused, content)
}
fn encode_integer_u8(value: u8) -> Vec<u8> {
    encode_integer_bytes(vec![value])
}
fn encode_integer_bytes(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.is_empty() {
        bytes.push(0);
    }
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    encode_tlv(0x02, bytes)
}
fn encode_bit_string(unused: u8, content: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(content.len() + 1);
    value.push(unused);
    value.extend_from_slice(content);
    encode_tlv(0x03, value)
}
fn encode_octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, bytes.to_vec())
}
fn encode_sequence(elements: &[Vec<u8>]) -> Vec<u8> {
    encode_tlv(
        0x30,
        elements
            .iter()
            .flat_map(|element| element.iter().copied())
            .collect(),
    )
}
fn encode_tlv(tag: u8, value: Vec<u8>) -> Vec<u8> {
    let mut out = vec![tag];
    encode_length(value.len(), &mut out);
    out.extend_from_slice(&value);
    out
}
fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let mut bytes = Vec::new();
    let mut value = len;
    while value > 0 {
        bytes.push((value & 0xff) as u8);
        value >>= 8;
    }
    bytes.reverse();
    out.push(0x80 | bytes.len() as u8);
    out.extend_from_slice(&bytes);
}
