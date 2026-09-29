#![allow(clippy::type_complexity)]

use crate::ccr::decode::{CcrDecodeError, decode_content_info};
use crate::ccr::encode::{
    encode_aspa_payload_state_payload_der, encode_manifest_state_payload_der,
    encode_roa_payload_state_payload_der, encode_router_key_state_payload_der,
    encode_trust_anchor_state_payload_der,
};
use crate::ccr::hash::verify_state_hash;
use crate::ccr::model::{CcrContentInfo, RouterKeyState, TrustAnchorState};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CcrVerifySummary {
    pub content_type_oid: String,
    pub version: u32,
    pub produced_at_rfc3339_utc: String,
    pub state_hashes_ok: bool,
    pub manifest_instances: usize,
    pub roa_payload_sets: usize,
    pub roa_vrp_count: usize,
    pub aspa_payload_sets: usize,
    pub trust_anchor_ski_count: usize,
    pub router_key_sets: usize,
    pub router_key_count: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum CcrVerifyError {
    #[error("CCR decode failed: {0}")]
    Decode(#[from] CcrDecodeError),

    #[error("ManifestState hash mismatch")]
    ManifestHashMismatch,

    #[error("ROAPayloadState hash mismatch")]
    RoaHashMismatch,

    #[error("ASPAPayloadState hash mismatch")]
    AspaHashMismatch,

    #[error("TrustAnchorState hash mismatch")]
    TrustAnchorHashMismatch,

    #[error("RouterKeyState hash mismatch")]
    RouterKeyHashMismatch,

    #[error("read report json failed: {0}: {1}")]
    ReportRead(String, String),

    #[error("parse report json failed: {0}")]
    ReportParse(String),

    #[error("VRP set mismatch: only_in_ccr={only_in_ccr} only_in_report={only_in_report}")]
    ReportVrpMismatch {
        only_in_ccr: usize,
        only_in_report: usize,
    },

    #[error("ASPA set mismatch: only_in_ccr={only_in_ccr} only_in_report={only_in_report}")]
    ReportAspaMismatch {
        only_in_ccr: usize,
        only_in_report: usize,
    },
}

pub fn verify_content_info_bytes(der: &[u8]) -> Result<CcrVerifySummary, CcrVerifyError> {
    let content_info = decode_content_info(der)?;
    verify_content_info(&content_info)
}

pub fn verify_content_info(
    content_info: &CcrContentInfo,
) -> Result<CcrVerifySummary, CcrVerifyError> {
    content_info.validate().map_err(CcrDecodeError::Validate)?;
    let state_hashes_ok = true;
    let mut manifest_instances = 0usize;
    let mut roa_payload_sets = 0usize;
    let mut roa_vrp_count = 0usize;
    let mut aspa_payload_sets = 0usize;
    let mut trust_anchor_ski_count = 0usize;
    let mut router_key_sets = 0usize;
    let mut router_key_count = 0usize;

    if let Some(mfts) = &content_info.content.mfts {
        let payload_der = encode_manifest_state_payload_der(&mfts.mis)
            .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Validate(e.to_string())))?;
        if !verify_state_hash(&mfts.hash, &payload_der) {
            return Err(CcrVerifyError::ManifestHashMismatch);
        }
        manifest_instances = mfts.mis.len();
    }
    if let Some(vrps) = &content_info.content.vrps {
        let payload_der = encode_roa_payload_state_payload_der(&vrps.rps)
            .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Validate(e.to_string())))?;
        if !verify_state_hash(&vrps.hash, &payload_der) {
            return Err(CcrVerifyError::RoaHashMismatch);
        }
        roa_payload_sets = vrps.rps.len();
        roa_vrp_count = vrps
            .rps
            .iter()
            .map(|set| count_roa_block_entries(&set.ip_addr_blocks))
            .sum();
    }
    if let Some(vaps) = &content_info.content.vaps {
        let payload_der = encode_aspa_payload_state_payload_der(&vaps.aps)
            .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Validate(e.to_string())))?;
        if !verify_state_hash(&vaps.hash, &payload_der) {
            return Err(CcrVerifyError::AspaHashMismatch);
        }
        aspa_payload_sets = vaps.aps.len();
    }
    if let Some(tas) = &content_info.content.tas {
        verify_trust_anchor_state_hash(tas)?;
        trust_anchor_ski_count = tas.skis.len();
    }
    if let Some(rks) = &content_info.content.rks {
        verify_router_key_state_hash(rks)?;
        router_key_sets = rks.rksets.len();
        router_key_count = rks.rksets.iter().map(|set| set.router_keys.len()).sum();
    }

    let produced_at_rfc3339_utc = content_info
        .content
        .produced_at
        .to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Validate(e.to_string())))?;

    Ok(CcrVerifySummary {
        content_type_oid: content_info.content_type_oid.clone(),
        version: content_info.content.version,
        produced_at_rfc3339_utc,
        state_hashes_ok,
        manifest_instances,
        roa_payload_sets,
        roa_vrp_count,
        aspa_payload_sets,
        trust_anchor_ski_count,
        router_key_sets,
        router_key_count,
    })
}

pub fn verify_against_report_json_path(
    content_info: &CcrContentInfo,
    report_json_path: &Path,
) -> Result<(), CcrVerifyError> {
    let bytes = std::fs::read(report_json_path).map_err(|e| {
        CcrVerifyError::ReportRead(report_json_path.display().to_string(), e.to_string())
    })?;
    let json: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| CcrVerifyError::ReportParse(e.to_string()))?;

    let report_vrps = report_vrp_keys(&json)?;
    let ccr_vrps = extract_vrp_rows(content_info)?;
    let only_in_ccr = ccr_vrps.difference(&report_vrps).count();
    let only_in_report = report_vrps.difference(&ccr_vrps).count();
    if only_in_ccr != 0 || only_in_report != 0 {
        return Err(CcrVerifyError::ReportVrpMismatch {
            only_in_ccr,
            only_in_report,
        });
    }

    let report_aspas = report_aspa_keys(&json)?;
    let ccr_aspas = ccr_aspa_keys(content_info)?;
    let only_in_ccr = ccr_aspas.difference(&report_aspas).count();
    let only_in_report = report_aspas.difference(&ccr_aspas).count();
    if only_in_ccr != 0 || only_in_report != 0 {
        return Err(CcrVerifyError::ReportAspaMismatch {
            only_in_ccr,
            only_in_report,
        });
    }
    Ok(())
}

fn verify_trust_anchor_state_hash(state: &TrustAnchorState) -> Result<(), CcrVerifyError> {
    let payload_der = encode_trust_anchor_state_payload_der(&state.skis)
        .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Validate(e.to_string())))?;
    if !verify_state_hash(&state.hash, &payload_der) {
        return Err(CcrVerifyError::TrustAnchorHashMismatch);
    }
    Ok(())
}

fn verify_router_key_state_hash(state: &RouterKeyState) -> Result<(), CcrVerifyError> {
    let payload_der = encode_router_key_state_payload_der(&state.rksets)
        .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Validate(e.to_string())))?;
    if !verify_state_hash(&state.hash, &payload_der) {
        return Err(CcrVerifyError::RouterKeyHashMismatch);
    }
    Ok(())
}

fn report_vrp_keys(
    json: &serde_json::Value,
) -> Result<BTreeSet<(u32, String, u16)>, CcrVerifyError> {
    let mut out = BTreeSet::new();
    let Some(items) = json.get("vrps").and_then(|v| v.as_array()) else {
        return Ok(out);
    };
    for item in items {
        let asn = item
            .get("asn")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| CcrVerifyError::ReportParse("vrps[].asn missing".into()))?
            as u32;
        let prefix = item
            .get("prefix")
            .and_then(|v| v.as_str())
            .ok_or_else(|| CcrVerifyError::ReportParse("vrps[].prefix missing".into()))?
            .to_string();
        let max_length = item
            .get("max_length")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| CcrVerifyError::ReportParse("vrps[].max_length missing".into()))?
            as u16;
        out.insert((asn, prefix, max_length));
    }
    Ok(out)
}

fn report_aspa_keys(json: &serde_json::Value) -> Result<BTreeSet<(u32, Vec<u32>)>, CcrVerifyError> {
    let mut out = BTreeSet::new();
    let Some(items) = json.get("aspas").and_then(|v| v.as_array()) else {
        return Ok(out);
    };
    for item in items {
        let customer = item
            .get("customer_as_id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| CcrVerifyError::ReportParse("aspas[].customer_as_id missing".into()))?
            as u32;
        let mut providers = item
            .get("provider_as_ids")
            .and_then(|v| v.as_array())
            .ok_or_else(|| CcrVerifyError::ReportParse("aspas[].provider_as_ids missing".into()))?
            .iter()
            .map(|v| {
                v.as_u64()
                    .ok_or_else(|| CcrVerifyError::ReportParse("provider_as_ids[] invalid".into()))
                    .map(|v| v as u32)
            })
            .collect::<Result<Vec<_>, _>>()?;
        providers.sort_unstable();
        providers.dedup();
        out.insert((customer, providers));
    }
    Ok(out)
}

pub fn extract_vrp_rows(
    content_info: &CcrContentInfo,
) -> Result<BTreeSet<(u32, String, u16)>, CcrVerifyError> {
    let mut out = BTreeSet::new();
    let Some(vrps) = &content_info.content.vrps else {
        return Ok(out);
    };
    for set in &vrps.rps {
        for block in &set.ip_addr_blocks {
            let (afi, entries) = decode_roa_family_block(block)?;
            for (prefix_len, addr_bytes, max_len) in entries {
                let prefix = format_prefix(afi, &addr_bytes, prefix_len)?;
                out.insert((set.as_id, prefix, max_len.unwrap_or(prefix_len as u16)));
            }
        }
    }
    Ok(out)
}

fn ccr_aspa_keys(
    content_info: &CcrContentInfo,
) -> Result<BTreeSet<(u32, Vec<u32>)>, CcrVerifyError> {
    let mut out = BTreeSet::new();
    let Some(vaps) = &content_info.content.vaps else {
        return Ok(out);
    };
    for set in &vaps.aps {
        out.insert((set.customer_as_id, set.providers.clone()));
    }
    Ok(out)
}

fn decode_roa_family_block(
    block: &[u8],
) -> Result<(u16, Vec<(u8, Vec<u8>, Option<u16>)>), CcrVerifyError> {
    let mut top = crate::model::common::DerReader::new(block);
    let mut seq = top
        .take_sequence()
        .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Parse(e)))?;
    if !top.is_empty() {
        return Err(CcrVerifyError::Decode(CcrDecodeError::Parse(
            "trailing bytes after ROAIPAddressFamily".into(),
        )));
    }
    let afi_bytes = seq
        .take_octet_string()
        .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Parse(e)))?;
    let afi = u16::from_be_bytes([afi_bytes[0], afi_bytes[1]]);
    let mut addrs = seq
        .take_sequence()
        .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Parse(e)))?;
    let mut entries = Vec::new();
    while !addrs.is_empty() {
        let mut addr_seq = addrs
            .take_sequence()
            .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Parse(e)))?;
        let (unused_bits, content) = addr_seq
            .take_bit_string()
            .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Parse(e)))?;
        let prefix_len = (content.len() * 8) as u8 - unused_bits;
        let max_len = if addr_seq.is_empty() {
            None
        } else {
            Some(
                addr_seq
                    .take_uint_u64()
                    .map_err(|e| CcrVerifyError::Decode(CcrDecodeError::Parse(e)))?
                    as u16,
            )
        };
        entries.push((prefix_len, content.to_vec(), max_len));
    }
    Ok((afi, entries))
}

fn format_prefix(afi: u16, addr_bytes: &[u8], prefix_len: u8) -> Result<String, CcrVerifyError> {
    match afi {
        1 => {
            let mut full = [0u8; 4];
            full[..addr_bytes.len()].copy_from_slice(addr_bytes);
            Ok(format!("{}/{prefix_len}", std::net::Ipv4Addr::from(full)))
        }
        2 => {
            let mut full = [0u8; 16];
            full[..addr_bytes.len()].copy_from_slice(addr_bytes);
            Ok(format!("{}/{prefix_len}", std::net::Ipv6Addr::from(full)))
        }
        other => Err(CcrVerifyError::Decode(CcrDecodeError::Parse(format!(
            "unsupported AFI {other}"
        )))),
    }
}

fn count_roa_block_entries(blocks: &[Vec<u8>]) -> usize {
    blocks
        .iter()
        .map(|block| {
            decode_roa_family_block(block)
                .map(|(_, entries)| entries.len())
                .unwrap_or(0)
        })
        .sum()
}
