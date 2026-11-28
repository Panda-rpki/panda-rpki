//! RFC 9691 TAK content and object profile. Trust/path checks live in validation::tak.
use crate::model::common::{DerReader, der_take_tlv};
use crate::model::oid::OID_CT_SIGNED_TAL;
use crate::model::rc::{AsIdentifierChoice, IpAddressChoice};
use crate::model::signed_object::RpkiSignedObject;
use crate::model::tal::Tal;
use base64::Engine;
use serde::{Deserialize, Serialize};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaKey {
    pub comments: Vec<String>,
    pub certificate_uris: Vec<String>,
    pub subject_public_key_info_der: Vec<u8>,
}

impl TaKey {
    pub fn from_tal(tal: &Tal) -> Self {
        Self {
            comments: tal.comments.clone(),
            certificate_uris: tal.ta_uris.iter().map(ToString::to_string).collect(),
            subject_public_key_info_der: tal.subject_public_key_info_der.clone(),
        }
    }

    /// Comments do not identify a candidate; URI ordering does not either.
    pub fn same_candidate(&self, other: &Self) -> bool {
        let uris = |key: &Self| {
            key.certificate_uris
                .iter()
                .map(|uri| {
                    url::Url::parse(uri)
                        .map(|mut url| {
                            // Url normalizes HTTPS automatically; rsync is a
                            // non-special scheme and needs its host/default port.
                            if url.scheme() == "rsync" {
                                if let Some(host) = url.host_str() {
                                    let host = host.to_ascii_lowercase();
                                    let _ = url.set_host(Some(&host));
                                }
                                if url.port() == Some(873) {
                                    let _ = url.set_port(None);
                                }
                            }
                            url.to_string()
                        })
                        .unwrap_or_else(|_| uri.clone())
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        self.subject_public_key_info_der == other.subject_public_key_info_der
            && uris(self) == uris(other)
    }

    /// A private runtime TAL projection; never rewrite the operator's TAL.
    pub fn tal_bytes(&self) -> Vec<u8> {
        let key =
            base64::engine::general_purpose::STANDARD.encode(&self.subject_public_key_info_der);
        format!("{}\n\n{key}\n", self.certificate_uris.join("\n")).into_bytes()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.certificate_uris.is_empty() {
            return Err("TAKey requires at least one CertificateURI".into());
        }
        for uri in &self.certificate_uris {
            if !uri.is_ascii() || uri.bytes().any(|b| b <= 0x20 || b == 0x7f) {
                return Err(
                    "CertificateURI must be an IA5 URI without whitespace/control characters"
                        .into(),
                );
            }
            let url = url::Url::parse(uri).map_err(|e| e.to_string())?;
            if !matches!(url.scheme(), "https" | "rsync")
                || url.host_str().is_none()
                || url.path().is_empty()
                || url.path().ends_with('/')
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                return Err("CertificateURI must locate an rsync or HTTPS certificate".into());
            }
        }
        for comment in &self.comments {
            // RFC 5198 §2: normalization is SHOULD, not a rejection condition.
            if comment.starts_with('\u{feff}')
                || comment.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c))
            {
                return Err("TAKey comment contains BOM or C1 control (RFC 5198 §2)".into());
            }
            for (i, c) in comment.char_indices() {
                if c == '\r' && !matches!(comment.as_bytes().get(i + 1), Some(b'\n' | 0)) {
                    return Err("TAKey comment has a bare CR (RFC 5198 §2)".into());
                }
            }
        }
        let (rem, key) = SubjectPublicKeyInfo::from_der(&self.subject_public_key_info_der)
            .map_err(|e| format!("TAKey SPKI: {e}"))?;
        if !rem.is_empty() || key.subject_public_key.unused_bits != 0 {
            return Err("TAKey SPKI trailing bytes or invalid BIT STRING".into());
        }
        key.parsed().map_err(|e| format!("TAKey public key: {e}"))?;
        Tal::decode_bytes(&self.tal_bytes()).map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakContent {
    pub current: TaKey,
    pub predecessor: Option<TaKey>,
    pub successor: Option<TaKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakObject {
    pub signed_object: RpkiSignedObject,
    pub content: TakContent,
}

impl TakObject {
    pub fn decode_der_with_strict_options(
        der: &[u8],
        strict_cms_der: bool,
        strict_name: bool,
    ) -> Result<Self, String> {
        let signed_object =
            RpkiSignedObject::decode_der_with_strict_options(der, strict_cms_der, strict_name)
                .map_err(|e| e.to_string())?;
        if signed_object.signed_data.encap_content_info.econtent_type != OID_CT_SIGNED_TAL {
            return Err("TAK eContentType must be id-ct-signedTAL (RFC 9691 §2.1)".into());
        }
        let content =
            TakContent::decode_der(&signed_object.signed_data.encap_content_info.econtent)?;
        let resources = &signed_object.signed_data.certificates[0]
            .resource_cert
            .tbs
            .extensions;
        if resources.ip_resources.is_none() && resources.as_resources.is_none() {
            return Err("TAK EE must contain inherited resources (RFC 9691 §2.3)".into());
        }
        if resources.ip_resources.as_ref().is_some_and(|ip| {
            ip.families.is_empty()
                || ip
                    .families
                    .iter()
                    .any(|f| f.choice != IpAddressChoice::Inherit)
        }) || resources.as_resources.as_ref().is_some_and(|asn| {
            (asn.asnum.is_none() && asn.rdi.is_none())
                || [asn.asnum.as_ref(), asn.rdi.as_ref()]
                    .into_iter()
                    .flatten()
                    .any(|v| *v != AsIdentifierChoice::Inherit)
        }) {
            return Err("all TAK EE resource families must inherit (RFC 9691 §2.3)".into());
        }
        Ok(Self {
            signed_object,
            content,
        })
    }
}

impl TakContent {
    pub fn decode_der(der: &[u8]) -> Result<Self, String> {
        canonical_lengths(der, 0)?;
        let mut outer = DerReader::new(der);
        let mut seq = outer.take_sequence()?;
        if !outer.is_empty() {
            return Err("trailing TAK DER".into());
        }
        if seq.peek_tag()? == 0x02 {
            // 0 is DEFAULT and must be omitted in DER; all other versions fail.
            return Err("TAK version must be DEFAULT 0, omitted in DER (RFC 9691 §2.2.2)".into());
        }
        let current = parse_key(&mut seq)?;
        let predecessor = optional_key(&mut seq, 0xa0)?;
        let successor = optional_key(&mut seq, 0xa1)?;
        if !seq.is_empty() {
            return Err("unexpected/duplicate/out-of-order TAK field".into());
        }
        Ok(Self {
            current,
            predecessor,
            successor,
        })
    }
}

fn optional_key(reader: &mut DerReader<'_>, tag: u8) -> Result<Option<TaKey>, String> {
    if reader.is_empty() || reader.peek_tag()? != tag {
        return Ok(None);
    }
    let mut inner = DerReader::new(reader.take_tag(tag)?);
    let key = parse_key(&mut inner)?;
    if !inner.is_empty() {
        return Err("trailing explicit TAKey content".into());
    }
    Ok(Some(key))
}

fn parse_key(reader: &mut DerReader<'_>) -> Result<TaKey, String> {
    let mut seq = reader.take_sequence()?;
    let mut comments = seq.take_sequence()?;
    let mut comment_values = Vec::new();
    while !comments.is_empty() {
        comment_values.push(
            std::str::from_utf8(comments.take_tag(0x0c)?)
                .map_err(|e| e.to_string())?
                .to_string(),
        );
    }
    let mut uris = seq.take_sequence()?;
    let mut certificate_uris = Vec::new();
    while !uris.is_empty() {
        let uri = uris.take_tag(0x16)?;
        if !uri.is_ascii() {
            return Err("CertificateURI is not IA5String".into());
        }
        certificate_uris.push(
            std::str::from_utf8(uri)
                .map_err(|e| e.to_string())?
                .to_string(),
        );
    }
    let (tag, spki, _) = seq.take_any_full()?;
    if tag != 0x30 || !seq.is_empty() {
        return Err("TAKey requires exactly one SubjectPublicKeyInfo".into());
    }
    let key = TaKey {
        comments: comment_values,
        certificate_uris,
        subject_public_key_info_der: spki.to_vec(),
    };
    key.validate()?;
    Ok(key)
}

/// Check definite, minimal, bounded DER lengths before using the shared reader.
/// This also bounds recursive parsing of adversarial constructed fields.
fn canonical_lengths(mut der: &[u8], depth: usize) -> Result<(), String> {
    if depth > 24 {
        return Err("TAK DER nesting too deep".into());
    }
    while !der.is_empty() {
        if der.len() < 2 {
            return Err("truncated TAK DER".into());
        }
        let n = (der[1] & 0x7f) as usize;
        if der[1] >= 0x80 {
            if n == 0 || n > std::mem::size_of::<usize>() || der.len() < 2 + n || der[2] == 0 {
                return Err("noncanonical TAK DER length".into());
            }
            let mut length = 0usize;
            for &b in &der[2..2 + n] {
                length = length
                    .checked_mul(256)
                    .and_then(|v| v.checked_add(b as usize))
                    .ok_or("TAK DER length overflow")?;
            }
            if length < 128 || length > der.len().saturating_sub(2 + n) {
                return Err("nonminimal or truncated TAK DER length".into());
            }
        }
        let (tag, value, rest) = der_take_tlv(der)?;
        if tag & 0x20 != 0 {
            canonical_lengths(value, depth + 1)?;
        }
        der = rest;
    }
    Ok(())
}

#[cfg(test)]
#[path = "tak/tests.rs"]
mod tests;
