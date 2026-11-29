// Shared in-run validation types used by the fresh validation pipeline.

const RFC_NONE: &[RfcRef] = &[];
const RFC_CRLDP: &[RfcRef] = &[RfcRef("RFC 6487 §4.8.6")];
const RFC_CRLDP_AND_LOCKED_PACK: &[RfcRef] =
    &[RfcRef("RFC 6487 §4.8.6"), RfcRef("RFC 9286 §4.2.1")];

fn ber_compatible_cms_warning(der: &[u8], rsync_uri: &str, object_kind: &str) -> Option<Warning> {
    let strict_error = RpkiSignedObject::strict_cms_der_error(der)?;
    Some(
        Warning::new(format!(
            "accepted BER-compatible CMS encoding for {object_kind}: {rsync_uri}: {strict_error}"
        ))
        .with_category(WarningCategory::BerCompatibleCmsEncoding)
        .with_rfc_refs(&[RfcRef("X.690 §10"), RfcRef("RFC 6488 §2")])
        .with_context(rsync_uri),
    )
}
fn ber_compatible_cms_warning_for_file(file: &PackFile, object_kind: &str) -> Option<Warning> {
    ber_compatible_cms_warning(file.bytes().ok()?, &file.rsync_uri, object_kind)
}

fn decode_resource_certificate_with_policy(
    der: &[u8],
    policy: &Policy,
) -> Result<ResourceCertificate, crate::model::rc::ResourceCertificateDecodeError> {
    if policy.strict.name {
        ResourceCertificate::decode_der_with_strict_name(der)
    } else {
        ResourceCertificate::decode_der(der)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct VerifiedIssuerCrl {
    pub(crate) crl: crate::model::crl::RpkixCrl,
    pub(crate) revoked_serials: std::collections::HashSet<Vec<u8>>,
}
#[derive(Clone, Debug)]
pub(crate) enum IssuerCrlState {
    Pending { bytes: Vec<u8> },
    Verified(Arc<VerifiedIssuerCrl>),
}

#[derive(Clone, Debug, Default)]
pub(crate) struct IssuerResourcesIndex {
    pub(crate) ip_v4: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    pub(crate) ip_v6: Option<Vec<(Vec<u8>, Vec<u8>)>>,
    pub(crate) asnum: Option<Vec<(u32, u32)>>,
    pub(crate) rdi: Option<Vec<(u32, u32)>>,
}

fn extra_rfc_refs_for_crl_selection(error: &ObjectValidateError) -> &'static [RfcRef] {
    match error {
        ObjectValidateError::MissingCrlDpUris => RFC_CRLDP,
        ObjectValidateError::CrlNotFound(_) => RFC_CRLDP_AND_LOCKED_PACK,
        _ => RFC_NONE,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Vrp {
    pub asn: u32,
    pub prefix: IpPrefix,
    pub max_length: u16,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AspaAttestation {
    pub customer_as_id: u32,
    pub provider_as_ids: Vec<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RouterKeyPayload {
    pub as_id: u32,
    pub ski: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub source_object_uri: String,
    pub source_object_hash: String,
    pub source_ee_cert_hash: String,
    pub item_effective_until: PackTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectsOutput {
    pub vrps: Vec<Vrp>,
    pub aspas: Vec<AspaAttestation>,
    pub router_keys: Vec<RouterKeyPayload>,
    pub warnings: Vec<Warning>,
    pub stats: ObjectsStats,
    pub audit: Vec<ObjectAuditEntry>,
}
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectsStats {
    pub roa_total: usize,
    pub roa_ok: usize,
    pub aspa_total: usize,
    pub aspa_ok: usize,
    pub publication_point_dropped: bool,
}

#[derive(Debug)]
pub(crate) struct RoaTaskOk {
    pub(crate) vrps: Vec<Vrp>,
}
#[derive(Debug)]
pub(crate) struct RoaTaskResult {
    pub(crate) publication_point_id: u64,
    pub(crate) index: usize,
    pub(crate) worker_index: usize,
    pub(crate) queue_wait_ms: u64,
    pub(crate) worker_ms: u64,
    pub(crate) outcome: Result<RoaTaskOk, ObjectValidateError>,
}
