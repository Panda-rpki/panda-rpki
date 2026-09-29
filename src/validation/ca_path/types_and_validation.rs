// Resource certificate path types and public validation entry points.

use crate::model::common::BigUnsigned;
use crate::model::crl::{CrlDecodeError, CrlVerifyError, RpkixCrl};
use crate::model::oid::OID_KEY_USAGE_RAW;
use crate::model::rc::{
    AsIdentifierChoice, AsResourceSet, IpAddressChoice, IpResourceSet, ResourceCertKind,
    ResourceCertificate, ResourceCertificateDecodeError, ResourceCertificateProfileError,
    ResourceCertificateRole,
};
use crate::validation::policy::ResourceValidationMode;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::validation::x509_name::x509_names_equivalent;
use std::collections::{BTreeMap, HashMap, HashSet};
use x509_parser::x509::SubjectPublicKeyInfo;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSubordinateCa {
    pub child_ca: ResourceCertificate,
    pub issuer_ca: ResourceCertificate,
    pub issuer_crl: RpkixCrl,
    pub effective_ip_resources: Option<IpResourceSet>,
    pub effective_as_resources: Option<AsResourceSet>,
    pub resource_warnings: ResourceValidationWarnings,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedSubordinateCaLite {
    pub child_ca: ResourceCertificate,
    pub effective_ip_resources: Option<IpResourceSet>,
    pub effective_as_resources: Option<AsResourceSet>,
    pub resource_warnings: ResourceValidationWarnings,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceValidationWarnings {
    pub ip_reduced_by_vrs: bool,
    pub as_reduced_by_vrs: bool,
    pub ip_vrs_empty: bool,
    pub as_vrs_empty: bool,
}

impl ResourceValidationWarnings {
    pub fn is_empty(&self) -> bool {
        !self.ip_reduced_by_vrs
            && !self.as_reduced_by_vrs
            && !self.ip_vrs_empty
            && !self.as_vrs_empty
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.ip_reduced_by_vrs {
            parts.push("ip_reduced_by_vrs");
        }
        if self.as_reduced_by_vrs {
            parts.push("as_reduced_by_vrs");
        }
        if self.ip_vrs_empty {
            parts.push("ip_vrs_empty");
        }
        if self.as_vrs_empty {
            parts.push("as_vrs_empty");
        }
        parts.join(",")
    }
}

#[derive(Clone, Debug, Default)]
pub struct IssuerEffectiveResourcesIndex {
    parent_ip_by_afi_items:
        Option<BTreeMap<crate::model::rc::Afi, Vec<crate::model::rc::IpAddressOrRange>>>,
    parent_ip_merged_intervals: HashMap<crate::model::rc::Afi, Vec<(Vec<u8>, Vec<u8>)>>,
    parent_asnum_intervals: Option<Vec<(u32, u32)>>,
    parent_rdi_intervals: Option<Vec<(u32, u32)>>,
}

impl IssuerEffectiveResourcesIndex {
    pub fn from_effective_resources(
        issuer_effective_ip: Option<&IpResourceSet>,
        issuer_effective_as: Option<&AsResourceSet>,
    ) -> Result<Self, CaPathError> {
        let parent_ip_by_afi_items = issuer_effective_ip
            .map(ip_resources_by_afi_items)
            .transpose()?;

        let parent_ip_merged_intervals = issuer_effective_ip
            .map(ip_resources_to_merged_intervals_by_afi)
            .unwrap_or_default();

        let parent_asnum_intervals = issuer_effective_as
            .and_then(|resources| resources.asnum.as_ref().map(as_choice_to_merged_intervals));
        let parent_rdi_intervals = issuer_effective_as
            .and_then(|resources| resources.rdi.as_ref().map(as_choice_to_merged_intervals));

        Ok(Self {
            parent_ip_by_afi_items,
            parent_ip_merged_intervals,
            parent_asnum_intervals,
            parent_rdi_intervals,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CaPathError {
    #[error("child CA certificate decode failed: {0} (RFC 6487 §4; RFC 5280 §4.1)")]
    ChildDecode(#[from] ResourceCertificateDecodeError),

    #[error("issuer CA certificate decode failed: {0} (RFC 6487 §4; RFC 5280 §4.1)")]
    IssuerDecode(ResourceCertificateDecodeError),

    #[error("child CA certificate profile validation failed: {0} (RFC 6487 §4.8)")]
    ChildProfile(ResourceCertificateProfileError),

    #[error("issuer CA certificate profile validation failed: {0} (RFC 6487 §4.8)")]
    IssuerProfile(ResourceCertificateProfileError),

    #[error("issuer CRL decode failed: {0} (RFC 6487 §5; RFC 9829 §3.1; RFC 5280 §5.1)")]
    CrlDecode(#[from] CrlDecodeError),

    #[error(
        "child certificate must be a CA resource certificate (RFC 6487 §4.8.1; RFC 5280 §4.2.1.9)"
    )]
    ChildNotCa,

    #[error(
        "issuer certificate must be a CA resource certificate (RFC 6487 §4.8.1; RFC 5280 §4.2.1.9)"
    )]
    IssuerNotCa,

    #[error(
        "child issuer DN does not match issuer CA subject DN: child.issuer={child_issuer_dn} issuer.subject={issuer_subject_dn} (RFC 5280 §6.1)"
    )]
    IssuerSubjectMismatch {
        child_issuer_dn: String,
        issuer_subject_dn: String,
    },

    #[error("child CA certificate signature verification failed: {0} (RFC 5280 §6.1)")]
    ChildSignatureInvalid(String),

    #[error("issuer SubjectPublicKeyInfo parse error: {0} (RFC 5280 §4.1.2.7)")]
    IssuerSpkiParse(String),

    #[error(
        "trailing bytes after issuer SubjectPublicKeyInfo DER: {0} bytes (DER; RFC 5280 §4.1.2.7)"
    )]
    IssuerSpkiTrailingBytes(usize),

    #[error("certificate not valid at validation_time (RFC 5280 §4.1.2.5; RFC 5280 §6.1)")]
    CertificateNotValidAtTime,

    #[error("child CA KeyUsage extension missing (RFC 6487 §4.8.4; RFC 5280 §4.2.1.3)")]
    KeyUsageMissing,

    #[error("child CA KeyUsage criticality must be critical (RFC 6487 §4.8.4; RFC 5280 §4.2.1.3)")]
    KeyUsageNotCritical,

    #[error("child CA KeyUsage must have only keyCertSign and cRLSign set (RFC 6487 §4.8.4)")]
    KeyUsageInvalidBits,

    #[error(
        "CRL signature/binding verification failed: {0} (RFC 5280 §6.3.3; RFC 6487 §5; RFC 9829 §3.1)"
    )]
    CrlVerify(#[from] CrlVerifyError),

    #[error(
        "CRL not valid at validation_time (RFC 5280 §6.3.3(g); RFC 5280 §5.1.2.4-§5.1.2.5; RFC 6487 §5)"
    )]
    CrlNotValidAtTime,

    #[error("child CA certificate is revoked by issuer CRL (RFC 5280 §6.3.3; RFC 6487 §5)")]
    ChildRevoked,

    #[error(
        "child CA certificate must contain at least one RFC 3779 resource extension (IP or AS) (RFC 6487 §4.8.10-§4.8.11)"
    )]
    ResourcesMissing,

    #[error(
        "resource extension inheritance cannot be resolved (parent missing resources) (RFC 6487 §7.2)"
    )]
    InheritWithoutParentResources,

    #[error("child CA resources are not a subset of issuer resources (RFC 6487 §7.2)")]
    ResourcesNotSubset,

    #[error("issuer CA subjectKeyIdentifier missing (RFC 6487 §4.8.2)")]
    IssuerSkiMissing,

    #[error("child CA authorityKeyIdentifier missing (RFC 6487 §4.8.3; RFC 5280 §4.2.1.1)")]
    ChildAkiMissing,

    #[error(
        "child CA authorityKeyIdentifier does not match issuer subjectKeyIdentifier (RFC 6487 §4.8.3)"
    )]
    ChildAkiMismatch,

    #[error("child CA authorityInfoAccess missing (RFC 6487 §4.8.7; RFC 5280 §4.2.2.1)")]
    ChildAiaMissing,

    #[error(
        "child CA authorityInfoAccess does not reference issuer certificate rsync URI (RFC 6487 §4.8.7)"
    )]
    ChildAiaIssuerUriMismatch,

    #[error("child CA CRLDistributionPoints missing (RFC 6487 §4.8.6; RFC 5280 §4.2.1.13)")]
    ChildCrlDpMissing,

    #[error(
        "child CA CRLDistributionPoints does not reference issuer CRL rsync URI (RFC 6487 §4.8.6)"
    )]
    ChildCrlDpUriMismatch,
}

pub fn validate_subordinate_ca_cert(
    child_ca_der: &[u8],
    issuer_ca_der: &[u8],
    issuer_crl_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_crl_rsync_uri: &str,
    issuer_effective_ip: Option<&IpResourceSet>,
    issuer_effective_as: Option<&AsResourceSet>,
    validation_time: time::OffsetDateTime,
) -> Result<ValidatedSubordinateCa, CaPathError> {
    validate_subordinate_ca_cert_with_resource_validation_mode(
        child_ca_der,
        issuer_ca_der,
        issuer_crl_der,
        issuer_ca_rsync_uri,
        issuer_crl_rsync_uri,
        issuer_effective_ip,
        issuer_effective_as,
        validation_time,
        ResourceValidationMode::Rfc6487,
    )
}

pub fn validate_subordinate_ca_cert_with_resource_validation_mode(
    child_ca_der: &[u8],
    issuer_ca_der: &[u8],
    issuer_crl_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_crl_rsync_uri: &str,
    issuer_effective_ip: Option<&IpResourceSet>,
    issuer_effective_as: Option<&AsResourceSet>,
    validation_time: time::OffsetDateTime,
    resource_validation_mode: ResourceValidationMode,
) -> Result<ValidatedSubordinateCa, CaPathError> {
    let child_ca = ResourceCertificate::decode_der(child_ca_der)?;
    if child_ca.kind != ResourceCertKind::Ca {
        return Err(CaPathError::ChildNotCa);
    }
    child_ca
        .validate_rfc6487_profile(ResourceCertificateRole::Ca)
        .map_err(CaPathError::ChildProfile)?;

    let issuer_ca =
        ResourceCertificate::decode_der(issuer_ca_der).map_err(CaPathError::IssuerDecode)?;
    if issuer_ca.kind != ResourceCertKind::Ca {
        return Err(CaPathError::IssuerNotCa);
    }
    issuer_ca
        .validate_rfc6487_profile(ResourceCertificateRole::Ca)
        .map_err(CaPathError::IssuerProfile)?;
    let issuer_spki = parse_subject_pki_from_der(&issuer_ca.tbs.subject_public_key_info)?;

    if !x509_names_equivalent(&child_ca.tbs.issuer_name, &issuer_ca.tbs.subject_name) {
        return Err(CaPathError::IssuerSubjectMismatch {
            child_issuer_dn: child_ca.tbs.issuer_name.to_string(),
            issuer_subject_dn: issuer_ca.tbs.subject_name.to_string(),
        });
    }

    validate_child_aki_matches_issuer_ski(&child_ca, &issuer_ca)?;
    if let Some(expected_issuer_uri) = issuer_ca_rsync_uri {
        validate_child_aia_points_to_issuer_uri(&child_ca, expected_issuer_uri)?;
    }
    validate_child_crldp_contains_issuer_crl_uri(&child_ca, issuer_crl_rsync_uri)?;

    if !time_within_validity(
        validation_time,
        child_ca.tbs.validity_not_before,
        child_ca.tbs.validity_not_after,
    ) || !time_within_validity(
        validation_time,
        issuer_ca.tbs.validity_not_before,
        issuer_ca.tbs.validity_not_after,
    ) {
        return Err(CaPathError::CertificateNotValidAtTime);
    }

    let child_x509 = parse_x509_cert(child_ca_der)?;
    verify_child_signature(&child_x509, &issuer_spki)?;
    validate_child_ca_key_usage(&child_x509)?;

    let issuer_crl = RpkixCrl::decode_der(issuer_crl_der)?;
    issuer_crl.verify_signature_with_issuer_certificate_der(issuer_ca_der)?;
    if !crl_valid_at_time(&issuer_crl, validation_time) {
        return Err(CaPathError::CrlNotValidAtTime);
    }

    if is_serial_revoked_by_crl(&child_ca, &issuer_crl) {
        return Err(CaPathError::ChildRevoked);
    }

    let ResourceResolution {
        effective_ip_resources,
        effective_as_resources,
        warnings: resource_warnings,
    } = resolve_child_resources(
        child_ca.tbs.extensions.ip_resources.as_ref(),
        issuer_effective_ip,
        child_ca.tbs.extensions.as_resources.as_ref(),
        issuer_effective_as,
        &IssuerEffectiveResourcesIndex::from_effective_resources(
            issuer_effective_ip,
            issuer_effective_as,
        )?,
        resource_validation_mode,
    )?;
    if effective_ip_resources.is_none() && effective_as_resources.is_none() {
        return Err(CaPathError::ResourcesMissing);
    }

    Ok(ValidatedSubordinateCa {
        child_ca,
        issuer_ca,
        issuer_crl,
        effective_ip_resources,
        effective_as_resources,
        resource_warnings,
    })
}

/// Validate a subordinate child CA using *pre-decoded issuer CA* and *pre-decoded+verified issuer CRL*.
///
/// This avoids repeating issuer CA decode and issuer CRL decode+signature verification for every
/// child CA certificate discovered in a publication point.
pub fn validate_subordinate_ca_cert_with_prevalidated_issuer(
    child_ca_der: &[u8],
    child_ca: ResourceCertificate,
    issuer_ca: &ResourceCertificate,
    issuer_spki: &SubjectPublicKeyInfo<'_>,
    issuer_crl: &RpkixCrl,
    issuer_crl_revoked_serials: &HashSet<Vec<u8>>,
    issuer_ca_rsync_uri: Option<&str>,
    issuer_crl_rsync_uri: &str,
    issuer_effective_ip: Option<&IpResourceSet>,
    issuer_effective_as: Option<&AsResourceSet>,
    validation_time: time::OffsetDateTime,
) -> Result<ValidatedSubordinateCaLite, CaPathError> {
    let issuer_resources_index = IssuerEffectiveResourcesIndex::from_effective_resources(
        issuer_effective_ip,
        issuer_effective_as,
    )?;
    validate_subordinate_ca_cert_with_prevalidated_issuer_and_resources(
        child_ca_der,
        child_ca,
        issuer_ca,
        issuer_spki,
        issuer_crl,
        issuer_crl_revoked_serials,
        issuer_ca_rsync_uri,
        issuer_crl_rsync_uri,
        issuer_effective_ip,
        issuer_effective_as,
        &issuer_resources_index,
        validation_time,
        ResourceValidationMode::Rfc6487,
    )
}

pub fn validate_subordinate_ca_cert_with_prevalidated_issuer_and_resources(
    child_ca_der: &[u8],
    child_ca: ResourceCertificate,
    issuer_ca: &ResourceCertificate,
    issuer_spki: &SubjectPublicKeyInfo<'_>,
    issuer_crl: &RpkixCrl,
    issuer_crl_revoked_serials: &HashSet<Vec<u8>>,
    issuer_ca_rsync_uri: Option<&str>,
    issuer_crl_rsync_uri: &str,
    issuer_effective_ip: Option<&IpResourceSet>,
    issuer_effective_as: Option<&AsResourceSet>,
    issuer_resources_index: &IssuerEffectiveResourcesIndex,
    validation_time: time::OffsetDateTime,
    resource_validation_mode: ResourceValidationMode,
) -> Result<ValidatedSubordinateCaLite, CaPathError> {
    if child_ca.kind != ResourceCertKind::Ca {
        return Err(CaPathError::ChildNotCa);
    }
    if issuer_ca.kind != ResourceCertKind::Ca {
        return Err(CaPathError::IssuerNotCa);
    }
    child_ca
        .validate_rfc6487_profile(ResourceCertificateRole::Ca)
        .map_err(CaPathError::ChildProfile)?;
    issuer_ca
        .validate_rfc6487_profile(ResourceCertificateRole::Ca)
        .map_err(CaPathError::IssuerProfile)?;

    if !x509_names_equivalent(&child_ca.tbs.issuer_name, &issuer_ca.tbs.subject_name) {
        return Err(CaPathError::IssuerSubjectMismatch {
            child_issuer_dn: child_ca.tbs.issuer_name.to_string(),
            issuer_subject_dn: issuer_ca.tbs.subject_name.to_string(),
        });
    }

    validate_child_aki_matches_issuer_ski(&child_ca, issuer_ca)?;
    if let Some(expected_issuer_uri) = issuer_ca_rsync_uri {
        validate_child_aia_points_to_issuer_uri(&child_ca, expected_issuer_uri)?;
    }
    validate_child_crldp_contains_issuer_crl_uri(&child_ca, issuer_crl_rsync_uri)?;

    if !time_within_validity(
        validation_time,
        child_ca.tbs.validity_not_before,
        child_ca.tbs.validity_not_after,
    ) || !time_within_validity(
        validation_time,
        issuer_ca.tbs.validity_not_before,
        issuer_ca.tbs.validity_not_after,
    ) {
        return Err(CaPathError::CertificateNotValidAtTime);
    }

    let child_x509 = parse_x509_cert(child_ca_der)?;
    verify_child_signature(&child_x509, issuer_spki)?;
    validate_child_ca_key_usage(&child_x509)?;

    if !crl_valid_at_time(issuer_crl, validation_time) {
        return Err(CaPathError::CrlNotValidAtTime);
    }

    let serial = BigUnsigned::from_biguint(&child_ca.tbs.serial_number);
    if issuer_crl_revoked_serials.contains(&serial.bytes_be) {
        return Err(CaPathError::ChildRevoked);
    }

    let ResourceResolution {
        effective_ip_resources,
        effective_as_resources,
        warnings: resource_warnings,
    } = resolve_child_resources(
        child_ca.tbs.extensions.ip_resources.as_ref(),
        issuer_effective_ip,
        child_ca.tbs.extensions.as_resources.as_ref(),
        issuer_effective_as,
        issuer_resources_index,
        resource_validation_mode,
    )?;
    if effective_ip_resources.is_none() && effective_as_resources.is_none() {
        return Err(CaPathError::ResourcesMissing);
    }

    Ok(ValidatedSubordinateCaLite {
        child_ca,
        effective_ip_resources,
        effective_as_resources,
        resource_warnings,
    })
}
