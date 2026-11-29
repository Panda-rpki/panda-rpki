// Resource certificate and resource-set model types.

/// Resource Certificate kind (semantic classification).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceCertKind {
    Ca,
    Ee,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceCertificateRole {
    TrustAnchor,
    Ca,
    SignedObjectEe,
    RouterEe,
}

/// A parsed RPKI Resource Certificate (RFC 6487) data model.
///
/// This module intentionally focuses on the semantics needed by Signed Object validation and
/// object-specific EE certificate checks (MFT/ROA/ASPA), following
/// RFC 6487 and the corresponding object profile specifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceCertificate {
    pub raw_der: Vec<u8>,
    pub tbs: RpkixTbsCertificate,
    pub kind: ResourceCertKind,
}

pub type ResourceCaCertificate = ResourceCertificate;
pub type ResourceEeCertificate = ResourceCertificate;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpkixTbsCertificate {
    pub version: u32,
    pub serial_number: BigUint,
    pub signature_algorithm: String,
    pub issuer_name: X509NameDer,
    pub subject_name: X509NameDer,
    pub validity_not_before: UtcTime,
    pub validity_not_after: UtcTime,
    /// DER encoding of SubjectPublicKeyInfo.
    pub subject_public_key_info: Vec<u8>,
    pub extensions: RcExtensions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcExtensions {
    pub basic_constraints_ca: bool,
    pub basic_constraints: Option<BasicConstraintsProfile>,
    pub subject_key_identifier: Option<Vec<u8>>,
    /// Authority Key Identifier (AKI) keyIdentifier value.
    pub authority_key_identifier: Option<Vec<u8>>,
    /// CRL Distribution Points URIs (fullName).
    pub crl_distribution_points_uris: Option<Vec<String>>,
    /// Authority Information Access (AIA) caIssuers URIs.
    pub ca_issuers_uris: Option<Vec<String>>,
    pub subject_info_access: Option<SubjectInfoAccess>,
    pub certificate_policies_oid: Option<String>,
    pub certificate_policies: Option<CertificatePoliciesProfile>,
    pub extension_oids: Vec<String>,

    pub ip_resources: Option<IpResourceSet>,
    pub as_resources: Option<AsResourceSet>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicConstraintsProfile {
    pub ca: bool,
    pub critical: bool,
    pub path_len_constraint: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificatePoliciesProfile {
    pub policy_oid: String,
    pub qualifier_oids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceCertificateParsed {
    pub raw_der: Vec<u8>,
    pub version: X509Version,
    pub serial_number: BigUint,
    pub signature_algorithm: AlgorithmIdentifierValue,
    pub tbs_signature_algorithm: AlgorithmIdentifierValue,
    pub issuer_name: X509NameDer,
    pub subject_name: X509NameDer,
    pub validity_not_before: Asn1TimeUtc,
    pub validity_not_after: Asn1TimeUtc,
    /// DER encoding of SubjectPublicKeyInfo.
    pub subject_public_key_info: Vec<u8>,
    pub extensions: RcExtensionsParsed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmIdentifierValue {
    pub oid: String,
    pub parameters: Option<AlgorithmParametersValue>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmParametersValue {
    pub class: Asn1Class,
    pub tag: Asn1Tag,
    pub data: Vec<u8>,
}

impl AlgorithmIdentifierValue {
    pub fn params_absent_or_null(&self) -> bool {
        match &self.parameters {
            None => true,
            Some(p) if p.class == Asn1Class::Universal && p.tag == Asn1Tag::Null => true,
            Some(_p) => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RcExtensionsParsed {
    pub basic_constraints: Vec<BasicConstraintsProfile>,
    pub subject_key_identifier: Vec<(Vec<u8>, bool)>,
    pub authority_key_identifier: Vec<(AuthorityKeyIdentifierParsed, bool)>,
    pub crl_distribution_points: Vec<(CrlDistributionPointsParsed, bool)>,
    pub authority_info_access: Vec<(AuthorityInfoAccessParsed, bool)>,
    pub subject_info_access: Vec<(SubjectInfoAccessParsed, bool)>,
    pub certificate_policies: Vec<(Vec<CertificatePoliciesProfile>, bool)>,
    pub extension_oids: Vec<String>,
    pub ip_resources: Vec<(IpResourceSet, bool)>,
    pub as_resources: Vec<(AsResourceSet, bool)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityKeyIdentifierParsed {
    pub key_identifier: Option<Vec<u8>>,
    pub has_authority_cert_issuer: bool,
    pub has_authority_cert_serial: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorityInfoAccessParsed {
    pub ca_issuers_uris: Vec<String>,
    pub ca_issuers_access_location_not_uri: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlDistributionPointsParsed {
    pub distribution_points: Vec<CrlDistributionPointParsed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlDistributionPointParsed {
    pub distribution_point_present: bool,
    pub reasons_present: bool,
    pub crl_issuer_present: bool,
    pub name_relative_to_crl_issuer_present: bool,
    pub full_name_uris: Vec<String>,
    pub full_name_not_uri: bool,
    pub full_name_present: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectInfoAccessParsed {
    pub access_descriptions: Vec<AccessDescription>,
    pub signed_object_uris: Vec<String>,
    pub signed_object_access_location_not_uri: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectInfoAccess {
    Ca(SubjectInfoAccessCa),
    Ee(SubjectInfoAccessEe),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectInfoAccessCa {
    pub access_descriptions: Vec<AccessDescription>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectInfoAccessEe {
    pub signed_object_uris: Vec<String>,
    /// The full list of access descriptions as carried in the SIA extension.
    pub access_descriptions: Vec<AccessDescription>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessDescription {
    pub access_method_oid: String,
    pub access_location: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Afi {
    Ipv4,
    Ipv6,
}

impl Afi {
    pub fn ub(self) -> u16 {
        match self {
            Afi::Ipv4 => 32,
            Afi::Ipv6 => 128,
        }
    }

    pub fn octets_len(self) -> usize {
        match self {
            Afi::Ipv4 => 4,
            Afi::Ipv6 => 16,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpResourceSet {
    pub families: Vec<IpAddressFamily>,
}

impl IpResourceSet {
    /// Decode the DER bytes carried inside the X.509 `extnValue` OCTET STRING for
    /// `id-pe-ipAddrBlocks` (RFC 3779 / RFC 6487).
    pub fn decode_extn_value(extn_value: &[u8]) -> Result<Self, IpResourceSetDecodeError> {
        parse_ip_addr_blocks(extn_value).map_err(|_| IpResourceSetDecodeError::InvalidEncoding)
    }

    pub fn is_all_inherit(&self) -> bool {
        self.families
            .iter()
            .all(|f| matches!(f.choice, IpAddressChoice::Inherit))
    }

    pub fn has_any_inherit(&self) -> bool {
        self.families
            .iter()
            .any(|f| matches!(f.choice, IpAddressChoice::Inherit))
    }

    pub fn contains_prefix(&self, prefix: &IpPrefix) -> bool {
        self.families.iter().any(|fam| fam.contains_prefix(prefix))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IpResourceSetDecodeError {
    #[error("invalid ipAddrBlocks encoding (RFC 3779 §2.2.3; RFC 6487 §4.8.10)")]
    InvalidEncoding,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAddressFamily {
    pub afi: Afi,
    pub choice: IpAddressChoice,
}

impl IpAddressFamily {
    pub fn contains_prefix(&self, prefix: &IpPrefix) -> bool {
        if self.afi != prefix.afi {
            return false;
        }
        match &self.choice {
            IpAddressChoice::Inherit => true,
            IpAddressChoice::AddressesOrRanges(items) => items.iter().any(|item| match item {
                IpAddressOrRange::Prefix(p) => prefix_covers(p, prefix),
                IpAddressOrRange::Range(r) => range_covers_prefix(self.afi, r, prefix),
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpAddressChoice {
    Inherit,
    AddressesOrRanges(Vec<IpAddressOrRange>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpAddressOrRange {
    Prefix(IpPrefix),
    Range(IpAddressRange),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpAddressRange {
    pub min: Vec<u8>,
    pub max: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IpPrefix {
    pub afi: Afi,
    pub prefix_len: u16,
    pub addr: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsResourceSet {
    pub asnum: Option<AsIdentifierChoice>,
    pub rdi: Option<AsIdentifierChoice>,
}

impl AsResourceSet {
    /// Decode the DER bytes carried inside the X.509 `extnValue` OCTET STRING for
    /// `id-pe-autonomousSysIds` (RFC 3779 / RFC 6487).
    pub fn decode_extn_value(extn_value: &[u8]) -> Result<Self, AsResourceSetDecodeError> {
        parse_as_identifiers(extn_value).map_err(|_| AsResourceSetDecodeError::InvalidEncoding)
    }

    pub fn is_asnum_inherit(&self) -> bool {
        matches!(self.asnum, Some(AsIdentifierChoice::Inherit))
    }

    pub fn has_any_range(&self) -> bool {
        self.asnum.as_ref().map(|c| c.has_range()).unwrap_or(false)
            || self.rdi.as_ref().map(|c| c.has_range()).unwrap_or(false)
    }

    pub fn asnum_single_id(&self) -> Option<u32> {
        match self.asnum.as_ref()? {
            AsIdentifierChoice::Inherit => None,
            AsIdentifierChoice::AsIdsOrRanges(items) => {
                if items.len() != 1 {
                    return None;
                }
                match &items[0] {
                    AsIdOrRange::Id(v) => Some(*v),
                    AsIdOrRange::Range { .. } => None,
                }
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AsResourceSetDecodeError {
    #[error("invalid autonomousSysIds encoding (RFC 3779 §3.2.3; RFC 6487 §4.8.11)")]
    InvalidEncoding,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AsIdentifierChoice {
    Inherit,
    AsIdsOrRanges(Vec<AsIdOrRange>),
}

impl AsIdentifierChoice {
    pub fn has_range(&self) -> bool {
        match self {
            AsIdentifierChoice::Inherit => false,
            AsIdentifierChoice::AsIdsOrRanges(items) => {
                items.iter().any(|i| matches!(i, AsIdOrRange::Range { .. }))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AsIdOrRange {
    Id(u32),
    Range { min: u32, max: u32 },
}

#[derive(Debug, thiserror::Error)]
pub enum ResourceCertificateParseError {
    #[error("X.509 parse error: {0} (RFC 5280 §4.1; RFC 6487 §4)")]
    Parse(String),

    #[error("trailing bytes after certificate DER: {0} bytes (DER; RFC 5280 §4.1)")]
    TrailingBytes(usize),

    #[error("invalid RFC 3779 IP resources extension encoding (RFC 6487 §4.8.10; RFC 3779 §2.2)")]
    InvalidIpResourcesEncoding,

    #[error("invalid RFC 3779 AS resources extension encoding (RFC 6487 §4.8.11; RFC 3779 §3.2)")]
    InvalidAsResourcesEncoding,
}

#[derive(Debug, thiserror::Error)]
pub enum ResourceCertificateProfileError {
    #[error("{0}")]
    InvalidTimeEncoding(#[from] InvalidTimeEncodingError),

    #[error("certificate version must be v3 (RFC 5280 §4.1; RFC 6487 §4)")]
    InvalidVersion,

    #[error("signatureAlgorithm does not match tbsCertificate.signature (RFC 5280 §4.1)")]
    SignatureAlgorithmMismatch,

    #[error(
        "unsupported signature algorithm (expected sha256WithRSAEncryption {OID_SHA256_WITH_RSA_ENCRYPTION}) (RFC 7935 §2; RFC 6487 §4)"
    )]
    UnsupportedSignatureAlgorithm,

    #[error("invalid signature algorithm parameters (RFC 5280 §4.1.1.2)")]
    InvalidSignatureAlgorithmParameters,

    #[error(
        "{role} Name strict validation failed: {detail} (RFC 6487 §4.4; RFC 5280 §4.1.2.4/§4.1.2.6)"
    )]
    StrictName { role: &'static str, detail: String },

    #[error("duplicate extension: {0} (RFC 5280 §4.2; RFC 6487 §4.8)")]
    DuplicateExtension(&'static str),

    #[error("SubjectKeyIdentifier criticality must be non-critical (RFC 6487 §4.8.2)")]
    SkiCriticality,

    #[error("SubjectInfoAccess criticality must be non-critical (RFC 6487 §4.8.8)")]
    SiaCriticality,

    #[error("certificatePolicies criticality must be critical (RFC 6487 §4.8.9)")]
    CertificatePoliciesCriticality,

    #[error("certificatePolicies must be present (RFC 6487 §4.8.9)")]
    CertificatePoliciesMissing,

    #[error(
        "certificatePolicies must contain RPKI policy OID {OID_CP_IPADDR_ASNUMBER}, got {0} (RFC 6487 §4.8.9)"
    )]
    InvalidCertificatePolicy(String),

    #[error("certificatePolicies may contain at most one CPS qualifier (RFC 6487 §4.8.9)")]
    CertificatePoliciesTooManyQualifiers,

    #[error(
        "certificatePolicies qualifier must be id-qt-cps ({OID_QT_CPS}), got {0} (RFC 6487 §4.8.9)"
    )]
    CertificatePoliciesInvalidQualifier(String),

    #[error("basicConstraints must be present in CA certificates (RFC 6487 §4.8.1)")]
    BasicConstraintsMissing,

    #[error("basicConstraints criticality must be critical in CA certificates (RFC 6487 §4.8.1)")]
    BasicConstraintsCriticality,

    #[error("basicConstraints cA must be TRUE in CA certificates (RFC 6487 §4.8.1)")]
    BasicConstraintsCaFalse,

    #[error(
        "basicConstraints pathLenConstraint must be absent in CA certificates (RFC 6487 §4.8.1)"
    )]
    BasicConstraintsPathLenPresent,

    #[error("basicConstraints must be absent in EE certificates (RFC 6487 §4.8.1)")]
    BasicConstraintsEeMustOmit,

    #[error("extension {oid} is not permitted for {role} resource certificates (RFC 6487 §4.8)")]
    DisallowedExtension { role: &'static str, oid: String },

    #[error("autonomousSysIds RDI field must be absent (RFC 6487 §4.8.11; RFC 3779 §3.2.3)")]
    AsResourcesRdiPresent,

    #[error(
        "SIA id-ad-signedObject accessLocation must be URI (RFC 6487 §4.8.8.2; RFC 5280 §4.2.2.2)"
    )]
    SignedObjectSiaNotUri,

    #[error("SIA id-ad-signedObject must include at least one rsync:// URI (RFC 6487 §4.8.8.2)")]
    SignedObjectSiaNoRsync,

    #[error("ipAddrBlocks criticality must be critical when present (RFC 6487 §4.8.10)")]
    IpResourcesCriticality,

    #[error("autonomousSysIds criticality must be critical when present (RFC 6487 §4.8.11)")]
    AsResourcesCriticality,

    #[error(
        "authorityKeyIdentifier must be present in non-self-signed certificates (RFC 6487 §4.8.3; RFC 5280 §4.2.1.1)"
    )]
    AkiMissing,

    #[error(
        "authorityKeyIdentifier criticality must be non-critical (RFC 6487 §4.8.3; RFC 5280 §4.2.1.1)"
    )]
    AkiCriticality,

    #[error(
        "authorityKeyIdentifier authorityCertIssuer MUST NOT be present (RFC 6487 §4.8.3; RFC 5280 §4.2.1.1)"
    )]
    AkiAuthorityCertIssuerPresent,

    #[error(
        "authorityKeyIdentifier authorityCertSerialNumber MUST NOT be present (RFC 6487 §4.8.3; RFC 5280 §4.2.1.1)"
    )]
    AkiAuthorityCertSerialPresent,

    #[error(
        "self-signed certificate authorityKeyIdentifier must equal subjectKeyIdentifier when present (RFC 6487 §4.8.3)"
    )]
    AkiSelfSignedNotEqualSki,

    #[error(
        "CRLDistributionPoints must be present in non-self-signed certificates (RFC 6487 §4.8.6; RFC 5280 §4.2.1.13)"
    )]
    CrlDistributionPointsMissing,

    #[error(
        "CRLDistributionPoints criticality must be non-critical (RFC 6487 §4.8.6; RFC 5280 §4.2.1.13)"
    )]
    CrlDistributionPointsCriticality,

    #[error("CRLDistributionPoints MUST be omitted in self-signed certificates (RFC 6487 §4.8.6)")]
    CrlDistributionPointsSelfSignedMustOmit,

    #[error("CRLDistributionPoints must contain exactly one DistributionPoint (RFC 6487 §4.8.6)")]
    CrlDistributionPointsNotSingle,

    #[error("CRLDistributionPoints distributionPoint field MUST be present (RFC 6487 §4.8.6)")]
    CrlDistributionPointsNoDistributionPoint,

    #[error("CRLDistributionPoints reasons field MUST be omitted (RFC 6487 §4.8.6)")]
    CrlDistributionPointsHasReasons,

    #[error("CRLDistributionPoints cRLIssuer field MUST be omitted (RFC 6487 §4.8.6)")]
    CrlDistributionPointsHasCrlIssuer,

    #[error(
        "CRLDistributionPoints distributionPoint MUST contain fullName and MUST NOT contain nameRelativeToCRLIssuer (RFC 6487 §4.8.6)"
    )]
    CrlDistributionPointsInvalidName,

    #[error(
        "CRLDistributionPoints fullName must contain only URI GeneralNames (RFC 6487 §4.8.6; RFC 5280 §4.2.1.6)"
    )]
    CrlDistributionPointsFullNameNotUri,

    #[error("CRLDistributionPoints must include at least one rsync:// URI (RFC 6487 §4.8.6)")]
    CrlDistributionPointsNoRsync,

    #[error(
        "authorityInfoAccess must be present in non-self-signed certificates (RFC 6487 §4.8.7; RFC 5280 §4.2.2.1)"
    )]
    AuthorityInfoAccessMissing,

    #[error(
        "authorityInfoAccess criticality must be non-critical (RFC 6487 §4.8.7; RFC 5280 §4.2.2.1)"
    )]
    AuthorityInfoAccessCriticality,

    #[error("authorityInfoAccess MUST be omitted in self-signed certificates (RFC 6487 §4.8.7)")]
    AuthorityInfoAccessSelfSignedMustOmit,

    #[error(
        "authorityInfoAccess id-ad-caIssuers accessLocation must be URI (RFC 6487 §4.8.7; RFC 5280 §4.2.2.1)"
    )]
    AuthorityInfoAccessCaIssuersNotUri,

    #[error("authorityInfoAccess must include at least one id-ad-caIssuers URI (RFC 6487 §4.8.7)")]
    AuthorityInfoAccessMissingCaIssuers,

    #[error("authorityInfoAccess must include at least one rsync:// URI (RFC 6487 §4.8.7)")]
    AuthorityInfoAccessNoRsync,
}

#[derive(Debug, thiserror::Error)]
pub enum ResourceCertificateDecodeError {
    #[error("{0}")]
    Parse(#[from] ResourceCertificateParseError),

    #[error("{0}")]
    Validate(#[from] ResourceCertificateProfileError),
}

pub type ResourceCertificateError = ResourceCertificateDecodeError;
