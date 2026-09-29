// CMS signed-object model types and parse/validation errors.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EeKeyUsageSummary {
    DigitalSignatureOnly,
    Missing,
    NotCritical,
    InvalidBits,
    ParseError(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEeCertificate {
    pub raw_der: Vec<u8>,
    pub subject_key_identifier: Vec<u8>,
    pub spki_der: Vec<u8>,
    pub rsa_public_modulus: Vec<u8>,
    pub rsa_public_exponent: Vec<u8>,
    pub tbs_certificate_der: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub key_usage_summary: EeKeyUsageSummary,
    pub sia_signed_object_uris: Vec<String>,
    pub resource_cert: ResourceCertificate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpkiSignedObject {
    pub raw_der: Vec<u8>,
    pub content_info_content_type: String,
    pub signed_data: SignedDataProfiled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDataProfiled {
    pub version: u32,
    pub digest_algorithms: Vec<String>,
    pub encap_content_info: EncapsulatedContentInfo,
    pub certificates: Vec<ResourceEeCertificate>,
    pub crls_present: bool,
    pub signer_infos: Vec<SignerInfoProfiled>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulatedContentInfo {
    pub econtent_type: String,
    pub econtent: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerInfoProfiled {
    pub version: u32,
    pub sid_ski: Vec<u8>,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    pub signed_attrs: SignedAttrsProfiled,
    pub unsigned_attrs_present: bool,
    pub signature: Vec<u8>,
    pub signed_attrs_der_for_signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedAttrsProfiled {
    pub content_type: String,
    pub message_digest: Vec<u8>,
    pub signing_time: Asn1TimeUtc,
    pub other_attrs_present: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpkiSignedObjectParsed {
    pub raw_der: Vec<u8>,
    pub content_info_content_type: String,
    pub signed_data: SignedDataParsed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedDataParsed {
    pub version: u64,
    pub digest_algorithms: Vec<AlgorithmIdentifierParsed>,
    pub encap_content_info: EncapsulatedContentInfoParsed,
    pub certificates: Option<Vec<Vec<u8>>>,
    pub crls_present: bool,
    pub signer_infos: Vec<SignerInfoParsed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AlgorithmIdentifierParsed {
    pub oid: String,
    pub params_ok: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncapsulatedContentInfoParsed {
    pub econtent_type: String,
    pub econtent: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerInfoParsed {
    pub version: u64,
    pub sid: SignerIdentifierParsed,
    pub digest_algorithm: AlgorithmIdentifierParsed,
    pub signature_algorithm: AlgorithmIdentifierParsed,
    pub signed_attrs_content: Option<Vec<u8>>,
    pub signed_attrs_der_for_signature: Option<Vec<u8>>,
    pub unsigned_attrs_present: bool,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerIdentifierParsed {
    SubjectKeyIdentifier(Vec<u8>),
    Other,
}

#[derive(Debug, thiserror::Error)]
pub enum SignedObjectParseError {
    #[error("DER parse error: {0} (RFC 6488 §2; RFC 6488 §3(1l); RFC 5652 §3/§5)")]
    Parse(String),

    #[error("trailing bytes after DER object: {0} bytes (DER; RFC 6488 §3(1l))")]
    TrailingBytes(usize),
}

#[derive(Debug, thiserror::Error)]
pub enum SignedObjectValidateError {
    #[error(
        "ContentInfo.contentType must be SignedData ({OID_SIGNED_DATA}), got {0} (RFC 6488 §3(1a); RFC 5652 §3)"
    )]
    InvalidContentInfoContentType(String),

    #[error(
        "SignedData.version must be 3, got {0} (RFC 6488 §2.1.1; RFC 6488 §3(1b); RFC 5652 §5.1)"
    )]
    InvalidSignedDataVersion(u64),

    #[error(
        "SignedData.digestAlgorithms must contain exactly one AlgorithmIdentifier, got {0} (RFC 6488 §2.1.2; RFC 6488 §3(1b); RFC 5652 §5.1)"
    )]
    InvalidDigestAlgorithmsCount(usize),

    #[error(
        "digest algorithm must be id-sha256 ({OID_SHA256}), got {0} (RFC 6488 §2.1.2; RFC 6488 §3(1b); RFC 7935 §2)"
    )]
    InvalidDigestAlgorithm(String),

    #[error("SignedData.certificates MUST be present (RFC 6488 §3(1c); RFC 5652 §5.1)")]
    CertificatesMissing,

    #[error(
        "SignedData.certificates must contain exactly one EE certificate, got {0} (RFC 6488 §3(1c))"
    )]
    InvalidCertificatesCount(usize),

    #[error("SignedData.crls MUST be omitted (RFC 6488 §3(1d))")]
    CrlsPresent,

    #[error(
        "SignedData.signerInfos must contain exactly one SignerInfo, got {0} (RFC 6488 §2.1; RFC 6488 §3(1e); RFC 5652 §5.1)"
    )]
    InvalidSignerInfosCount(usize),

    #[error("SignerInfo.version must be 3, got {0} (RFC 6488 §3(1e); RFC 5652 §5.3)")]
    InvalidSignerInfoVersion(u64),

    #[error("SignerInfo.sid must be subjectKeyIdentifier [0] (RFC 6488 §3(1c); RFC 5652 §5.3)")]
    InvalidSignerIdentifier,

    #[error(
        "SignerInfo.digestAlgorithm must be id-sha256 ({OID_SHA256}), got {0} (RFC 6488 §3(1j); RFC 7935 §2)"
    )]
    InvalidSignerInfoDigestAlgorithm(String),

    #[error("SignerInfo.signedAttrs MUST be present (RFC 9589 §4; RFC 6488 §3(1f))")]
    SignedAttrsMissing,

    #[error("SignerInfo.unsignedAttrs MUST be omitted (RFC 6488 §3(1i))")]
    UnsignedAttrsPresent,

    #[error(
        "SignerInfo.signatureAlgorithm must be rsaEncryption ({OID_RSA_ENCRYPTION}) or \
sha256WithRSAEncryption ({OID_SHA256_WITH_RSA_ENCRYPTION}), got {0} (RFC 6488 §3(1k); RFC 7935 §2)"
    )]
    InvalidSignatureAlgorithm(String),

    #[error(
        "SignerInfo.signatureAlgorithm parameters must be absent or NULL (RFC 5280 §4.1.1.2; RFC 7935 §2)"
    )]
    InvalidSignatureAlgorithmParameters,

    #[error("signedAttrs contains unsupported attribute OID {0} (RFC 9589 §4; RFC 6488 §2.1.6.4)")]
    UnsupportedSignedAttribute(String),

    #[error("signedAttrs contains duplicate attribute OID {0} (RFC 6488 §2.1.6.4; RFC 9589 §4)")]
    DuplicateSignedAttribute(String),

    #[error("signedAttrs parse error: {0} (RFC 5652 §5.3; RFC 6488 §3(1f); RFC 9589 §4)")]
    SignedAttrsParse(String),

    #[error(
        "signedAttrs attribute {oid} attrValues must contain exactly one value, got {count} (RFC 6488 §2.1.6.4; RFC 5652 §5.3)"
    )]
    InvalidSignedAttributeValuesCount { oid: String, count: usize },

    #[error(
        "signedAttrs missing content-type attribute (RFC 9589 §4; RFC 5652 §11.1; RFC 6488 §2.1.6.4)"
    )]
    SignedAttrsContentTypeMissing,

    #[error(
        "signedAttrs missing message-digest attribute (RFC 9589 §4; RFC 5652 §11.2; RFC 6488 §2.1.6.4)"
    )]
    SignedAttrsMessageDigestMissing,

    #[error(
        "signedAttrs missing signing-time attribute (RFC 9589 §4; RFC 5652 §11.3; RFC 6488 §2.1.6.4)"
    )]
    SignedAttrsSigningTimeMissing,

    #[error(
        "signedAttrs.content-type attrValues must equal eContentType ({econtent_type}), got {attr_content_type} (RFC 6488 §3(1h); RFC 9589 §4)"
    )]
    ContentTypeAttrMismatch {
        econtent_type: String,
        attr_content_type: String,
    },

    #[error("EncapsulatedContentInfo.eContent MUST be present (RFC 6488 §2.1.3; RFC 5652 §5.2)")]
    EContentMissing,

    #[error(
        "signedAttrs.message-digest does not match SHA-256(eContent) (RFC 6488 §3(1f); RFC 5652 §11.2)"
    )]
    MessageDigestMismatch,

    #[error("EE certificate parse error: {0} (RFC 6488 §3(1c); RFC 6487 §4)")]
    EeCertificateParse(String),

    #[error(
        "EE certificate missing SubjectKeyIdentifier extension (RFC 6488 §3(1c); RFC 6487 §4.8.2)"
    )]
    EeCertificateMissingSki,

    #[error(
        "EE certificate missing SubjectInfoAccess extension ({OID_SUBJECT_INFO_ACCESS}) (RFC 6487 §4.8.8.2)"
    )]
    EeCertificateMissingSia,

    #[error(
        "EE certificate SIA missing id-ad-signedObject access method ({OID_AD_SIGNED_OBJECT}) (RFC 6487 §4.8.8.2)"
    )]
    EeCertificateMissingSignedObjectSia,

    #[error(
        "EE certificate SIA id-ad-signedObject accessLocation must be a URI (RFC 6487 §4.8.8.2; RFC 5280 §4.2.2.2)"
    )]
    EeCertificateSignedObjectSiaNotUri,

    #[error(
        "EE certificate SIA id-ad-signedObject must include at least one rsync:// URI (RFC 6487 §4.8.8.2)"
    )]
    EeCertificateSignedObjectSiaNoRsync,

    #[error(
        "SignerInfo.sid SKI does not match EE certificate SKI (RFC 6488 §3(1c); RFC 5652 §5.3)"
    )]
    SidSkiMismatch,

    #[error(
        "invalid signing-time attribute value (expected UTCTime or GeneralizedTime) (RFC 5652 §11.3; RFC 9589 §4)"
    )]
    InvalidSigningTimeValue,
}

#[derive(Debug, thiserror::Error)]
pub enum SignedObjectDecodeError {
    #[error("SignedObject parse error: {0}")]
    Parse(#[from] SignedObjectParseError),

    #[error("SignedObject validate error: {0}")]
    Validate(#[from] SignedObjectValidateError),
}

#[derive(Debug, thiserror::Error)]
pub enum SignedObjectVerifyError {
    #[error("EE SubjectPublicKeyInfo parse error: {0} (RFC 5280 §4.1.2.7)")]
    EeSpkiParse(String),

    #[error("trailing bytes after EE SubjectPublicKeyInfo DER: {0} bytes (DER; RFC 5280 §4.1.2.7)")]
    EeSpkiTrailingBytes(usize),

    #[error("unsupported EE public key algorithm (only RSA is supported) (RFC 7935 §2)")]
    UnsupportedEePublicKeyAlgorithm,

    #[error("EE RSA public exponent invalid (RFC 8017 §A.1.1; RFC 7935 §2)")]
    InvalidEeRsaExponent,

    #[error("signature verification failed (RFC 6488 §3(2)-(3); RFC 5652 §5.3; RFC 7935 §2)")]
    InvalidSignature,
}
