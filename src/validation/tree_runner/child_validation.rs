fn is_non_router_certificate(err: &BgpsecRouterCertificatePathError) -> bool {
    matches!(
        err,
        BgpsecRouterCertificatePathError::Decode(BgpsecRouterCertificateDecodeError::Validate(
            BgpsecRouterCertificateProfileError::NotEe
                | BgpsecRouterCertificateProfileError::MissingExtendedKeyUsage
                | BgpsecRouterCertificateProfileError::MissingBgpsecRouterEku
        ))
    )
}

fn validate_subordinate_ca_cert_with_issuer(
    child_ca_der: &[u8],
    child_ca: crate::model::rc::ResourceCertificate,
    issuer_ca_der: &[u8],
    issuer_ca: &crate::model::rc::ResourceCertificate,
    issuer_spki: &SubjectPublicKeyInfo<'_>,
    issuer_crl_uri: &str,
    crl_states: &mut HashMap<String, IssuerCrlState>,
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    issuer_resources_index: &IssuerEffectiveResourcesIndex,
    validation_time: time::OffsetDateTime,
    resource_validation_mode: ResourceValidationMode,
) -> Result<ValidatedSubordinateCaLite, CaPathError> {
    let verified_crl = ensure_issuer_crl_verified(issuer_crl_uri, crl_states, issuer_ca_der)?;
    validate_subordinate_ca_cert_with_prevalidated_issuer_and_resources(
        child_ca_der,
        child_ca,
        issuer_ca,
        issuer_spki,
        &verified_crl.crl,
        &verified_crl.revoked_serials,
        issuer_ca_rsync_uri,
        issuer_crl_uri,
        issuer_effective_ip,
        issuer_effective_as,
        issuer_resources_index,
        validation_time,
        resource_validation_mode,
    )
}
