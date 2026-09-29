fn process_roa_with_issuer(
    file: &PackFile,
    issuer_ca_der: &[u8],
    issuer_ca: &ResourceCertificate,
    issuer_spki: &SubjectPublicKeyInfo<'_>,
    issuer_ca_rsync_uri: Option<&str>,
    crl_states: &mut std::collections::HashMap<String, IssuerCrlState>,
    issuer_resources_index: &IssuerResourcesIndex,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
    strict_cms_der: bool,
    strict_name: bool,
    resource_validation_mode: ResourceValidationMode,
    ta_constraints: Option<&crate::ta_constraints::TaConstraints>,
) -> Result<Vec<Vrp>, ObjectValidateError> {
    let roa = {
        let _span = timing
            .as_ref()
            .map(|t| t.span_phase("objects_roa_decode_and_validate_total"));
        RoaObject::decode_der_with_strict_options(
            file.bytes().map_err(ObjectValidateError::BytesLoad)?,
            strict_cms_der,
            strict_name,
        )?
    };
    roa.validate_embedded_ee_cert()?;
    roa.signed_object.verify()?;
    let ee = &roa.signed_object.signed_data.certificates[0];
    let crl_uri = choose_crl_uri_for_certificate(
        ee.resource_cert
            .tbs
            .extensions
            .crl_distribution_points_uris
            .as_ref(),
        crl_states,
    )?;
    let verified_crl = ensure_issuer_crl_verified(crl_uri, crl_states, issuer_ca_der)?;
    validate_signed_object_ee_cert_path_fast(
        ee,
        issuer_ca,
        issuer_spki,
        &verified_crl.crl,
        &verified_crl.revoked_serials,
        issuer_ca_rsync_uri,
        Some(crl_uri),
        validation_time,
    )?;
    let ee_vrs = validate_ee_resources_for_mode(
        &ee.resource_cert,
        issuer_effective_ip,
        issuer_effective_as,
        issuer_resources_index,
        resource_validation_mode,
    )?;
    if let Some(constraints) = ta_constraints {
        constraints.validate_ee_certificate(&ee.resource_cert)?;
    }
    roa_to_vrps_with_vrs(&roa, ee_vrs.ip.as_ref())
}

fn process_roa_with_issuer_parallel(
    file: &PackFile,
    issuer_ca_der: &[u8],
    issuer_ca: &ResourceCertificate,
    issuer_spki: &SubjectPublicKeyInfo<'_>,
    issuer_ca_rsync_uri: Option<&str>,
    crl_states: &Mutex<std::collections::HashMap<String, IssuerCrlState>>,
    issuer_resources_index: &IssuerResourcesIndex,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
    strict_cms_der: bool,
    strict_name: bool,
    resource_validation_mode: ResourceValidationMode,
    ta_constraints: Option<&crate::ta_constraints::TaConstraints>,
) -> Result<Vec<Vrp>, ObjectValidateError> {
    let roa = {
        let _span = timing
            .as_ref()
            .map(|t| t.span_phase("objects_roa_decode_and_validate_total"));
        RoaObject::decode_der_with_strict_options(
            file.bytes().map_err(ObjectValidateError::BytesLoad)?,
            strict_cms_der,
            strict_name,
        )?
    };
    roa.validate_embedded_ee_cert()?;
    roa.signed_object.verify()?;
    let ee = &roa.signed_object.signed_data.certificates[0];
    let (crl_uri, verified_crl) = {
        let mut states = crl_states.lock().expect("parallel issuer CRL state lock");
        let uri = choose_crl_uri_for_certificate(
            ee.resource_cert
                .tbs
                .extensions
                .crl_distribution_points_uris
                .as_ref(),
            &states,
        )?
        .to_string();
        let value = ensure_issuer_crl_verified(&uri, &mut states, issuer_ca_der)?;
        (uri, value)
    };
    validate_signed_object_ee_cert_path_fast(
        ee,
        issuer_ca,
        issuer_spki,
        &verified_crl.crl,
        &verified_crl.revoked_serials,
        issuer_ca_rsync_uri,
        Some(crl_uri.as_str()),
        validation_time,
    )?;
    let ee_vrs = validate_ee_resources_for_mode(
        &ee.resource_cert,
        issuer_effective_ip,
        issuer_effective_as,
        issuer_resources_index,
        resource_validation_mode,
    )?;
    if let Some(constraints) = ta_constraints {
        constraints.validate_ee_certificate(&ee.resource_cert)?;
    }
    roa_to_vrps_with_vrs(&roa, ee_vrs.ip.as_ref())
}

fn process_aspa_with_issuer(
    file: &PackFile,
    issuer_ca_der: &[u8],
    issuer_ca: &ResourceCertificate,
    issuer_spki: &SubjectPublicKeyInfo<'_>,
    issuer_ca_rsync_uri: Option<&str>,
    crl_states: &mut std::collections::HashMap<String, IssuerCrlState>,
    issuer_resources_index: &IssuerResourcesIndex,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
    strict_cms_der: bool,
    strict_name: bool,
    resource_validation_mode: ResourceValidationMode,
    ta_constraints: Option<&crate::ta_constraints::TaConstraints>,
) -> Result<AspaAttestation, ObjectValidateError> {
    let aspa = {
        let _span = timing
            .as_ref()
            .map(|t| t.span_phase("objects_aspa_decode_and_validate_total"));
        AspaObject::decode_der_with_strict_options(
            file.bytes().map_err(ObjectValidateError::BytesLoad)?,
            strict_cms_der,
            strict_name,
        )?
    };
    aspa.validate_embedded_ee_cert()?;
    aspa.signed_object.verify()?;
    let ee = &aspa.signed_object.signed_data.certificates[0];
    let crl_uri = choose_crl_uri_for_certificate(
        ee.resource_cert
            .tbs
            .extensions
            .crl_distribution_points_uris
            .as_ref(),
        crl_states,
    )?;
    let verified_crl = ensure_issuer_crl_verified(crl_uri, crl_states, issuer_ca_der)?;
    validate_signed_object_ee_cert_path_fast(
        ee,
        issuer_ca,
        issuer_spki,
        &verified_crl.crl,
        &verified_crl.revoked_serials,
        issuer_ca_rsync_uri,
        Some(crl_uri),
        validation_time,
    )?;
    let ee_vrs = validate_ee_resources_for_mode(
        &ee.resource_cert,
        issuer_effective_ip,
        issuer_effective_as,
        issuer_resources_index,
        resource_validation_mode,
    )?;
    if let Some(constraints) = ta_constraints {
        constraints.validate_ee_certificate(&ee.resource_cert)?;
    }
    validate_aspa_customer_in_vrs(&aspa, ee_vrs.asn.as_ref())?;
    Ok(AspaAttestation {
        customer_as_id: aspa.aspa.customer_as_id,
        provider_as_ids: aspa.aspa.provider_as_ids.clone(),
    })
}
