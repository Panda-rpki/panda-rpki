pub fn process_publication_point_for_issuer<P: PublicationPointData>(
    publication_point: &P,
    policy: &Policy,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
) -> ObjectsOutput {
    process_publication_point_for_issuer_with_ta_constraints(
        publication_point,
        policy,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        issuer_effective_ip,
        issuer_effective_as,
        validation_time,
        timing,
        None,
    )
}

pub fn process_publication_point_for_issuer_with_ta_constraints<P: PublicationPointData>(
    publication_point: &P,
    policy: &Policy,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
    ta_constraints: Option<&crate::ta_constraints::TaConstraints>,
) -> ObjectsOutput {
    let manifest_uri = publication_point.manifest_rsync_uri();
    let files = publication_point.files();
    let mut stats = ObjectsStats {
        roa_total: files
            .iter()
            .filter(|f| f.rsync_uri.ends_with(".roa"))
            .count(),
        aspa_total: files
            .iter()
            .filter(|f| f.rsync_uri.ends_with(".asa"))
            .count(),
        ..ObjectsStats::default()
    };
    let mut warnings = Vec::new();
    let mut audit = Vec::new();
    let empty =
        |stats: ObjectsStats, warnings: Vec<Warning>, audit: Vec<ObjectAuditEntry>| ObjectsOutput {
            vrps: Vec::new(),
            aspas: Vec::new(),
            router_keys: Vec::new(),
            warnings,
            stats,
            audit,
        };
    if let Err(error) = ManifestObject::decode_der_with_strict_options(
        publication_point.manifest_bytes(),
        policy.strict.cms_der,
        policy.strict.name,
    ) {
        stats.publication_point_dropped = true;
        warnings.push(
            Warning::new(format!(
                "dropping publication point: manifest decode failed: {error}"
            ))
            .with_rfc_refs(&[RfcRef("RFC 9286 §4"), RfcRef("RFC 9286 §6.6")])
            .with_context(manifest_uri),
        );
        return empty(stats, warnings, audit);
    }
    if let Some(warning) =
        ber_compatible_cms_warning(publication_point.manifest_bytes(), manifest_uri, "manifest")
    {
        warnings.push(warning);
    }
    let issuer_ca = match decode_resource_certificate_with_policy(issuer_ca_der, policy) {
        Ok(value) => value,
        Err(error) => {
            stats.publication_point_dropped = true;
            warnings.push(
                Warning::new(format!(
                    "dropping publication point: issuer CA decode failed: {error}"
                ))
                .with_rfc_refs(&[RfcRef("RFC 6487 §7.2"), RfcRef("RFC 5280 §6.1")])
                .with_context(manifest_uri),
            );
            return empty(stats, warnings, audit);
        }
    };
    let issuer_spki = match SubjectPublicKeyInfo::from_der(&issuer_ca.tbs.subject_public_key_info) {
        Ok(([], spki)) => spki,
        Ok((remaining, _)) => {
            stats.publication_point_dropped = true;
            warnings.push(
                Warning::new(format!(
                    "dropping publication point: issuer SPKI has {} trailing bytes",
                    remaining.len()
                ))
                .with_context(manifest_uri),
            );
            return empty(stats, warnings, audit);
        }
        Err(error) => {
            stats.publication_point_dropped = true;
            warnings.push(
                Warning::new(format!(
                    "dropping publication point: issuer SPKI parse failed: {error}"
                ))
                .with_context(manifest_uri),
            );
            return empty(stats, warnings, audit);
        }
    };
    let mut crl_states: std::collections::HashMap<String, IssuerCrlState> = match files
        .iter()
        .filter(|f| f.rsync_uri.ends_with(".crl"))
        .map(|file| {
            Ok((
                file.rsync_uri.clone(),
                IssuerCrlState::Pending {
                    bytes: file
                        .bytes_cloned()
                        .map_err(|e| format!("CRL bytes load failed: {e}"))?,
                },
            ))
        })
        .collect::<Result<_, String>>()
    {
        Ok(value) => value,
        Err(error) => {
            stats.publication_point_dropped = true;
            warnings.push(Warning::new(error).with_context(manifest_uri));
            return empty(stats, warnings, audit);
        }
    };
    let issuer_resources_index =
        build_issuer_resources_index(issuer_effective_ip, issuer_effective_as);
    if crl_states.is_empty() && (stats.roa_total > 0 || stats.aspa_total > 0) {
        stats.publication_point_dropped = true;
        warnings.push(
            Warning::new("dropping publication point: no CRL files in validated publication point")
                .with_category(WarningCategory::ManifestCrl)
                .with_rfc_refs(&[RfcRef("RFC 6487 §4.8.6"), RfcRef("RFC 9286 §7")])
                .with_context(manifest_uri),
        );
        return empty(stats, warnings, audit);
    }
    let mut vrps = Vec::new();
    let mut aspas = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if file.rsync_uri.ends_with(".roa") {
            let result = process_roa_with_issuer(
                file,
                issuer_ca_der,
                &issuer_ca,
                &issuer_spki,
                issuer_ca_rsync_uri,
                &mut crl_states,
                &issuer_resources_index,
                issuer_effective_ip,
                issuer_effective_as,
                validation_time,
                timing,
                policy.strict.cms_der,
                policy.strict.name,
                policy.resource_validation_mode,
                ta_constraints,
            );
            match result {
                Ok(mut values) => {
                    stats.roa_ok += 1;
                    vrps.append(&mut values);
                    audit.push(ObjectAuditEntry {
                        rsync_uri: file.rsync_uri.clone(),
                        sha256_hex: sha256_hex_from_32(&file.sha256),
                        kind: AuditObjectKind::Roa,
                        result: AuditObjectResult::Ok,
                        detail: None,
                    });
                    if let Some(warning) = ber_compatible_cms_warning_for_file(file, "ROA") {
                        warnings.push(warning);
                    }
                }
                Err(error) => match policy.signed_object_failure_policy {
                    SignedObjectFailurePolicy::DropObject => {
                        audit.push(ObjectAuditEntry {
                            rsync_uri: file.rsync_uri.clone(),
                            sha256_hex: sha256_hex_from_32(&file.sha256),
                            kind: AuditObjectKind::Roa,
                            result: AuditObjectResult::Error,
                            detail: Some(error.to_string()),
                        });
                        let mut refs = vec![RfcRef("RFC 6488 §3"), RfcRef("RFC 9582 §4-§5")];
                        refs.extend_from_slice(extra_rfc_refs_for_crl_selection(&error));
                        warnings.push(
                            Warning::new(format!(
                                "dropping invalid ROA: {}: {error}",
                                file.rsync_uri
                            ))
                            .with_rfc_refs(&refs)
                            .with_context(&file.rsync_uri),
                        );
                    }
                    SignedObjectFailurePolicy::DropPublicationPoint => {
                        stats.publication_point_dropped = true;
                        warnings.push(
                            Warning::new(format!(
                                "dropping publication point due to invalid ROA: {}: {error}",
                                file.rsync_uri
                            ))
                            .with_context(manifest_uri),
                        );
                        for later in files.iter().skip(index + 1) {
                            if later.rsync_uri.ends_with(".roa")
                                || later.rsync_uri.ends_with(".asa")
                            {
                                audit.push(ObjectAuditEntry { rsync_uri: later.rsync_uri.clone(), sha256_hex: sha256_hex_from_32(&later.sha256), kind: if later.rsync_uri.ends_with(".roa") { AuditObjectKind::Roa } else { AuditObjectKind::Aspa }, result: AuditObjectResult::Skipped, detail: Some("skipped due to signed_object_failure_policy=drop_publication_point".to_string()) });
                            }
                        }
                        return empty(stats, warnings, audit);
                    }
                },
            }
        } else if file.rsync_uri.ends_with(".asa") {
            match process_aspa_with_issuer(
                file,
                issuer_ca_der,
                &issuer_ca,
                &issuer_spki,
                issuer_ca_rsync_uri,
                &mut crl_states,
                &issuer_resources_index,
                issuer_effective_ip,
                issuer_effective_as,
                validation_time,
                timing,
                policy.strict.cms_der,
                policy.strict.name,
                policy.resource_validation_mode,
                ta_constraints,
            ) {
                Ok(attestation) => {
                    stats.aspa_ok += 1;
                    aspas.push(attestation);
                    audit.push(ObjectAuditEntry {
                        rsync_uri: file.rsync_uri.clone(),
                        sha256_hex: sha256_hex_from_32(&file.sha256),
                        kind: AuditObjectKind::Aspa,
                        result: AuditObjectResult::Ok,
                        detail: None,
                    });
                    if let Some(warning) = ber_compatible_cms_warning_for_file(file, "ASPA") {
                        warnings.push(warning);
                    }
                }
                Err(error) => match policy.signed_object_failure_policy {
                    SignedObjectFailurePolicy::DropObject => {
                        audit.push(ObjectAuditEntry {
                            rsync_uri: file.rsync_uri.clone(),
                            sha256_hex: sha256_hex_from_32(&file.sha256),
                            kind: AuditObjectKind::Aspa,
                            result: AuditObjectResult::Error,
                            detail: Some(error.to_string()),
                        });
                        warnings.push(
                            Warning::new(format!(
                                "dropping invalid ASPA: {}: {error}",
                                file.rsync_uri
                            ))
                            .with_context(&file.rsync_uri),
                        );
                    }
                    SignedObjectFailurePolicy::DropPublicationPoint => {
                        stats.publication_point_dropped = true;
                        warnings.push(
                            Warning::new(format!(
                                "dropping publication point due to invalid ASPA: {}: {error}",
                                file.rsync_uri
                            ))
                            .with_context(manifest_uri),
                        );
                        return empty(stats, warnings, audit);
                    }
                },
            }
        }
    }
    ObjectsOutput {
        vrps,
        aspas,
        router_keys: Vec::new(),
        warnings,
        stats,
        audit,
    }
}
