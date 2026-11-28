// Fresh child-certificate and router-certificate validation for one
// publication-point snapshot.  The CRL map below is deliberately scoped to
// this call: it only avoids decoding the same CRL twice within one snapshot.

fn discover_children_from_fresh_snapshot_with_audit_with_issuer_der<P: PublicationPointData>(
    issuer: &CaInstanceHandle,
    issuer_ca_der: &[u8],
    publication_point: &P,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
    policy: &Policy,
) -> Result<ChildDiscoveryOutput, String> {
    let locked_files = publication_point.files();
    let issuer_ca = match crate::model::rc::ResourceCertificate::decode_der(issuer_ca_der) {
        Ok(ca) => {
            match ca.validate_rfc6487_profile(crate::model::rc::ResourceCertificateRole::Ca) {
                Ok(()) => Some(ca),
                Err(error) => {
                    crate::logging::emit(
                        crate::logging::Level::Debug,
                        "issuer_ca_profile_error",
                        || serde_json::json!({"error": error.to_string()}),
                    );
                    None
                }
            }
        }
        Err(error) => {
            crate::logging::emit(
                crate::logging::Level::Debug,
                "issuer_ca_decode_error",
                || serde_json::json!({"error": error.to_string()}),
            );
            None
        }
    };
    let issuer_spki = issuer_ca
        .as_ref()
        .and_then(|ca| SubjectPublicKeyInfo::from_der(&ca.tbs.subject_public_key_info).ok())
        .and_then(|(remaining, spki)| remaining.is_empty().then_some(spki));

    let mut crl_states: HashMap<String, IssuerCrlState> = locked_files
        .iter()
        .filter(|file| file.rsync_uri.ends_with(".crl"))
        .map(|file| {
            let bytes = file
                .bytes_cloned()
                .map_err(|error| format!("snapshot CRL bytes load failed: {error}"))?;
            Ok((file.rsync_uri.clone(), IssuerCrlState::Pending { bytes }))
        })
        .collect::<Result<_, String>>()?;

    let issuer_resources_index = IssuerEffectiveResourcesIndex::from_effective_resources(
        issuer.effective_ip_resources.as_ref(),
        issuer.effective_as_resources.as_ref(),
    )
    .map_err(|error| format!("build issuer effective resources index failed: {error}"))?;

    let mut children = Vec::new();
    let mut audits = Vec::new();
    let mut router_keys = Vec::new();
    let mut ca_ok = 0u64;
    let mut ca_error = 0u64;
    let mut router_ok = 0u64;
    let mut router_error = 0u64;
    let mut uri_errors = 0u64;
    let mut decode_nanos = 0u64;
    let mut validate_nanos = 0u64;
    let mut uri_nanos = 0u64;
    let mut child_load_nanos = 0u64;
    let mut child_load_count = 0u64;

    for file in locked_files
        .iter()
        .filter(|file| file.rsync_uri.ends_with(".cer"))
    {
        let child_der = load_child_certificate_der_for_discovery(
            file,
            &mut child_load_nanos,
            &mut child_load_count,
        )?;
        let decode_started = std::time::Instant::now();
        let child_cert = match crate::model::rc::ResourceCertificate::decode_der(child_der) {
            Ok(value) => value,
            Err(error) => {
                ca_error = ca_error.saturating_add(1);
                audits.push(ObjectAuditEntry {
                    rsync_uri: file.rsync_uri.clone(),
                    sha256_hex: sha256_hex_from_32(&file.sha256),
                    kind: AuditObjectKind::Certificate,
                    result: AuditObjectResult::Error,
                    detail: Some(format!("child certificate decode failed: {error}")),
                });
                continue;
            }
        };
        decode_nanos = decode_nanos.saturating_add(
            decode_started
                .elapsed()
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64,
        );
        let issuer_crl_uri = match select_issuer_crl_uri_for_child(&child_cert, &crl_states) {
            Ok(uri) => uri.to_string(),
            Err(error) => {
                ca_error = ca_error.saturating_add(1);
                audits.push(ObjectAuditEntry {
                    rsync_uri: file.rsync_uri.clone(),
                    sha256_hex: sha256_hex_from_32(&file.sha256),
                    kind: AuditObjectKind::Certificate,
                    result: AuditObjectResult::Error,
                    detail: Some(format!("cannot select issuer CRL: {error}")),
                });
                continue;
            }
        };
        let (Some(issuer_ca), Some(issuer_spki)) = (issuer_ca.as_ref(), issuer_spki.as_ref())
        else {
            ca_error = ca_error.saturating_add(1);
            audits.push(ObjectAuditEntry {
                rsync_uri: file.rsync_uri.clone(),
                sha256_hex: sha256_hex_from_32(&file.sha256),
                kind: AuditObjectKind::Certificate,
                result: AuditObjectResult::Error,
                detail: Some("issuer CA or SubjectPublicKeyInfo validation failed".to_string()),
            });
            continue;
        };

        let validate_started = std::time::Instant::now();
        let validated = match validate_subordinate_ca_cert_with_issuer(
            child_der,
            child_cert,
            issuer_ca_der,
            issuer_ca,
            issuer_spki,
            &issuer_crl_uri,
            &mut crl_states,
            issuer.ca_certificate_rsync_uri.as_deref(),
            issuer.effective_ip_resources.as_ref(),
            issuer.effective_as_resources.as_ref(),
            &issuer_resources_index,
            validation_time,
            policy.resource_validation_mode,
        ) {
            Ok(value) => value,
            Err(CaPathError::ChildNotCa) => {
                let router_result = match ensure_issuer_crl_verified(
                    &issuer_crl_uri,
                    &mut crl_states,
                    issuer_ca_der,
                ) {
                    Ok(verified_crl) => {
                        BgpsecRouterCertificate::validate_path_with_prevalidated_issuer(
                            child_der,
                            issuer_ca,
                            issuer_spki,
                            &verified_crl.crl,
                            &verified_crl.revoked_serials,
                            issuer.ca_certificate_rsync_uri.as_deref(),
                            Some(issuer_crl_uri.as_str()),
                            validation_time,
                        )
                    }
                    Err(error) => {
                        router_error = router_error.saturating_add(1);
                        audits.push(ObjectAuditEntry {
                            rsync_uri: file.rsync_uri.clone(),
                            sha256_hex: sha256_hex_from_32(&file.sha256),
                            kind: AuditObjectKind::RouterCertificate,
                            result: AuditObjectResult::Error,
                            detail: Some(format!(
                                "router certificate issuer CRL validation failed: {error}"
                            )),
                        });
                        continue;
                    }
                };
                match router_result {
                    Ok(router) => {
                        if let Some(constraints) = policy.ta_constraints.for_tal(&issuer.tal_id)
                            && let Err(error) =
                                constraints.validate_ee_certificate(&router.resource_cert)
                        {
                            router_error = router_error.saturating_add(1);
                            audits.push(ObjectAuditEntry {
                                rsync_uri: file.rsync_uri.clone(),
                                sha256_hex: sha256_hex_from_32(&file.sha256),
                                kind: AuditObjectKind::RouterCertificate,
                                result: AuditObjectResult::Error,
                                detail: Some(format!(
                                    "router certificate violates TA constraints: {error}"
                                )),
                            });
                            continue;
                        }
                        let asns = match router_asns_for_resource_mode(
                            &router.asns,
                            issuer.effective_as_resources.as_ref(),
                            policy.resource_validation_mode,
                        ) {
                            Ok(asns) => asns,
                            Err(error) => {
                                router_error = router_error.saturating_add(1);
                                audits.push(ObjectAuditEntry {
                                    rsync_uri: file.rsync_uri.clone(),
                                    sha256_hex: sha256_hex_from_32(&file.sha256),
                                    kind: AuditObjectKind::RouterCertificate,
                                    result: AuditObjectResult::Error,
                                    detail: Some(error),
                                });
                                continue;
                            }
                        };
                        let source_hash = sha256_hex_from_32(&file.sha256);
                        let until = PackTime::from_utc_offset_datetime(
                            router.resource_cert.tbs.validity_not_after,
                        );
                        for as_id in asns {
                            router_keys.push(RouterKeyPayload {
                                as_id,
                                ski: router.subject_key_identifier.clone(),
                                spki_der: router.spki_der.clone(),
                                source_object_uri: file.rsync_uri.clone(),
                                source_object_hash: source_hash.clone(),
                                source_ee_cert_hash: source_hash.clone(),
                                item_effective_until: until.clone(),
                            });
                        }
                        router_ok = router_ok.saturating_add(1);
                        audits.push(ObjectAuditEntry {
                            rsync_uri: file.rsync_uri.clone(),
                            sha256_hex: source_hash,
                            kind: AuditObjectKind::RouterCertificate,
                            result: AuditObjectResult::Ok,
                            detail: Some(
                                "validated BGPsec router certificate (RFC 8209)".to_string(),
                            ),
                        });
                    }
                    Err(error) if is_non_router_certificate(&error) => {
                        audits.push(ObjectAuditEntry {
                            rsync_uri: file.rsync_uri.clone(),
                            sha256_hex: sha256_hex_from_32(&file.sha256),
                            kind: AuditObjectKind::Certificate,
                            result: AuditObjectResult::Skipped,
                            detail: Some(
                                "certificate is neither a CA nor a BGPsec router certificate"
                                    .to_string(),
                            ),
                        });
                    }
                    Err(error) => {
                        router_error = router_error.saturating_add(1);
                        audits.push(ObjectAuditEntry {
                            rsync_uri: file.rsync_uri.clone(),
                            sha256_hex: sha256_hex_from_32(&file.sha256),
                            kind: AuditObjectKind::RouterCertificate,
                            result: AuditObjectResult::Error,
                            detail: Some(format!("router certificate validation failed: {error}")),
                        });
                    }
                }
                continue;
            }
            Err(error) => {
                ca_error = ca_error.saturating_add(1);
                audits.push(ObjectAuditEntry {
                    rsync_uri: file.rsync_uri.clone(),
                    sha256_hex: sha256_hex_from_32(&file.sha256),
                    kind: AuditObjectKind::Certificate,
                    result: AuditObjectResult::Error,
                    detail: Some(format!("child CA validation failed: {error}")),
                });
                continue;
            }
        };
        validate_nanos = validate_nanos.saturating_add(
            validate_started
                .elapsed()
                .as_nanos()
                .min(u128::from(u64::MAX)) as u64,
        );

        let uri_started = std::time::Instant::now();
        let uris = match ca_instance_uris_from_ca_certificate(&validated.child_ca) {
            Ok(uris) => uris,
            Err(error) => {
                uri_errors = uri_errors.saturating_add(1);
                audits.push(ObjectAuditEntry {
                    rsync_uri: file.rsync_uri.clone(),
                    sha256_hex: sha256_hex_from_32(&file.sha256),
                    kind: AuditObjectKind::Certificate,
                    result: AuditObjectResult::Error,
                    detail: Some(format!("CA instance URI discovery failed: {error}")),
                });
                continue;
            }
        };
        uri_nanos = uri_nanos
            .saturating_add(uri_started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
        let child_ski = validated
            .child_ca
            .tbs
            .extensions
            .subject_key_identifier
            .clone();
        let child_hash = sha256_hex_from_32(&file.sha256);
        children.push(DiscoveredChildCaInstance {
            handle: CaInstanceHandle {
                anchor_namespace: issuer.anchor_namespace,
                depth: 0,
                tal_id: issuer.tal_id.clone(),
                parent_manifest_rsync_uri: Some(issuer.manifest_rsync_uri.clone()),
                ca_certificate: CaCertificateRef::inline_der(child_der.to_vec()),
                ca_certificate_rsync_uri: Some(file.rsync_uri.clone()),
                effective_ip_resources: validated.effective_ip_resources.clone(),
                effective_as_resources: validated.effective_as_resources.clone(),
                rsync_base_uri: uris.rsync_base_uri.clone(),
                manifest_rsync_uri: uris.manifest_rsync_uri.clone(),
                manifest_sia_uris: uris.manifest_sia_uris.clone(),
                publication_point_rsync_uri: uris.publication_point_rsync_uri.clone(),
                rrdp_notification_uri: uris.rrdp_notification_uri.clone(),
            },
            discovered_from: DiscoveredFrom {
                parent_manifest_rsync_uri: issuer.manifest_rsync_uri.clone(),
                child_ca_certificate_rsync_uri: file.rsync_uri.clone(),
                child_ca_certificate_sha256_hex: child_hash.clone(),
            },
            child_entry_projection: child_ski
                .as_ref()
                .map(|ski| DiscoveredChildEntryProjection {
                    child_ski: hex::encode(ski),
                }),
        });
        ca_ok = ca_ok.saturating_add(1);
        audits.push(ObjectAuditEntry {
            rsync_uri: file.rsync_uri.clone(),
            sha256_hex: child_hash,
            kind: AuditObjectKind::Certificate,
            result: AuditObjectResult::Ok,
            detail: Some("validated subordinate CA certificate; enqueued CA instance".to_string()),
        });
    }

    if let Some(timing) = timing {
        timing.record_count(
            "child_cer_seen",
            locked_files
                .iter()
                .filter(|file| file.rsync_uri.ends_with(".cer"))
                .count() as u64,
        );
        timing.record_count("child_ca_ok", ca_ok);
        timing.record_count("child_ca_error", ca_error);
        timing.record_count("child_router_ok", router_ok);
        timing.record_count("child_router_error", router_error);
        timing.record_count("child_uri_discovery_error", uri_errors);
        timing.record_phase_nanos("child_decode_certificate_total", decode_nanos);
        timing.record_phase_nanos("child_validate_subordinate_total", validate_nanos);
        timing.record_phase_nanos("child_ca_instance_uri_discovery_total", uri_nanos);
        timing.record_phase_nanos("child_certificate_der_load_total", child_load_nanos);
        timing.record_count("child_certificate_der_load_count", child_load_count);
    }
    Ok(ChildDiscoveryOutput {
        children,
        audits,
        router_keys,
    })
}
