impl ParallelObjectsStage {
    pub(crate) fn append_roa_tasks_to(
        &self,
        pending: &mut std::collections::VecDeque<OwnedRoaTask>,
    ) {
        self.extend_roa_tasks(|task| pending.push_back(task));
    }

    fn extend_roa_tasks<F>(&self, mut push: F)
    where
        F: FnMut(OwnedRoaTask),
    {
        let shared = self.shared.clone();
        for index in &self.roa_task_indices {
            push(OwnedRoaTask {
                publication_point_id: self.publication_point_id,
                index: *index,
                shared: shared.clone(),
                validation_time: self.validation_time,
                strict_cms_der: self.strict_cms_der,
                strict_name: self.strict_name,
                submitted_at: None,
            });
        }
    }

    pub(crate) fn roa_task_count(&self) -> usize {
        self.roa_task_indices.len()
    }

    pub(crate) fn aspa_task_count(&self) -> usize {
        self.stats.aspa_total
    }

    pub(crate) fn locked_file_count(&self) -> usize {
        self.shared.locked_files.len()
    }
}

pub(crate) fn prepare_publication_point_for_parallel_roa_and_ta_constraints<
    P: PublicationPointData,
>(
    publication_point_id: u64,
    publication_point: &P,
    policy: &Policy,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    ta_constraints: Option<Arc<crate::ta_constraints::TaConstraints>>,
) -> ParallelObjectsPrepare {
    let manifest_uri = publication_point.manifest_rsync_uri();
    let locked_files = publication_point.files();
    let mut stats = ObjectsStats {
        roa_total: locked_files
            .iter()
            .filter(|f| f.rsync_uri.ends_with(".roa"))
            .count(),
        aspa_total: locked_files
            .iter()
            .filter(|f| f.rsync_uri.ends_with(".asa"))
            .count(),
        ..ObjectsStats::default()
    };
    let mut warnings = Vec::new();
    let audit = Vec::new();
    let empty = |stats: ObjectsStats, warnings: Vec<Warning>| ObjectsOutput {
        vrps: Vec::new(),
        aspas: Vec::new(),
        router_keys: Vec::new(),
        warnings,
        stats,
        audit: Vec::new(),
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
        return ParallelObjectsPrepare::Complete(empty(stats, warnings));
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
            return ParallelObjectsPrepare::Complete(empty(stats, warnings));
        }
    };
    let issuer_spki_der = issuer_ca.tbs.subject_public_key_info.clone();
    match SubjectPublicKeyInfo::from_der(&issuer_spki_der) {
        Ok(([], _)) => {}
        Ok((remaining, _)) => {
            stats.publication_point_dropped = true;
            warnings.push(
                Warning::new(format!(
                    "dropping publication point: issuer SPKI has {} trailing bytes",
                    remaining.len()
                ))
                .with_context(manifest_uri),
            );
            return ParallelObjectsPrepare::Complete(empty(stats, warnings));
        }
        Err(error) => {
            stats.publication_point_dropped = true;
            warnings.push(
                Warning::new(format!(
                    "dropping publication point: issuer SPKI parse failed: {error}"
                ))
                .with_context(manifest_uri),
            );
            return ParallelObjectsPrepare::Complete(empty(stats, warnings));
        }
    }
    let crl_states = locked_files
        .iter()
        .filter(|file| file.rsync_uri.ends_with(".crl"))
        .filter_map(|file| {
            file.bytes_cloned()
                .ok()
                .map(|bytes| (file.rsync_uri.clone(), IssuerCrlState::Pending { bytes }))
        })
        .collect::<HashMap<_, _>>();
    if crl_states.is_empty() && (stats.roa_total > 0 || stats.aspa_total > 0) {
        stats.publication_point_dropped = true;
        warnings.push(
            Warning::new("dropping publication point: no CRL files in validated publication point")
                .with_category(WarningCategory::ManifestCrl)
                .with_rfc_refs(&[RfcRef("RFC 6487 §4.8.6"), RfcRef("RFC 9286 §7")])
                .with_context(manifest_uri),
        );
        return ParallelObjectsPrepare::Complete(empty(stats, warnings));
    }
    let roa_task_indices = locked_files
        .iter()
        .enumerate()
        .filter_map(|(index, file)| file.rsync_uri.ends_with(".roa").then_some(index))
        .collect::<Vec<_>>();
    ParallelObjectsPrepare::Staged(ParallelObjectsStage {
        publication_point_id,
        shared: Arc::new(RoaTaskShared {
            locked_files: Arc::<[PackFile]>::from(locked_files.to_vec()),
            issuer_ca_der: Arc::<[u8]>::from(issuer_ca_der.to_vec()),
            issuer_ca: Arc::new(issuer_ca),
            issuer_spki_der: Arc::<[u8]>::from(issuer_spki_der),
            issuer_ca_rsync_uri: issuer_ca_rsync_uri.map(Arc::<str>::from),
            crl_states: Arc::new(Mutex::new(crl_states)),
            issuer_resources_index: Arc::new(build_issuer_resources_index(
                issuer_effective_ip,
                issuer_effective_as,
            )),
            issuer_effective_ip: issuer_effective_ip.cloned().map(Arc::new),
            issuer_effective_as: issuer_effective_as.cloned().map(Arc::new),
            resource_validation_mode: policy.resource_validation_mode,
            ta_constraints,
        }),
        validation_time,
        strict_cms_der: policy.strict.cms_der,
        strict_name: policy.strict.name,
        roa_task_indices,
        ready_roa_results: Vec::new(),
        warnings,
        stats,
        audit,
    })
}

pub(crate) fn reduce_parallel_roa_stage(
    stage: ParallelObjectsStage,
    mut roa_results: Vec<RoaTaskResult>,
    timing: Option<&TimingHandle>,
) -> Result<ObjectsOutput, String> {
    roa_results.extend(stage.ready_roa_results);
    roa_results.sort_by_key(|result| result.index);
    let mut result_iter = roa_results.into_iter().peekable();
    let shared = stage.shared.clone();
    let strict_cms_der = stage.strict_cms_der;
    let strict_name = stage.strict_name;
    let issuer_spki = SubjectPublicKeyInfo::from_der(shared.issuer_spki_der.as_ref())
        .map_err(|error| error.to_string())?
        .1;
    let mut stats = stage.stats;
    let mut warnings = stage.warnings;
    let mut audit = stage.audit;
    let mut vrps = Vec::new();
    let mut aspas = Vec::new();
    let mut crl_states = shared
        .crl_states
        .lock()
        .map_err(|_| "issuer CRL state lock poisoned")?;
    for (index, file) in shared.locked_files.iter().enumerate() {
        if file.rsync_uri.ends_with(".roa") {
            let result = match result_iter.peek() {
                Some(result) if result.index == index => result_iter.next().expect("peeked result"),
                Some(result) => {
                    return Err(format!(
                        "unexpected ROA task result index {} while reducing {}",
                        result.index, file.rsync_uri
                    ));
                }
                None => return Err(format!("missing ROA task result for {}", file.rsync_uri)),
            };
            match result.outcome {
                Ok(mut output) => {
                    stats.roa_ok += 1;
                    vrps.append(&mut output.vrps);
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
                Err(error) => {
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
                        Warning::new(format!("dropping invalid ROA: {}: {error}", file.rsync_uri))
                            .with_category(WarningCategory::ObjectValidation)
                            .with_rfc_refs(&refs)
                            .with_context(&file.rsync_uri),
                    );
                }
            }
        } else if file.rsync_uri.ends_with(".asa") {
            match process_aspa_with_issuer(
                file,
                shared.issuer_ca_der.as_ref(),
                shared.issuer_ca.as_ref(),
                &issuer_spki,
                shared.issuer_ca_rsync_uri.as_deref(),
                &mut crl_states,
                shared.issuer_resources_index.as_ref(),
                shared.issuer_effective_ip.as_deref(),
                shared.issuer_effective_as.as_deref(),
                stage.validation_time,
                timing,
                strict_cms_der,
                strict_name,
                shared.resource_validation_mode,
                shared.ta_constraints.as_deref(),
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
                Err(error) => {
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
                        .with_category(WarningCategory::ObjectValidation)
                        .with_context(&file.rsync_uri),
                    );
                }
            }
        }
    }
    if let Some(result) = result_iter.next() {
        return Err(format!(
            "unexpected trailing ROA task result at index {}",
            result.index
        ));
    }
    Ok(ObjectsOutput {
        vrps,
        aspas,
        router_keys: Vec::new(),
        warnings,
        stats,
        audit,
    })
}

pub fn process_publication_point_snapshot_for_issuer(
    pack: &PublicationPointSnapshot,
    policy: &Policy,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
) -> ObjectsOutput {
    process_publication_point_for_issuer(
        pack,
        policy,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        issuer_effective_ip,
        issuer_effective_as,
        validation_time,
        timing,
    )
}

pub fn process_publication_point_snapshot_for_issuer_parallel_roa(
    pack: &PublicationPointSnapshot,
    policy: &Policy,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    validation_time: time::OffsetDateTime,
    timing: Option<&TimingHandle>,
    config: &ParallelPhase2Config,
) -> ObjectsOutput {
    process_publication_point_for_issuer_parallel_roa(
        pack,
        policy,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        issuer_effective_ip,
        issuer_effective_as,
        validation_time,
        timing,
        config,
    )
}
