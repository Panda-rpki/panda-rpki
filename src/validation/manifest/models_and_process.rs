// Publication-point models and manifest processing pipeline.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicationPointSource {
    Fresh,
    FailedFetchNoCache,
    FailedFetchCached,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicationPointResult {
    pub source: PublicationPointSource,
    pub snapshot: PublicationPointSnapshot,
    pub warnings: Vec<Warning>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshValidatedPublicationPoint {
    pub history_candidate: ManifestHistoryCandidate,
    pub manifest_rsync_uri: String,
    pub publication_point_rsync_uri: String,
    pub manifest_number_be: Vec<u8>,
    pub this_update: PackTime,
    pub next_update: PackTime,
    pub verified_at: PackTime,
    pub manifest_bytes: Vec<u8>,
    pub files: Vec<PackFile>,
}

pub trait PublicationPointData {
    fn manifest_rsync_uri(&self) -> &str;
    fn publication_point_rsync_uri(&self) -> &str;
    fn manifest_number_be(&self) -> &[u8];
    fn this_update(&self) -> &PackTime;
    fn next_update(&self) -> &PackTime;
    fn verified_at(&self) -> &PackTime;
    fn manifest_bytes(&self) -> &[u8];
    fn files(&self) -> &[PackFile];
}

impl FreshValidatedPublicationPoint {
    pub fn to_publication_point_snapshot(&self) -> PublicationPointSnapshot {
        PublicationPointSnapshot {
            format_version: PublicationPointSnapshot::FORMAT_VERSION_V1,
            manifest_rsync_uri: self.manifest_rsync_uri.clone(),
            publication_point_rsync_uri: self.publication_point_rsync_uri.clone(),
            manifest_number_be: self.manifest_number_be.clone(),
            this_update: self.this_update.clone(),
            next_update: self.next_update.clone(),
            verified_at: self.verified_at.clone(),
            manifest_bytes: self.manifest_bytes.clone(),
            files: self.files.clone(),
        }
    }
}

impl PublicationPointData for FreshValidatedPublicationPoint {
    fn manifest_rsync_uri(&self) -> &str {
        &self.manifest_rsync_uri
    }

    fn publication_point_rsync_uri(&self) -> &str {
        &self.publication_point_rsync_uri
    }

    fn manifest_number_be(&self) -> &[u8] {
        self.manifest_number_be.as_slice()
    }

    fn this_update(&self) -> &PackTime {
        &self.this_update
    }

    fn next_update(&self) -> &PackTime {
        &self.next_update
    }

    fn verified_at(&self) -> &PackTime {
        &self.verified_at
    }

    fn manifest_bytes(&self) -> &[u8] {
        self.manifest_bytes.as_slice()
    }

    fn files(&self) -> &[PackFile] {
        self.files.as_slice()
    }
}

impl PublicationPointData for PublicationPointSnapshot {
    fn manifest_rsync_uri(&self) -> &str {
        &self.manifest_rsync_uri
    }

    fn publication_point_rsync_uri(&self) -> &str {
        &self.publication_point_rsync_uri
    }

    fn manifest_number_be(&self) -> &[u8] {
        self.manifest_number_be.as_slice()
    }

    fn this_update(&self) -> &PackTime {
        &self.this_update
    }

    fn next_update(&self) -> &PackTime {
        &self.next_update
    }

    fn verified_at(&self) -> &PackTime {
        &self.verified_at
    }

    fn manifest_bytes(&self) -> &[u8] {
        self.manifest_bytes.as_slice()
    }

    fn files(&self) -> &[PackFile] {
        self.files.as_slice()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestFreshError {
    #[error("manifest freshness state unavailable: {0}")]
    Storage(#[from] StorageError),
    #[error("repo sync failed: {detail} (RFC 8182 §3.4.5; RFC 9286 §6.6)")]
    RepoSyncFailed { detail: String },

    #[error(
        "manifest not found in current repository view: {manifest_rsync_uri} (RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    MissingManifest { manifest_rsync_uri: String },

    #[error("manifest decode failed: {0} (RFC 9286 §4; RFC 9286 §6.2; RFC 9286 §6.6)")]
    Decode(#[from] ManifestDecodeError),

    #[error(
        "manifest embedded EE certificate resources invalid: {0} (RFC 9286 §5.1; RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    EeResources(#[from] ManifestValidateError),

    #[error(
        "manifest CMS signature verification failed: {0} (RFC 6488 §3; RFC 9589 §4; RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    Signature(#[from] SignedObjectVerifyError),

    #[error(
        "manifest embedded EE certificate path validation failed: {0} (RFC 6488 §3; RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    EeCertPath(#[from] CertPathError),

    #[error(
        "manifest embedded EE certificate CRLDistributionPoints missing (cannot validate EE certificate) (RFC 6487 §4.8.6; RFC 6488 §3; RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    EeCrlDpMissing,

    #[error(
        "publication point contains no CRL files (cannot validate manifest EE certificate) (RFC 9286 §7; RFC 6487 §4.8.6; RFC 6488 §3; RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    NoCrlFiles,

    #[error(
        "CRL referenced by manifest embedded EE certificate CRLDistributionPoints not found at publication point: {0} (RFC 6487 §4.8.6; RFC 9286 §4.2.1; RFC 9286 §6.2; RFC 9286 §6.6)"
    )]
    EeCrlNotFound(String),

    #[error(
        "manifest is not valid at validation_time: this_update={this_update_rfc3339_utc} next_update={next_update_rfc3339_utc} validation_time={validation_time_rfc3339_utc} (RFC 9286 §6.3; RFC 9286 §6.6)"
    )]
    StaleOrEarly {
        this_update_rfc3339_utc: String,
        next_update_rfc3339_utc: String,
        validation_time_rfc3339_utc: String,
    },

    #[error(
        "manifest must reside at the same publication point as id-ad-caRepository: manifest={manifest_rsync_uri} publication_point={publication_point_rsync_uri} (RFC 9286 §6.1; RFC 9286 §6.6)"
    )]
    ManifestOutsidePublicationPoint {
        manifest_rsync_uri: String,
        publication_point_rsync_uri: String,
    },

    #[error(
        "manifestNumber not higher than previously validated manifest: old={old_hex} new={new_hex} (RFC 9286 §4.2.1; RFC 9286 §6.6)"
    )]
    ManifestNumberNotIncreasing { old_hex: String, new_hex: String },

    #[error(
        "thisUpdate not more recent than previously validated manifest: old={old_rfc3339_utc} new={new_rfc3339_utc} (RFC 9286 §4.2.1; RFC 9286 §6.6)"
    )]
    ThisUpdateNotIncreasing {
        old_rfc3339_utc: String,
        new_rfc3339_utc: String,
    },

    #[error(
        "manifest referenced file missing in current repository view: {rsync_uri} (RFC 9286 §6.4; RFC 9286 §6.6)"
    )]
    MissingFile { rsync_uri: String },

    #[error("manifest file hash mismatch: {rsync_uri} (RFC 9286 §6.5; RFC 9286 §6.6)")]
    HashMismatch { rsync_uri: String },

    #[error(
        "ManifestSiaUriMismatch: actual={actual_uri} signedObject={signed_object_uris:?} (RFC 9981 §4; RFC 9286 §6.6)"
    )]
    ManifestSiaUriMismatch {
        actual_uri: String,
        signed_object_uris: Vec<String>,
    },

    #[error("issuer CA certificate bytes unavailable: {detail} (RFC 6487 §4; RFC 9286 §6.2)")]
    IssuerCaLoadFailed { detail: String },
    #[error("TAK successor must be processed before continuing this root (RFC 9691 §4)")]
    TakSuccessorDeferred,
}

impl ManifestFreshError {
    pub(crate) fn warning_category(&self) -> crate::output::report::WarningCategory {
        use crate::output::report::WarningCategory;
        match self {
            Self::RepoSyncFailed { .. } => WarningCategory::Unclassified,
            Self::IssuerCaLoadFailed { .. } | Self::EeCertPath(_) | Self::EeResources(_) => {
                WarningCategory::Certificate
            }
            Self::Storage(_)
            | Self::ManifestSiaUriMismatch { .. }
            | Self::ManifestOutsidePublicationPoint { .. }
            | Self::ManifestNumberNotIncreasing { .. }
            | Self::ThisUpdateNotIncreasing { .. }
            | Self::HashMismatch { .. } => WarningCategory::SecurityPolicy,
            _ => WarningCategory::ManifestCrl,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestProcessError {
    #[error("manifest processing failed: {0}")]
    StopAllOutput(#[from] ManifestFreshError),

    #[error("storage error during manifest processing: {0}")]
    Storage(#[from] StorageError),
}

pub fn process_manifest_publication_point(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    policy: &Policy,
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
) -> Result<PublicationPointResult, ManifestProcessError> {
    process_manifest_publication_point_after_repo_sync(
        store,
        anchor_namespace,
        policy,
        manifest_rsync_uri,
        publication_point_rsync_uri,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        validation_time,
        true,
        None,
    )
}

pub fn process_manifest_publication_point_fresh_after_repo_sync(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
    repo_sync_ok: bool,
    repo_sync_error: Option<&str>,
) -> Result<FreshValidatedPublicationPoint, ManifestFreshError> {
    process_manifest_publication_point_fresh_after_repo_sync_with_timing(
        store,
        anchor_namespace,
        manifest_rsync_uri,
        publication_point_rsync_uri,
        None,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        validation_time,
        repo_sync_ok,
        repo_sync_error,
    )
    .map(|(fresh, _timing)| fresh)
}

#[derive(Clone, Debug, Default)]
pub struct FreshPublicationPointTimingBreakdown {
    pub current_index_lock_ms: u64,
    pub manifest_load_ms: u64,
    pub manifest_index_lookup_ms: u64,
    pub manifest_blob_load_ms: u64,
    pub manifest_decode_ms: u64,
    pub anti_rollback_guard_ms: u64,
    pub anti_rollback_meta_hit: bool,
    pub anti_rollback_meta_miss: bool,
    pub manifest_entries_ms: u64,
    pub pack_files_ms: u64,
    pub pack_files_index_lookup_ms: u64,
    pub pack_files_blob_load_ms: u64,
    pub ee_path_validate_ms: u64,
    pub manifest_file_count: usize,
}

pub fn process_manifest_publication_point_fresh_after_repo_sync_with_timing(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
    repo_sync_ok: bool,
    repo_sync_error: Option<&str>,
) -> Result<
    (
        FreshValidatedPublicationPoint,
        FreshPublicationPointTimingBreakdown,
    ),
    ManifestFreshError,
> {
    if repo_sync_ok {
        try_build_fresh_publication_point_with_timing(
            store,
            anchor_namespace,
            manifest_rsync_uri,
            publication_point_rsync_uri,
            current_repo_index,
            issuer_ca_der,
            issuer_ca_rsync_uri,
            validation_time,
        )
    } else {
        Err(ManifestFreshError::RepoSyncFailed {
            detail: repo_sync_error.unwrap_or("repo sync failed").to_string(),
        })
    }
}

pub fn process_manifest_publication_point_after_repo_sync(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    policy: &Policy,
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
    repo_sync_ok: bool,
    repo_sync_error: Option<&str>,
) -> Result<PublicationPointResult, ManifestProcessError> {
    let fresh = if repo_sync_ok {
        try_build_fresh_publication_point(
            store,
            anchor_namespace,
            manifest_rsync_uri,
            publication_point_rsync_uri,
            issuer_ca_der,
            issuer_ca_rsync_uri,
            validation_time,
        )
    } else {
        Err(ManifestFreshError::RepoSyncFailed {
            detail: repo_sync_error.unwrap_or("repo sync failed").to_string(),
        })
    };

    match fresh {
        Ok(fresh_point) => Ok(PublicationPointResult {
            source: PublicationPointSource::Fresh,
            snapshot: fresh_point.to_publication_point_snapshot(),
            warnings: Vec::new(),
        }),
        Err(fresh_err) => {
            let _ = policy;
            Err(ManifestProcessError::StopAllOutput(fresh_err))
        }
    }
}

fn decode_and_validate_manifest_with_current_time(
    manifest_bytes: &[u8],
    validation_time: time::OffsetDateTime,
) -> Result<ManifestObject, ManifestFreshError> {
    let manifest = ManifestObject::decode_der(manifest_bytes)?;
    manifest.validate_embedded_ee_cert()?;
    manifest.signed_object.verify()?;

    let this_update = manifest
        .manifest
        .this_update
        .to_offset(time::UtcOffset::UTC);
    let next_update = manifest
        .manifest
        .next_update
        .to_offset(time::UtcOffset::UTC);
    let now = validation_time.to_offset(time::UtcOffset::UTC);
    if now < this_update || now > next_update {
        return Err(ManifestFreshError::StaleOrEarly {
            this_update_rfc3339_utc: this_update
                .format(&time::format_description::well_known::Rfc3339)
                .expect("format thisUpdate"),
            next_update_rfc3339_utc: next_update
                .format(&time::format_description::well_known::Rfc3339)
                .expect("format nextUpdate"),
            validation_time_rfc3339_utc: now
                .format(&time::format_description::well_known::Rfc3339)
                .expect("format validation_time"),
        });
    }

    Ok(manifest)
}

pub(crate) fn try_build_fresh_publication_point(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
) -> Result<FreshValidatedPublicationPoint, ManifestFreshError> {
    try_build_fresh_publication_point_with_timing(
        store,
        anchor_namespace,
        manifest_rsync_uri,
        publication_point_rsync_uri,
        None,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        validation_time,
    )
    .map(|(fresh, _timing)| fresh)
}

pub(crate) fn try_build_fresh_publication_point_with_timing(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
) -> Result<
    (
        FreshValidatedPublicationPoint,
        FreshPublicationPointTimingBreakdown,
    ),
    ManifestFreshError,
> {
    let mut timing = FreshPublicationPointTimingBreakdown::default();
    let current_index_lock_started = std::time::Instant::now();
    let current_index_guard = current_repo_index.and_then(|handle| handle.read().ok());
    timing.current_index_lock_ms = current_index_lock_started.elapsed().as_millis() as u64;

    if !rsync_uri_is_under_publication_point(manifest_rsync_uri, publication_point_rsync_uri) {
        return Err(ManifestFreshError::ManifestOutsidePublicationPoint {
            manifest_rsync_uri: manifest_rsync_uri.to_string(),
            publication_point_rsync_uri: publication_point_rsync_uri.to_string(),
        });
    }

    let manifest_load_started = std::time::Instant::now();
    let manifest_bytes = if let Some(index) = current_index_guard.as_ref() {
        let manifest_lookup_started = std::time::Instant::now();
        let current = index.get_by_uri(manifest_rsync_uri).ok_or_else(|| {
            ManifestFreshError::MissingManifest {
                manifest_rsync_uri: manifest_rsync_uri.to_string(),
            }
        })?;
        timing.manifest_index_lookup_ms = manifest_lookup_started.elapsed().as_millis() as u64;
        let manifest_blob_load_started = std::time::Instant::now();
        store
            .get_blob_bytes(&current.current_hash_hex)
            .map_err(|e| ManifestFreshError::MissingManifest {
                manifest_rsync_uri: format!("{manifest_rsync_uri} ({e})"),
            })?
            .ok_or_else(|| ManifestFreshError::MissingManifest {
                manifest_rsync_uri: manifest_rsync_uri.to_string(),
            })
            .inspect(|_| {
                timing.manifest_blob_load_ms =
                    manifest_blob_load_started.elapsed().as_millis() as u64;
            })?
    } else {
        let manifest_blob_load_started = std::time::Instant::now();
        store
            .load_current_object_bytes_by_uri(manifest_rsync_uri)
            .map_err(|e| ManifestFreshError::MissingManifest {
                manifest_rsync_uri: format!("{manifest_rsync_uri} ({e})"),
            })?
            .ok_or_else(|| ManifestFreshError::MissingManifest {
                manifest_rsync_uri: manifest_rsync_uri.to_string(),
            })
            .inspect(|_| {
                timing.manifest_blob_load_ms =
                    manifest_blob_load_started.elapsed().as_millis() as u64;
            })?
    };
    timing.manifest_load_ms = manifest_load_started.elapsed().as_millis() as u64;

    let manifest_decode_started = std::time::Instant::now();
    let manifest =
        decode_and_validate_manifest_with_current_time(&manifest_bytes, validation_time)?;
    timing.manifest_decode_ms = manifest_decode_started.elapsed().as_millis() as u64;

    let this_update = manifest
        .manifest
        .this_update
        .to_offset(time::UtcOffset::UTC);
    let next_update = manifest
        .manifest
        .next_update
        .to_offset(time::UtcOffset::UTC);
    let now = validation_time.to_offset(time::UtcOffset::UTC);

    validate_manifest_sia_location(&manifest, manifest_rsync_uri)?;
    let issuer = crate::model::rc::ResourceCertificate::decode_der(issuer_ca_der).map_err(|e| {
        ManifestFreshError::IssuerCaLoadFailed {
            detail: e.to_string(),
        }
    })?;
    let issuer_uris = crate::validation::ca_instance::ca_instance_uris_from_ca_certificate(&issuer)
        .map_err(|e| ManifestFreshError::IssuerCaLoadFailed {
            detail: e.to_string(),
        })?;
    let history_candidate = ManifestHistoryCandidate {
        identity: CaIdentity::from_spki(*anchor_namespace, &issuer.tbs.subject_public_key_info),
        manifest_sia_uris: issuer_uris.manifest_sia_uris,
        history: CaManifestHistory {
            reference_filename: manifest_filename(manifest_rsync_uri).into(),
            manifest_rsync_uri: manifest_rsync_uri.into(),
            manifest_number_be: manifest.manifest.manifest_number.bytes_be.clone(),
            manifest_this_update: PackTime::from_utc_offset_datetime(this_update),
            manifest_sha256: sha2::Sha256::digest(&manifest_bytes).to_vec(),
            updated_at_validation_time: PackTime::from_utc_offset_datetime(now),
            generation: 1,
        },
    };
    let anti_rollback_started = std::time::Instant::now();
    let old = store.get_ca_manifest_history(&history_candidate.identity)?;
    timing.anti_rollback_meta_hit = old.is_some();
    timing.anti_rollback_meta_miss = old.is_none();
    checked_manifest_history(old.as_ref(), &history_candidate)?;
    timing.anti_rollback_guard_ms = anti_rollback_started.elapsed().as_millis() as u64;

    let manifest_entries_started = std::time::Instant::now();
    let entries = manifest
        .manifest
        .parse_files()
        .map_err(ManifestDecodeError::Validate)?;
    timing.manifest_entries_ms = manifest_entries_started.elapsed().as_millis() as u64;
    timing.manifest_file_count = entries.len();
    let mut files = Vec::with_capacity(manifest.manifest.file_count());
    let pack_files_started = std::time::Instant::now();
    let external_raw_store = store
        .external_raw_store_ref()
        .cloned()
        .map(std::sync::Arc::new);
    let external_repo_bytes = store
        .external_repo_bytes_ref()
        .cloned()
        .map(std::sync::Arc::new);
    let mut pack_files_index_lookup_duration = std::time::Duration::ZERO;
    let mut pack_files_blob_load_duration = std::time::Duration::ZERO;
    for entry in &entries {
        let rsync_uri =
            join_rsync_dir_and_file(publication_point_rsync_uri, entry.file_name.as_str());
        let current_object = if let Some(index) = current_index_guard.as_ref() {
            let index_lookup_started = std::time::Instant::now();
            let current =
                index
                    .get_by_uri(&rsync_uri)
                    .ok_or_else(|| ManifestFreshError::MissingFile {
                        rsync_uri: rsync_uri.clone(),
                    })?;
            pack_files_index_lookup_duration += index_lookup_started.elapsed();
            crate::repository::storage::CurrentObjectWithHash {
                current_hash_hex: current.current_hash_hex.clone(),
                current_hash: current.current_hash,
                bytes: Vec::new(),
            }
        } else {
            let blob_load_started = std::time::Instant::now();
            store
                .load_current_object_with_hash_by_uri(&rsync_uri)
                .map_err(|_e| ManifestFreshError::MissingFile {
                    rsync_uri: rsync_uri.clone(),
                })?
                .ok_or_else(|| ManifestFreshError::MissingFile {
                    rsync_uri: rsync_uri.clone(),
                })
                .inspect(|_| {
                    pack_files_blob_load_duration += blob_load_started.elapsed();
                })?
        };

        if current_object.current_hash != entry.hash_bytes {
            return Err(ManifestFreshError::HashMismatch { rsync_uri });
        }

        if let (Some(_), Some(repo_bytes)) =
            (current_index_guard.as_ref(), external_repo_bytes.as_ref())
        {
            files.push(PackFile::from_lazy_repo_bytes(
                rsync_uri,
                current_object.current_hash_hex,
                current_object.current_hash,
                repo_bytes.clone(),
            ));
        } else if let (Some(_), Some(raw_store)) =
            (current_index_guard.as_ref(), external_raw_store.as_ref())
        {
            files.push(PackFile::from_lazy_external_raw_store(
                rsync_uri,
                current_object.current_hash_hex,
                current_object.current_hash,
                raw_store.clone(),
            ));
        } else {
            let bytes = if current_object.bytes.is_empty() {
                let blob_load_started = std::time::Instant::now();
                store
                    .get_blob_bytes(&current_object.current_hash_hex)
                    .map_err(|_e| ManifestFreshError::MissingFile {
                        rsync_uri: rsync_uri.clone(),
                    })?
                    .ok_or_else(|| ManifestFreshError::MissingFile {
                        rsync_uri: rsync_uri.clone(),
                    })
                    .inspect(|_| {
                        pack_files_blob_load_duration += blob_load_started.elapsed();
                    })?
            } else {
                current_object.bytes
            };
            files.push(PackFile::from_bytes_with_sha256(
                rsync_uri,
                bytes,
                current_object.current_hash,
            ));
        }
    }
    timing.pack_files_index_lookup_ms = pack_files_index_lookup_duration.as_millis() as u64;
    timing.pack_files_blob_load_ms = pack_files_blob_load_duration.as_millis() as u64;
    timing.pack_files_ms = pack_files_started.elapsed().as_millis() as u64;

    // RFC 6488 §3: manifest (signed object) validity includes a valid EE cert path.
    // We validate this after §6.4/§6.5 so the issuer CRL can be selected from the publication point.
    let ee_path_validate_started = std::time::Instant::now();
    validate_manifest_embedded_ee_cert_path(
        &manifest,
        &files,
        issuer_ca_der,
        issuer_ca_rsync_uri,
        validation_time,
    )?;
    timing.ee_path_validate_ms = ee_path_validate_started.elapsed().as_millis() as u64;

    Ok((
        FreshValidatedPublicationPoint {
            history_candidate,
            manifest_rsync_uri: manifest_rsync_uri.to_string(),
            publication_point_rsync_uri: publication_point_rsync_uri.to_string(),
            manifest_number_be: manifest.manifest.manifest_number.bytes_be.clone(),
            this_update: PackTime::from_utc_offset_datetime(this_update),
            next_update: PackTime::from_utc_offset_datetime(next_update),
            verified_at: PackTime::from_utc_offset_datetime(now),
            manifest_bytes,
            files,
        },
        timing,
    ))
}
