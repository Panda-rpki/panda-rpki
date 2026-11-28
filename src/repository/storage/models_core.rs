// Repository view, raw-object records, and protocol rollback metadata.

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("rocksdb error: {0}")]
    RocksDb(String),
    #[error("missing column family: {0}")]
    MissingColumnFamily(&'static str),
    #[error("cbor codec error for {entity}: {detail}")]
    Codec {
        entity: &'static str,
        detail: String,
    },
    #[error("invalid {entity}: {detail}")]
    InvalidData {
        entity: &'static str,
        detail: String,
    },
}

pub type StorageResult<T> = Result<T, StorageError>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct RepositoryBlobVerificationSummary {
    pub current_objects: u64,
    pub bytes_verified: u64,
    pub batches: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RrdpDeltaOp {
    Upsert { rsync_uri: String, bytes: Vec<u8> },
    Delete { rsync_uri: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryViewState {
    Present,
    Withdrawn,
    Replaced,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryViewEntry {
    pub rsync_uri: String,
    pub current_hash: Option<String>,
    pub repository_source: Option<String>,
    pub object_type: Option<String>,
    pub state: RepositoryViewState,
}

impl RepositoryViewEntry {
    pub fn validate_internal(&self) -> StorageResult<()> {
        validate_non_empty("repository_view.rsync_uri", &self.rsync_uri)?;
        if let Some(source) = &self.repository_source {
            validate_non_empty("repository_view.repository_source", source)?;
        }
        match self.state {
            RepositoryViewState::Present | RepositoryViewState::Replaced => {
                let hash = self
                    .current_hash
                    .as_deref()
                    .ok_or(StorageError::InvalidData {
                        entity: "repository_view",
                        detail: "current_hash is required when state is present or replaced"
                            .to_string(),
                    })?;
                validate_sha256_hex("repository_view.current_hash", hash)?;
            }
            RepositoryViewState::Withdrawn => {
                if let Some(hash) = &self.current_hash {
                    validate_sha256_hex("repository_view.current_hash", hash)?;
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawByHashEntry {
    pub sha256_hex: String,
    pub bytes: Vec<u8>,
    pub origin_uris: Vec<String>,
    pub object_type: Option<String>,
    pub encoding: Option<String>,
}

impl RawByHashEntry {
    pub fn from_bytes(sha256_hex: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            sha256_hex: sha256_hex.into(),
            bytes,
            origin_uris: Vec::new(),
            object_type: None,
            encoding: None,
        }
    }

    pub fn validate_internal(&self) -> StorageResult<()> {
        validate_sha256_hex("raw_by_hash.sha256_hex", &self.sha256_hex)?;
        if self.bytes.is_empty() {
            return Err(StorageError::InvalidData {
                entity: "raw_by_hash",
                detail: "bytes must not be empty".to_string(),
            });
        }
        let computed = hex::encode(compute_sha256_32(&self.bytes));
        if computed != self.sha256_hex.to_ascii_lowercase() {
            return Err(StorageError::InvalidData {
                entity: "raw_by_hash",
                detail: "sha256_hex does not match bytes".to_string(),
            });
        }
        let mut seen = HashSet::with_capacity(self.origin_uris.len());
        for uri in &self.origin_uris {
            validate_non_empty("raw_by_hash.origin_uris[]", uri)?;
            if !seen.insert(uri.as_str()) {
                return Err(StorageError::InvalidData {
                    entity: "raw_by_hash",
                    detail: format!("duplicate origin URI: {uri}"),
                });
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CurrentObjectWithHash {
    pub current_hash_hex: String,
    pub current_hash: [u8; 32],
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedManifestMeta {
    pub validated_manifest_number: Vec<u8>,
    pub validated_manifest_this_update: PackTime,
    pub validated_manifest_next_update: PackTime,
}

impl ValidatedManifestMeta {
    pub fn validate_internal(&self) -> StorageResult<()> {
        validate_manifest_number_be(
            "validated_manifest_meta.validated_manifest_number",
            &self.validated_manifest_number,
        )?;
        let this_update = parse_time(
            "validated_manifest_meta.validated_manifest_this_update",
            &self.validated_manifest_this_update,
        )?;
        let next_update = parse_time(
            "validated_manifest_meta.validated_manifest_next_update",
            &self.validated_manifest_next_update,
        )?;
        if next_update < this_update {
            return Err(StorageError::InvalidData {
                entity: "validated_manifest_meta",
                detail: "validated_manifest_next_update must be >= validated_manifest_this_update"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// A CA key within a stable TAL public-key namespace, independent of URIs.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CaIdentity {
    pub anchor_namespace: [u8; 32],
    pub spki_sha256: [u8; 32],
}

impl CaIdentity {
    pub fn from_spki(anchor_namespace: [u8; 32], ca_spki_der: &[u8]) -> Self {
        Self {
            anchor_namespace,
            spki_sha256: compute_sha256_32(ca_spki_der),
        }
    }
}

/// Protocol history retained independently of repository membership and CCR.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaManifestHistory {
    pub reference_filename: String,
    pub manifest_rsync_uri: String,
    pub manifest_number_be: Vec<u8>,
    pub manifest_this_update: PackTime,
    pub manifest_sha256: Vec<u8>,
    pub updated_at_validation_time: PackTime,
    pub generation: u64,
}

impl CaManifestHistory {
    pub fn validate_internal(&self) -> StorageResult<()> {
        validate_non_empty("ca_manifest.reference_filename", &self.reference_filename)?;
        if self.reference_filename.contains('/') || self.generation == 0 {
            return Err(StorageError::InvalidData {
                entity: "ca_manifest",
                detail: "invalid reference filename or zero generation".into(),
            });
        }
        validate_non_empty(
            "manifest_anti_rollback.manifest_rsync_uri",
            &self.manifest_rsync_uri,
        )?;
        validate_manifest_number_be(
            "manifest_anti_rollback.manifest_number_be",
            &self.manifest_number_be,
        )?;
        parse_time(
            "manifest_anti_rollback.manifest_this_update",
            &self.manifest_this_update,
        )?;
        validate_sha256_digest_bytes(
            "manifest_anti_rollback.manifest_sha256",
            &self.manifest_sha256,
        )?;
        parse_time(
            "manifest_anti_rollback.updated_at_validation_time",
            &self.updated_at_validation_time,
        )?;
        Ok(())
    }
}

pub use crate::ccr::projection::CcrManifestProjection;
