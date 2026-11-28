// History is keyed by CA public key in its TAL namespace, never by object URI.
impl RocksStore {
    pub fn get_ca_manifest_history(
        &self,
        identity: &CaIdentity,
    ) -> StorageResult<Option<CaManifestHistory>> {
        let cf = self.cf(CF_MANIFEST_ANTI_ROLLBACK)?;
        let Some(bytes) = self
            .db
            .get_cf(cf, ca_manifest_key(identity).as_bytes())
            .map_err(|e| StorageError::RocksDb(e.to_string()))?
        else {
            return Ok(None);
        };
        let history: CaManifestHistory = decode_cbor(&bytes, "ca_manifest")?;
        history.validate_internal()?;
        Ok(Some(history))
    }

    /// Re-read and validate under the same lock as the write. RocksDB itself
    /// excludes a second writable process opening this database.
    #[cfg(test)]
    pub(crate) fn update_ca_manifest_history<E: From<StorageError>>(
        &self,
        identity: &CaIdentity,
        update: impl FnOnce(Option<&CaManifestHistory>) -> Result<CaManifestHistory, E>,
    ) -> Result<CaManifestHistory, E> {
        self.update_ca_manifest_history_and_cache(identity, None, None, update)
    }

    pub(crate) fn update_ca_manifest_history_and_cache<E: From<StorageError>>(
        &self,
        identity: &CaIdentity,
        cache_context: Option<&str>,
        mut cache: Option<crate::validation::failed_fetch::CachedPublicationPoint>,
        update: impl FnOnce(Option<&CaManifestHistory>) -> Result<CaManifestHistory, E>,
    ) -> Result<CaManifestHistory, E> {
        let _guard =
            self.manifest_history_commit
                .lock()
                .map_err(|_| StorageError::InvalidData {
                    entity: "ca_manifest",
                    detail: "history commit lock poisoned".into(),
                })?;
        let old = self.get_ca_manifest_history(identity)?;
        let history = update(old.as_ref())?;
        history.validate_internal()?;
        let history_advanced = old.as_ref() != Some(&history);
        let cache_cf = self.cf(CF_VALIDATED_PUBLICATION_POINT)?;
        let key = ca_manifest_key(identity);
        let mut batch = WriteBatch::default();
        if history_advanced {
            let cf = self.cf(CF_MANIFEST_ANTI_ROLLBACK)?;
            batch.put_cf(cf, key.as_bytes(), encode_cbor(&history, "ca_manifest")?);
        }
        // History and cache entries are created in the same batch. On the first
        // commit there are no previous contexts to invalidate. Opening a cache
        // iterator for each new CA is costly during a cold snapshot.
        if old.is_some() && (history_advanced || (cache.is_none() && cache_context.is_none())) {
            batch.delete_cf(cache_cf, key.as_bytes());
            // Under bytewise ordering every context key starts with `key:` and
            // sorts before `key;`. The put below follows the range deletion in
            // the same batch so the replacement context remains visible.
            batch.delete_range_cf(cache_cf, format!("{key}:"), format!("{key};"));
        }
        if let Some(cache) = cache.as_mut() {
            cache.history = history.clone();
            batch.put_cf(
                cache_cf,
                ca_cache_key(identity, cache.context_hash()),
                encode_cbor(cache, "validated_publication_point")?,
            );
        } else if !history_advanced && let Some(context_hash) = cache_context {
            batch.delete_cf(cache_cf, ca_cache_key(identity, context_hash));
        }
        self.db
            .write(batch)
            .map_err(|e| StorageError::RocksDb(e.to_string()))?;
        Ok(history)
    }
}

impl RocksStore {
    pub(crate) fn get_validated_publication_point(
        &self,
        identity: &CaIdentity,
        context_hash: &str,
    ) -> StorageResult<Option<crate::validation::failed_fetch::CachedPublicationPoint>> {
        let _guard =
            self.manifest_history_commit
                .lock()
                .map_err(|_| StorageError::InvalidData {
                    entity: "validated_publication_point",
                    detail: "cache read lock poisoned".into(),
                })?;
        let cf = self.cf(CF_VALIDATED_PUBLICATION_POINT)?;
        let Some(bytes) = self
            .db
            .get_cf(cf, ca_cache_key(identity, context_hash))
            .map_err(|e| StorageError::RocksDb(e.to_string()))?
        else {
            return Ok(None);
        };
        let cache: crate::validation::failed_fetch::CachedPublicationPoint =
            decode_cbor(&bytes, "validated_publication_point")?;
        if self.get_ca_manifest_history(identity)?.as_ref() != Some(&cache.history) {
            return Err(StorageError::InvalidData {
                entity: "validated_publication_point",
                detail: "cache does not match committed manifest history".into(),
            });
        }
        Ok(Some(cache))
    }
}
