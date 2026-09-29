// Manifest rollback metadata is protocol state retained independently from
// repository objects and validation outputs.

impl RocksStore {
    pub fn get_manifest_anti_rollback_meta(
        &self,
        manifest_rsync_uri: &str,
    ) -> StorageResult<Option<ManifestAntiRollbackMeta>> {
        let cf = self.cf(CF_MANIFEST_ANTI_ROLLBACK)?;
        let key = manifest_anti_rollback_key(manifest_rsync_uri);
        let Some(bytes) = self
            .db
            .get_cf(cf, key.as_bytes())
            .map_err(|error| StorageError::RocksDb(error.to_string()))?
        else {
            return Ok(None);
        };
        let metadata = decode_cbor::<ManifestAntiRollbackMeta>(&bytes, "manifest_anti_rollback")?;
        metadata.validate_internal()?;
        Ok(Some(metadata))
    }

    pub fn put_manifest_anti_rollback_meta(
        &self,
        metadata: &ManifestAntiRollbackMeta,
    ) -> StorageResult<()> {
        metadata.validate_internal()?;
        let cf = self.cf(CF_MANIFEST_ANTI_ROLLBACK)?;
        let key = manifest_anti_rollback_key(&metadata.manifest_rsync_uri);
        let value = encode_cbor(metadata, "manifest_anti_rollback")?;
        self.db
            .put_cf(cf, key.as_bytes(), value)
            .map_err(|error| StorageError::RocksDb(error.to_string()))?;
        Ok(())
    }
}
