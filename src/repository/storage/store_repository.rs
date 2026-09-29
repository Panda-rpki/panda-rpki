// Repository-view and raw-object/blob storage operations.

impl RocksStore {
    pub fn put_repository_view_entry(&self, entry: &RepositoryViewEntry) -> StorageResult<()> {
        entry.validate_internal()?;
        let cf = self.cf(CF_REPOSITORY_VIEW)?;
        let key = repository_view_key(&entry.rsync_uri);
        let value = encode_cbor(entry, "repository_view")?;
        self.db
            .put_cf(cf, key.as_bytes(), value)
            .map_err(|e| StorageError::RocksDb(e.to_string()))?;
        Ok(())
    }

    pub fn get_repository_view_entry(
        &self,
        rsync_uri: &str,
    ) -> StorageResult<Option<RepositoryViewEntry>> {
        let cf = self.cf(CF_REPOSITORY_VIEW)?;
        let key = repository_view_key(rsync_uri);
        let Some(bytes) = self
            .db
            .get_cf(cf, key.as_bytes())
            .map_err(|e| StorageError::RocksDb(e.to_string()))?
        else {
            return Ok(None);
        };
        let entry = decode_cbor::<RepositoryViewEntry>(&bytes, "repository_view")?;
        entry.validate_internal()?;
        Ok(Some(entry))
    }

    pub fn delete_repository_view_entry(&self, rsync_uri: &str) -> StorageResult<()> {
        let cf = self.cf(CF_REPOSITORY_VIEW)?;
        let key = repository_view_key(rsync_uri);
        self.db
            .delete_cf(cf, key.as_bytes())
            .map_err(|e| StorageError::RocksDb(e.to_string()))?;
        Ok(())
    }

    pub fn put_projection_batch(
        &self,
        repository_view_entries: &[RepositoryViewEntry],
        member_records: &[RrdpSourceMemberRecord],
        owner_records: &[RrdpUriOwnerRecord],
    ) -> StorageResult<()> {
        if repository_view_entries.is_empty()
            && member_records.is_empty()
            && owner_records.is_empty()
        {
            return Ok(());
        }

        let repo_cf = self.cf(CF_REPOSITORY_VIEW)?;
        let member_cf = self.cf(CF_RRDP_SOURCE_MEMBER)?;
        let owner_cf = self.cf(CF_RRDP_URI_OWNER)?;
        let mut batch = WriteBatch::default();

        for entry in repository_view_entries {
            entry.validate_internal()?;
            let key = repository_view_key(&entry.rsync_uri);
            let value = encode_cbor(entry, "repository_view")?;
            batch.put_cf(repo_cf, key.as_bytes(), value);
        }
        for record in member_records {
            record.validate_internal()?;
            let key = rrdp_source_member_key(&record.notify_uri, &record.rsync_uri);
            let value = encode_cbor(record, "rrdp_source_member")?;
            batch.put_cf(member_cf, key.as_bytes(), value);
        }
        for record in owner_records {
            record.validate_internal()?;
            let key = rrdp_uri_owner_key(&record.rsync_uri);
            let value = encode_cbor(record, "rrdp_uri_owner")?;
            batch.put_cf(owner_cf, key.as_bytes(), value);
        }

        self.write_batch(batch)
    }

    pub fn list_repository_view_entries_with_prefix(
        &self,
        rsync_uri_prefix: &str,
    ) -> StorageResult<Vec<RepositoryViewEntry>> {
        let cf = self.cf(CF_REPOSITORY_VIEW)?;
        let prefix = repository_view_prefix(rsync_uri_prefix);
        let mode = IteratorMode::From(prefix.as_bytes(), Direction::Forward);
        self.db
            .iterator_cf(cf, mode)
            .take_while(|res| match res {
                Ok((key, _)) => key.starts_with(prefix.as_bytes()),
                Err(_) => false,
            })
            .map(|res| {
                let (_key, value) = res.map_err(|e| StorageError::RocksDb(e.to_string()))?;
                let entry = decode_cbor::<RepositoryViewEntry>(&value, "repository_view")?;
                entry.validate_internal()?;
                Ok(entry)
            })
            .collect()
    }

    pub fn verify_current_repository_blobs(
        &self,
        batch_size: usize,
    ) -> StorageResult<RepositoryBlobVerificationSummary> {
        if batch_size == 0 {
            return Err(StorageError::InvalidData {
                entity: "repository_blob_verification",
                detail: "batch_size must be greater than zero".to_string(),
            });
        }
        let cf = self.cf(CF_REPOSITORY_VIEW)?;
        let prefix = repository_view_prefix("");
        let mode = IteratorMode::From(prefix.as_bytes(), Direction::Forward);
        let mut summary = RepositoryBlobVerificationSummary::default();
        let mut batch = Vec::with_capacity(batch_size);
        for item in self.db.iterator_cf(cf, mode) {
            let (key, value) = item.map_err(|error| StorageError::RocksDb(error.to_string()))?;
            if !key.starts_with(prefix.as_bytes()) {
                break;
            }
            let entry = decode_cbor::<RepositoryViewEntry>(&value, "repository_view")?;
            entry.validate_internal()?;
            if !matches!(
                entry.state,
                RepositoryViewState::Present | RepositoryViewState::Replaced
            ) {
                continue;
            }
            let hash = entry
                .current_hash
                .clone()
                .ok_or(StorageError::InvalidData {
                    entity: "repository_blob_verification",
                    detail: format!("current hash missing for {}", entry.rsync_uri),
                })?;
            batch.push((entry.rsync_uri, hash));
            if batch.len() >= batch_size {
                verify_repository_blob_batch(self, &batch, &mut summary)?;
                batch.clear();
            }
        }
        if !batch.is_empty() {
            verify_repository_blob_batch(self, &batch, &mut summary)?;
        }
        Ok(summary)
    }

    pub fn put_raw_by_hash_entry(&self, entry: &RawByHashEntry) -> StorageResult<()> {
        entry.validate_internal()?;
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.put_raw_entry(entry);
        }
        let cf = self.cf(CF_RAW_BY_HASH)?;
        let key = raw_by_hash_key(&entry.sha256_hex);
        let value = encode_cbor(entry, "raw_by_hash")?;
        self.db
            .put_cf(cf, key.as_bytes(), value)
            .map_err(|e| StorageError::RocksDb(e.to_string()))?;
        Ok(())
    }

    pub fn put_raw_by_hash_entries_batch(&self, entries: &[RawByHashEntry]) -> StorageResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.put_raw_entries_batch(entries);
        }

        let cf = self.cf(CF_RAW_BY_HASH)?;
        let mut batch = WriteBatch::default();
        for entry in entries {
            entry.validate_internal()?;
            let key = raw_by_hash_key(&entry.sha256_hex);
            let value = encode_cbor(entry, "raw_by_hash")?;
            batch.put_cf(cf, key.as_bytes(), value);
        }
        self.write_batch(batch)
    }

    pub fn put_raw_by_hash_entries_batch_unchecked(
        &self,
        entries: &[RawByHashEntry],
    ) -> StorageResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.put_raw_entries_batch(entries);
        }

        let cf = self.cf(CF_RAW_BY_HASH)?;
        let mut batch = WriteBatch::default();
        for entry in entries {
            let key = raw_by_hash_key(&entry.sha256_hex);
            let value = encode_cbor(entry, "raw_by_hash")?;
            batch.put_cf(cf, key.as_bytes(), value);
        }
        self.write_batch(batch)
    }

    pub fn put_blob_bytes_batch(&self, blobs: &[(String, Vec<u8>)]) -> StorageResult<()> {
        if blobs.is_empty() {
            return Ok(());
        }
        if let Some(repo_bytes) = self.external_repo_bytes.as_ref() {
            if repo_bytes.is_read_only() {
                return repo_bytes.require_existing_blob_bytes_batch(blobs);
            }
            return repo_bytes.put_blob_bytes_batch(blobs);
        }
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.put_blob_bytes_batch(blobs);
        }
        let cf = self.cf(CF_RAW_BLOB)?;
        let mut batch = WriteBatch::default();
        for (sha256_hex, bytes) in blobs {
            validate_sha256_hex("raw_blob.sha256_hex", sha256_hex)?;
            if bytes.is_empty() {
                return Err(StorageError::InvalidData {
                    entity: "raw_blob",
                    detail: "bytes must not be empty".to_string(),
                });
            }
            let key = raw_blob_key(sha256_hex);
            batch.put_cf(cf, key.as_bytes(), bytes.as_slice());
        }
        self.write_batch(batch)
    }

    pub fn delete_raw_by_hash_entry(&self, sha256_hex: &str) -> StorageResult<()> {
        validate_sha256_hex("raw_by_hash.sha256_hex", sha256_hex)?;
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.delete_raw_entry(sha256_hex);
        }
        let cf = self.cf(CF_RAW_BY_HASH)?;
        let key = raw_by_hash_key(sha256_hex);
        self.db
            .delete_cf(cf, key.as_bytes())
            .map_err(|e| StorageError::RocksDb(e.to_string()))?;
        Ok(())
    }

    pub fn get_raw_by_hash_entry(&self, sha256_hex: &str) -> StorageResult<Option<RawByHashEntry>> {
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.get_raw_entry(sha256_hex);
        }
        let cf = self.cf(CF_RAW_BY_HASH)?;
        let key = raw_by_hash_key(sha256_hex);
        let Some(bytes) = self
            .db
            .get_cf(cf, key.as_bytes())
            .map_err(|e| StorageError::RocksDb(e.to_string()))?
        else {
            return Ok(None);
        };
        let entry = decode_cbor::<RawByHashEntry>(&bytes, "raw_by_hash")?;
        entry.validate_internal()?;
        Ok(Some(entry))
    }

    pub fn get_raw_by_hash_entries_batch(
        &self,
        sha256_hexes: &[String],
    ) -> StorageResult<Vec<Option<RawByHashEntry>>> {
        if sha256_hexes.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.get_raw_entries_batch(sha256_hexes);
        }

        let cf = self.cf(CF_RAW_BY_HASH)?;
        let keys: Vec<String> = sha256_hexes
            .iter()
            .map(|hash| raw_by_hash_key(hash))
            .collect();
        self.db
            .multi_get_cf(keys.iter().map(|key| (cf, key.as_bytes())))
            .into_iter()
            .map(|res| {
                let maybe = res.map_err(|e| StorageError::RocksDb(e.to_string()))?;
                match maybe {
                    Some(bytes) => {
                        let entry = decode_cbor::<RawByHashEntry>(&bytes, "raw_by_hash")?;
                        entry.validate_internal()?;
                        Ok(Some(entry))
                    }
                    None => Ok(None),
                }
            })
            .collect()
    }

    pub fn get_blob_bytes(&self, sha256_hex: &str) -> StorageResult<Option<Vec<u8>>> {
        if let Some(repo_bytes) = self.external_repo_bytes.as_ref() {
            return repo_bytes.get_blob_bytes(sha256_hex);
        }
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.get_blob_bytes(sha256_hex);
        }
        validate_sha256_hex("raw_blob.sha256_hex", sha256_hex)?;
        let cf = self.cf(CF_RAW_BLOB)?;
        let key = raw_blob_key(sha256_hex);
        if let Some(bytes) = self
            .db
            .get_cf(cf, key.as_bytes())
            .map_err(|e| StorageError::RocksDb(e.to_string()))?
        {
            return Ok(Some(bytes));
        }
        self.get_raw_by_hash_entry(sha256_hex)
            .map(|entry| entry.map(|entry| entry.bytes))
    }

    pub fn get_blob_bytes_batch(
        &self,
        sha256_hexes: &[String],
    ) -> StorageResult<Vec<Option<Vec<u8>>>> {
        if sha256_hexes.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(repo_bytes) = self.external_repo_bytes.as_ref() {
            return repo_bytes.get_blob_bytes_batch(sha256_hexes);
        }
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            return raw_store.get_blob_bytes_batch(sha256_hexes);
        }

        let cf = self.cf(CF_RAW_BLOB)?;
        let keys: Vec<String> = sha256_hexes
            .iter()
            .map(|hash| {
                validate_sha256_hex("raw_blob.sha256_hex", hash)?;
                Ok::<String, StorageError>(raw_blob_key(hash))
            })
            .collect::<Result<_, _>>()?;
        let blob_results: Vec<Option<Vec<u8>>> = self
            .db
            .multi_get_cf(keys.iter().map(|key| (cf, key.as_bytes())))
            .into_iter()
            .map(|res| res.map_err(|e| StorageError::RocksDb(e.to_string())))
            .collect::<Result<_, _>>()?;

        let mut out = Vec::with_capacity(sha256_hexes.len());
        for (sha256_hex, maybe_blob) in sha256_hexes.iter().zip(blob_results.into_iter()) {
            if maybe_blob.is_some() {
                out.push(maybe_blob);
            } else {
                out.push(
                    self.get_raw_by_hash_entry(sha256_hex)?
                        .map(|entry| entry.bytes),
                );
            }
        }
        Ok(out)
    }
}
