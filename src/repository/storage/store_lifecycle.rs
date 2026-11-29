// RocksDB lifecycle and external repository stores.

impl RocksStore {
    pub fn create_read_only_checkpoint(source: &Path, destination: &Path) -> StorageResult<()> {
        reject_unsupported_column_families(source)?;
        if destination.exists() {
            return Err(StorageError::InvalidData {
                entity: "work_db_checkpoint",
                detail: format!(
                    "checkpoint destination already exists: {}",
                    destination.display()
                ),
            });
        }
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| StorageError::RocksDb(error.to_string()))?;
        }
        let mut options = Options::default();
        configure_work_db_options(&mut options);
        let descriptors = column_family_descriptors();
        let db = DB::open_cf_descriptors_read_only(&options, source, descriptors, false)
            .map_err(|error| StorageError::RocksDb(error.to_string()))?;
        let checkpoint =
            Checkpoint::new(&db).map_err(|error| StorageError::RocksDb(error.to_string()))?;
        checkpoint
            .create_checkpoint(destination)
            .map_err(|error| StorageError::RocksDb(error.to_string()))
    }

    pub fn open(path: &Path) -> StorageResult<Self> {
        reject_unsupported_column_families(path)?;
        let mut base_opts = Options::default();
        base_opts.create_if_missing(true);
        base_opts.create_missing_column_families(true);
        configure_work_db_options(&mut base_opts);
        let descriptors = column_family_descriptors();

        let db = DB::open_cf_descriptors(&base_opts, path, descriptors)
            .map_err(|e| StorageError::RocksDb(e.to_string()))?;

        Ok(Self {
            db,
            manifest_history_commit: std::sync::Mutex::new(()),
            external_raw_store: None,
            external_repo_bytes: None,
        })
    }

    pub fn open_with_external_raw_store(path: &Path, raw_store_path: &Path) -> StorageResult<Self> {
        Self::open_with_external_stores(path, Some(raw_store_path), None)
    }

    pub fn open_with_external_repo_bytes(
        path: &Path,
        repo_bytes_path: &Path,
    ) -> StorageResult<Self> {
        Self::open_with_external_stores(path, None, Some(repo_bytes_path))
    }

    pub fn open_with_external_repo_bytes_read_only(
        path: &Path,
        repo_bytes_path: &Path,
    ) -> StorageResult<Self> {
        let mut store = Self::open(path)?;
        store.external_repo_bytes = Some(ExternalRepoBytesDb::open_read_only(repo_bytes_path)?);
        Ok(store)
    }

    pub fn open_with_external_stores(
        path: &Path,
        raw_store_path: Option<&Path>,
        repo_bytes_path: Option<&Path>,
    ) -> StorageResult<Self> {
        let mut store = Self::open(path)?;
        if let Some(raw_store_path) = raw_store_path {
            store.external_raw_store = Some(ExternalRawStoreDb::open(raw_store_path)?);
        }
        if let Some(repo_bytes_path) = repo_bytes_path {
            store.external_repo_bytes = Some(ExternalRepoBytesDb::open(repo_bytes_path)?);
        }
        Ok(store)
    }

    pub(crate) fn external_raw_store_ref(&self) -> Option<&ExternalRawStoreDb> {
        self.external_raw_store.as_ref()
    }

    pub(crate) fn external_repo_bytes_ref(&self) -> Option<&ExternalRepoBytesDb> {
        self.external_repo_bytes.as_ref()
    }

    pub fn memory_snapshot(&self) -> RocksDbMemorySnapshot {
        let mut databases = Vec::new();
        databases.push(memory_db_snapshot_for_column_families(
            "work-db",
            &self.db,
            Some(ALL_COLUMN_FAMILY_NAMES),
        ));
        if let Some(raw_store) = self.external_raw_store.as_ref() {
            databases.push(raw_store.memory_snapshot("raw-store.db"));
        }
        if let Some(repo_bytes) = self.external_repo_bytes.as_ref() {
            databases.push(repo_bytes.memory_snapshot("repo-bytes.db"));
        }

        let mut totals = RocksDbMemoryTotals::default();
        for db in &databases {
            totals.add_properties(&db.properties);
        }
        RocksDbMemorySnapshot { databases, totals }
    }

    fn cf(&self, name: &'static str) -> StorageResult<&ColumnFamily> {
        self.db
            .cf_handle(name)
            .ok_or(StorageError::MissingColumnFamily(name))
    }
}

fn reject_unsupported_column_families(path: &Path) -> StorageResult<()> {
    // An empty directory is a valid first-run state root. A RocksDB directory
    // has CURRENT; inspect its column families before opening so an older
    // unsupported schema cannot be silently ignored or partially loaded.
    if !path.join("CURRENT").exists() {
        return Ok(());
    }
    let options = Options::default();
    let existing = DB::list_cf(&options, path)
        .map_err(|error| StorageError::RocksDb(format!("inspect state schema: {error}")))?;
    let supported: std::collections::HashSet<&str> = std::iter::once("default")
        .chain(ALL_COLUMN_FAMILY_NAMES.iter().copied())
        .collect();
    let unsupported: Vec<_> = existing
        .iter()
        .filter(|name| !supported.contains(name.as_str()))
        .cloned()
        .collect();
    if unsupported.is_empty() {
        return Ok(());
    }
    Err(StorageError::InvalidData {
        entity: "state_schema",
        detail: format!(
            "unsupported column families {:?}; create a new state directory instead of reusing this database",
            unsupported
        ),
    })
}
