//! One explicit TOML file is the sole source of runtime settings.
use crate::repository::fetch::rsync_system::RsyncScopePolicy;
use crate::validation::policy::{ResourceValidationMode, StrictPolicy, SyncPreference};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Anchor {
    #[serde(default)]
    pub id: String,
    pub tal: PathBuf,
    pub ta: Option<PathBuf>,
    pub constraints: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub config_version: u32,
    pub mode: String,
    pub anchors: Vec<Anchor>,
    pub ta_refresh_policy: String,
    /// Persistent TAK state, independent of replaceable RRDP repository data.
    pub tak_state_dir: Option<PathBuf>,
    /// RFC 9691 TAK acceptance period in seconds (defaults to 30 days / 2,592,000s).
    pub tak_acceptance_secs: u64,
    /// Internal cache namespace after a verified URI/key migration.
    #[serde(skip)]
    pub(crate) tak_migrated_anchors: BTreeSet<String>,
    pub ta_constraints_enabled: bool,
    pub max_ca_depth: usize,
    pub http_timeout_secs: u64,
    pub rrdp_snapshot_timeout_secs: u64,
    pub rrdp_delta_timeout_secs: u64,
    pub http_root_cert: Vec<PathBuf>,
    pub parallel_max_repo_sync_workers_global: usize,
    pub parallel_phase2_object_workers: usize,
    pub parallel_phase2_worker_queue_capacity: usize,
    pub parallel_repo_worker_queue_capacity: usize,
    pub log_level: String,
    pub log_format: String,
    pub log_progress_interval_secs: u64,
    pub require_complete: bool,
    pub run_timeout_secs: u64,
    #[serde(with = "strict_config_serde")]
    pub strict: StrictPolicy,
    pub resource_validation_mode: ResourceValidationMode,
    pub validation_time: Option<String>,
    pub sync_preference: String,
    pub rsync_timeout_secs: u64,
    pub rsync_command: Option<PathBuf>,
    pub rsync_mirror_root: Option<PathBuf>,
    pub rsync_scope: RsyncScopePolicy,
    pub out: Option<PathBuf>,
    pub rrdp_state_dir: Option<PathBuf>,
    pub rrdp_sync_mode: String,
    pub ccr_out: Option<PathBuf>,
    pub publish_dir: Option<PathBuf>,
    pub state_root: Option<PathBuf>,
    pub interval_secs: u64,
    pub max_runs: Option<u64>,
    pub retain_runs: usize,
    pub shutdown_grace_secs: u64,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct StrictConfigFields {
    name: bool,
    #[serde(rename = "cms-der", alias = "cms_der")]
    cms_der: bool,
    #[serde(rename = "signed-attrs", alias = "signed_attrs")]
    signed_attrs: bool,
}

mod strict_config_serde {
    use super::{StrictConfigFields, StrictPolicy};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S>(value: &StrictPolicy, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        StrictConfigFields {
            name: value.name,
            cms_der: value.cms_der,
            signed_attrs: value.signed_attrs,
        }
        .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<StrictPolicy, D::Error>
    where
        D: Deserializer<'de>,
    {
        let fields = StrictConfigFields::deserialize(deserializer)?;
        Ok(StrictPolicy {
            name: fields.name,
            cms_der: fields.cms_der,
            signed_attrs: fields.signed_attrs,
        })
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: 1,
            mode: String::new(),
            anchors: Vec::new(),
            ta_refresh_policy: "allow-valid-cache".into(),
            tak_state_dir: None,
            tak_acceptance_secs: super::tak::DEFAULT_ACCEPTANCE_SECONDS,
            tak_migrated_anchors: BTreeSet::new(),
            ta_constraints_enabled: true,
            max_ca_depth: 64,
            http_timeout_secs: 10,
            rrdp_snapshot_timeout_secs:
                crate::repository::fetch::http::DEFAULT_RRDP_SNAPSHOT_TIMEOUT_SECS,
            rrdp_delta_timeout_secs:
                crate::repository::fetch::http::DEFAULT_RRDP_DELTA_TIMEOUT_SECS,
            http_root_cert: Vec::new(),
            parallel_max_repo_sync_workers_global: 8,
            parallel_phase2_object_workers: 8,
            parallel_phase2_worker_queue_capacity: 256,
            parallel_repo_worker_queue_capacity: 256,
            log_level: "info".into(),
            log_format: "text".into(),
            log_progress_interval_secs: 10,
            require_complete: false,
            run_timeout_secs: 0,
            strict: StrictPolicy::default(),
            resource_validation_mode: ResourceValidationMode::default(),
            validation_time: None,
            sync_preference: "rrdp-then-rsync".into(),
            rsync_timeout_secs: 30,
            rsync_command: None,
            rsync_mirror_root: None,
            rsync_scope: RsyncScopePolicy::default(),
            out: None,
            rrdp_state_dir: None,
            rrdp_sync_mode: "auto".into(),
            ccr_out: None,
            publish_dir: None,
            state_root: None,
            interval_secs: 60,
            max_runs: None,
            retain_runs: 10,
            shutdown_grace_secs: 30,
        }
    }
}

/// Resolve symlinked existing ancestors without creating a destination.
pub(crate) fn absolute(base: &Path, path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("empty path".into());
    }
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut normalized = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            x => normalized.push(x),
        }
    }
    let mut ancestor = normalized.as_path();
    let mut missing = Vec::new();
    while !ancestor.exists() {
        missing.push(ancestor.file_name().ok_or("invalid path")?.to_os_string());
        ancestor = ancestor.parent().ok_or("invalid path")?;
    }
    let mut result = ancestor.canonicalize().map_err(|e| e.to_string())?;
    for c in missing.into_iter().rev() {
        result.push(c);
    }
    Ok(result)
}

impl Config {
    fn parse_validation_time(raw: &str) -> Result<OffsetDateTime, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("validation-time must not be empty".into());
        }
        let parsed = OffsetDateTime::parse(raw, &Rfc3339)
            .map_err(|e| format!("invalid validation-time (RFC3339 required): {e}"))?;
        OffsetDateTime::from_unix_timestamp(parsed.unix_timestamp())
            .map(|value| value.to_offset(UtcOffset::UTC))
            .map_err(|e| format!("invalid validation-time: {e}"))
    }

    fn format_validation_time(value: OffsetDateTime) -> Result<String, String> {
        value
            .to_offset(UtcOffset::UTC)
            .format(&Rfc3339)
            .map_err(|e| format!("format validation-time failed: {e}"))
    }

    fn normalize_validation_time(value: OffsetDateTime) -> Result<OffsetDateTime, String> {
        OffsetDateTime::from_unix_timestamp(value.unix_timestamp())
            .map(|value| value.to_offset(UtcOffset::UTC))
            .map_err(|e| format!("normalize validation-time failed: {e}"))
    }

    pub(crate) fn effective_validation_time(&self) -> Result<OffsetDateTime, String> {
        let value = self
            .validation_time
            .as_deref()
            .map(Self::parse_validation_time)
            .transpose()?
            .unwrap_or_else(OffsetDateTime::now_utc);
        Self::normalize_validation_time(value)
    }

    pub(crate) fn sync_preference(&self) -> Result<SyncPreference, String> {
        match self.sync_preference.trim() {
            "rrdp-then-rsync" => Ok(SyncPreference::RrdpThenRsync),
            "rsync-only" => Ok(SyncPreference::RsyncOnly),
            value => Err(format!(
                "invalid sync-preference: {value}; expected rrdp-then-rsync or rsync-only"
            )),
        }
    }

    fn validate_rsync_command(&self) -> Result<(), String> {
        let Some(path) = &self.rsync_command else {
            return Ok(());
        };
        if !path.is_absolute() {
            return Err("rsync-command must be an absolute executable path".into());
        }
        let metadata = std::fs::metadata(path)
            .map_err(|e| format!("rsync-command is not usable: {}: {e}", path.display()))?;
        if !metadata.is_file() {
            return Err(format!("rsync-command is not a file: {}", path.display()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(format!(
                    "rsync-command is not executable: {}",
                    path.display()
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn load(path: &Path, mode: &str) -> Result<(Self, Value), String> {
        let path = absolute(&std::env::current_dir().map_err(|e| e.to_string())?, path)?;
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("read config {}: {e}", path.display()))?;
        let table: toml::Table = toml::from_str(&raw).map_err(|e| format!("invalid TOML: {e}"))?;
        if table
            .get("config-version")
            .and_then(toml::Value::as_integer)
            != Some(1)
        {
            return Err("config-version must be explicitly set to 1".into());
        }
        let mut config: Self =
            toml::from_str(&raw).map_err(|e| format!("invalid configuration: {e}"))?;
        if config.mode != mode {
            return Err(format!("config mode must be {mode}"));
        }
        let forbidden: &[&str] = if mode == "daemon" {
            &[
                "out",
                "rrdp-state-dir",
                "rrdp-sync-mode",
                "ccr-out",
                "publish-dir",
            ]
        } else {
            &[
                "state-root",
                "interval-secs",
                "max-runs",
                "retain-runs",
                "shutdown-grace-secs",
            ]
        };
        for key in forbidden {
            if table.contains_key(*key) {
                return Err(format!("{key} is not allowed in {mode} configuration"));
            }
        }
        let base = path.parent().ok_or("config has no parent")?;
        for p in [
            &mut config.out,
            &mut config.rrdp_state_dir,
            &mut config.ccr_out,
            &mut config.publish_dir,
            &mut config.state_root,
            &mut config.rsync_mirror_root,
            &mut config.tak_state_dir,
        ]
        .into_iter()
        .flatten()
        {
            *p = absolute(base, p)?;
        }
        if mode == "validate" {
            let out = config.out.as_ref().ok_or("out is required")?;
            if config.rrdp_state_dir.is_none() {
                config.rrdp_state_dir = Some(out.join(".state"));
            }
            if let Some(publish) = &config.publish_dir {
                for other in [out, config.rrdp_state_dir.as_ref().unwrap()] {
                    if other.starts_with(publish) || publish.starts_with(other) {
                        return Err("publish-dir must not overlap out or state".into());
                    }
                }
            }
        } else if config.state_root.is_none() {
            return Err("state-root is required".into());
        }
        if let Some(tak) = &config.tak_state_dir {
            let daemon_state = config.state_root.as_ref().map(|p| p.join("state"));
            let daemon_runs = config.state_root.as_ref().map(|p| p.join("runs"));
            for protected in [
                config.out.as_ref(),
                config.rrdp_state_dir.as_ref(),
                config.publish_dir.as_ref(),
                daemon_state.as_ref(),
                daemon_runs.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if tak.starts_with(protected) || protected.starts_with(tak) {
                    return Err(
                        "tak-state-dir must not overlap output, publication or RRDP state".into(),
                    );
                }
            }
        }
        for p in config.http_root_cert.iter_mut() {
            *p = absolute(base, p)?;
        }
        for anchor in &mut config.anchors {
            anchor.tal = absolute(base, &anchor.tal)?;
            if anchor.id.is_empty() {
                anchor.id = anchor
                    .tal
                    .file_stem()
                    .and_then(|x| x.to_str())
                    .ok_or("invalid TAL name")?
                    .into();
            }
            if let Some(p) = &mut anchor.ta {
                *p = absolute(base, p)?;
            }
            if let Some(p) = &mut anchor.constraints {
                *p = absolute(base, p)?;
            }
        }
        config.validate_inputs()?;
        let mut normalizations = Vec::new();
        if let Some(raw) = config.validation_time.as_deref() {
            let normalized = Self::format_validation_time(Self::parse_validation_time(raw)?)?;
            if raw != normalized {
                normalizations
                    .push(json!({"field":"validation-time","input":raw,"effective":normalized}));
            }
            config.validation_time = Some(normalized);
        }
        if config.http_timeout_secs < 1 {
            normalizations.push(json!({"field":"http-timeout-secs","input":0,"effective":1}));
            config.http_timeout_secs = 1;
        }
        if config.rrdp_snapshot_timeout_secs < 1 {
            normalizations
                .push(json!({"field":"rrdp-snapshot-timeout-secs","input":0,"effective":1}));
            config.rrdp_snapshot_timeout_secs = 1;
        }
        if config.rrdp_delta_timeout_secs < 1 {
            normalizations.push(json!({"field":"rrdp-delta-timeout-secs","input":0,"effective":1}));
            config.rrdp_delta_timeout_secs = 1;
        }
        if config.parallel_repo_worker_queue_capacity < 1024 {
            normalizations.push(json!({"field":"parallel-repo-worker-queue-capacity","input":config.parallel_repo_worker_queue_capacity,"effective":1024}));
            config.parallel_repo_worker_queue_capacity = 1024;
        }
        let mut effective = serde_json::to_value(&config).map_err(|e| e.to_string())?;
        if config.validation_time.is_none() {
            effective["validation-time"] = json!(Self::format_validation_time(
                config.effective_validation_time()?
            )?);
        }
        for key in forbidden {
            effective.as_object_mut().unwrap().remove(*key);
        }
        let raw_json = serde_json::to_value(&table).map_err(|e| e.to_string())?;
        let mut sources = serde_json::Map::new();
        collect_sources(
            "",
            &effective,
            &raw_json,
            &format!("file:{}", path.display()),
            &mut sources,
        );
        let printed = json!({"configVersion":1,"mode":mode,"effective":effective,"sources":sources,"normalizations":normalizations});
        Ok((config, printed))
    }

    pub(crate) fn validate_inputs(&self) -> Result<(), String> {
        if !["validate", "daemon"].contains(&self.mode.as_str()) || self.config_version != 1 {
            return Err("invalid mode/config-version".into());
        }
        if self.anchors.is_empty() {
            return Err("anchors must not be empty".into());
        }
        if !["allow-valid-cache", "require-fresh"].contains(&self.ta_refresh_policy.as_str()) {
            return Err("invalid ta-refresh-policy".into());
        }
        if !["auto", "snapshot", "delta"].contains(&self.rrdp_sync_mode.as_str()) {
            return Err("invalid rrdp-sync-mode".into());
        }
        self.sync_preference()?;
        let validation_time = self.effective_validation_time()?;
        if self.rsync_timeout_secs == 0 {
            return Err("rsync-timeout-secs must be positive".into());
        }
        if self.tak_acceptance_secs == 0 || self.tak_acceptance_secs > i64::MAX as u64 {
            return Err("tak-acceptance-secs must be positive".into());
        }
        self.validate_rsync_command()?;
        crate::logging::parse_level(&self.log_level)?;
        if !["text", "json"].contains(&self.log_format.as_str()) {
            return Err("invalid log-format".into());
        }
        if [
            self.parallel_max_repo_sync_workers_global,
            self.parallel_phase2_object_workers,
            self.parallel_phase2_worker_queue_capacity,
            self.parallel_repo_worker_queue_capacity,
            self.retain_runs,
        ]
        .contains(&0)
            || self.max_runs == Some(0)
        {
            return Err("workers, queues, retain-runs and max-runs must be positive".into());
        }
        let mut ids = BTreeSet::new();
        for anchor in &self.anchors {
            if anchor.id.is_empty() || !ids.insert(&anchor.id) {
                return Err("anchor IDs must be nonempty and unique".into());
            }
            let tal = crate::model::tal::Tal::decode_bytes(
                &std::fs::read(&anchor.tal)
                    .map_err(|e| format!("read TAL {}: {e}", anchor.tal.display()))?,
            )
            .map_err(|e| e.to_string())?;
            if let Some(ta) = &anchor.ta {
                super::anchors::validate_certificate(
                    &tal,
                    &std::fs::read(ta).map_err(|e| format!("read TA: {e}"))?,
                    self.strict.name,
                    validation_time,
                )?;
            }
        }
        let inputs: Vec<_> = self
            .anchors
            .iter()
            .map(|anchor| anchor.input(anchor.ta.as_deref().unwrap_or(&anchor.tal)))
            .collect();
        self.load_constraints(&inputs)?;
        for path in &self.http_root_cert {
            reqwest::Certificate::from_pem(
                &std::fs::read(path).map_err(|e| format!("read HTTP root: {e}"))?,
            )
            .map_err(|e| e.to_string())?;
        }
        for p in [
            &self.out,
            &self.state_root,
            &self.rrdp_state_dir,
            &self.tak_state_dir,
            &self.publish_dir,
            &self.rsync_mirror_root,
        ]
        .into_iter()
        .flatten()
        {
            if p.exists() && !p.is_dir() {
                return Err(format!("not a directory: {}", p.display()));
            }
            if let Some(parent) = p.parent()
                && parent.exists()
                && !parent.is_dir()
            {
                return Err(format!("parent is not a directory: {}", parent.display()));
            }
        }
        if let Some(p) = &self.ccr_out {
            if p.exists() && !p.is_file() {
                return Err("ccr-out must be a file".into());
            }
            if let Some(parent) = p.parent()
                && parent.exists()
                && !parent.is_dir()
            {
                return Err(format!(
                    "ccr-out parent is not a directory: {}",
                    parent.display()
                ));
            }
        }
        Ok(())
    }

    /// Use the same policy selection for config inspection and actual validation.
    /// Explicit disable takes precedence over paths and adjacent-file discovery.
    pub(crate) fn load_constraints(
        &self,
        inputs: &[crate::scheduler::types::TalInputSpec],
    ) -> Result<crate::ta_constraints::TaConstraintsByTal, String> {
        if !self.ta_constraints_enabled {
            return Ok(crate::ta_constraints::TaConstraintsByTal::default());
        }
        let overrides: Vec<String> = self
            .anchors
            .iter()
            .filter(|anchor| inputs.iter().any(|input| input.tal_id == anchor.id))
            .filter_map(|anchor| {
                anchor
                    .constraints
                    .as_ref()
                    .map(|path| format!("{}={}", anchor.id, path.display()))
            })
            .collect();
        // TAK projects active keys into private TALs. Adjacent constraints belong
        // to the operator's original TAL, independently of that runtime location.
        let discovery_inputs: Vec<_> = inputs
            .iter()
            .map(|input| {
                let mut input = input.clone();
                if let Some(anchor) = self.anchors.iter().find(|a| a.id == input.tal_id) {
                    input.source = crate::scheduler::types::TalSource::FilePath(anchor.tal.clone());
                }
                input
            })
            .collect();
        crate::ta_constraints::TaConstraintsByTal::load_for_tals(&discovery_inputs, &overrides)
    }

    pub(crate) fn child_config(
        &self,
        out: &Path,
        state: &Path,
        mode: &str,
    ) -> Result<String, String> {
        let mut child = self.clone();
        child.mode = "validate".into();
        child.out = Some(out.into());
        child.rrdp_state_dir = Some(state.into());
        child.ccr_out = Some(out.join("result.ccr"));
        child.publish_dir = None;
        child.rrdp_sync_mode = mode.into();
        child.run_timeout_secs = 0;
        let mut value = toml::Value::try_from(child).map_err(|e| e.to_string())?;
        for key in [
            "state-root",
            "interval-secs",
            "max-runs",
            "retain-runs",
            "shutdown-grace-secs",
        ] {
            value.as_table_mut().unwrap().remove(key);
        }
        toml::to_string_pretty(&value).map_err(|e| e.to_string())
    }
}
impl Anchor {
    pub(crate) fn input(&self, ta: &Path) -> crate::scheduler::types::TalInputSpec {
        let mut input =
            crate::scheduler::types::TalInputSpec::from_file_path_with_ta(&self.tal, ta);
        input.tal_id = self.id.clone();
        input
    }
}
fn collect_sources(
    prefix: &str,
    effective: &Value,
    raw: &Value,
    file: &str,
    sources: &mut serde_json::Map<String, Value>,
) {
    match effective {
        Value::Object(map) => {
            for (key, value) in map {
                let name = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                collect_sources(&name, value, &raw[key], file, sources);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (i, value) in items.iter().enumerate() {
                collect_sources(&format!("{prefix}[{i}]"), value, &raw[i], file, sources);
            }
        }
        _ => {
            sources.insert(
                prefix.into(),
                json!(if raw.is_null() { "default" } else { file }),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_time_is_parsed_as_utc_whole_seconds() {
        let parsed = Config::parse_validation_time("2026-09-22T08:00:00.750+08:00").unwrap();
        assert_eq!(
            Config::format_validation_time(parsed).unwrap(),
            "2026-09-22T00:00:00Z"
        );
        assert_eq!(parsed.nanosecond(), 0);
    }

    #[test]
    fn strict_table_rejects_unknown_fields() {
        let error = toml::from_str::<Config>(
            r#"
            [strict]
            enabled = true
            "#,
        )
        .expect_err("unknown strict field must be rejected");
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn public_alignment_fields_load_and_print_effective_values() {
        let fixture = crate::test_support::synthetic_repository();
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("validate.toml");
        let executable = std::env::current_exe().unwrap();
        std::fs::write(
            &config_path,
            format!(
                r#"
config-version = 1
mode = "validate"
out = "out"
resource-validation-mode = "rfc6487"
validation-time = "2026-09-22T08:00:00+08:00"
sync-preference = "rsync-only"
rsync-timeout-secs = 47
rrdp-snapshot-timeout-secs = 720
rrdp-delta-timeout-secs = 90
rsync-command = {:?}
rsync-mirror-root = "mirror"
rsync-scope = "publication-point"

[strict]
name = true
cms-der = true
signed-attrs = false

[[anchors]]
id = "custom"
tal = {:?}
"#,
                executable.to_string_lossy(),
                fixture.tal().to_string_lossy(),
            ),
        )
        .unwrap();

        let (config, printed) = Config::load(&config_path, "validate").unwrap();
        assert_eq!(
            config.strict,
            StrictPolicy {
                name: true,
                cms_der: true,
                signed_attrs: false,
            }
        );
        assert_eq!(
            config.resource_validation_mode,
            ResourceValidationMode::Rfc6487
        );
        assert_eq!(config.sync_preference().unwrap(), SyncPreference::RsyncOnly);
        assert_eq!(config.rsync_timeout_secs, 47);
        assert_eq!(config.rrdp_snapshot_timeout_secs, 720);
        assert_eq!(config.rrdp_delta_timeout_secs, 90);
        assert_eq!(config.rsync_scope, RsyncScopePolicy::PublicationPoint);
        assert_eq!(
            config.effective_validation_time().unwrap().unix_timestamp(),
            Config::parse_validation_time("2026-09-22T00:00:00Z")
                .unwrap()
                .unix_timestamp()
        );
        assert_eq!(printed["effective"]["resource-validation-mode"], "rfc6487");
        assert_eq!(printed["effective"]["sync-preference"], "rsync-only");
        assert_eq!(printed["effective"]["rsync-timeout-secs"], 47);
        assert_eq!(printed["effective"]["rrdp-snapshot-timeout-secs"], 720);
        assert_eq!(printed["effective"]["rrdp-delta-timeout-secs"], 90);
        assert_eq!(
            printed["effective"]["validation-time"],
            "2026-09-22T00:00:00Z"
        );
        assert!(
            printed["sources"]["strict.cms-der"]
                .as_str()
                .unwrap()
                .starts_with("file:")
        );
        assert!(
            printed["sources"]["validation-time"]
                .as_str()
                .unwrap()
                .starts_with("file:")
        );
        assert!(
            printed["normalizations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["field"] == "validation-time")
        );
    }

    #[test]
    fn rrdp_timeout_defaults_are_distinct_and_zero_values_are_normalized() {
        let fixture = crate::test_support::synthetic_repository();
        let directory = tempfile::tempdir().unwrap();
        let config_path = directory.path().join("validate.toml");
        std::fs::write(
            &config_path,
            format!(
                r#"
config-version = 1
mode = "validate"
out = "out"
rrdp-snapshot-timeout-secs = 0
rrdp-delta-timeout-secs = 0

[[anchors]]
id = "custom"
tal = {:?}
"#,
                fixture.tal().to_string_lossy(),
            ),
        )
        .unwrap();

        let (config, printed) = Config::load(&config_path, "validate").unwrap();
        assert_eq!(Config::default().http_timeout_secs, 10);
        assert_eq!(Config::default().rrdp_snapshot_timeout_secs, 600);
        assert_eq!(Config::default().rrdp_delta_timeout_secs, 180);
        assert_eq!(config.rrdp_snapshot_timeout_secs, 1);
        assert_eq!(config.rrdp_delta_timeout_secs, 1);
        assert_eq!(printed["effective"]["rrdp-snapshot-timeout-secs"], 1);
        assert_eq!(printed["effective"]["rrdp-delta-timeout-secs"], 1);
        let normalizations = printed["normalizations"].as_array().unwrap();
        assert!(
            normalizations
                .iter()
                .any(|item| item["field"] == "rrdp-snapshot-timeout-secs")
        );
        assert!(
            normalizations
                .iter()
                .any(|item| item["field"] == "rrdp-delta-timeout-secs")
        );
    }

    #[test]
    fn constraints_selection_disable_override_and_reload() {
        let dir = tempfile::tempdir().unwrap();
        let tal = dir.path().join("test.tal");
        let adjacent = tal.with_extension("constraints");
        std::fs::write(&adjacent, "allow 192.0.2.0/24\n").unwrap();
        let mut config = Config {
            anchors: vec![Anchor {
                id: "test".into(),
                tal,
                ta: None,
                constraints: None,
            }],
            ..Default::default()
        };
        let inputs = vec![config.anchors[0].input(&config.anchors[0].tal)];
        assert!(
            config
                .load_constraints(&inputs)
                .unwrap()
                .for_tal("test")
                .is_some()
        );
        // Read fresh policy on each invocation, even with unchanged TAL/state.
        std::fs::write(&adjacent, "invalid policy").unwrap();
        assert!(config.load_constraints(&inputs).is_err());
        let explicit = dir.path().join("custom.constraints");
        std::fs::write(&explicit, "deny 192.0.2.0/24\n").unwrap();
        config.anchors[0].constraints = Some(explicit.clone());
        assert_eq!(
            config
                .load_constraints(&inputs)
                .unwrap()
                .for_tal("test")
                .unwrap()
                .source(),
            explicit
        );
        std::fs::remove_file(explicit).unwrap();
        assert!(config.load_constraints(&inputs).is_err());
        config.ta_constraints_enabled = false;
        assert!(config.load_constraints(&inputs).unwrap().is_empty());
        config.anchors[0].constraints = None;
        assert!(config.load_constraints(&inputs).unwrap().is_empty());
        let child: Config = toml::from_str(
            &config
                .child_config(dir.path(), dir.path(), "delta")
                .unwrap(),
        )
        .unwrap();
        assert!(!child.ta_constraints_enabled);
        assert!(child.load_constraints(&inputs).unwrap().is_empty());
    }

    #[test]
    fn tak_acceptance_secs_defaults_validates_and_propagates_to_daemon_child() {
        let fixture = crate::test_support::synthetic_repository();
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::default().tak_acceptance_secs,
            super::super::tak::DEFAULT_ACCEPTANCE_SECONDS
        );

        let zero_path = directory.path().join("zero.toml");
        std::fs::write(
            &zero_path,
            format!(
                r#"
config-version = 1
mode = "validate"
out = "out"
tak-acceptance-secs = 0

[[anchors]]
id = "custom"
tal = {:?}
"#,
                fixture.tal().to_string_lossy(),
            ),
        )
        .unwrap();
        assert!(
            Config::load(&zero_path, "validate")
                .unwrap_err()
                .contains("tak-acceptance-secs")
        );

        let custom_path = directory.path().join("daemon.toml");
        std::fs::write(
            &custom_path,
            format!(
                r#"
config-version = 1
mode = "daemon"
state-root = "daemon-state"
tak-acceptance-secs = 120

[[anchors]]
id = "custom"
tal = {:?}
"#,
                fixture.tal().to_string_lossy(),
            ),
        )
        .unwrap();
        let (config, printed) = Config::load(&custom_path, "daemon").unwrap();
        assert_eq!(config.tak_acceptance_secs, 120);
        assert_eq!(printed["effective"]["tak-acceptance-secs"], 120);
        let child: Config = toml::from_str(
            &config
                .child_config(
                    &directory.path().join("run_1"),
                    &directory.path().join("state"),
                    "auto",
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(child.tak_acceptance_secs, 120);
    }
}
