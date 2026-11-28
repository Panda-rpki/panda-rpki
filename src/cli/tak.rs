//! RFC 9691 acceptance state. All methods run under the independent state lock.
use super::{config::Config, publication};
use crate::model::{tak::TaKey, tal::Tal};
use crate::validation::tak::{TakObservation, observation_path};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};

pub(crate) const DEFAULT_ACCEPTANCE_SECONDS: u64 = 30 * 24 * 60 * 60;
#[cfg(test)]
const ACCEPTANCE_SECONDS: i64 = DEFAULT_ACCEPTANCE_SECONDS as i64;

pub(super) fn state_root(config: &Config) -> Result<PathBuf, String> {
    if let Some(root) = &config.tak_state_dir {
        return Ok(root.clone());
    }
    let state = config.rrdp_state_dir.as_ref().ok_or("state path missing")?;
    let mut name = state.as_os_str().to_os_string();
    name.push(".trust-anchors");
    Ok(PathBuf::from(name))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    key: TaKey,
    first_seen: i64,
    last_seen: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    schema: u32,
    anchor_id: String,
    bootstrap: TaKey,
    active: TaKey,
    pending: Option<Pending>,
    in_progress: bool,
    last_transition: Option<i64>,
    /// Preserve legacy bootstrap caches until an explicit operator TAL edit.
    #[serde(default)]
    uri_scoped_cache: bool,
}

impl State {
    fn consider(&mut self, candidate: Option<&TaKey>, now: i64, acceptance_seconds: i64) -> bool {
        let Some(candidate) = candidate else {
            self.pending = None;
            return false;
        };
        let continuous = self.pending.as_ref().is_some_and(|p| {
            p.key.same_candidate(candidate) && p.first_seen <= p.last_seen && p.last_seen <= now
        });
        if !continuous {
            self.pending = Some(Pending {
                key: candidate.clone(),
                first_seen: now,
                last_seen: now,
            });
            return false;
        }
        let pending = self.pending.as_mut().unwrap();
        pending.last_seen = now;
        now.saturating_sub(pending.first_seen) >= acceptance_seconds
    }

    fn validate(&self, id: &str) -> Result<(), String> {
        if self.schema != 1 || self.anchor_id != id {
            return Err("TAK state schema/anchor identity mismatch".into());
        }
        self.bootstrap.validate()?;
        self.active.validate()?;
        if let Some(pending) = &self.pending {
            pending.key.validate()?;
            if pending.first_seen > pending.last_seen {
                return Err("TAK pending timer is corrupt".into());
            }
        }
        Ok(())
    }
}

struct Entry {
    state: State,
    path: PathBuf,
    tal_path: PathBuf,
    automatic: bool,
    proposed: Option<Transition>,
    record: Value,
}

struct Transition {
    successor: TaKey,
    /// This is the authenticated initial TAK.current, not the local TAL.
    predecessor: TaKey,
}

pub(super) struct Session {
    entries: Vec<Entry>,
    begun: bool,
    acceptance_seconds: i64,
}

impl Session {
    pub(super) fn start(config: &Config) -> Result<Self, String> {
        let acceptance_seconds = i64::try_from(config.tak_acceptance_secs)
            .ok()
            .filter(|&secs| secs > 0)
            .ok_or("tak-acceptance-secs must be positive")?;
        if config.tak_acceptance_secs < DEFAULT_ACCEPTANCE_SECONDS {
            crate::logging::emit(
                crate::logging::Level::Warn,
                "tak_short_acceptance_period",
                || {
                    json!({
                        "acceptance_secs": config.tak_acceptance_secs,
                        "default_acceptance_secs": DEFAULT_ACCEPTANCE_SECONDS,
                        "note": "shortened TAK acceptance period configured; use 2592000s (30 days) for RFC 9691 production operation"
                    })
                },
            );
        }
        let root = state_root(config)?;
        let mut entries = Vec::new();
        for anchor in &config.anchors {
            let tal = Tal::decode_bytes(&fs::read(&anchor.tal).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            let bootstrap = TaKey::from_tal(&tal);
            bootstrap.validate()?;
            let name = hex::encode(Sha256::digest(anchor.id.as_bytes()));
            let path = root.join(format!("{name}.json"));
            let tal_path = root.join(format!("{name}.tal"));
            let mut state = match fs::read(&path) {
                Ok(bytes) => {
                    let state: State = serde_json::from_slice(&bytes).map_err(|e| {
                        format!(
                            "invalid TAK state {}: {e}; operator recovery required",
                            path.display()
                        )
                    })?;
                    state.validate(&anchor.id)?;
                    state
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => State {
                    schema: 1,
                    anchor_id: anchor.id.clone(),
                    bootstrap: bootstrap.clone(),
                    active: bootstrap.clone(),
                    pending: None,
                    in_progress: false,
                    last_transition: None,
                    uri_scoped_cache: false,
                },
                Err(e) => return Err(e.to_string()),
            };
            if !state.bootstrap.same_candidate(&bootstrap) {
                // An explicit operator TAL change is authoritative. An unchanged
                // bootstrap must never undo a previously accepted transition.
                state.bootstrap = bootstrap.clone();
                state.active = bootstrap;
                state.pending = None;
                state.last_transition = None;
                state.uri_scoped_cache = true;
                crate::logging::emit(
                    crate::logging::Level::Info,
                    "tak_manual_reset",
                    || json!({"tal_id":anchor.id}),
                );
            }
            if state.in_progress {
                state.pending = None;
            }
            entries.push(Entry { state, path, tal_path, automatic: anchor.ta.is_none(), proposed: None,
                record: json!({"id":anchor.id,"mode":if anchor.ta.is_none(){"automatic"}else{"manual"},"status":"no_tak"}) });
        }
        // No durable state is changed until every configured state has loaded.
        // Configuration/constraints checks still run before begin().
        for entry in &entries {
            publication::write_atomic(&entry.tal_path, &entry.state.active.tal_bytes())?;
        }
        Ok(Self {
            entries,
            begun: false,
            acceptance_seconds,
        })
    }

    pub(super) fn begin(&mut self) -> Result<(), String> {
        self.begun = true;
        for entry in &mut self.entries {
            entry.state.in_progress = true;
            publication::write_json(
                &entry.path,
                &serde_json::to_value(&entry.state).map_err(|e| e.to_string())?,
            )?;
        }
        Ok(())
    }

    pub(super) fn cancel_unresolved(&mut self, inputs: &[crate::scheduler::types::TalInputSpec]) {
        for entry in &mut self.entries {
            if !inputs
                .iter()
                .any(|input| input.tal_id == entry.state.anchor_id)
            {
                // A failed TA validation breaks only this anchor's continuity,
                // even if no root remains and the engine cannot be started.
                entry.state.pending = None;
            }
        }
    }

    pub(super) fn effective_config(&self, config: &Config) -> Result<Config, String> {
        let mut result = config.clone();
        for anchor in &mut result.anchors {
            let entry = self
                .entries
                .iter()
                .find(|e| e.state.anchor_id == anchor.id)
                .ok_or("missing TAK state entry")?;
            let key = entry
                .proposed
                .as_ref()
                .map(|p| &p.successor)
                .unwrap_or(&entry.state.active);
            if entry.state.uri_scoped_cache || !key.same_candidate(&entry.state.bootstrap) {
                result.tak_migrated_anchors.insert(anchor.id.clone());
            }
            publication::write_atomic(&entry.tal_path, &key.tal_bytes())?;
            anchor.tal = entry.tal_path.clone();
        }
        Ok(result)
    }

    fn read_observation(directory: &Path, entry: &Entry, key: &TaKey) -> Option<TakObservation> {
        let path = observation_path(directory, &entry.state.anchor_id);
        let observation: TakObservation = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        (observation.tal_id == entry.state.anchor_id
            && observation.issuer_spki_sha256
                == hex::encode(Sha256::digest(&key.subject_public_key_info_der)))
        .then_some(observation)
    }

    /// Probe using the same engine/policy and stable anchor identity. Probe
    /// payloads remain in a private directory and never reach publication.
    pub(super) fn evaluate(
        &mut self,
        observations: &Path,
        runtime: &crate::runtime::RunConfig,
        staging: &Path,
        now: i64,
        cli_config: &Config,
    ) -> Result<bool, String> {
        let mut transition = false;
        for entry in &mut self.entries {
            let observation = Self::read_observation(observations, entry, &entry.state.active);
            entry.record["currentTakValid"] =
                json!(observation.as_ref().is_some_and(|o| o.tak.is_some()));
            let candidate = observation
                .as_ref()
                .and_then(|o| o.tak.as_ref())
                .and_then(|tak| tak.successor.clone());
            let initial_current = observation
                .as_ref()
                .and_then(|o| o.tak.as_ref())
                .map(|tak| &tak.current);
            let mut verified = false;
            let mut detail = observation.as_ref().and_then(|o| o.ignored_error.clone());
            if let Some(candidate) = &candidate {
                let probe = (|| -> Result<bool, String> {
                    let probe_root = staging.join("tak-probes").join(hex::encode(Sha256::digest(
                        entry.state.anchor_id.as_bytes(),
                    )));
                    fs::create_dir_all(&probe_root).map_err(|e| e.to_string())?;
                    let tal_path = probe_root.join("successor.tal");
                    publication::write_atomic(&tal_path, &candidate.tal_bytes())?;
                    let mut config = runtime.clone();
                    config.tak_defer_successors = false;
                    // Probing must not advance the active root's manifest history.
                    // URI-only migration shares the same CA identity/key, so using
                    // the live DB would poison the next current-root validation.
                    let probe_state = probe_root.join("state");
                    crate::repository::storage::RocksStore::create_read_only_checkpoint(
                        &runtime.db_path,
                        &probe_state,
                    )
                    .map_err(|e| format!("snapshot successor probe state: {e}"))?;
                    config.db_path = probe_state;
                    // Use the public CLI's expiry-aware multi-URI selection. Its TA
                    // cache is private too, so neither live TA nor manifest history
                    // can be affected by a probe.
                    let mut probe_cli = cli_config.clone();
                    probe_cli.rrdp_state_dir = Some(probe_root.join("ta-state"));
                    probe_cli.anchors = vec![super::config::Anchor {
                        id: entry.state.anchor_id.clone(),
                        tal: tal_path,
                        ta: None,
                        constraints: None,
                    }];
                    let (inputs, _) = super::anchors::resolve_at(
                        &probe_cli,
                        time::OffsetDateTime::from_unix_timestamp(now)
                            .map_err(|e| e.to_string())?,
                    )?;
                    if inputs.is_empty() {
                        return Err(
                            "no valid successor TA certificate at any configured URI".into()
                        );
                    }
                    config.tal_inputs = inputs;
                    let probe_observations = probe_root.join("observations");
                    config.tak_observations_dir = Some(probe_observations.clone());
                    config.summary_out_path = Some(probe_root.join("summary.json"));
                    config.vrps_csv_out_path = None;
                    config.vaps_csv_out_path = None;
                    config.ccr_out_path = None;
                    config.report_json_path = None;
                    config.analysis_out_path = Some(probe_root.join("analysis"));
                    crate::runtime::run_config(config)?;
                    Ok(
                        Self::read_observation(&probe_observations, entry, candidate)
                            .and_then(|o| o.tak)
                            .is_some_and(|tak| {
                                tak.current.same_candidate(candidate)
                                    && tak.predecessor.as_ref().is_some_and(|pred| {
                                        initial_current
                                            .is_some_and(|current| pred.same_candidate(current))
                                    })
                            }),
                    )
                })();
                match probe {
                    Ok(valid) => {
                        verified = valid;
                        if !valid {
                            detail = Some("successor TAK missing/invalid or current/predecessor key/URI binding mismatch".into());
                        }
                    }
                    Err(error) => detail = Some(format!("successor validation failed: {error}")),
                }
            }
            let ready = entry.state.consider(
                if verified { candidate.as_ref() } else { None },
                now,
                self.acceptance_seconds,
            );
            let status = if ready {
                if entry.automatic {
                    entry.proposed = Some(Transition {
                        successor: candidate.unwrap(),
                        predecessor: initial_current.unwrap().clone(),
                    });
                    transition = true;
                    "accepting"
                } else {
                    "ready_manual"
                }
            } else if verified {
                "pending"
            } else if detail.is_some() {
                "ignored"
            } else {
                "no_successor"
            };
            entry.record["status"] = json!(status);
            entry.record["error"] = json!(detail);
            entry.record["pendingSince"] =
                json!(entry.state.pending.as_ref().map(|p| p.first_seen));
            entry.record["acceptanceSeconds"] = json!(self.acceptance_seconds);
            if verified || detail.is_some() {
                crate::logging::emit(crate::logging::Level::Info, "tak_transition", || {
                    entry.record.clone()
                });
            }
        }
        Ok(transition)
    }

    pub(super) fn proposed_ids(&self) -> std::collections::BTreeSet<String> {
        self.entries
            .iter()
            .filter(|e| e.proposed.is_some())
            .map(|e| e.state.anchor_id.clone())
            .collect()
    }

    pub(super) fn reject_transition(&mut self, id: &str) -> Result<(), String> {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.state.anchor_id == id) {
            entry.proposed = None;
            entry.state.pending = None;
            entry.record["status"] = json!("cancelled");
            entry.record["pendingSince"] = Value::Null;
            entry.record["error"] = json!("successor TA refresh failed; retaining current anchor");
            // Existing runtime inputs refer to this projection by path. Restore
            // it as well as the state before reusing the current certificate.
            publication::write_atomic(&entry.tal_path, &entry.state.active.tal_bytes())?;
        }
        Ok(())
    }

    pub(super) fn finish(
        &mut self,
        final_observations: &Path,
        now: i64,
    ) -> Result<Vec<Value>, String> {
        // Check all proposed roots before committing any active key.
        for entry in &self.entries {
            if let Some(proposed) = &entry.proposed {
                let key = &proposed.successor;
                let tak = Self::read_observation(final_observations, entry, key)
                    .and_then(|o| o.tak)
                    .ok_or(
                        "accepted successor root failed final validation; active state unchanged",
                    )?;
                if !tak.current.same_candidate(key)
                    || !tak
                        .predecessor
                        .as_ref()
                        .is_some_and(|pred| pred.same_candidate(&proposed.predecessor))
                {
                    return Err("accepted successor final binding mismatch".into());
                }
            }
        }
        for entry in &mut self.entries {
            if entry.proposed.is_none()
                && entry.state.pending.as_ref().is_some_and(|pending| {
                    Self::read_observation(final_observations, entry, &entry.state.active)
                        .and_then(|o| o.tak)
                        .and_then(|tak| tak.successor)
                        .is_none_or(|key| !pending.key.same_candidate(&key))
                })
            {
                entry.state.pending = None;
                entry.record["status"] = json!("cancelled");
                entry.record["pendingSince"] = Value::Null;
            }
            if let Some(proposed) = entry.proposed.take() {
                entry.state.active = proposed.successor;
                entry.state.pending = None;
                entry.state.last_transition = Some(now);
                entry.record["status"] = json!("accepted");
            }
            entry.state.in_progress = false;
            publication::write_json(
                &entry.path,
                &serde_json::to_value(&entry.state).map_err(|e| e.to_string())?,
            )?;
            publication::write_atomic(&entry.tal_path, &entry.state.active.tal_bytes())?;
        }
        Ok(self.entries.iter().map(|e| e.record.clone()).collect())
    }

    pub(super) fn finish_on_failure(&mut self) {
        if !self.begun {
            return;
        }
        for entry in &mut self.entries {
            // Explicit verification failures already cancelled that anchor's
            // candidate in evaluate(). Operational errors must not erase other
            // anchors' progress. Unhandled process death leaves in_progress set.
            entry.state.in_progress = false;
            let _ = publication::write_json(
                &entry.path,
                &serde_json::to_value(&entry.state).unwrap_or(Value::Null),
            );
        }
    }

    pub(super) fn has_successor(&self, observations: &Path) -> bool {
        self.entries.iter().any(|entry| {
            Self::read_observation(observations, entry, &entry.state.active)
                .and_then(|o| o.tak)
                .is_some_and(|tak| tak.successor.is_some())
        })
    }
}

#[cfg(test)]
#[path = "tak/tests.rs"]
mod tests;
