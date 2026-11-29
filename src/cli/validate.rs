//! Execute one validation attempt, then commit complete successful outputs.
use super::{config::Config, publication};
use crate::validation::policy::SyncPreference;
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

pub(super) fn run(config: Config) -> Result<i32, String> {
    // A separate process group makes the complete attempt cancellable, including
    // blocking native validation and rsync descendants. Fork occurs before workers.
    super::super::daemon::process::supervise(config.run_timeout_secs, || run_once(&config))
        .inspect_err(|error| {
            let _ = record_failure(&config, "interrupted", error);
        })
}
fn record_failure(config: &Config, id: &str, error: &str) -> Result<(), String> {
    if let Some(out) = &config.out
        && out.is_dir()
    {
        let _ = fs::remove_file(out.join("result-complete.json"));
    }
    if let Some(root) = &config.publish_dir {
        publication::attempt(root, id, "failed")?;
    }
    crate::logging::emit(
        crate::logging::Level::Error,
        "validation_failed",
        || json!({"error":error}),
    );
    Ok(())
}
fn run_once(config: &Config) -> Result<i32, String> {
    let out = config.out.as_ref().ok_or("out required")?;
    let state = config.rrdp_state_dir.as_ref().ok_or("state required")?;
    let mut paths = vec![out.clone(), state.clone()];
    paths.push(super::tak::state_root(config)?);
    if let Some(p) = &config.publish_dir {
        paths.push(p.clone());
    }
    let _locks = publication::Locks::acquire(&paths)?;
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    fs::create_dir_all(state).map_err(|e| e.to_string())?;
    match fs::remove_file(out.join("result-complete.json")) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let internal_context = std::env::var_os("PANDA_RPKI_INTERNAL_CONTEXT").is_some();
    let run_id = if internal_context {
        std::env::var("PANDA_RPKI_RUN_ID").unwrap_or_else(|_| uuid::Uuid::new_v4().to_string())
    } else {
        uuid::Uuid::new_v4().to_string()
    };
    let run_seq = internal_context
        .then(|| std::env::var("PANDA_RPKI_RUN_SEQ").ok())
        .flatten()
        .and_then(|value| value.parse::<u64>().ok());
    crate::logging::set_context(&run_id, run_seq);
    let result = execute(config, &run_id);
    if let Err(error) = &result {
        let _ = record_failure(config, &run_id, error);
    }
    result
}
fn execute(config: &Config, run_id: &str) -> Result<i32, String> {
    let state = config.rrdp_state_dir.as_ref().unwrap();
    super::check_state_root(state)?;
    let populated = directory_has_entries(&state.join("repository-db"))?;
    if config.rrdp_sync_mode == "snapshot" && populated {
        return Err("snapshot mode requires a fresh state directory".into());
    }
    if config.rrdp_sync_mode == "delta" && !populated {
        return Err("delta mode requires an existing state database".into());
    }
    let mut tak = super::tak::Session::start(config)?;
    let result = execute_with_tak(config, run_id, &mut tak);
    if result.is_err() {
        tak.finish_on_failure();
    }
    result
}
fn execute_with_tak(
    config: &Config,
    run_id: &str,
    tak: &mut super::tak::Session,
) -> Result<i32, String> {
    let out = config.out.as_ref().unwrap();
    let state = config.rrdp_state_dir.as_ref().unwrap();
    let db_path = state.join("repository-db");
    let observer = crate::logging::observer::Observer::start(config.log_progress_interval_secs)?;
    let start = std::time::Instant::now();
    let validation_time = config.effective_validation_time()?;
    let sync_preference = config.sync_preference()?;
    crate::logging::emit(
        crate::logging::Level::Info,
        "validation_started",
        || json!({"tal_count":config.anchors.len(),"sync_mode":config.rrdp_sync_mode}),
    );
    let effective = tak.effective_config(config)?;
    let (inputs, mut anchors) = super::anchors::resolve_at(&effective, validation_time)?;
    let failed = config.anchors.len() - inputs.len();
    let constraints = config.load_constraints(&inputs)?;
    tak.begin()?;
    tak.cancel_unresolved(&inputs);
    if inputs.is_empty() {
        publication::write_json(
            &out.join("summary.json"),
            &json!({"resultStatus":"failed","trustAnchors":anchors,"taFailedCount":failed,"publicationStatus":"skipped"}),
        )?;
        observer.finish(false);
        return Err("all trust anchors failed".into());
    }
    let applied_constraints: Vec<Value> = inputs
        .iter()
        .filter_map(|input| {
            constraints
                .for_tal(&input.tal_id)
                .map(|policy| json!({"id": input.tal_id, "path": policy.source()}))
        })
        .collect();
    // All runtime artifacts are first written under an isolated attempt directory.
    let staging = tempfile::Builder::new()
        .prefix(".validation-")
        .tempdir_in(out)
        .map_err(|e| e.to_string())?;
    let root = staging.path();
    let observations = root.join("tak-observations");
    let mut runtime = crate::runtime::RunConfig {
        db_path,
        tal_inputs: inputs,
        ta_constraints: constraints,
        tak_observations_dir: Some(observations.clone()),
        tak_defer_successors: true,
        parallel_phase1_config: crate::scheduler::config::ParallelPhase1Config {
            max_repo_sync_workers_global: config.parallel_max_repo_sync_workers_global,
            max_pending_repo_results: config.parallel_repo_worker_queue_capacity,
            ..Default::default()
        },
        parallel_phase2_config: crate::scheduler::config::ParallelPhase2Config {
            object_workers: config.parallel_phase2_object_workers,
            worker_queue_capacity: config.parallel_phase2_worker_queue_capacity,
            ..Default::default()
        },
        max_ca_depth: config.max_ca_depth,
        http_timeout_secs: config.http_timeout_secs,
        http_root_cert_paths: config.http_root_cert.clone(),
        strict_policy: Some(config.strict),
        resource_validation_mode: Some(config.resource_validation_mode),
        disable_rrdp: sync_preference == SyncPreference::RsyncOnly,
        rrdp_snapshot_timeout_secs: Some(config.rrdp_snapshot_timeout_secs),
        rrdp_delta_timeout_secs: Some(config.rrdp_delta_timeout_secs),
        rsync_command: config.rsync_command.clone(),
        rsync_timeout_secs: config.rsync_timeout_secs,
        rsync_mirror_root: config.rsync_mirror_root.clone(),
        rsync_scope_policy: config.rsync_scope,
        validation_time: Some(validation_time),
        summary_out_path: Some(root.join("summary.json")),
        vrps_csv_out_path: Some(root.join(".vrps-source.csv")),
        vaps_csv_out_path: Some(root.join("vaps.csv")),
        analysis_out_path: Some(root.join("analysis")),
        analyze: true,
        ccr_out_path: config.ccr_out.as_ref().map(|_| root.join("result.ccr")),
        ..Default::default()
    };
    let mut earlier_summary = None;
    let result = (|| {
        crate::runtime::run_config(runtime.clone())?;
        let transition = tak.evaluate(
            &observations,
            &runtime,
            root,
            validation_time.unix_timestamp(),
            config,
        )?;
        let deferred = tak.has_successor(&observations);
        let final_observations = if transition || deferred {
            if transition {
                let proposed = tak.proposed_ids();
                let mut effective = tak.effective_config(config)?;
                effective
                    .anchors
                    .retain(|anchor| proposed.contains(&anchor.id));
                let (new_inputs, new_anchors) =
                    super::anchors::resolve_at(&effective, validation_time)?;
                for id in proposed {
                    if let Some(input) = new_inputs.iter().find(|input| input.tal_id == id) {
                        // Only refresh roots that are actually transitioning.
                        // Other anchors retain their already validated input.
                        if let Some(old) =
                            runtime.tal_inputs.iter_mut().find(|old| old.tal_id == id)
                        {
                            *old = input.clone();
                        }
                        if let Some(old) = anchors.iter_mut().find(|old| old["id"] == id)
                            && let Some(new) = new_anchors.iter().find(|new| new["id"] == id)
                        {
                            *old = new.clone();
                        }
                    } else {
                        tak.reject_transition(&id)?;
                    }
                }
            }
            earlier_summary = Some(read_summary(&root.join("summary.json"))?);
            runtime.tak_defer_successors = false;
            let directory = root.join("tak-final-observations");
            runtime.tak_observations_dir = Some(directory.clone());
            crate::runtime::run_config(runtime.clone())?;
            directory
        } else {
            observations.clone()
        };
        let records = tak.finish(&final_observations, validation_time.unix_timestamp())?;
        publication::write_json(&root.join("tak-status.json"), &json!(records))?;
        convert_vrp_csv(&root.join(".vrps-source.csv"), &root.join("vrps.csv"))
    })();
    observer.finish(result.is_ok());
    result?;
    let mut summary = read_summary(&root.join("summary.json"))?;
    if let Some(earlier) = earlier_summary {
        merge_sync_counters(&mut summary, &earlier)?;
    }
    let repository_failed = summary["repositoryFailedCount"].as_u64().unwrap_or(0);
    let manifest_failed = summary["rejected_manifests"].as_u64().unwrap_or(0);
    // A healthy tiebreaker can prefer a cached TA after a successful download.
    // Only a failed refresh using cache makes the result partial.
    let cached = anchors
        .iter()
        .filter(|a| a["source"] == "cache" && a["refreshFailed"] == true)
        .count();
    let status = if failed > 0
        || repository_failed > 0
        || manifest_failed > 0
        || cached > 0
        || summary["failed_fetch_cached"].as_u64().unwrap_or(0) > 0
    {
        "partial"
    } else {
        "success"
    };
    summary["taConstraintsEnabled"] = json!(config.ta_constraints_enabled);
    summary["taConstraintsApplied"] = json!(applied_constraints);
    summary["resultStatus"] = json!(status);
    summary["taFailedCount"] = json!(failed);
    summary["taCacheFallbackCount"] = json!(cached);
    summary["trustAnchors"] = json!(anchors);
    summary["trustAnchorKeyTransitions"] =
        serde_json::from_slice(&fs::read(root.join("tak-status.json")).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    summary["publicationStatus"] = json!(if config.publish_dir.is_some() {
        "skipped"
    } else {
        "disabled"
    });
    publication::write_json(&root.join("summary.json"), &summary)?;
    let names = [
        "vrps.csv",
        "vaps.csv",
        "summary.json",
        "stage-timing.json",
        "analysis/timing.json",
    ];
    let mut files = Vec::new();
    for name in names {
        let source = root.join(name);
        if !source.is_file() {
            return Err(format!("missing expected artifact {name}"));
        }
        let dest = out.join(name);
        publication::write_atomic(&dest, &fs::read(&source).map_err(|e| e.to_string())?)?;
        files.push((dest, PathBuf::from(name)));
    }
    if let Some(dest) = &config.ccr_out {
        publication::write_atomic(
            dest,
            &fs::read(root.join("result.ccr")).map_err(|e| e.to_string())?,
        )?;
        files.push((dest.clone(), PathBuf::from("result.ccr")));
    }
    // The completion marker lives in `out`; use paths relative to that directory
    // for its local artifacts and retain an absolute path only for an explicitly
    // configured CCR outside `out`.
    let completed_files = files
        .iter()
        .map(|(path, relative)| {
            if path.starts_with(out) {
                relative.clone()
            } else {
                path.clone()
            }
        })
        .collect::<Vec<_>>();
    publication::complete(out, run_id, status, &completed_files)?;
    if let Some(publish) = &config.publish_dir {
        if status == "success" {
            publication::publish(publish, run_id, &files, &summary)?;
            summary["publicationStatus"] = json!("published");
            if let Err(e) = publication::write_json(&out.join("summary.json"), &summary) {
                crate::logging::emit(
                    crate::logging::Level::Warn,
                    "publication_bookkeeping_failed",
                    || json!({"error":e}),
                );
            }
        } else {
            publication::attempt(publish, run_id, status)?;
        }
    }
    crate::logging::emit(
        crate::logging::Level::Info,
        "validation_completed",
        || json!({"elapsed_ms":start.elapsed().as_millis(),"result_status":status}),
    );
    Ok(if status == "partial" && config.require_complete {
        3
    } else {
        0
    })
}

fn read_summary(path: &Path) -> Result<Value, String> {
    serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

fn merge_sync_counters(summary: &mut Value, earlier: &Value) -> Result<(), String> {
    // Payload/object counts describe the final tree. Transport counts describe
    // all production passes in this attempt, excluding private successor probes.
    for key in [
        "rrdp_snapshot_repositories",
        "rrdp_delta_repositories",
        "rrdp_delta_updates",
        "rrdp_snapshot_fallbacks",
        "rrdp_noop_repositories",
    ] {
        summary[key] = json!(
            summary[key]
                .as_u64()
                .unwrap_or(0)
                .checked_add(earlier[key].as_u64().unwrap_or(0))
                .ok_or_else(|| format!("synchronization counter overflow: {key}"))?
        );
    }
    Ok(())
}

fn directory_has_entries(path: &Path) -> Result<bool, String> {
    if !path.exists() {
        return Ok(false);
    }
    let mut entries = fs::read_dir(path)
        .map_err(|error| format!("read state database {}: {error}", path.display()))?;
    Ok(entries
        .next()
        .transpose()
        .map_err(|error| format!("read state database entry {}: {error}", path.display()))?
        .is_some())
}

fn convert_vrp_csv(input: &Path, output: &Path) -> Result<(), String> {
    let input_file = File::open(input)
        .map_err(|error| format!("open source VRP CSV {}: {error}", input.display()))?;
    let output_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(output)
        .map_err(|error| format!("create Panda RPKI VRP CSV {}: {error}", output.display()))?;
    let mut reader = BufReader::new(input_file);
    let mut writer = BufWriter::new(output_file);
    writer
        .write_all(b"asn,prefix,max_length\n")
        .map_err(|error| format!("write Panda RPKI VRP CSV header: {error}"))?;
    let mut line = String::new();
    let mut first = true;
    loop {
        line.clear();
        if reader
            .read_line(&mut line)
            .map_err(|error| format!("read source VRP CSV: {error}"))?
            == 0
        {
            break;
        }
        if first {
            first = false;
            continue;
        }
        let mut fields = line.trim_end_matches(['\r', '\n']).splitn(4, ',');
        let Some(asn) = fields.next() else { continue };
        let Some(prefix) = fields.next() else {
            continue;
        };
        let Some(max_length) = fields.next() else {
            continue;
        };
        writeln!(writer, "{asn},{prefix},{max_length}")
            .map_err(|error| format!("write Panda RPKI VRP CSV: {error}"))?;
    }
    writer
        .flush()
        .map_err(|error| format!("flush Panda RPKI VRP CSV: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_pass_sync_counts_accumulate_without_payload_double_counting() {
        let first = json!({"rrdp_snapshot_repositories": 2, "rrdp_delta_repositories": 3,
            "rrdp_delta_updates": 7, "rrdp_snapshot_fallbacks": 1, "vrps": 0});
        let mut final_summary = json!({"rrdp_snapshot_repositories": 1, "rrdp_delta_repositories": 1,
            "rrdp_delta_updates": 2, "rrdp_noop_repositories": 4, "vrps": 100});
        merge_sync_counters(&mut final_summary, &first).unwrap();
        assert_eq!(final_summary["rrdp_snapshot_repositories"], 3);
        assert_eq!(final_summary["rrdp_delta_repositories"], 4);
        assert_eq!(final_summary["rrdp_delta_updates"], 9);
        assert_eq!(final_summary["rrdp_noop_repositories"], 4);
        assert_eq!(final_summary["rrdp_snapshot_fallbacks"], 1);
        assert_eq!(final_summary["vrps"], 100);
    }
}
