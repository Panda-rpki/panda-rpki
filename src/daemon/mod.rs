//! Serial scheduling with an independent validator process for each run.
//! Reuses its atomic status/JSONL writers, serial loop and retention model.
//! The adapter runs the public validate command with durable protocol state.
mod metrics;
pub(crate) mod process;
mod storage;

use crate::cli::config::Config as RuntimeConfig;
use crate::logging::{Level, emit};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;
use storage::{append_json_line, write_json_pretty};

struct Config {
    root: PathBuf,
    interval: u64,
    max_runs: Option<u64>,
    retain: usize,
    timeout: u64,
    grace: u64,
    runtime: RuntimeConfig,
}
impl Config {
    fn new(runtime: RuntimeConfig) -> Result<Self, String> {
        Ok(Self {
            root: runtime.state_root.clone().ok_or("state-root required")?,
            interval: runtime.interval_secs,
            max_runs: runtime.max_runs,
            retain: runtime.retain_runs,
            timeout: runtime.run_timeout_secs,
            grace: runtime.shutdown_grace_secs,
            runtime,
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Lifecycle {
    last_seq: u64,
    last_success: bool,
}

fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC timestamp formatting")
}

fn regular_directory(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_dir() => {
            Err(format!("not a real directory: {}", path.display()))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|e| e.to_string())
        }
        Err(e) => Err(e.to_string()),
    }
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("decode {}: {e}", path.display()))
}

fn run_sequence(name: &str) -> Option<u64> {
    let suffix = name.strip_prefix("run_")?;
    if suffix.len() < 6 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    suffix.parse().ok()
}

fn sync_mode(state: &Path, last_success: bool) -> Result<&'static str, String> {
    crate::cli::check_state_root(state)?;
    let db = state.join("repository-db");
    if !db.exists()
        || fs::read_dir(&db)
            .map_err(|e| e.to_string())?
            .next()
            .transpose()
            .map_err(|e| e.to_string())?
            .is_none()
    {
        Ok("snapshot")
    } else if last_success {
        Ok("delta")
    } else {
        Ok("auto")
    }
}

// Only completed run directories owned by this controller
// are eligible. Unrelated paths, symlinks and incomplete evidence stay untouched.
fn apply_retention(runs: &Path, retain: usize) -> Result<Vec<String>, String> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(runs).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().map_err(|e| e.to_string())?.is_dir()
            && let Some(seq) = run_sequence(&name)
            && let Ok(summary) = read_json(&entry.path().join("run-summary.json"))
            && summary["controller"] == "panda-rpki-daemon-v1"
            && summary["run_seq"] == seq
            && ["success", "partial", "failed"]
                .iter()
                .any(|s| summary["status"] == *s || summary["resultStatus"] == *s)
        {
            dirs.push((seq, entry.path(), name));
        }
    }
    dirs.sort_by_key(|x| x.0);
    let remove_count = dirs.len().saturating_sub(retain);
    let mut removed = Vec::new();
    let latest = runs
        .parent()
        .and_then(|p| fs::read_link(p.join("latest")).ok())
        .and_then(|p| p.file_name().map(|s| s.to_os_string()));
    for (_, path, name) in dirs.into_iter().take(remove_count) {
        if latest.as_deref() == path.file_name() {
            continue;
        }
        fs::remove_dir_all(&path).map_err(|e| format!("remove old run {}: {e}", path.display()))?;
        removed.push(name);
    }
    Ok(removed)
}

fn status(root: &Path, state: &str, seq: u64, completed: u64) -> Result<(), String> {
    write_json_pretty(
        &root.join("daemon-status.json"),
        &json!({
            "controller": "panda-rpki-daemon-v1", "state": state,
            "pid": std::process::id(), "run_seq": seq, "runs_completed": completed, "updated_at": now(),
        }),
    )
}

pub(crate) fn run(runtime: RuntimeConfig) -> Result<i32, String> {
    let mut config = Config::new(runtime)?;
    emit(Level::Info, "daemon_started", || {
        json!({"interval_secs": config.interval,
        "retain_runs": config.retain, "run_timeout_secs": config.timeout, "state_root": config.root})
    });
    regular_directory(&config.root)?;
    config.root = fs::canonicalize(&config.root).map_err(|e| e.to_string())?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(config.root.join("daemon.lock"))
        .map_err(|e| e.to_string())?;
    lock.try_lock()
        .map_err(|e| format!("daemon state-root is locked: {e}"))?;
    let _signals = process::Signals::install()?;
    let result = controller(&config);
    if result.is_err() {
        let path = config.root.join("daemon-status.json");
        if let Ok(mut last) = read_json(&path) {
            last["state"] = json!("failed");
            last["updated_at"] = json!(now());
            let _ = write_json_pretty(&path, &last);
        }
    }
    result
}

fn controller(config: &Config) -> Result<i32, String> {
    let root = &config.root;
    let runs = root.join("runs");
    let state = root.join("state");
    regular_directory(&runs)?;
    regular_directory(&state)?;
    let lifecycle_path = root.join("lifecycle.json");
    let mut lifecycle: Lifecycle = if lifecycle_path.exists() {
        serde_json::from_value(read_json(&lifecycle_path)?).map_err(|e| e.to_string())?
    } else {
        Lifecycle::default()
    };
    for entry in fs::read_dir(&runs).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if let Some(seq) = run_sequence(&entry.file_name().to_string_lossy()) {
            if seq > lifecycle.last_seq {
                lifecycle.last_success = false;
            }
            lifecycle.last_seq = lifecycle.last_seq.max(seq);
        }
    }
    let executable = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut completed = 0u64;
    let mut failures = 0u64;
    let mut partials = 0u64;
    status(root, "starting", lifecycle.last_seq, completed)?;
    emit(
        Level::Info,
        "daemon_state_recovered",
        || json!({"last_run_seq": lifecycle.last_seq, "last_success": lifecycle.last_success}),
    );
    while !process::stopping() && config.max_runs.is_none_or(|n| completed < n) {
        let mode = sync_mode(&state, lifecycle.last_success)?;
        let mode_reason = match mode {
            "snapshot" => "empty_state",
            "delta" => "previous_run_succeeded",
            _ => "previous_run_incomplete_or_failed",
        };
        lifecycle.last_seq = lifecycle
            .last_seq
            .checked_add(1)
            .ok_or("run sequence overflow")?;
        lifecycle.last_success = false;
        write_json_pretty(&lifecycle_path, &lifecycle)?;
        let seq = lifecycle.last_seq;
        let run_id = uuid::Uuid::new_v4().to_string();
        crate::logging::set_context(&run_id, Some(seq));
        let out = runs.join(format!("run_{seq:06}"));
        fs::create_dir(&out).map_err(|e| format!("create run: {e}"))?;
        let started_at = now();
        let start = Instant::now();
        let mut meta = json!({"controller": "panda-rpki-daemon-v1", "run_seq": seq,
            "status": "running", "sync_mode": mode, "started_at": started_at, "run_id": run_id, "sync_mode_reason": mode_reason});
        write_json_pretty(&out.join("run-meta.json"), &meta)?;
        status(root, "running", seq, completed)?;
        emit(
            Level::Info,
            "daemon_run_started",
            || json!({"run_seq": seq, "sync_mode": mode, "reason": mode_reason, "validator_log": out.join("validator.log")}),
        );
        // Child-per-run execution and stdout/stderr redirection; paths
        // are supplied as arguments, never rendered into shell command text.
        let time_path = out.join("process-time.txt");
        let with_time = Path::new("/usr/bin/time").is_file();
        let mut command = if with_time {
            let mut command = Command::new("/usr/bin/time");
            command
                .args(["-v", "-o"])
                .arg(&time_path)
                .arg("--")
                .arg(&executable);
            command
        } else {
            Command::new(&executable)
        };
        command.env("LC_ALL", "C");
        command
            .env("PANDA_RPKI_RUN_ID", &run_id)
            .env("PANDA_RPKI_INTERNAL_CONTEXT", "daemon")
            .env("PANDA_RPKI_RUN_SEQ", seq.to_string());
        let config_path = out.join("validator-config.toml");
        crate::cli::publication::write_atomic(
            &config_path,
            config.runtime.child_config(&out, &state, mode)?.as_bytes(),
        )?;
        command
            .arg("validate")
            .arg("--config")
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(File::create(out.join("process-output.txt")).map_err(|e| e.to_string())?)
            .stderr(File::create(out.join("validator.log")).map_err(|e| e.to_string())?);
        let result = process::execute(&mut command, config.timeout, config.grace);
        let (exit_code, failure) = match result {
            Ok((exit, reason)) => (
                exit.code(),
                reason.map(str::to_string).or_else(|| {
                    (!exit.success() && exit.code() != Some(3))
                        .then(|| format!("validator exited: {exit}"))
                }),
            ),
            Err(error) => (None, Some(error)),
        };
        let summary = read_json(&out.join("summary.json"));
        let failure = failure.or_else(|| summary.as_ref().err().cloned());
        let result_status = if failure.is_some() {
            "failed"
        } else {
            summary
                .as_ref()
                .ok()
                .and_then(|v| v["resultStatus"].as_str())
                .unwrap_or("failed")
        };
        let success = result_status == "success";
        let partial = result_status == "partial";
        meta["resultStatus"] = json!(result_status);
        meta["status"] = json!(if success { "success" } else { "failed" });
        meta["finished_at"] = json!(now());
        meta["wall_ms"] = json!(start.elapsed().as_millis() as u64);
        meta["exit_code"] = json!(exit_code);
        meta["error"] = json!(failure);
        meta["summary"] = summary.unwrap_or(Value::Null);
        meta["process_metrics"] =
            serde_json::to_value(metrics::collect_process_metrics(with_time, &time_path))
                .map_err(|e| e.to_string())?;
        write_json_pretty(&out.join("run-meta.json"), &meta)?;
        write_json_pretty(&out.join("run-summary.json"), &meta)?;
        append_json_line(&root.join("run-summary.jsonl"), &meta)?;
        lifecycle.last_success = success;
        write_json_pretty(&lifecycle_path, &lifecycle)?;
        completed += 1;
        failures += u64::from(!success && !partial);
        partials += u64::from(partial);
        if success {
            crate::cli::publication::switch_latest(
                root,
                &Path::new("runs").join(out.file_name().unwrap()),
            )?;
        }
        crate::cli::publication::attempt(
            root,
            &run_id,
            if success {
                "success"
            } else if partial {
                "partial"
            } else {
                "failed"
            },
        )?;
        let removed = apply_retention(&runs, config.retain)?;
        if !removed.is_empty() {
            emit(
                Level::Info,
                "daemon_retention_applied",
                || json!({"removed_runs": removed, "retain_runs": config.retain}),
            );
        }
        emit(
            if success { Level::Info } else { Level::Warn },
            "daemon_run_completed",
            || json!({"run_seq": seq, "success": success, "wall_ms": meta["wall_ms"], "removed_runs": removed, "error": meta["error"], "exit_code": exit_code}),
        );
        if process::stopping() || config.max_runs.is_some_and(|n| completed >= n) {
            break;
        }
        status(root, "sleeping", seq, completed)?;
        emit(Level::Info, "daemon_sleeping", || {
            json!({"interval_secs": config.interval,
                "next_run_at_unix": time::OffsetDateTime::now_utc().unix_timestamp().checked_add(i64::try_from(config.interval).unwrap_or(i64::MAX))})
        });
        process::sleep(config.interval);
    }
    status(root, "exited", lifecycle.last_seq, completed)?;
    emit(
        Level::Info,
        "daemon_exited",
        || json!({"runs_completed": completed, "failed_runs": failures, "stop_requested": process::stopping()}),
    );
    if failures > 0 {
        Ok(2)
    } else {
        Ok(if config.runtime.require_complete && partials > 0 {
            3
        } else {
            0
        })
    }
}

#[cfg(test)]
mod tests;
