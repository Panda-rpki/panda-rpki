use super::{Level, emit};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

static ACTIVE: Mutex<Option<Arc<Mutex<Snapshot>>>> = Mutex::new(None);
static ENABLED: AtomicBool = AtomicBool::new(false);

struct Snapshot {
    started: Instant,
    phase_started: Instant,
    updated: Instant,
    advanced: Instant,
    phase: &'static str,
    completed: u64,
    counters: Value,
    repositories: HashMap<String, Instant>,
    repositories_completed: u64,
    repositories_failed: u64,
    objects_written: u64,
    downloaded_bytes: u64,
    roa_tasks_completed: u64,
    slow_operations: u64,
    slowest_ms: u64,
    slowest_event: String,
}

impl Snapshot {
    fn record(&self, now: Instant) -> Value {
        json!({
            "phase": self.phase,
            "elapsed_ms": now.duration_since(self.started).as_millis(),
            "phase_elapsed_ms": now.duration_since(self.phase_started).as_millis(),
            "statistics_age_ms": now.duration_since(self.updated).as_millis(),
            "progress_stalled": now.duration_since(self.advanced) >= Duration::from_secs(30),
            "counters": self.counters,
            "repository_attempts_inflight": self.repositories.len(),
            "repository_attempts_completed": self.repositories_completed,
            "repository_attempts_failed": self.repositories_failed,
            "repository_objects_written": self.objects_written,
            "downloaded_snapshot_delta_bytes": self.downloaded_bytes,
            "roa_tasks_completed": self.roa_tasks_completed,
            "slow_operations": self.slow_operations,
            "slowest_ms": self.slowest_ms,
            "slowest_event": self.slowest_event,
            "longest_repository_wait_ms": self.repositories.values().map(|started| now.duration_since(*started).as_millis()).max(),
        })
    }
}

pub(crate) struct Observer {
    stop: mpsc::Sender<()>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl Observer {
    pub(crate) fn finish(mut self, success: bool) {
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        if let Some(shared) = ACTIVE
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
        {
            let record = shared
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .record(Instant::now());
            emit(
                if success { Level::Info } else { Level::Error },
                if success {
                    "validation_stage_completed"
                } else {
                    "validation_stage_failed"
                },
                || record,
            );
        }
    }

    pub(crate) fn start(seconds: u64) -> Result<Self, String> {
        let now = Instant::now();
        let snapshot = Arc::new(Mutex::new(Snapshot {
            started: now,
            phase_started: now,
            updated: now,
            advanced: now,
            phase: "initializing",
            completed: 0,
            counters: json!({}),
            repositories: HashMap::new(),
            repositories_completed: 0,
            repositories_failed: 0,
            objects_written: 0,
            downloaded_bytes: 0,
            roa_tasks_completed: 0,
            slow_operations: 0,
            slowest_ms: 0,
            slowest_event: String::new(),
        }));
        let (stop, receiver) = mpsc::channel();
        let worker = if seconds > 0 && super::enabled(Level::Info) {
            let shared = Arc::clone(&snapshot);
            Some(
                std::thread::Builder::new()
                    .name("validation-progress".into())
                    .spawn(move || {
                        while receiver.recv_timeout(Duration::from_secs(seconds))
                            == Err(mpsc::RecvTimeoutError::Timeout)
                        {
                            let record = shared
                                .lock()
                                .unwrap_or_else(|error| error.into_inner())
                                .record(Instant::now());
                            emit(Level::Info, "validation_progress", || record);
                        }
                    })
                    .map_err(|error| format!("start progress observer: {error}"))?,
            )
        } else {
            None
        };
        if super::enabled(Level::Info) {
            *ACTIVE.lock().unwrap_or_else(|error| error.into_inner()) = Some(snapshot);
            ENABLED.store(true, Ordering::Relaxed);
        }
        Ok(Self { stop, worker })
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        ENABLED.store(false, Ordering::Relaxed);
        let _ = self.stop.send(());
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        *ACTIVE.lock().unwrap_or_else(|error| error.into_inner()) = None;
    }
}

pub(crate) fn phase(name: &'static str) {
    if let Some(shared) = ACTIVE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
    {
        let mut snapshot = shared.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        emit(Level::Info, "validation_stage_completed", || {
            snapshot.record(now)
        });
        snapshot.phase = name;
        snapshot.phase_started = now;
        snapshot.updated = now;
        snapshot.advanced = now;
        snapshot.completed = 0;
        snapshot.counters = json!({});
        emit(Level::Info, "validation_stage_started", || {
            snapshot.record(now)
        });
    }
}

pub(crate) fn update(completed: u64, counters: impl FnOnce() -> Value) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    if let Some(shared) = ACTIVE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
    {
        let mut snapshot = shared.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        if now.duration_since(snapshot.updated) < Duration::from_millis(250) {
            return;
        }
        if completed != snapshot.completed {
            snapshot.advanced = now;
        }
        snapshot.completed = completed;
        snapshot.updated = now;
        snapshot.counters = counters();
    }
}

pub(crate) fn observes(kind: &str) -> bool {
    ENABLED.load(Ordering::Relaxed)
        && matches!(
            kind,
            "rrdp_sync_attempt"
                | "rrdp_sync_success"
                | "rrdp_sync_failed"
                | "phase2_object_results_drain"
                | "rrdp_download_completed"
                | "http_fetch_slow"
                | "rsync_sync_slow"
                | "phase2_control_loop_slow"
                | "phase2_stage_fresh_slow"
                | "phase2_ready_publication_point_control_slow"
        )
}

pub(crate) fn event(kind: &str, fields: &Value) {
    if let Some(shared) = ACTIVE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
    {
        let mut snapshot = shared.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        match kind {
            "rrdp_download_completed" => {
                snapshot.downloaded_bytes += fields["bytes"].as_u64().unwrap_or(0);
                snapshot.advanced = now;
            }
            "rrdp_sync_attempt" => {
                if let Some(uri) = fields["notify_uri"].as_str() {
                    snapshot.repositories.insert(uri.into(), now);
                }
            }
            "rrdp_sync_success" | "rrdp_sync_failed" => {
                if let Some(uri) = fields["notify_uri"].as_str() {
                    snapshot.repositories.remove(uri);
                }
                snapshot.repositories_completed += 1;
                snapshot.repositories_failed += u64::from(kind == "rrdp_sync_failed");
                snapshot.objects_written += fields["objects_written"].as_u64().unwrap_or(0);
                snapshot.advanced = now;
            }
            "phase2_object_results_drain" => {
                let completed = fields["results_drained"].as_u64().unwrap_or(0);
                snapshot.roa_tasks_completed += completed;
                if completed > 0 {
                    snapshot.advanced = now;
                }
            }
            _ => {
                snapshot.slow_operations += 1;
                let elapsed = [
                    "duration_ms",
                    "total_duration_ms",
                    "stage_fresh_ms",
                    "elapsed_ms",
                    "control_ms",
                ]
                .iter()
                .filter_map(|key| fields[key].as_u64())
                .max()
                .unwrap_or(0);
                if elapsed > snapshot.slowest_ms {
                    snapshot.slowest_ms = elapsed;
                    snapshot.slowest_event = kind.into();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stalled_and_statistics_age_are_explicit() {
        let now = Instant::now();
        let snapshot = Snapshot {
            started: now,
            phase_started: now,
            updated: now,
            advanced: now,
            phase: "online_validation",
            completed: 0,
            counters: json!({"publication_points_completed": 0}),
            repositories: HashMap::new(),
            repositories_completed: 0,
            repositories_failed: 0,
            objects_written: 0,
            downloaded_bytes: 0,
            roa_tasks_completed: 0,
            slow_operations: 0,
            slowest_ms: 0,
            slowest_event: String::new(),
        };
        assert_eq!(
            snapshot.record(now + Duration::from_secs(29))["progress_stalled"],
            false
        );
        let record = snapshot.record(now + Duration::from_secs(30));
        assert_eq!(record["progress_stalled"], true);
        assert_eq!(record["statistics_age_ms"], 30000);
    }
}
