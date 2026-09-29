use super::{Level, emit};
use serde_json::json;
use std::path::Path;
use std::time::Instant;

pub(crate) fn write<T>(
    kind: &str,
    path: &Path,
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let started = Instant::now();
    emit(
        Level::Info,
        "artifact_write_started",
        || json!({"artifact_type": kind, "path": path}),
    );
    match operation() {
        Ok(value) => {
            emit(Level::Info, "artifact_write_completed", || {
                json!({"artifact_type": kind,
                "path": path, "bytes": std::fs::metadata(path).ok().map(|meta| meta.len()),
                "elapsed_ms": started.elapsed().as_millis()})
            });
            Ok(value)
        }
        Err(error) => {
            emit(Level::Error, "artifact_write_failed", || {
                json!({"artifact_type": kind,
                "path": path, "error": error, "elapsed_ms": started.elapsed().as_millis()})
            });
            Err(error)
        }
    }
}
