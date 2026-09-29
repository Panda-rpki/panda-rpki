//! Atomic JSON and append-only history writers.
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub(super) fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent dir failed: {}: {e}", parent.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|e| format!("serialize json failed: {}: {e}", path.display()))?;
    // Atomic write (tmp + rename) so concurrent readers never see a torn file.
    let mut tmp_name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    tmp_name.push(".tmp");
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, &bytes)
        .map_err(|e| format!("write json tmp failed: {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, path).map_err(|e| {
        format!(
            "rename json tmp failed: {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

pub(super) fn append_json_line<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent dir failed: {}: {e}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open jsonl failed: {}: {e}", path.display()))?;
    serde_json::to_writer(&mut file, value)
        .map_err(|e| format!("write jsonl failed: {}: {e}", path.display()))?;
    file.write_all(b"\n")
        .map_err(|e| format!("flush jsonl failed: {}: {e}", path.display()))
}
