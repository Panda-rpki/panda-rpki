//! Durable single-file writes and immutable successful result publication.
use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

pub(crate) fn now() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .expect("UTC")
}
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("path has no parent")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    temp.write_all(bytes)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    temp.persist(path).map_err(|e| e.to_string())?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())
}
pub(crate) fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    write_atomic(
        path,
        &serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?,
    )
}

pub(crate) struct Locks(Vec<File>);
impl Locks {
    pub(crate) fn acquire(paths: &[PathBuf]) -> Result<Self, String> {
        let mut paths = paths.to_vec();
        paths.sort();
        paths.dedup();
        let mut locks = Self(Vec::new());
        for path in paths {
            // The lock belongs inside the protected directory. This keeps a
            // container with a read-only root filesystem from trying to create
            // `/output.lock` or `/state.lock` beside a bind mount.
            fs::create_dir_all(&path).map_err(|e| e.to_string())?;
            let lock_path = path.join(".panda-rpki.lock");
            let f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|e| e.to_string())?;
            f.try_lock()
                .map_err(|e| format!("path is locked: {}: {e}", path.display()))?;
            locks.0.push(f);
        }
        Ok(locks)
    }
}

pub(crate) fn switch_latest(root: &Path, target: &Path) -> Result<(), String> {
    let tmp = root.join(format!(".latest-{}", uuid::Uuid::new_v4()));
    std::os::unix::fs::symlink(target, &tmp).map_err(|e| e.to_string())?;
    if let Err(e) = fs::rename(&tmp, root.join("latest")) {
        let _ = fs::remove_file(tmp);
        return Err(e.to_string());
    }
    File::open(root)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())
}
pub(crate) fn attempt(root: &Path, id: &str, status: &str) -> Result<(), String> {
    let published = fs::read_link(root.join("latest"))
        .ok()
        .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()));
    write_json(
        &root.join("last-attempt.json"),
        &json!({"runId":id,"resultStatus":status,"finishedAt":now(),"publishedRunId":published}),
    )
}
pub(crate) fn publish(
    root: &Path,
    id: &str,
    files: &[(PathBuf, PathBuf)],
    summary: &Value,
) -> Result<(), String> {
    fs::create_dir_all(root.join("runs")).map_err(|e| e.to_string())?;
    let staging = tempfile::Builder::new()
        .prefix(".staging-")
        .tempdir_in(root)
        .map_err(|e| e.to_string())?;
    for (source, relative) in files {
        write_atomic(
            &staging.path().join(relative),
            &fs::read(source).map_err(|e| e.to_string())?,
        )?;
    }
    let mut published_summary = summary.clone();
    published_summary["publicationStatus"] = json!("published");
    write_json(&staging.path().join("summary.json"), &published_summary)?;
    complete(
        staging.path(),
        id,
        "success",
        &files.iter().map(|(_, p)| p.clone()).collect::<Vec<_>>(),
    )?;
    let dest = root.join("runs").join(id);
    fs::rename(staging.path(), &dest).map_err(|e| e.to_string())?;
    File::open(root.join("runs"))
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())?;
    switch_latest(root, &Path::new("runs").join(id))?;
    // The pointer is the commit point; bookkeeping failures cannot undo it.
    if let Err(e) = attempt(root, id, "success") {
        crate::logging::emit(
            crate::logging::Level::Warn,
            "publication_bookkeeping_failed",
            || json!({"error":e}),
        );
    }
    Ok(())
}
pub(crate) fn complete(
    out: &Path,
    id: &str,
    status: &str,
    files: &[PathBuf],
) -> Result<(), String> {
    write_json(
        &out.join("result-complete.json"),
        &json!({"runId":id,"resultStatus":status,"finishedAt":now(),"files":files}),
    )
}
