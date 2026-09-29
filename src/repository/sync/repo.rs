#![allow(clippy::too_many_arguments)]

use crate::output::analysis::timing::TimingHandle;
use crate::output::audit::AuditDownloadKind;
use crate::output::audit_downloads::DownloadLogHandle;
use crate::output::report::{RfcRef, Warning};
use crate::repository::current_repo_index::CurrentRepoIndexHandle;
use crate::repository::fetch::rsync::{RsyncFetchError, RsyncFetcher};
use crate::repository::storage::RocksStore;
use crate::repository::sync::rrdp::sync_from_notification_with_timing_and_download_log;
use crate::repository::sync::rrdp::{
    Fetcher as HttpFetcher, RrdpFetchError, RrdpOrigin, RrdpResourceKind, RrdpSyncError,
};
use crate::repository::sync::store_projection::{
    build_repository_view_present_entry, build_repository_view_withdrawn_entry,
    prepare_repo_bytes_batch_owned,
};
use crate::validation::policy::{Policy, SyncPreference};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoSyncSource {
    Rrdp,
    Rsync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RepoSyncPhase {
    RrdpOk,
    RrdpFailedRsyncOk,
    RsyncOnlyOk,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSyncResult {
    pub source: RepoSyncSource,
    pub phase: RepoSyncPhase,
    pub objects_written: usize,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, thiserror::Error)]
pub enum RepoSyncError {
    #[error("RRDP sync failed: {0}")]
    Rrdp(#[from] RrdpSyncError),

    #[error("rsync fallback failed: {0}")]
    Rsync(#[from] RsyncFetchError),

    #[error("storage error: {0}")]
    Storage(String),
}

/// Sync a publication point into the current repository view.
///
/// v1 behavior:
/// - If `rrdp_notification_uri` is present and `policy.sync_preference` is `rrdp_then_rsync`,
///   try RRDP snapshot sync first (RFC 8182 §3.4.1-§3.4.3).
/// - On RRDP failure, fall back to rsync (RFC 8182 §3.4.5).
/// - If `sync_preference` is `rsync_only` or there is no RRDP URI, use rsync.
pub fn sync_publication_point(
    store: &RocksStore,
    policy: &Policy,
    rrdp_notification_uri: Option<&str>,
    rsync_base_uri: &str,
    http_fetcher: &dyn HttpFetcher,
    rsync_fetcher: &dyn RsyncFetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> Result<RepoSyncResult, RepoSyncError> {
    match (policy.sync_preference, rrdp_notification_uri) {
        (SyncPreference::RrdpThenRsync, Some(notification_uri)) => {
            match try_rrdp_sync_with_retry(
                store,
                notification_uri,
                None,
                http_fetcher,
                timing,
                download_log,
            ) {
                Ok(written) => {
                    if let Some(t) = timing.as_ref() {
                        t.record_count("repo_sync_rrdp_ok_total", 1);
                        t.record_count("repo_sync_rrdp_objects_written_total", written as u64);
                    }
                    crate::logging::progress::emit!(
                        "repo_sync_rrdp_ok",
                        serde_json::json!({
                            "notify_uri": notification_uri,
                            "objects_written": written,
                        }),
                    );
                    Ok(RepoSyncResult {
                        source: RepoSyncSource::Rrdp,
                        phase: RepoSyncPhase::RrdpOk,
                        objects_written: written,
                        warnings: Vec::new(),
                    })
                }
                Err(err) => {
                    if let Some(t) = timing.as_ref() {
                        t.record_count("repo_sync_rrdp_failed_total", 1);
                    }
                    crate::logging::progress::emit!(
                        "rrdp_fallback_rsync",
                        serde_json::json!({
                            "notify_uri": notification_uri,
                            "rsync_base_uri": rsync_base_uri,
                            "rrdp_error": err.to_string(),
                        }),
                    );
                    crate::logging::progress::emit!(
                        "rrdp_failed_fallback_rsync",
                        serde_json::json!({
                            "notify_uri": notification_uri,
                            "rsync_base_uri": rsync_base_uri,
                            "rrdp_error": err.to_string(),
                        }),
                    );
                    let mut rfc_refs = vec![RfcRef("RFC 8182 §3.4.5")];
                    if matches!(&err, RrdpSyncError::Rrdp(e) if e.is_cross_origin_violation()) {
                        rfc_refs.push(RfcRef("RFC 9674 §3.2"));
                    }
                    let warnings = vec![
                        Warning::new(format!("RRDP failed; falling back to rsync: {err}"))
                            .with_category(match &err {
                                RrdpSyncError::Fetch(_) => {
                                    crate::output::report::WarningCategory::Transport
                                }
                                RrdpSyncError::Rrdp(error) if error.is_cross_origin_violation() => {
                                    crate::output::report::WarningCategory::SecurityPolicy
                                }
                                RrdpSyncError::Rrdp(_) => {
                                    crate::output::report::WarningCategory::RrdpProtocol
                                }
                                RrdpSyncError::Storage(_) => {
                                    crate::output::report::WarningCategory::Unclassified
                                }
                            })
                            .with_rfc_refs(&rfc_refs)
                            .with_context(notification_uri),
                    ];
                    let written = rsync_sync_into_current_store(
                        store,
                        rsync_base_uri,
                        None,
                        rsync_fetcher,
                        timing,
                        download_log,
                    )?;
                    if let Some(t) = timing.as_ref() {
                        t.record_count("repo_sync_rsync_peer_aligned_profile_total", 1);
                    }
                    if let Some(t) = timing.as_ref() {
                        t.record_count("repo_sync_rsync_fallback_ok_total", 1);
                        t.record_count("repo_sync_rsync_objects_written_total", written as u64);
                    }
                    Ok(RepoSyncResult {
                        source: RepoSyncSource::Rsync,
                        phase: RepoSyncPhase::RrdpFailedRsyncOk,
                        objects_written: written,
                        warnings,
                    })
                }
            }
        }
        _ => {
            let written = rsync_sync_into_current_store(
                store,
                rsync_base_uri,
                None,
                rsync_fetcher,
                timing,
                download_log,
            )?;
            if let Some(t) = timing.as_ref() {
                t.record_count("repo_sync_rsync_peer_aligned_profile_total", 1);
            }
            crate::logging::progress::emit!(
                "repo_sync_rsync_direct",
                serde_json::json!({
                    "rsync_base_uri": rsync_base_uri,
                    "objects_written": written,
                }),
            );
            if let Some(t) = timing.as_ref() {
                t.record_count("repo_sync_rsync_direct_total", 1);
                t.record_count("repo_sync_rsync_objects_written_total", written as u64);
            }
            Ok(RepoSyncResult {
                source: RepoSyncSource::Rsync,
                phase: RepoSyncPhase::RsyncOnlyOk,
                objects_written: written,
                warnings: Vec::new(),
            })
        }
    }
}

fn try_rrdp_sync(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    http_fetcher: &dyn HttpFetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> Result<usize, RrdpSyncError> {
    let notification_origin = RrdpOrigin::parse(notification_uri, RrdpResourceKind::Notification)?;
    let notification_xml = {
        let _step = timing
            .as_ref()
            .map(|t| t.span_rrdp_repo_step(notification_uri, "fetch_notification"));
        let _total = timing
            .as_ref()
            .map(|t| t.span_phase("rrdp_fetch_notification_total"));
        let mut dl_span = download_log
            .map(|dl| dl.span_download(AuditDownloadKind::RrdpNotification, notification_uri));
        match http_fetcher.fetch_rrdp(
            RrdpResourceKind::Notification,
            notification_uri,
            &notification_origin,
        ) {
            Ok(v) => {
                if let Some(t) = timing.as_ref() {
                    t.record_count("rrdp_notification_fetch_ok_total", 1);
                }
                if let Some(s) = dl_span.as_mut() {
                    s.set_bytes(v.len() as u64);
                    s.set_ok();
                }
                v
            }
            Err(RrdpFetchError::Fetch(e)) => {
                if let Some(t) = timing.as_ref() {
                    t.record_count("rrdp_notification_fetch_fail_total", 1);
                }
                if let Some(s) = dl_span.as_mut() {
                    s.set_err(e.clone());
                }
                return Err(RrdpSyncError::Fetch(e));
            }
            Err(RrdpFetchError::Rrdp(e)) => {
                if let Some(t) = timing.as_ref() {
                    t.record_count("rrdp_notification_fetch_fail_total", 1);
                    if e.is_cross_origin_violation() {
                        t.record_count("rrdp_rejected_cross_origin_total", 1);
                    }
                }
                if let Some(s) = dl_span.as_mut() {
                    s.set_err(e.to_string());
                }
                return Err(e.into());
            }
        }
    };
    if let Some(t) = timing.as_ref() {
        t.record_count(
            "rrdp_notification_bytes_total",
            notification_xml.len() as u64,
        );
    }

    sync_from_notification_with_timing_and_download_log(
        store,
        notification_uri,
        current_repo_index,
        &notification_xml,
        http_fetcher,
        timing,
        download_log,
    )
}

fn is_retryable_http_fetch_error(msg: &str) -> bool {
    if msg.contains("http request failed:") || msg.contains("http read body failed:") {
        return true;
    }
    let Some(rest) = msg.strip_prefix("http status ") else {
        return false;
    };
    let code = rest
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    code == 408 || code == 429 || (500..600).contains(&code)
}

fn try_rrdp_sync_with_retry(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    http_fetcher: &dyn HttpFetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> Result<usize, RrdpSyncError> {
    let attempt = 1usize;
    let started = std::time::Instant::now();
    crate::logging::progress::emit!(
        "rrdp_sync_attempt",
        serde_json::json!({
            "notify_uri": notification_uri,
            "attempt": attempt,
        }),
    );
    if let Some(t) = timing.as_ref() {
        t.record_count("rrdp_retry_attempt_total", 1);
    }

    match try_rrdp_sync(
        store,
        notification_uri,
        current_repo_index,
        http_fetcher,
        timing,
        download_log,
    ) {
        Ok(written) => {
            crate::logging::progress::emit!(
                "rrdp_sync_success",
                serde_json::json!({
                    "notify_uri": notification_uri,
                    "attempt": attempt,
                    "objects_written": written,
                    "duration_ms": started.elapsed().as_millis(),
                }),
            );
            Ok(written)
        }
        Err(err) => {
            let retryable = match &err {
                RrdpSyncError::Fetch(msg) => is_retryable_http_fetch_error(msg),
                _ => false,
            };
            crate::logging::progress::emit!(
                "rrdp_sync_failed",
                serde_json::json!({
                    "notify_uri": notification_uri,
                    "attempt": attempt,
                    "retryable": retryable,
                    "will_retry": false,
                    "duration_ms": started.elapsed().as_millis(),
                    "error": err.to_string(),
                }),
            );
            if let Some(t) = timing.as_ref() {
                match &err {
                    RrdpSyncError::Fetch(_) => t.record_count("rrdp_failed_fetch_total", 1),
                    RrdpSyncError::Rrdp(_) => t.record_count("rrdp_failed_protocol_total", 1),
                    RrdpSyncError::Storage(_) => t.record_count("rrdp_failed_storage_total", 1),
                }
            }
            Err(err)
        }
    }
}

pub(crate) fn run_rrdp_transport(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    http_fetcher: &dyn HttpFetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> Result<usize, RrdpSyncError> {
    try_rrdp_sync_with_retry(
        store,
        notification_uri,
        current_repo_index,
        http_fetcher,
        timing,
        download_log,
    )
}

fn rsync_sync_into_current_store(
    store: &RocksStore,
    rsync_base_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    rsync_fetcher: &dyn RsyncFetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> Result<usize, RepoSyncError> {
    let started = std::time::Instant::now();
    let sync_scope_uri = rsync_fetcher.dedup_key(rsync_base_uri);
    crate::logging::progress::emit!(
        "rsync_sync_start",
        serde_json::json!({
            "rsync_base_uri": rsync_base_uri,
            "sync_scope_uri": &sync_scope_uri,
        }),
    );
    let _s = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(rsync_base_uri, "rsync_fetch_objects"));
    let _p = timing.as_ref().map(|t| t.span_phase("rsync_fetch_total"));
    let mut dl_span =
        download_log.map(|dl| dl.span_download(AuditDownloadKind::Rsync, rsync_base_uri));
    let mut new_set: HashSet<String> = HashSet::new();
    let mut fetched_objects: Vec<(String, Vec<u8>)> = Vec::new();
    let (object_count, bytes_total) =
        match rsync_fetcher.visit_objects(rsync_base_uri, &mut |uri, bytes| {
            new_set.insert(uri.clone());
            fetched_objects.push((uri, bytes));
            Ok(())
        }) {
            Ok(v) => {
                if let Some(s) = dl_span.as_mut() {
                    s.set_objects(v.0 as u64, v.1);
                    s.set_bytes(v.1);
                    s.set_ok();
                }
                v
            }
            Err(e) => {
                if let Some(s) = dl_span.as_mut() {
                    s.set_err(e.to_string());
                }
                return Err(e.into());
            }
        };
    crate::logging::progress::emit!(
        "rsync_sync_fetch_done",
        serde_json::json!({
            "rsync_base_uri": rsync_base_uri,
            "sync_scope_uri": &sync_scope_uri,
            "object_count": object_count,
            "bytes_total": bytes_total,
            "duration_ms": started.elapsed().as_millis() as u64,
        }),
    );
    if let Some(t) = timing.as_ref() {
        t.record_count("rsync_objects_fetched_total", object_count as u64);
        t.record_count("rsync_objects_bytes_total", bytes_total);
    }
    drop(_p);

    let existing_view = store
        .list_repository_view_entries_with_prefix(&sync_scope_uri)
        .map_err(|e| RepoSyncError::Storage(e.to_string()))?;

    let _proj = timing
        .as_ref()
        .map(|t| t.span_phase("rsync_write_current_store_total"));
    let prepared_bytes =
        prepare_repo_bytes_batch_owned(fetched_objects).map_err(RepoSyncError::Storage)?;
    let mut repository_view_entries = Vec::new();
    for entry in existing_view {
        if !new_set.contains(&entry.rsync_uri) {
            repository_view_entries.push(build_repository_view_withdrawn_entry(
                &sync_scope_uri,
                &entry.rsync_uri,
                entry.current_hash,
            ));
        }
    }

    for uri in &new_set {
        let current_hash = prepared_bytes
            .uri_to_hash
            .get(uri)
            .cloned()
            .ok_or_else(|| {
                RepoSyncError::Storage(format!("missing raw_by_hash mapping for {uri}"))
            })?;
        repository_view_entries.push(build_repository_view_present_entry(
            &sync_scope_uri,
            uri,
            &current_hash,
        ));
    }

    store
        .put_blob_bytes_batch(&prepared_bytes.blobs_to_write)
        .map_err(|e| RepoSyncError::Storage(e.to_string()))?;
    store
        .put_projection_batch(&repository_view_entries, &[], &[])
        .map_err(|e| RepoSyncError::Storage(e.to_string()))?;
    if let Some(index) = current_repo_index {
        index
            .write()
            .map_err(|_| RepoSyncError::Storage("current repo index lock poisoned".to_string()))?
            .apply_repository_view_entries(&repository_view_entries)
            .map_err(RepoSyncError::Storage)?;
    }

    let total_duration_ms = started.elapsed().as_millis() as u64;
    crate::logging::progress::emit!(
        "rsync_sync_done",
        serde_json::json!({
            "rsync_base_uri": rsync_base_uri,
            "sync_scope_uri": &sync_scope_uri,
            "object_count": object_count,
            "bytes_total": bytes_total,
            "duration_ms": total_duration_ms,
        }),
    );
    if (total_duration_ms as f64) / 1000.0 >= crate::logging::progress::slow_threshold_secs() {
        crate::logging::progress::emit!(
            "rsync_sync_slow",
            serde_json::json!({
                "rsync_base_uri": rsync_base_uri,
                "sync_scope_uri": &sync_scope_uri,
                "object_count": object_count,
                "bytes_total": bytes_total,
                "duration_ms": total_duration_ms,
            }),
        );
    }

    Ok(object_count)
}

pub(crate) fn run_rsync_transport(
    store: &RocksStore,
    rsync_base_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    rsync_fetcher: &dyn RsyncFetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> Result<usize, RepoSyncError> {
    rsync_sync_into_current_store(
        store,
        rsync_base_uri,
        current_repo_index,
        rsync_fetcher,
        timing,
        download_log,
    )
}

#[cfg(test)]
#[path = "repo/tests.rs"]
mod tests;
