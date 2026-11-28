//! Stable labels used by validation audit output.
//!
//! These helpers are pure mappings. Keeping them separate from publication
//! point traversal makes the output vocabulary easy to review without
//! changing traversal or validation control flow.

use crate::output::audit::AuditObjectKind;
use crate::validation::manifest::PublicationPointSource;

pub(super) fn kind_from_rsync_uri(uri: &str) -> AuditObjectKind {
    if uri.ends_with(".crl") {
        AuditObjectKind::Crl
    } else if uri.ends_with(".cer") {
        AuditObjectKind::Certificate
    } else if uri.ends_with(".roa") {
        AuditObjectKind::Roa
    } else if uri.ends_with(".asa") {
        AuditObjectKind::Aspa
    } else {
        AuditObjectKind::Other
    }
}

pub(super) fn source_label(source: PublicationPointSource) -> String {
    match source {
        PublicationPointSource::Fresh => "fresh".to_string(),
        PublicationPointSource::FailedFetchCached => "failed_fetch_cached".to_string(),
        PublicationPointSource::FailedFetchNoCache => "failed_fetch_no_cache".to_string(),
    }
}

pub(super) fn repo_sync_phase_label(
    phase: crate::repository::sync::repo::RepoSyncPhase,
) -> &'static str {
    match phase {
        crate::repository::sync::repo::RepoSyncPhase::RrdpOk => "rrdp_ok",
        crate::repository::sync::repo::RepoSyncPhase::RrdpFailedRsyncOk => "rrdp_failed_rsync_ok",
        crate::repository::sync::repo::RepoSyncPhase::RsyncOnlyOk => "rsync_only_ok",
    }
}

pub(super) fn repo_sync_failure_phase_label(
    attempted_rrdp: bool,
    original_notification_uri: Option<&str>,
    effective_notification_uri: Option<&str>,
) -> &'static str {
    if attempted_rrdp && original_notification_uri.is_some() && effective_notification_uri.is_some()
    {
        "rrdp_failed_rsync_failed"
    } else if attempted_rrdp
        && original_notification_uri.is_some()
        && effective_notification_uri.is_none()
    {
        "rsync_only_failed_after_rrdp_dedup"
    } else {
        "rsync_only_failed"
    }
}

pub(super) fn terminal_state_label(source: PublicationPointSource) -> &'static str {
    match source {
        PublicationPointSource::Fresh => "fresh",
        PublicationPointSource::FailedFetchCached => "failed_cached",
        PublicationPointSource::FailedFetchNoCache => "failed_no_cache",
    }
}

pub(super) fn repo_sync_source_label(
    source: crate::repository::sync::repo::RepoSyncSource,
) -> &'static str {
    match source {
        crate::repository::sync::repo::RepoSyncSource::Rrdp => "rrdp",
        crate::repository::sync::repo::RepoSyncSource::Rsync => "rsync",
    }
}

pub(super) fn effective_repo_sync_duration_ms(
    elapsed_ms: u64,
    runtime_reported_duration_ms: Option<u64>,
    repo_sync_ok: bool,
) -> u64 {
    if repo_sync_ok {
        return elapsed_ms;
    }
    runtime_reported_duration_ms
        .map(|runtime_ms| elapsed_ms.max(runtime_ms))
        .unwrap_or(elapsed_ms)
}
