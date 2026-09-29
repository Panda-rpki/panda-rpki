//! Isolated CLI output tasks.
//!
//! Report, CCR input selection, and repository-sync aggregation have no
//! dependency on network execution. Keeping them here lets the CLI
//! orchestrator own scheduling while these functions retain focused tests.

use std::path::Path;

use crate::ccr::write_ccr_file;
use crate::output::audit::AuditRepoSyncStats;
use crate::validation::policy::Policy;

use super::PostValidationShared;
use super::output::{ReportJsonFormat, write_report_json_from_shared};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReportTaskOutput {
    pub(super) report_build_ms: u64,
    pub(super) report_write_ms: Option<u64>,
}

impl ReportTaskOutput {
    pub(super) fn skipped() -> Self {
        Self {
            report_build_ms: 0,
            report_write_ms: None,
        }
    }
}

pub(super) fn run_report_task(
    policy: &Policy,
    validation_time: time::OffsetDateTime,
    shared: &PostValidationShared,
    report_json_path: Option<&Path>,
    report_json_format: ReportJsonFormat,
) -> Result<ReportTaskOutput, String> {
    if let Some(path) = report_json_path {
        let timing = write_report_json_from_shared(
            path,
            policy,
            validation_time,
            shared,
            report_json_format,
        )?;
        Ok(ReportTaskOutput {
            report_build_ms: timing.build_ms,
            report_write_ms: Some(timing.write_ms),
        })
    } else {
        Ok(ReportTaskOutput::skipped())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CcrTaskOutput {
    pub(super) ccr_build_ms: Option<u64>,
    pub(super) ccr_write_ms: Option<u64>,
}

pub(super) fn run_ccr_task(
    shared: &PostValidationShared,
    ccr_out_path: Option<&Path>,
    produced_at: time::OffsetDateTime,
) -> Result<CcrTaskOutput, String> {
    let mut ccr_build_ms = None;
    let mut ccr_write_ms = None;
    if let Some(path) = ccr_out_path {
        let started = std::time::Instant::now();
        let accumulator = shared.ccr_accumulator.as_ref().ok_or_else(|| {
            "CCR accumulator missing; enable CCR accumulation for CCR output".to_string()
        })?;
        let ccr = accumulator
            .finish(
                produced_at,
                shared.vrps.as_ref(),
                shared.aspas.as_ref(),
                shared.router_keys.as_ref(),
            )
            .map_err(|e| e.to_string())?;
        ccr_build_ms = Some(started.elapsed().as_millis() as u64);
        let started = std::time::Instant::now();
        crate::logging::artifact::write("ccr", path, || {
            write_ccr_file(path, &ccr).map_err(|e| e.to_string())
        })?;
        ccr_write_ms = Some(started.elapsed().as_millis() as u64);
    }

    Ok(CcrTaskOutput {
        ccr_build_ms,
        ccr_write_ms,
    })
}

pub(super) fn build_repo_sync_stats(
    publication_points: &[crate::output::audit::PublicationPointAudit],
) -> AuditRepoSyncStats {
    let mut stats = AuditRepoSyncStats {
        publication_points_total: publication_points.len() as u64,
        ..AuditRepoSyncStats::default()
    };

    for pp in publication_points {
        let duration = pp.repo_sync_duration_ms.unwrap_or(0);
        if let Some(phase) = pp.repo_sync_phase.as_ref() {
            let entry = stats.by_phase.entry(phase.clone()).or_default();
            entry.count += 1;
            entry.duration_ms_total += duration;
        }
        let entry = stats
            .by_terminal_state
            .entry(pp.repo_terminal_state.clone())
            .or_default();
        entry.count += 1;
        entry.duration_ms_total += duration;
    }

    stats
}
