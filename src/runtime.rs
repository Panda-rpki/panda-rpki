#![allow(clippy::too_many_arguments)]

mod output;
mod report_tasks;

use crate::ccr::CcrAccumulator;
use std::path::{Path, PathBuf};

use crate::output::analysis::timing::{
    DurationStats, TimingHandle, TimingMeta, TimingMetaUpdate, TopDurationEntry,
};
use crate::output::memory::{
    MallocTrimProbe, MemoryTelemetryCheckpoint, MemoryTelemetrySummary, ObjectGraphMemoryMetric,
    ObjectGraphMemorySection, ObjectGraphMemorySummary,
};
use crate::repository::fetch::http::{BlockingHttpFetcher, HttpFetcherConfig};
use crate::repository::fetch::rsync::LocalDirRsyncFetcher;
use crate::repository::fetch::rsync_system::{
    RsyncScopePolicy, SystemRsyncConfig, SystemRsyncFetcher,
};
use crate::repository::storage::RocksStore;
use crate::scheduler::config::{ParallelPhase1Config, ParallelPhase2Config};
use crate::scheduler::types::TalInputSpec;
use crate::ta_constraints::TaConstraintsByTal;
use crate::validation::policy::{Policy, ResourceValidationMode, StrictPolicy};
use crate::validation::run_tree_from_tal::{
    RunTreeFromTalAuditOutput, run_tree_from_multiple_tals_parallel_phase2_audit,
    run_tree_from_multiple_tals_parallel_phase2_audit_with_timing,
};
use crate::validation::tree::TreeRunConfig;
use output::{ReportJsonFormat, run_compare_view_task, write_stage_timing};
use report_tasks::{ReportTaskOutput, build_repo_sync_stats, run_ccr_task, run_report_task};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;

include!("runtime/types.rs");
include!("runtime/post_validation.rs");
include!("runtime/report.rs");
include!("runtime/run.rs");

#[cfg(test)]
mod tests;
