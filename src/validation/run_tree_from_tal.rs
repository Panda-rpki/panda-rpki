#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use url::Url;

use crate::ccr::CcrAccumulator;
use crate::model::ta::TrustAnchor;
use crate::output::analysis::timing::TimingHandle;
use crate::output::audit::PublicationPointAudit;
use crate::output::audit_downloads::DownloadLogHandle;
use crate::repository::current_repo_index::{CurrentRepoIndexHandle, CurrentRepoObject};
use crate::repository::sync::rrdp::Fetcher;
use crate::scheduler::config::{ParallelPhase1Config, ParallelPhase2Config};
use crate::scheduler::repo_runtime::{Phase1RepoSyncRuntime, RepoSyncRuntime};
use crate::scheduler::repo_worker::{
    LiveRepoTransportExecutor, RepoTransportWorkerPool, RepoWorkerPoolConfig,
};
use crate::scheduler::run_coordinator::GlobalRunCoordinator;
use crate::scheduler::types::{TalInputSpec, TalSource};
use crate::validation::from_tal::{
    DiscoveredRootCaInstance, FromTalError, canonical_tal_rsync_uri_from_bytes,
    discover_root_ca_instance_from_tal_and_ta_der,
    discover_root_ca_instance_from_tal_and_ta_der_with_strict_name,
    discover_root_ca_instance_from_tal_url_with_fetchers,
    discover_root_ca_instance_from_tal_url_with_fetchers_strict_name,
    discover_root_ca_instance_from_tal_with_fetchers,
    discover_root_ca_instance_from_tal_with_fetchers_strict_name,
};
use crate::validation::objects::ParallelRoaWorkerPool;
use crate::validation::tree::CaCertificateRef;
use crate::validation::tree::{
    CaInstanceHandle, TreeRunAuditOutput, TreeRunConfig, TreeRunError, TreeRunOutput,
    run_tree_serial, run_tree_serial_audit, run_tree_serial_audit_multi_root,
};
use crate::validation::tree_parallel::{
    run_tree_parallel_phase2_audit, run_tree_parallel_phase2_audit_multi_root,
};
use crate::validation::tree_runner::Rpkiv1PublicationPointRunner;
use std::sync::{Arc, Mutex};

include!("run_tree_from_tal/discovery.rs");
include!("run_tree_from_tal/serial.rs");
include!("run_tree_from_tal/phase1.rs");
