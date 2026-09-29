#![allow(clippy::too_many_arguments)]

use std::collections::{HashMap, HashSet};

use crate::scheduler::types::{
    InFlightRepoEntry, RepoDedupKey, RepoIdentity, RepoKey, RepoRequester, RepoRuntimeState,
    RepoSyncResultEnvelope, RepoSyncResultKind, RepoSyncResultRef, RepoSyncTask, RepoTaskState,
    RepoTransportMode, RepoTransportResultEnvelope, RepoTransportResultKind, RepoTransportTask,
};
use crate::validation::policy::SyncPreference;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoRequestAction {
    Enqueued(RepoSyncTask),
    Waiting,
    Reused(RepoSyncResultRef),
    FailedReuse { detail: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoCompletion {
    pub repo_key: RepoKey,
    pub released_requesters: Vec<RepoRequester>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportTaskState {
    Pending,
    Running,
    Finished,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportInFlightEntry {
    pub state: TransportTaskState,
    pub task: RepoTransportTask,
    pub waiting_requesters: Vec<RepoRequester>,
    pub last_result: Option<RepoTransportResultEnvelope>,
    pub started_at: Option<time::OffsetDateTime>,
    pub finished_at: Option<time::OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoRuntimeRecord {
    pub identity: RepoIdentity,
    pub state: RepoRuntimeState,
    pub rrdp_notification_key: Option<String>,
    pub rsync_scope_key: String,
    pub rsync_failure_scope_key: Option<String>,
    pub requesters: Vec<RepoRequester>,
    pub validation_time: time::OffsetDateTime,
    pub priority: u8,
    pub last_success: Option<RepoTransportResultEnvelope>,
    pub terminal_failure: Option<RepoTransportResultEnvelope>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportRequestAction {
    Enqueue(RepoTransportTask),
    Waiting { state: RepoRuntimeState },
    ReusedSuccess(RepoTransportResultEnvelope),
    ReusedTerminalFailure(RepoTransportResultEnvelope),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportCompletion {
    pub released_requesters: Vec<RepoRequester>,
    pub follow_up_tasks: Vec<RepoTransportTask>,
}

#[derive(Default)]
pub struct TransportStateTables {
    rrdp_inflight: HashMap<String, TransportInFlightEntry>,
    rsync_inflight: HashMap<String, TransportInFlightEntry>,
    rsync_failure_by_scope: HashMap<String, RepoTransportResultEnvelope>,
    rsync_failure_probe_inflight: HashMap<String, String>,
    rsync_failure_scope_reachable: HashSet<String>,
    runtime_records: HashMap<RepoIdentity, RepoRuntimeRecord>,
}

include!("repo_scheduler/transport_state.rs");
include!("repo_scheduler/repo_state.rs");
include!("repo_scheduler/tests_repo.rs");
include!("repo_scheduler/tests_transport.rs");
