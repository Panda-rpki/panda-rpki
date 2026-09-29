#![allow(clippy::too_many_arguments)]

use std::collections::VecDeque;

use crate::repository::current_repo_index::{CurrentRepoIndex, CurrentRepoIndexHandle};
use crate::scheduler::config::ParallelPhase1Config;
use crate::scheduler::repo_scheduler::{
    InFlightRepoTable, RepoCompletion, RepoRequestAction, TransportCompletion,
    TransportRequestAction, TransportStateTables,
};
use crate::scheduler::stats::ParallelRunStats;
use crate::scheduler::types::{
    RepoDedupKey, RepoIdentity, RepoKey, RepoRequester, RepoSyncResultEnvelope, RepoSyncTask,
    RepoTransportResultEnvelope, RepoTransportTask, TalInputSpec,
};
use crate::validation::policy::SyncPreference;

pub struct GlobalRunCoordinator {
    pub config: ParallelPhase1Config,
    pub tal_inputs: Vec<TalInputSpec>,
    pub current_repo_index: CurrentRepoIndexHandle,
    pub in_flight_repos: InFlightRepoTable,
    pub transport_tables: TransportStateTables,
    pub pending_repo_tasks: VecDeque<RepoSyncTask>,
    pub pending_transport_tasks: VecDeque<RepoTransportTask>,
    pub stats: ParallelRunStats,
}

impl GlobalRunCoordinator {
    pub fn new(config: ParallelPhase1Config, tal_inputs: Vec<TalInputSpec>) -> Self {
        Self {
            config,
            tal_inputs,
            current_repo_index: CurrentRepoIndex::shared(),
            in_flight_repos: InFlightRepoTable::new(),
            transport_tables: TransportStateTables::new(),
            pending_repo_tasks: VecDeque::new(),
            pending_transport_tasks: VecDeque::new(),
            stats: ParallelRunStats::default(),
        }
    }

    pub fn current_repo_index_handle(&self) -> CurrentRepoIndexHandle {
        self.current_repo_index.clone()
    }

    pub fn register_repo_request(
        &mut self,
        repo_key: RepoKey,
        requester: RepoRequester,
        validation_time: time::OffsetDateTime,
        sync_preference: SyncPreference,
        priority: u8,
    ) -> RepoRequestAction {
        let action = self.in_flight_repos.register_request(
            repo_key,
            requester,
            validation_time,
            sync_preference,
            priority,
        );

        match &action {
            RepoRequestAction::Enqueued(task) => {
                self.stats.repo_tasks_total += 1;
                self.pending_repo_tasks.push_back(task.clone());
                self.stats.repo_queue_depth = self.pending_repo_tasks.len();
            }
            RepoRequestAction::Reused(_) | RepoRequestAction::FailedReuse { .. } => {
                self.stats.repo_tasks_reused += 1;
            }
            RepoRequestAction::Waiting => {}
        }

        action
    }

    pub fn pop_next_repo_task(&mut self) -> Option<RepoSyncTask> {
        let next = self.pending_repo_tasks.pop_front();
        self.stats.repo_queue_depth = self.pending_repo_tasks.len();
        next
    }

    pub fn mark_repo_running(
        &mut self,
        repo_key: &RepoKey,
        started_at: time::OffsetDateTime,
    ) -> Result<(), String> {
        self.in_flight_repos.mark_running(repo_key, started_at)?;
        self.stats.repo_tasks_running += 1;
        Ok(())
    }

    pub fn complete_repo_success(
        &mut self,
        result: RepoSyncResultEnvelope,
        finished_at: time::OffsetDateTime,
    ) -> Result<RepoCompletion, String> {
        let repo_key = result.repo_key.clone();
        let completion = self
            .in_flight_repos
            .complete_success(&repo_key, result, finished_at)?;
        self.stats.repo_tasks_running = self.stats.repo_tasks_running.saturating_sub(1);
        Ok(completion)
    }

    pub fn complete_repo_failure(
        &mut self,
        result: RepoSyncResultEnvelope,
        finished_at: time::OffsetDateTime,
    ) -> Result<RepoCompletion, String> {
        let repo_key = result.repo_key.clone();
        let completion = self
            .in_flight_repos
            .complete_failure(&repo_key, result, finished_at)?;
        self.stats.repo_tasks_running = self.stats.repo_tasks_running.saturating_sub(1);
        self.stats.repo_tasks_failed += 1;
        Ok(completion)
    }

    pub fn register_transport_request(
        &mut self,
        identity: RepoIdentity,
        requester: RepoRequester,
        validation_time: time::OffsetDateTime,
        priority: u8,
        rsync_scope_uri: String,
        rsync_failure_scope_uri: Option<String>,
        sync_preference: SyncPreference,
        retry_short_timeout: bool,
    ) -> TransportRequestAction {
        let mut action = self.transport_tables.register_transport_request(
            identity,
            requester,
            validation_time,
            priority,
            rsync_scope_uri,
            rsync_failure_scope_uri,
            sync_preference,
        );
        match &mut action {
            TransportRequestAction::Enqueue(task) => {
                if retry_short_timeout {
                    task.retry_short_timeout = true;
                }
                self.stats.repo_tasks_total += 1;
                self.pending_transport_tasks.push_back(task.clone());
                self.stats.repo_queue_depth = self.pending_transport_tasks.len();
            }
            TransportRequestAction::ReusedSuccess(_)
            | TransportRequestAction::ReusedTerminalFailure(_) => {
                self.stats.repo_tasks_reused += 1;
            }
            TransportRequestAction::Waiting { .. } => {}
        }
        action
    }

    pub fn push_transport_task(&mut self, task: RepoTransportTask) {
        self.stats.repo_tasks_total += 1;
        self.pending_transport_tasks.push_back(task);
        self.stats.repo_queue_depth = self.pending_transport_tasks.len();
    }

    pub fn pop_next_transport_task(&mut self) -> Option<RepoTransportTask> {
        let next = self.pending_transport_tasks.pop_front();
        self.stats.repo_queue_depth = self.pending_transport_tasks.len();
        next
    }

    pub fn mark_transport_running(
        &mut self,
        dedup_key: &crate::scheduler::types::RepoDedupKey,
        started_at: time::OffsetDateTime,
    ) -> Result<(), String> {
        self.transport_tables
            .mark_transport_running(dedup_key, started_at)?;
        self.stats.repo_tasks_running += 1;
        Ok(())
    }

    pub fn complete_transport_result(
        &mut self,
        result: RepoTransportResultEnvelope,
        finished_at: time::OffsetDateTime,
    ) -> Result<TransportCompletion, String> {
        let completion = self
            .transport_tables
            .complete_transport_result(result.clone(), finished_at)?;
        self.stats.repo_tasks_running = self.stats.repo_tasks_running.saturating_sub(1);
        if matches!(
            result.result,
            crate::scheduler::types::RepoTransportResultKind::Failed { .. }
        ) && result.mode == crate::scheduler::types::RepoTransportMode::Rsync
        {
            self.stats.repo_tasks_failed += 1;
        }
        Ok(completion)
    }

    pub fn runtime_record(
        &self,
        identity: &RepoIdentity,
    ) -> Option<&crate::scheduler::repo_scheduler::RepoRuntimeRecord> {
        self.transport_tables.runtime_record(identity)
    }

    pub fn finalized_runtime_records_for_transport(
        &self,
        dedup_key: &RepoDedupKey,
    ) -> Vec<crate::scheduler::repo_scheduler::RepoRuntimeRecord> {
        self.transport_tables
            .finalized_runtime_records_for_transport(dedup_key)
    }

    pub fn finalized_runtime_records_for_transport_result(
        &self,
        result: &RepoTransportResultEnvelope,
    ) -> Vec<crate::scheduler::repo_scheduler::RepoRuntimeRecord> {
        self.transport_tables
            .finalized_runtime_records_for_transport_result(result)
    }

    pub fn reset_run_state(&mut self) {
        self.in_flight_repos.reset_run_state();
        self.transport_tables.reset_run_state();
        self.pending_repo_tasks.clear();
        self.pending_transport_tasks.clear();
        self.stats = ParallelRunStats::default();
        if let Ok(mut index) = self.current_repo_index.write() {
            index.clear();
        }
    }
}
