// Repository runtime outcomes, events, and runtime trait.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSyncRuntimeOutcome {
    pub repo_sync_ok: bool,
    pub repo_sync_err: Option<String>,
    pub repo_sync_source: Option<String>,
    pub repo_sync_phase: Option<String>,
    pub repo_sync_duration_ms: u64,
    pub warnings: Vec<Warning>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoSyncRequestStatus {
    Ready {
        identity: RepoIdentity,
        outcome: RepoSyncRuntimeOutcome,
    },
    Pending {
        identity: RepoIdentity,
        state: RepoRuntimeState,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSyncRuntimeCompletion {
    pub identity: RepoIdentity,
    pub state: RepoRuntimeState,
    pub outcome: RepoSyncRuntimeOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoSyncRuntimeEvent {
    pub transport_identity: RepoIdentity,
    pub completions: Vec<RepoSyncRuntimeCompletion>,
}

pub trait RepoSyncRuntime: Send + Sync {
    fn sync_publication_point_repo(
        &self,
        ca: &CaInstanceHandle,
    ) -> Result<RepoSyncRuntimeOutcome, String>;

    fn request_publication_point_repo(
        &self,
        ca: &CaInstanceHandle,
        priority: u8,
    ) -> Result<RepoSyncRequestStatus, String>;

    fn recv_repo_result_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<RepoSyncRuntimeEvent>, String>;

    fn drain_repo_results_timeout(
        &self,
        timeout: Duration,
        max_events: usize,
    ) -> Result<Vec<RepoSyncRuntimeEvent>, String> {
        let max_events = max_events.max(1);
        let mut events = Vec::new();
        for index in 0..max_events {
            let poll_timeout = if index == 0 {
                timeout
            } else {
                Duration::from_millis(0)
            };
            let Some(event) = self.recv_repo_result_timeout(poll_timeout)? else {
                break;
            };
            events.push(event);
        }
        Ok(events)
    }

    fn reset_run_state(&self) -> Result<(), String>;
}
