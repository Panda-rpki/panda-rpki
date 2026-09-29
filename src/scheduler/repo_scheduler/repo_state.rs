// Reusable transport failures and repository in-flight state.

fn reusable_rsync_failure_scope(result: &RepoTransportResultEnvelope) -> Option<&str> {
    let scope = result.rsync_failure_scope_uri.as_deref()?;
    match (&result.mode, &result.result) {
        (RepoTransportMode::Rsync, RepoTransportResultKind::Failed { detail, .. })
            if is_host_level_rsync_failure(detail) =>
        {
            Some(scope)
        }
        _ => None,
    }
}

pub(crate) fn is_host_level_rsync_failure(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    lower.contains("timeout waiting for daemon connection")
        || lower.contains("failed to connect")
        || lower.contains("no route to host")
        || lower.contains("network is unreachable")
        || lower.contains("connection refused")
        || lower.contains("name or service not known")
        || lower.contains("temporary failure in name resolution")
}

#[derive(Default)]
pub struct InFlightRepoTable {
    entries: HashMap<RepoKey, InFlightRepoEntry>,
}

impl InFlightRepoTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn reset_run_state(&mut self) {
        self.entries.clear();
    }

    pub fn get(&self, key: &RepoKey) -> Option<&InFlightRepoEntry> {
        self.entries.get(key)
    }

    pub fn last_result(&self, key: &RepoKey) -> Option<&RepoSyncResultEnvelope> {
        self.entries
            .get(key)
            .and_then(|entry| entry.last_result.as_ref())
    }

    pub fn register_request(
        &mut self,
        repo_key: RepoKey,
        requester: RepoRequester,
        validation_time: time::OffsetDateTime,
        sync_preference: SyncPreference,
        priority: u8,
    ) -> RepoRequestAction {
        match self.entries.get_mut(&repo_key) {
            Some(entry) => match entry.state {
                RepoTaskState::Pending | RepoTaskState::Running => {
                    entry.waiting_requesters.push(requester);
                    RepoRequestAction::Waiting
                }
                RepoTaskState::Succeeded | RepoTaskState::Reused => {
                    RepoRequestAction::Reused(entry.result_ref.clone().expect("result_ref exists"))
                }
                RepoTaskState::Failed => RepoRequestAction::FailedReuse {
                    detail: entry
                        .last_error
                        .clone()
                        .unwrap_or_else(|| "repo sync failed".to_string()),
                },
            },
            None => {
                let task = RepoSyncTask {
                    repo_key: repo_key.clone(),
                    validation_time,
                    sync_preference,
                    tal_id: requester.tal_id.clone(),
                    rir_id: requester.rir_id.clone(),
                    priority,
                    requesters: vec![requester],
                };
                self.entries.insert(
                    repo_key,
                    InFlightRepoEntry {
                        state: RepoTaskState::Pending,
                        task_ref: Some(task.clone()),
                        waiting_requesters: Vec::new(),
                        result_ref: None,
                        last_result: None,
                        last_error: None,
                        started_at: None,
                        finished_at: None,
                    },
                );
                RepoRequestAction::Enqueued(task)
            }
        }
    }

    pub fn mark_running(
        &mut self,
        repo_key: &RepoKey,
        started_at: time::OffsetDateTime,
    ) -> Result<(), String> {
        let entry = self
            .entries
            .get_mut(repo_key)
            .ok_or_else(|| format!("repo not found: {}", repo_key.rsync_base_uri))?;
        match entry.state {
            RepoTaskState::Pending => {
                entry.state = RepoTaskState::Running;
                entry.started_at = Some(started_at);
                Ok(())
            }
            other => Err(format!("repo cannot transition to running from {other:?}")),
        }
    }

    pub fn complete_success(
        &mut self,
        repo_key: &RepoKey,
        result: RepoSyncResultEnvelope,
        finished_at: time::OffsetDateTime,
    ) -> Result<RepoCompletion, String> {
        let entry = self
            .entries
            .get_mut(repo_key)
            .ok_or_else(|| format!("repo not found: {}", repo_key.rsync_base_uri))?;
        match entry.state {
            RepoTaskState::Pending | RepoTaskState::Running => {
                let result_ref = match &result.result {
                    RepoSyncResultKind::Success(result_ref)
                    | RepoSyncResultKind::Reused(result_ref) => result_ref.clone(),
                    RepoSyncResultKind::Failed { detail } => {
                        return Err(format!(
                            "success completion called with failure result: {detail}"
                        ));
                    }
                };
                entry.state = RepoTaskState::Succeeded;
                entry.result_ref = Some(result_ref);
                entry.last_result = Some(result);
                entry.last_error = None;
                entry.finished_at = Some(finished_at);
                entry.task_ref = None;
                let released_requesters = std::mem::take(&mut entry.waiting_requesters);
                Ok(RepoCompletion {
                    repo_key: repo_key.clone(),
                    released_requesters,
                })
            }
            other => Err(format!("repo cannot transition to success from {other:?}")),
        }
    }

    pub fn complete_failure(
        &mut self,
        repo_key: &RepoKey,
        result: RepoSyncResultEnvelope,
        finished_at: time::OffsetDateTime,
    ) -> Result<RepoCompletion, String> {
        let entry = self
            .entries
            .get_mut(repo_key)
            .ok_or_else(|| format!("repo not found: {}", repo_key.rsync_base_uri))?;
        match entry.state {
            RepoTaskState::Pending | RepoTaskState::Running => {
                let detail = match &result.result {
                    RepoSyncResultKind::Failed { detail } => detail.clone(),
                    RepoSyncResultKind::Success(_) | RepoSyncResultKind::Reused(_) => {
                        return Err("failure completion called with success result".to_string());
                    }
                };
                entry.state = RepoTaskState::Failed;
                entry.result_ref = None;
                entry.last_result = Some(result);
                entry.last_error = Some(detail);
                entry.finished_at = Some(finished_at);
                entry.task_ref = None;
                let released_requesters = std::mem::take(&mut entry.waiting_requesters);
                Ok(RepoCompletion {
                    repo_key: repo_key.clone(),
                    released_requesters,
                })
            }
            other => Err(format!("repo cannot transition to failure from {other:?}")),
        }
    }
}
