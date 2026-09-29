// Transport request state tables and completion transitions.

impl TransportStateTables {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn runtime_record(&self, identity: &RepoIdentity) -> Option<&RepoRuntimeRecord> {
        self.runtime_records.get(identity)
    }

    pub fn finalized_runtime_records_for_transport(
        &self,
        dedup_key: &RepoDedupKey,
    ) -> Vec<RepoRuntimeRecord> {
        self.runtime_records
            .values()
            .filter(|record| match dedup_key {
                RepoDedupKey::RrdpNotify { notification_uri } => {
                    record.rrdp_notification_key.as_deref() == Some(notification_uri.as_str())
                }
                RepoDedupKey::RsyncScope { rsync_scope_uri } => {
                    record.rsync_scope_key == *rsync_scope_uri
                }
            })
            .filter(|record| {
                matches!(
                    record.state,
                    RepoRuntimeState::RrdpOk
                        | RepoRuntimeState::RsyncOk
                        | RepoRuntimeState::FailedTerminal
                )
            })
            .cloned()
            .collect()
    }

    pub fn finalized_runtime_records_for_transport_result(
        &self,
        result: &RepoTransportResultEnvelope,
    ) -> Vec<RepoRuntimeRecord> {
        let failure_scope = reusable_rsync_failure_scope(result);
        self.runtime_records
            .values()
            .filter(|record| {
                let exact_match = match &result.dedup_key {
                    RepoDedupKey::RrdpNotify { notification_uri } => {
                        record.rrdp_notification_key.as_deref() == Some(notification_uri.as_str())
                    }
                    RepoDedupKey::RsyncScope { rsync_scope_uri } => {
                        record.rsync_scope_key == *rsync_scope_uri
                    }
                };
                let failure_scope_match = failure_scope
                    .map(|scope| record.rsync_failure_scope_key.as_deref() == Some(scope))
                    .unwrap_or(false);
                exact_match || failure_scope_match
            })
            .filter(|record| {
                matches!(
                    record.state,
                    RepoRuntimeState::RrdpOk
                        | RepoRuntimeState::RsyncOk
                        | RepoRuntimeState::FailedTerminal
                )
            })
            .cloned()
            .collect()
    }

    pub fn reset_run_state(&mut self) {
        self.rrdp_inflight.clear();
        self.rsync_inflight.clear();
        self.rsync_failure_by_scope.clear();
        self.rsync_failure_probe_inflight.clear();
        self.rsync_failure_scope_reachable.clear();
        self.runtime_records.clear();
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
    ) -> TransportRequestAction {
        if let Some(record) = self.runtime_records.get_mut(&identity) {
            record.requesters.push(requester.clone());
            return match record.state {
                RepoRuntimeState::WaitingRrdp => {
                    if let Some(key) = record.rrdp_notification_key.as_ref()
                        && let Some(entry) = self.rrdp_inflight.get_mut(key)
                    {
                        entry.waiting_requesters.push(requester);
                    }
                    TransportRequestAction::Waiting {
                        state: RepoRuntimeState::WaitingRrdp,
                    }
                }
                RepoRuntimeState::RrdpOk | RepoRuntimeState::RsyncOk => {
                    TransportRequestAction::ReusedSuccess(
                        record
                            .last_success
                            .clone()
                            .expect("success state must keep last_success"),
                    )
                }
                RepoRuntimeState::RrdpFailedPendingRsync | RepoRuntimeState::WaitingRsync => {
                    if let Some(entry) = self.rsync_inflight.get_mut(&record.rsync_scope_key) {
                        entry.waiting_requesters.push(requester);
                    }
                    record.state = RepoRuntimeState::WaitingRsync;
                    TransportRequestAction::Waiting {
                        state: RepoRuntimeState::WaitingRsync,
                    }
                }
                RepoRuntimeState::FailedTerminal => TransportRequestAction::ReusedTerminalFailure(
                    record
                        .terminal_failure
                        .clone()
                        .expect("terminal failure must keep last result"),
                ),
                RepoRuntimeState::Init => TransportRequestAction::Waiting {
                    state: RepoRuntimeState::Init,
                },
            };
        }

        if sync_preference == SyncPreference::RrdpThenRsync
            && let Some(notification_uri) = identity.notification_uri.clone()
        {
            if let Some(entry) = self.rrdp_inflight.get_mut(&notification_uri) {
                if let Some(result) = entry.last_result.clone() {
                    return match result.result {
                        RepoTransportResultKind::Success { .. } => {
                            self.runtime_records.insert(
                                identity.clone(),
                                RepoRuntimeRecord {
                                    identity,
                                    state: RepoRuntimeState::RrdpOk,
                                    rrdp_notification_key: Some(notification_uri),
                                    rsync_scope_key: rsync_scope_uri,
                                    rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                                    requesters: vec![requester],
                                    validation_time,
                                    priority,
                                    last_success: Some(result.clone()),
                                    terminal_failure: None,
                                },
                            );
                            TransportRequestAction::ReusedSuccess(result)
                        }
                        RepoTransportResultKind::Failed { .. } => {
                            self.runtime_records.insert(
                                identity.clone(),
                                RepoRuntimeRecord {
                                    identity: identity.clone(),
                                    state: RepoRuntimeState::RrdpFailedPendingRsync,
                                    rrdp_notification_key: Some(notification_uri),
                                    rsync_scope_key: rsync_scope_uri.clone(),
                                    rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                                    requesters: vec![requester.clone()],
                                    validation_time,
                                    priority,
                                    last_success: None,
                                    terminal_failure: None,
                                },
                            );
                            self.register_rsync_request(
                                identity,
                                requester,
                                validation_time,
                                priority,
                                rsync_scope_uri,
                                rsync_failure_scope_uri,
                            )
                        }
                    };
                }

                entry.waiting_requesters.push(requester.clone());
                self.runtime_records.insert(
                    identity.clone(),
                    RepoRuntimeRecord {
                        identity,
                        state: RepoRuntimeState::WaitingRrdp,
                        rrdp_notification_key: Some(notification_uri),
                        rsync_scope_key: rsync_scope_uri,
                        rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                        requesters: vec![requester],
                        validation_time,
                        priority,
                        last_success: None,
                        terminal_failure: None,
                    },
                );
                return TransportRequestAction::Waiting {
                    state: RepoRuntimeState::WaitingRrdp,
                };
            }

            let task = RepoTransportTask {
                dedup_key: RepoDedupKey::RrdpNotify {
                    notification_uri: notification_uri.clone(),
                },
                rsync_failure_scope_uri: None,
                repo_identity: identity.clone(),
                mode: RepoTransportMode::Rrdp,
                retry_short_timeout: false,
                tal_id: requester.tal_id.clone(),
                rir_id: requester.rir_id.clone(),
                validation_time,
                priority,
                requesters: vec![requester.clone()],
            };
            self.rrdp_inflight.insert(
                notification_uri.clone(),
                TransportInFlightEntry {
                    state: TransportTaskState::Pending,
                    task: task.clone(),
                    waiting_requesters: Vec::new(),
                    last_result: None,
                    started_at: None,
                    finished_at: None,
                },
            );
            self.runtime_records.insert(
                identity.clone(),
                RepoRuntimeRecord {
                    identity,
                    state: RepoRuntimeState::WaitingRrdp,
                    rrdp_notification_key: Some(notification_uri),
                    rsync_scope_key: rsync_scope_uri,
                    rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                    requesters: vec![requester],
                    validation_time,
                    priority,
                    last_success: None,
                    terminal_failure: None,
                },
            );
            return TransportRequestAction::Enqueue(task);
        }

        self.register_rsync_request(
            identity,
            requester,
            validation_time,
            priority,
            rsync_scope_uri,
            rsync_failure_scope_uri,
        )
    }

    fn register_rsync_request(
        &mut self,
        identity: RepoIdentity,
        requester: RepoRequester,
        validation_time: time::OffsetDateTime,
        priority: u8,
        rsync_scope_uri: String,
        rsync_failure_scope_uri: Option<String>,
    ) -> TransportRequestAction {
        if let Some(entry) = self.rsync_inflight.get_mut(&rsync_scope_uri) {
            if let Some(result) = entry.last_result.clone() {
                return match result.result {
                    RepoTransportResultKind::Success { .. } => {
                        self.runtime_records.insert(
                            identity.clone(),
                            RepoRuntimeRecord {
                                identity,
                                state: RepoRuntimeState::RsyncOk,
                                rrdp_notification_key: None,
                                rsync_scope_key: rsync_scope_uri,
                                rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                                requesters: vec![requester],
                                validation_time,
                                priority,
                                last_success: Some(result.clone()),
                                terminal_failure: None,
                            },
                        );
                        TransportRequestAction::ReusedSuccess(result)
                    }
                    RepoTransportResultKind::Failed { .. } => {
                        self.runtime_records.insert(
                            identity.clone(),
                            RepoRuntimeRecord {
                                identity,
                                state: RepoRuntimeState::FailedTerminal,
                                rrdp_notification_key: None,
                                rsync_scope_key: rsync_scope_uri,
                                rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                                requesters: vec![requester],
                                validation_time,
                                priority,
                                last_success: None,
                                terminal_failure: Some(result.clone()),
                            },
                        );
                        TransportRequestAction::ReusedTerminalFailure(result)
                    }
                };
            }

            entry.waiting_requesters.push(requester.clone());
            self.runtime_records.insert(
                identity.clone(),
                RepoRuntimeRecord {
                    identity,
                    state: RepoRuntimeState::WaitingRsync,
                    rrdp_notification_key: None,
                    rsync_scope_key: rsync_scope_uri,
                    rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                    requesters: vec![requester],
                    validation_time,
                    priority,
                    last_success: None,
                    terminal_failure: None,
                },
            );
            return TransportRequestAction::Waiting {
                state: RepoRuntimeState::WaitingRsync,
            };
        }

        if let Some(failure_scope_uri) = rsync_failure_scope_uri.as_ref() {
            if let Some(result) = self.rsync_failure_by_scope.get(failure_scope_uri).cloned() {
                self.runtime_records.insert(
                    identity.clone(),
                    RepoRuntimeRecord {
                        identity,
                        state: RepoRuntimeState::FailedTerminal,
                        rrdp_notification_key: None,
                        rsync_scope_key: rsync_scope_uri,
                        rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                        requesters: vec![requester],
                        validation_time,
                        priority,
                        last_success: None,
                        terminal_failure: Some(result.clone()),
                    },
                );
                return TransportRequestAction::ReusedTerminalFailure(result);
            }

            if !self
                .rsync_failure_scope_reachable
                .contains(failure_scope_uri)
                && self
                    .rsync_failure_probe_inflight
                    .contains_key(failure_scope_uri)
            {
                self.runtime_records.insert(
                    identity.clone(),
                    RepoRuntimeRecord {
                        identity,
                        state: RepoRuntimeState::WaitingRsync,
                        rrdp_notification_key: None,
                        rsync_scope_key: rsync_scope_uri,
                        rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                        requesters: vec![requester],
                        validation_time,
                        priority,
                        last_success: None,
                        terminal_failure: None,
                    },
                );
                return TransportRequestAction::Waiting {
                    state: RepoRuntimeState::WaitingRsync,
                };
            }
        }

        let task = RepoTransportTask {
            dedup_key: RepoDedupKey::RsyncScope {
                rsync_scope_uri: rsync_scope_uri.clone(),
            },
            rsync_failure_scope_uri: rsync_failure_scope_uri.clone(),
            repo_identity: identity.clone(),
            mode: RepoTransportMode::Rsync,
            retry_short_timeout: false,
            tal_id: requester.tal_id.clone(),
            rir_id: requester.rir_id.clone(),
            validation_time,
            priority,
            requesters: vec![requester.clone()],
        };
        self.rsync_inflight.insert(
            rsync_scope_uri.clone(),
            TransportInFlightEntry {
                state: TransportTaskState::Pending,
                task: task.clone(),
                waiting_requesters: Vec::new(),
                last_result: None,
                started_at: None,
                finished_at: None,
            },
        );
        if let Some(failure_scope_uri) = rsync_failure_scope_uri.as_ref()
            && !self
                .rsync_failure_scope_reachable
                .contains(failure_scope_uri)
        {
            self.rsync_failure_probe_inflight
                .insert(failure_scope_uri.clone(), rsync_scope_uri.clone());
        }
        self.runtime_records.insert(
            identity.clone(),
            RepoRuntimeRecord {
                identity,
                state: RepoRuntimeState::WaitingRsync,
                rrdp_notification_key: None,
                rsync_scope_key: rsync_scope_uri,
                rsync_failure_scope_key: rsync_failure_scope_uri.clone(),
                requesters: vec![requester],
                validation_time,
                priority,
                last_success: None,
                terminal_failure: None,
            },
        );
        TransportRequestAction::Enqueue(task)
    }

    fn schedule_rsync_for_record(
        record: &mut RepoRuntimeRecord,
        rsync_inflight: &mut HashMap<String, TransportInFlightEntry>,
        rsync_failure_by_scope: &HashMap<String, RepoTransportResultEnvelope>,
        rsync_failure_probe_inflight: &mut HashMap<String, String>,
        rsync_failure_scope_reachable: &HashSet<String>,
        follow_up_tasks: &mut Vec<RepoTransportTask>,
    ) {
        let rsync_scope_uri = record.rsync_scope_key.clone();
        if let Some(entry) = rsync_inflight.get_mut(&rsync_scope_uri) {
            if let Some(result) = entry.last_result.clone() {
                match result.result {
                    RepoTransportResultKind::Success { .. } => {
                        record.state = RepoRuntimeState::RsyncOk;
                        record.last_success = Some(result);
                    }
                    RepoTransportResultKind::Failed { .. } => {
                        record.state = RepoRuntimeState::FailedTerminal;
                        record.terminal_failure = Some(result);
                    }
                }
                return;
            }
            entry.waiting_requesters.extend(record.requesters.clone());
            record.state = RepoRuntimeState::WaitingRsync;
            return;
        }

        if let Some(failure_scope_uri) = record.rsync_failure_scope_key.as_ref() {
            if let Some(result) = rsync_failure_by_scope.get(failure_scope_uri).cloned() {
                record.state = RepoRuntimeState::FailedTerminal;
                record.terminal_failure = Some(result);
                return;
            }
            if !rsync_failure_scope_reachable.contains(failure_scope_uri)
                && rsync_failure_probe_inflight.contains_key(failure_scope_uri)
            {
                record.state = RepoRuntimeState::WaitingRsync;
                return;
            }
        }

        let first_requester = record
            .requesters
            .first()
            .expect("rsync record must keep at least one requester");
        let task = RepoTransportTask {
            dedup_key: RepoDedupKey::RsyncScope {
                rsync_scope_uri: rsync_scope_uri.clone(),
            },
            rsync_failure_scope_uri: record.rsync_failure_scope_key.clone(),
            repo_identity: record.identity.clone(),
            mode: RepoTransportMode::Rsync,
            retry_short_timeout: false,
            tal_id: first_requester.tal_id.clone(),
            rir_id: first_requester.rir_id.clone(),
            validation_time: record.validation_time,
            priority: record.priority,
            requesters: record.requesters.clone(),
        };
        rsync_inflight.insert(
            rsync_scope_uri.clone(),
            TransportInFlightEntry {
                state: TransportTaskState::Pending,
                task: task.clone(),
                waiting_requesters: Vec::new(),
                last_result: None,
                started_at: None,
                finished_at: None,
            },
        );
        if let Some(failure_scope_uri) = record.rsync_failure_scope_key.as_ref()
            && !rsync_failure_scope_reachable.contains(failure_scope_uri)
        {
            rsync_failure_probe_inflight.insert(failure_scope_uri.clone(), rsync_scope_uri);
        }
        record.state = RepoRuntimeState::WaitingRsync;
        follow_up_tasks.push(task);
    }

    pub fn mark_transport_running(
        &mut self,
        dedup_key: &RepoDedupKey,
        started_at: time::OffsetDateTime,
    ) -> Result<(), String> {
        match dedup_key {
            RepoDedupKey::RrdpNotify { notification_uri } => {
                let entry = self
                    .rrdp_inflight
                    .get_mut(notification_uri)
                    .ok_or_else(|| format!("rrdp transport not found: {notification_uri}"))?;
                entry.state = TransportTaskState::Running;
                entry.started_at = Some(started_at);
            }
            RepoDedupKey::RsyncScope { rsync_scope_uri } => {
                let entry = self
                    .rsync_inflight
                    .get_mut(rsync_scope_uri)
                    .ok_or_else(|| format!("rsync transport not found: {rsync_scope_uri}"))?;
                entry.state = TransportTaskState::Running;
                entry.started_at = Some(started_at);
            }
        }
        Ok(())
    }

    pub fn complete_transport_result(
        &mut self,
        result: RepoTransportResultEnvelope,
        finished_at: time::OffsetDateTime,
    ) -> Result<TransportCompletion, String> {
        match (&result.dedup_key, &result.result) {
            (
                RepoDedupKey::RrdpNotify { notification_uri },
                RepoTransportResultKind::Success { .. },
            ) => {
                let entry = self
                    .rrdp_inflight
                    .get_mut(notification_uri)
                    .ok_or_else(|| format!("rrdp transport not found: {notification_uri}"))?;
                entry.state = TransportTaskState::Finished;
                entry.finished_at = Some(finished_at);
                entry.last_result = Some(result.clone());
                let released_requesters = std::mem::take(&mut entry.waiting_requesters);
                for record in self.runtime_records.values_mut() {
                    if record.rrdp_notification_key.as_deref() == Some(notification_uri)
                        && record.state == RepoRuntimeState::WaitingRrdp
                    {
                        record.state = RepoRuntimeState::RrdpOk;
                        record.last_success = Some(result.clone());
                    }
                }
                Ok(TransportCompletion {
                    released_requesters,
                    follow_up_tasks: Vec::new(),
                })
            }
            (
                RepoDedupKey::RrdpNotify { notification_uri },
                RepoTransportResultKind::Failed { .. },
            ) => {
                let entry = self
                    .rrdp_inflight
                    .get_mut(notification_uri)
                    .ok_or_else(|| format!("rrdp transport not found: {notification_uri}"))?;
                entry.state = TransportTaskState::Finished;
                entry.finished_at = Some(finished_at);
                entry.last_result = Some(result.clone());
                let mut follow_up_tasks = Vec::new();
                for record in self.runtime_records.values_mut() {
                    if record.rrdp_notification_key.as_deref() == Some(notification_uri)
                        && record.state == RepoRuntimeState::WaitingRrdp
                    {
                        record.state = RepoRuntimeState::RrdpFailedPendingRsync;
                        Self::schedule_rsync_for_record(
                            record,
                            &mut self.rsync_inflight,
                            &self.rsync_failure_by_scope,
                            &mut self.rsync_failure_probe_inflight,
                            &self.rsync_failure_scope_reachable,
                            &mut follow_up_tasks,
                        );
                    }
                }
                Ok(TransportCompletion {
                    released_requesters: Vec::new(),
                    follow_up_tasks,
                })
            }
            (
                RepoDedupKey::RsyncScope { rsync_scope_uri },
                RepoTransportResultKind::Success { .. },
            ) => {
                let mut follow_up_tasks = Vec::new();
                let entry = self
                    .rsync_inflight
                    .get_mut(rsync_scope_uri)
                    .ok_or_else(|| format!("rsync transport not found: {rsync_scope_uri}"))?;
                entry.state = TransportTaskState::Finished;
                entry.finished_at = Some(finished_at);
                entry.last_result = Some(result.clone());
                if let Some(failure_scope_uri) = result.rsync_failure_scope_uri.as_ref() {
                    self.rsync_failure_probe_inflight.remove(failure_scope_uri);
                    self.rsync_failure_scope_reachable
                        .insert(failure_scope_uri.clone());
                }
                let released_requesters = std::mem::take(&mut entry.waiting_requesters);
                for record in self.runtime_records.values_mut() {
                    if record.rsync_scope_key == *rsync_scope_uri
                        && matches!(
                            record.state,
                            RepoRuntimeState::WaitingRsync
                                | RepoRuntimeState::RrdpFailedPendingRsync
                        )
                    {
                        record.state = RepoRuntimeState::RsyncOk;
                        record.last_success = Some(result.clone());
                    }
                }
                if let Some(failure_scope_uri) = result.rsync_failure_scope_uri.as_ref() {
                    for record in self.runtime_records.values_mut() {
                        if record.rsync_scope_key != *rsync_scope_uri
                            && record.rsync_failure_scope_key.as_deref()
                                == Some(failure_scope_uri.as_str())
                            && matches!(record.state, RepoRuntimeState::WaitingRsync)
                        {
                            Self::schedule_rsync_for_record(
                                record,
                                &mut self.rsync_inflight,
                                &self.rsync_failure_by_scope,
                                &mut self.rsync_failure_probe_inflight,
                                &self.rsync_failure_scope_reachable,
                                &mut follow_up_tasks,
                            );
                        }
                    }
                }
                Ok(TransportCompletion {
                    released_requesters,
                    follow_up_tasks,
                })
            }
            (
                RepoDedupKey::RsyncScope { rsync_scope_uri },
                RepoTransportResultKind::Failed { .. },
            ) => {
                let entry = self
                    .rsync_inflight
                    .get_mut(rsync_scope_uri)
                    .ok_or_else(|| format!("rsync transport not found: {rsync_scope_uri}"))?;
                entry.state = TransportTaskState::Finished;
                entry.finished_at = Some(finished_at);
                entry.last_result = Some(result.clone());
                let reusable_failure_scope =
                    reusable_rsync_failure_scope(&result).map(str::to_string);
                if let Some(failure_scope_uri) = result.rsync_failure_scope_uri.as_ref() {
                    self.rsync_failure_probe_inflight.remove(failure_scope_uri);
                    if reusable_failure_scope.as_deref() == Some(failure_scope_uri.as_str()) {
                        self.rsync_failure_by_scope
                            .insert(failure_scope_uri.clone(), result.clone());
                    } else {
                        self.rsync_failure_scope_reachable
                            .insert(failure_scope_uri.clone());
                    }
                }
                let released_requesters = std::mem::take(&mut entry.waiting_requesters);
                for record in self.runtime_records.values_mut() {
                    if (record.rsync_scope_key == *rsync_scope_uri
                        || reusable_failure_scope
                            .as_deref()
                            .map(|scope| record.rsync_failure_scope_key.as_deref() == Some(scope))
                            .unwrap_or(false))
                        && matches!(
                            record.state,
                            RepoRuntimeState::WaitingRsync
                                | RepoRuntimeState::RrdpFailedPendingRsync
                        )
                    {
                        record.state = RepoRuntimeState::FailedTerminal;
                        record.terminal_failure = Some(result.clone());
                    }
                }
                if let Some(failure_scope_uri) = result.rsync_failure_scope_uri.as_ref()
                    && reusable_failure_scope.as_deref() != Some(failure_scope_uri.as_str())
                {
                    let mut follow_up_tasks = Vec::new();
                    for record in self.runtime_records.values_mut() {
                        if record.rsync_scope_key != *rsync_scope_uri
                            && record.rsync_failure_scope_key.as_deref()
                                == Some(failure_scope_uri.as_str())
                            && matches!(record.state, RepoRuntimeState::WaitingRsync)
                        {
                            Self::schedule_rsync_for_record(
                                record,
                                &mut self.rsync_inflight,
                                &self.rsync_failure_by_scope,
                                &mut self.rsync_failure_probe_inflight,
                                &self.rsync_failure_scope_reachable,
                                &mut follow_up_tasks,
                            );
                        }
                    }
                    return Ok(TransportCompletion {
                        released_requesters,
                        follow_up_tasks,
                    });
                }
                Ok(TransportCompletion {
                    released_requesters,
                    follow_up_tasks: Vec::new(),
                })
            }
        }
    }
}
