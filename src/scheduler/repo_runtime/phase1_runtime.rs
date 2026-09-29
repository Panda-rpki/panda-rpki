// Phase-one runtime request registration and result pumping.

pub struct Phase1RepoSyncRuntime<E: RepoTransportExecutor> {
    coordinator: Mutex<GlobalRunCoordinator>,
    worker_pool: Mutex<RepoTransportWorkerPool<E>>,
    retry_short_rsync_scopes: Mutex<HashSet<String>>,
    rsync_scope_resolver: Arc<dyn Fn(&str) -> String + Send + Sync>,
    rsync_failure_scope_resolver: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
    sync_preference: SyncPreference,
}

impl<E: RepoTransportExecutor> Phase1RepoSyncRuntime<E> {
    pub fn new(
        coordinator: GlobalRunCoordinator,
        worker_pool: RepoTransportWorkerPool<E>,
        rsync_scope_resolver: Arc<dyn Fn(&str) -> String + Send + Sync>,
        sync_preference: SyncPreference,
    ) -> Self {
        Self::new_with_failure_scope(
            coordinator,
            worker_pool,
            rsync_scope_resolver,
            Arc::new(|_base: &str| None),
            sync_preference,
        )
    }

    pub fn new_with_failure_scope(
        coordinator: GlobalRunCoordinator,
        worker_pool: RepoTransportWorkerPool<E>,
        rsync_scope_resolver: Arc<dyn Fn(&str) -> String + Send + Sync>,
        rsync_failure_scope_resolver: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
        sync_preference: SyncPreference,
    ) -> Self {
        Self {
            coordinator: Mutex::new(coordinator),
            worker_pool: Mutex::new(worker_pool),
            retry_short_rsync_scopes: Mutex::new(HashSet::new()),
            rsync_scope_resolver,
            rsync_failure_scope_resolver,
            sync_preference,
        }
    }

    fn build_requester(ca: &CaInstanceHandle) -> RepoRequester {
        RepoRequester {
            tal_id: ca.tal_id.clone(),
            rir_id: ca.tal_id.clone(),
            parent_node_id: None,
            ca_instance_handle_id: format!("{}:{}", ca.tal_id, ca.manifest_rsync_uri),
            publication_point_rsync_uri: ca.publication_point_rsync_uri.clone(),
            manifest_rsync_uri: ca.manifest_rsync_uri.clone(),
        }
    }

    fn build_identity(ca: &CaInstanceHandle) -> RepoIdentity {
        RepoIdentity::new(ca.rrdp_notification_uri.clone(), ca.rsync_base_uri.clone())
    }

    fn request_transport_for_ca(
        &self,
        ca: &CaInstanceHandle,
        priority: u8,
    ) -> Result<RepoSyncRequestStatus, String> {
        let identity = Self::build_identity(ca);
        let requester = Self::build_requester(ca);
        let rsync_scope_uri = (self.rsync_scope_resolver)(&identity.rsync_base_uri);
        let rsync_failure_scope_uri = (self.rsync_failure_scope_resolver)(&identity.rsync_base_uri);
        let action = {
            let mut coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
            coordinator.register_transport_request(
                identity.clone(),
                requester,
                time::OffsetDateTime::now_utc(),
                priority,
                rsync_scope_uri,
                rsync_failure_scope_uri,
                self.sync_preference,
                false,
            )
        };

        match action {
            TransportRequestAction::Enqueue(task) => {
                crate::logging::progress::emit!(
                    "phase1_repo_task_enqueued",
                    serde_json::json!({
                        "manifest_rsync_uri": ca.manifest_rsync_uri,
                        "publication_point_rsync_uri": ca.publication_point_rsync_uri,
                        "repo_key_rsync_base_uri": task.repo_identity.rsync_base_uri,
                        "rsync_failure_scope_uri": task.rsync_failure_scope_uri,
                        "repo_key_notification_uri": task.repo_identity.notification_uri,
                        "priority": priority,
                        "transport_mode": match task.mode {
                            RepoTransportMode::Rrdp => "rrdp",
                            RepoTransportMode::Rsync => "rsync",
                        },
                    }),
                );
                self.drain_pending_transport_tasks()?;
                Ok(RepoSyncRequestStatus::Pending {
                    identity,
                    state: self
                        .runtime_state_for_identity(&task.repo_identity)
                        .unwrap_or(RepoRuntimeState::WaitingRrdp),
                })
            }
            TransportRequestAction::Waiting { state } => {
                crate::logging::progress::emit!(
                    "phase1_repo_task_waiting",
                    serde_json::json!({
                        "manifest_rsync_uri": ca.manifest_rsync_uri,
                        "publication_point_rsync_uri": ca.publication_point_rsync_uri,
                        "repo_key_rsync_base_uri": identity.rsync_base_uri,
                        "rsync_failure_scope_uri": (self.rsync_failure_scope_resolver)(&identity.rsync_base_uri),
                        "repo_key_notification_uri": identity.notification_uri,
                        "priority": priority,
                        "runtime_state": format!("{state:?}"),
                    }),
                );
                Ok(RepoSyncRequestStatus::Pending { identity, state })
            }
            TransportRequestAction::ReusedSuccess(result)
            | TransportRequestAction::ReusedTerminalFailure(result) => {
                crate::logging::progress::emit!(
                    "phase1_repo_task_reused",
                    serde_json::json!({
                        "manifest_rsync_uri": ca.manifest_rsync_uri,
                        "publication_point_rsync_uri": ca.publication_point_rsync_uri,
                        "repo_key_rsync_base_uri": identity.rsync_base_uri,
                        "rsync_failure_scope_uri": result.rsync_failure_scope_uri,
                        "repo_key_notification_uri": identity.notification_uri,
                        "priority": priority,
                        "transport_mode": match result.mode {
                            RepoTransportMode::Rrdp => "rrdp",
                            RepoTransportMode::Rsync => "rsync",
                        },
                    }),
                );
                Ok(RepoSyncRequestStatus::Ready {
                    outcome: outcome_from_transport_result(
                        &result,
                        self.runtime_state_for_identity(&identity)
                            .unwrap_or(RepoRuntimeState::Init),
                    ),
                    identity,
                })
            }
        }
    }

    fn drain_pending_transport_tasks(&self) -> Result<(), String> {
        loop {
            let maybe_task = {
                let mut coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
                coordinator.pop_next_transport_task()
            };
            let Some(task) = maybe_task else {
                break;
            };
            {
                let mut coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
                coordinator
                    .mark_transport_running(&task.dedup_key, time::OffsetDateTime::now_utc())?;
            }
            crate::logging::progress::emit!(
                "phase1_repo_task_dispatched",
                serde_json::json!({
                    "repo_key_rsync_base_uri": task.repo_identity.rsync_base_uri,
                    "rsync_failure_scope_uri": task.rsync_failure_scope_uri,
                    "repo_key_notification_uri": task.repo_identity.notification_uri,
                    "requester_count": task.requesters.len(),
                    "priority": task.priority,
                    "transport_mode": match task.mode {
                        RepoTransportMode::Rrdp => "rrdp",
                        RepoTransportMode::Rsync => "rsync",
                    },
                }),
            );
            let pool = self.worker_pool.lock().expect("worker pool lock poisoned");
            pool.submit(task)?;
        }
        Ok(())
    }

    fn pump_one_transport_result(
        &self,
        timeout: Duration,
    ) -> Result<Option<RepoSyncRuntimeEvent>, String> {
        let envelope = {
            let pool = self.worker_pool.lock().expect("worker pool lock poisoned");
            pool.recv_result_timeout(timeout)?
        };
        let Some(envelope) = envelope else {
            return Ok(None);
        };
        let transport_identity = envelope.repo_identity.clone();
        let completed_envelope = envelope.clone();
        crate::logging::progress::emit!(
            "phase1_repo_task_result",
            serde_json::json!({
                "repo_key_rsync_base_uri": envelope.repo_identity.rsync_base_uri,
                "rsync_failure_scope_uri": envelope.rsync_failure_scope_uri,
                "repo_key_notification_uri": envelope.repo_identity.notification_uri,
                "timing_ms": envelope.timing_ms,
                "transport_mode": match envelope.mode {
                    RepoTransportMode::Rrdp => "rrdp",
                    RepoTransportMode::Rsync => "rsync",
                },
                "result": match &envelope.result {
                    RepoTransportResultKind::Success { .. } => "success",
                    RepoTransportResultKind::Failed { .. } => "failed",
                },
            }),
        );
        let finished_at = time::OffsetDateTime::now_utc();
        let completion = {
            let mut coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
            coordinator.complete_transport_result(envelope, finished_at)?
        };
        if !completion.follow_up_tasks.is_empty() {
            let mut coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
            for mut task in completion.follow_up_tasks {
                if let crate::scheduler::types::RepoDedupKey::RsyncScope { rsync_scope_uri } =
                    &task.dedup_key
                    && self
                        .retry_short_rsync_scopes
                        .lock()
                        .expect("retry short rsync scopes lock poisoned")
                        .contains(rsync_scope_uri)
                {
                    task.retry_short_timeout = true;
                }
                crate::logging::progress::emit!(
                    "phase1_repo_task_enqueued",
                    serde_json::json!({
                        "manifest_rsync_uri": serde_json::Value::Null,
                        "publication_point_rsync_uri": task.requesters.first().map(|r| r.publication_point_rsync_uri.clone()),
                        "repo_key_rsync_base_uri": task.repo_identity.rsync_base_uri,
                        "repo_key_notification_uri": task.repo_identity.notification_uri,
                        "priority": task.priority,
                        "transport_mode": "rsync",
                    }),
                );
                coordinator.push_transport_task(task);
            }
        }
        self.drain_pending_transport_tasks()?;
        let completions = {
            let coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
            coordinator
                .finalized_runtime_records_for_transport_result(&completed_envelope)
                .into_iter()
                .filter_map(|record| {
                    let outcome = match record.state {
                        RepoRuntimeState::RrdpOk | RepoRuntimeState::RsyncOk => record
                            .last_success
                            .as_ref()
                            .map(|result| outcome_from_transport_result(result, record.state)),
                        RepoRuntimeState::FailedTerminal => record
                            .terminal_failure
                            .as_ref()
                            .map(|result| outcome_from_transport_result(result, record.state)),
                        _ => None,
                    }?;
                    Some(RepoSyncRuntimeCompletion {
                        identity: record.identity,
                        state: record.state,
                        outcome,
                    })
                })
                .collect::<Vec<_>>()
        };
        if completions.is_empty() {
            return Ok(None);
        }
        Ok(Some(RepoSyncRuntimeEvent {
            transport_identity,
            completions,
        }))
    }

    fn pump_transport_results(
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
            let Some(event) = self.pump_one_transport_result(poll_timeout)? else {
                break;
            };
            events.push(event);
        }
        Ok(events)
    }

    fn runtime_state_for_identity(&self, identity: &RepoIdentity) -> Option<RepoRuntimeState> {
        let coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
        coordinator
            .runtime_record(identity)
            .map(|record| record.state)
    }

    fn resolved_outcome_for_identity(
        &self,
        identity: &RepoIdentity,
    ) -> Option<RepoSyncRuntimeOutcome> {
        let coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
        let record = coordinator.runtime_record(identity)?;
        match record.state {
            RepoRuntimeState::RrdpOk | RepoRuntimeState::RsyncOk => record
                .last_success
                .as_ref()
                .map(|result| outcome_from_transport_result(result, record.state)),
            RepoRuntimeState::FailedTerminal => record
                .terminal_failure
                .as_ref()
                .map(|result| outcome_from_transport_result(result, record.state)),
            _ => None,
        }
    }
}
