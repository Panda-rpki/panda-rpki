// RepoSyncRuntime implementation for the phase-one runtime.

impl<E: RepoTransportExecutor> RepoSyncRuntime for Phase1RepoSyncRuntime<E> {
    fn sync_publication_point_repo(
        &self,
        ca: &CaInstanceHandle,
    ) -> Result<RepoSyncRuntimeOutcome, String> {
        if let RepoSyncRequestStatus::Ready { outcome, .. } =
            self.request_publication_point_repo(ca, 0)?
        {
            return Ok(outcome);
        }
        let identity = Self::build_identity(ca);
        loop {
            if let Some(done) = self.resolved_outcome_for_identity(&identity) {
                return Ok(done);
            }
            let _ = self.recv_repo_result_timeout(Duration::from_millis(50))?;
        }
    }

    fn request_publication_point_repo(
        &self,
        ca: &CaInstanceHandle,
        priority: u8,
    ) -> Result<RepoSyncRequestStatus, String> {
        self.request_transport_for_ca(ca, priority)
    }

    fn recv_repo_result_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<RepoSyncRuntimeEvent>, String> {
        self.pump_one_transport_result(timeout)
    }

    fn drain_repo_results_timeout(
        &self,
        timeout: Duration,
        max_events: usize,
    ) -> Result<Vec<RepoSyncRuntimeEvent>, String> {
        self.pump_transport_results(timeout, max_events)
    }

    fn reset_run_state(&self) -> Result<(), String> {
        {
            let mut coordinator = self.coordinator.lock().expect("coordinator lock poisoned");
            if coordinator.stats.repo_tasks_running != 0 {
                return Err(format!(
                    "cannot reset repo runtime with {} repo task(s) still running",
                    coordinator.stats.repo_tasks_running
                ));
            }
            coordinator.reset_run_state();
        }
        loop {
            let maybe_result = {
                let pool = self.worker_pool.lock().expect("worker pool lock poisoned");
                pool.recv_result_timeout(Duration::from_millis(0))?
            };
            if maybe_result.is_none() {
                break;
            }
        }
        Ok(())
    }
}
