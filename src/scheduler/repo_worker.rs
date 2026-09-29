use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use super::config::ParallelPhase1Config;
use super::types::{
    RepoSyncResultEnvelope, RepoSyncTask, RepoTransportErrorClass, RepoTransportMode,
    RepoTransportResultEnvelope, RepoTransportResultKind, RepoTransportTask,
};
use crate::output::analysis::timing::TimingHandle;
use crate::output::audit_downloads::DownloadLogHandle;
use crate::repository::current_repo_index::CurrentRepoIndexHandle;
use crate::repository::fetch::rsync::RsyncFetcher;
use crate::repository::fetch::rsync_system::{
    RsyncFailFastProfile, with_scoped_rsync_fail_fast_profile, with_scoped_rsync_timeout_override,
};
use crate::repository::storage::RocksStore;
use crate::repository::sync::repo::{
    RepoSyncSource, run_rrdp_transport, run_rsync_transport, sync_publication_point,
};
use crate::repository::sync::rrdp::Fetcher;
use crate::validation::policy::Policy;

include!("repo_worker/executors.rs");
include!("repo_worker/pools.rs");

#[cfg(test)]
#[path = "repo_worker/tests.rs"]
mod tests;
