#![allow(clippy::type_complexity)]

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::output::report::Warning;
use crate::scheduler::repo_scheduler::TransportRequestAction;
use crate::scheduler::repo_worker::{RepoTransportExecutor, RepoTransportWorkerPool};
use crate::scheduler::run_coordinator::GlobalRunCoordinator;
use crate::scheduler::types::{
    RepoIdentity, RepoRequester, RepoRuntimeState, RepoTransportMode, RepoTransportResultEnvelope,
    RepoTransportResultKind,
};
use crate::validation::policy::SyncPreference;
use crate::validation::tree::CaInstanceHandle;

include!("repo_runtime/types_and_trait.rs");
include!("repo_runtime/phase1_runtime.rs");
include!("repo_runtime/runtime_trait_impl.rs");
include!("repo_runtime/outcome.rs");
