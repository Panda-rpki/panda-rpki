use crate::output::analysis::timing::TimingHandle;
use crate::output::audit::AuditDownloadKind;
use crate::output::audit_downloads::DownloadLogHandle;
use crate::repository::current_repo_index::CurrentRepoIndexHandle;
use crate::repository::storage::{
    RepositoryViewEntry, RepositoryViewState, RocksStore, RrdpDeltaOp, RrdpSourceSyncState,
};
mod snapshot_apply;

use crate::repository::sync::store_projection::{
    build_repository_view_present_entry, build_repository_view_withdrawn_entry,
    current_rrdp_owner_is, ensure_rrdp_uri_can_be_owned_by, put_repository_view_present,
    put_repository_view_withdrawn, put_rrdp_source_member_present,
    put_rrdp_source_member_withdrawn, put_rrdp_uri_owner_active, put_rrdp_uri_owner_withdrawn,
    update_rrdp_source_record_on_success, upsert_repo_blob_bytes,
};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::fmt;
use std::io::Write;
use url::Url;
use uuid::Uuid;

const RRDP_XMLNS: &str = "http://www.ripe.net/rpki/rrdp";
const RRDP_SNAPSHOT_APPLY_BATCH_SIZE: usize = 1024;

/// The RRDP object currently being fetched. Keeping this in protocol errors
/// makes an origin rejection actionable without treating it as a transient
/// transport failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RrdpResourceKind {
    Notification,
    Snapshot,
    Delta,
}

impl fmt::Display for RrdpResourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Notification => "notification",
            Self::Snapshot => "snapshot",
            Self::Delta => "delta",
        })
    }
}

include!("rrdp/models_and_parsing.rs");
include!("rrdp/snapshot_sync.rs");
include!("rrdp/notification_sync.rs");
include!("rrdp/delta.rs");
include!("rrdp/parse_helpers.rs");

#[cfg(test)]
#[path = "rrdp/tests.rs"]
mod tests;
