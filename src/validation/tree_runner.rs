#![allow(
    clippy::large_enum_variant,
    clippy::too_many_arguments,
    clippy::type_complexity
)]

mod labels;

use crate::ccr::CcrAccumulator;
use crate::model::rc::ResourceCertificate;
use crate::model::router_cert::{
    BgpsecRouterCertificate, BgpsecRouterCertificateDecodeError, BgpsecRouterCertificatePathError,
    BgpsecRouterCertificateProfileError,
};
use crate::output::analysis::timing::TimingHandle;
use crate::output::audit::{
    AuditObjectKind, AuditObjectResult, AuditWarning, DiscoveredFrom, ObjectAuditEntry,
    PublicationPointAudit, sha256_hex, sha256_hex_from_32,
};
use crate::output::audit_downloads::DownloadLogHandle;
use crate::output::report::{RfcRef, Warning};
use crate::repository::current_repo_index::CurrentRepoIndexHandle;
use crate::repository::fetch::rsync::RsyncFetcher;
use crate::repository::storage::{CcrManifestProjection, PackFile, PackTime, RocksStore};
use crate::repository::sync::repo::sync_publication_point;
use crate::repository::sync::rrdp::Fetcher;
use crate::scheduler::config::ParallelPhase2Config;
use crate::scheduler::repo_runtime::RepoSyncRuntime;
use crate::validation::ca_instance::ca_instance_uris_from_ca_certificate;
use crate::validation::ca_path::{
    CaPathError, IssuerEffectiveResourcesIndex, ValidatedSubordinateCaLite,
    validate_subordinate_ca_cert_with_prevalidated_issuer_and_resources,
};
use crate::validation::manifest::{
    FreshPublicationPointTimingBreakdown, FreshValidatedPublicationPoint, ManifestFreshError,
    PublicationPointData, PublicationPointSource,
    process_manifest_publication_point_fresh_after_repo_sync_with_timing,
};
use crate::validation::objects::{
    ParallelRoaWorkerPool, RouterKeyPayload, process_publication_point_for_issuer_parallel_roa,
    process_publication_point_for_issuer_parallel_roa_with_pool,
};
use crate::validation::policy::{Policy, ResourceValidationMode};
use crate::validation::publication_point::PublicationPointSnapshot;
use crate::validation::tree::{
    CaCertificateRef, CaInstanceHandle, DiscoveredChildCaInstance, DiscoveredChildEntryProjection,
    PublicationPointRunResult, PublicationPointRunner,
};
use labels::{
    effective_repo_sync_duration_ms, kind_from_rsync_uri, repo_sync_failure_phase_label,
    repo_sync_phase_label, repo_sync_source_label, source_label, terminal_state_label,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

include!("tree_runner/types.rs");

include!("tree_runner/timing.rs");
include!("tree_runner/fresh_pipeline.rs");

include!("tree_runner/publication_point_runner.rs");
include!("tree_runner/ephemeral_state.rs");
include!("tree_runner/discovery.rs");
include!("tree_runner/child_validation.rs");
include!("tree_runner/audit_projection.rs");
