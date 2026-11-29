#![allow(clippy::too_many_arguments)]

use crate::model::rc::{AsResourceSet, IpResourceSet};
use crate::output::report::Warning;
use crate::repository::fetch::rsync::RsyncFetcher;
use crate::repository::storage::RocksStore;
use crate::repository::sync::rrdp::Fetcher as HttpFetcher;
use crate::validation::manifest::PublicationPointSource;
use crate::validation::objects::ObjectsOutput;
use crate::validation::policy::Policy;
use crate::validation::tree::{CaCertificateRef, CaInstanceHandle, PublicationPointRunner};
use crate::validation::tree_runner::Rpkiv1PublicationPointRunner;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutput {
    pub publication_point_source: PublicationPointSource,
    pub publication_point_warnings: Vec<Warning>,
    pub objects: ObjectsOutput,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("publication point runner failed: {0}")]
    Runner(String),
}

/// Offline-friendly end-to-end execution for a single publication point.
///
/// This reuses the same fresh-first runtime path as the tree runner:
/// 1) repository sync (RRDP or rsync fallback) into the current repository view
/// 2) manifest processing into a validated publication point result
/// 3) signed object processing (ROA/ASPA) and public report/CCR output
pub fn run_publication_point_once(
    store: &RocksStore,
    anchor_namespace: &[u8; 32],
    policy: &Policy,
    rrdp_notification_uri: Option<&str>,
    rsync_base_uri: &str,
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    http_fetcher: &dyn HttpFetcher,
    rsync_fetcher: &dyn RsyncFetcher,
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    issuer_effective_ip: Option<&IpResourceSet>,
    issuer_effective_as: Option<&AsResourceSet>,
    validation_time: time::OffsetDateTime,
) -> Result<RunOutput, RunError> {
    let handle = CaInstanceHandle {
        anchor_namespace: *anchor_namespace,
        depth: 0,
        tal_id: "single-publication-point".to_string(),
        parent_manifest_rsync_uri: None,
        ca_certificate: CaCertificateRef::inline_der(issuer_ca_der.to_vec()),
        ca_certificate_rsync_uri: issuer_ca_rsync_uri.map(str::to_string),
        effective_ip_resources: issuer_effective_ip.cloned(),
        effective_as_resources: issuer_effective_as.cloned(),
        rsync_base_uri: rsync_base_uri.to_string(),
        manifest_rsync_uri: manifest_rsync_uri.to_string(),
        manifest_sia_uris: crate::validation::ca_instance::ca_instance_uris_from_ca_certificate(
            &crate::model::rc::ResourceCertificate::decode_der(issuer_ca_der)
                .map_err(|e| RunError::Runner(e.to_string()))?,
        )
        .map_err(|e| RunError::Runner(e.to_string()))?
        .manifest_sia_uris,
        publication_point_rsync_uri: publication_point_rsync_uri.to_string(),
        rrdp_notification_uri: rrdp_notification_uri.map(str::to_string),
    };

    let runner = Rpkiv1PublicationPointRunner {
        store,
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        timing: None,
        download_log: None,
        current_repo_index: None,
        repo_sync_runtime: None,
        parallel_phase2_config: None,
        parallel_roa_worker_pool: None,
        ccr_accumulator: None,
    };

    let result = runner
        .run_publication_point(&handle)
        .map_err(RunError::Runner)?;

    Ok(RunOutput {
        publication_point_source: result.source,
        publication_point_warnings: result.warnings,
        objects: result.objects,
    })
}
