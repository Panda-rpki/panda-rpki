//! Root publication-point TAK validation. Invalid TAKs do not invalidate the tree.
use crate::model::rc::ResourceCertificate;
use crate::model::tak::{TakContent, TakObject};
use crate::repository::storage::PackFile;
use crate::validation::policy::StrictPolicy;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TakObservation {
    pub tal_id: String,
    pub manifest_uri: String,
    pub issuer_spki_sha256: String,
    pub tak: Option<TakContent>,
    pub ignored_error: Option<String>,
}

pub fn observation_path(directory: &Path, tal_id: &str) -> PathBuf {
    directory.join(format!(
        "{}.json",
        hex::encode(Sha256::digest(tal_id.as_bytes()))
    ))
}

/// Caller must already validate the TA certificate and its current manifest/CRL.
/// `files` must be the authenticated, hash-checked manifest member view.
pub fn validate_root_tak(
    issuer_ca_der: &[u8],
    issuer_uri: Option<&str>,
    files: &[PackFile],
    validation_time: time::OffsetDateTime,
    strict: StrictPolicy,
) -> Result<Option<TakContent>, String> {
    let mut taks = files.iter().filter(|file| file.rsync_uri.ends_with(".tak"));
    let Some(file) = taks.next() else {
        return Ok(None);
    };
    if taks.next().is_some() {
        return Err("TA manifest must contain exactly one .tak entry (RFC 9691 §2.3)".into());
    }
    let object =
        TakObject::decode_der_with_strict_options(file.bytes()?, strict.cms_der, strict.name)?;
    object.signed_object.verify().map_err(|e| e.to_string())?;
    let issuer = ResourceCertificate::decode_der(issuer_ca_der).map_err(|e| e.to_string())?;
    if object.content.current.subject_public_key_info_der != issuer.tbs.subject_public_key_info {
        return Err("TAK current SPKI does not match issuing TA (RFC 9691 §2.3)".into());
    }
    let ee = &object.signed_object.signed_data.certificates[0];
    if !ee.sia_signed_object_uris.contains(&file.rsync_uri) {
        return Err("TAK EE signedObject SIA does not name this TAK".into());
    }
    let crl_uris = ee
        .resource_cert
        .tbs
        .extensions
        .crl_distribution_points_uris
        .as_ref()
        .ok_or("TAK EE CRLDistributionPoints missing")?;
    let crl = files
        .iter()
        .find(|f| f.rsync_uri.ends_with(".crl") && crl_uris.contains(&f.rsync_uri))
        .ok_or("TAK EE CRL not on validated manifest")?;
    crate::validation::cert_path::validate_ee_cert_path(
        &ee.raw_der,
        issuer_ca_der,
        crl.bytes()?,
        issuer_uri,
        Some(&crl.rsync_uri),
        validation_time,
    )
    .map_err(|e| format!("TAK direct TA/EE path: {e}"))?;
    Ok(Some(object.content))
}

pub(crate) fn observe(
    ca: &crate::validation::tree::CaInstanceHandle,
    point: &crate::validation::manifest::FreshValidatedPublicationPoint,
    issuer_ca_der: &[u8],
    policy: &crate::validation::policy::Policy,
    validation_time: time::OffsetDateTime,
) -> Result<(Option<crate::output::report::Warning>, bool), String> {
    if ca.depth != 0 {
        return Ok((None, false));
    }
    let issuer = ResourceCertificate::decode_der(issuer_ca_der).map_err(|e| e.to_string())?;
    let result = validate_root_tak(
        issuer_ca_der,
        ca.ca_certificate_rsync_uri.as_deref(),
        &point.files,
        validation_time,
        policy.strict,
    );
    let (tak, error) = match result {
        Ok(tak) => (tak, None),
        Err(error) => (None, Some(error)),
    };
    let defer = policy.tak_defer_successors && tak.as_ref().is_some_and(|t| t.successor.is_some());
    if let Some(directory) = policy.tak_observations_dir.as_ref() {
        let observation = TakObservation {
            tal_id: ca.tal_id.clone(),
            manifest_uri: ca.manifest_rsync_uri.clone(),
            issuer_spki_sha256: hex::encode(Sha256::digest(&issuer.tbs.subject_public_key_info)),
            tak,
            ignored_error: error.clone(),
        };
        crate::cli::publication::write_json(
            &observation_path(directory, &ca.tal_id),
            &serde_json::to_value(observation).map_err(|e| e.to_string())?,
        )?;
    }
    Ok((
        error.map(|error| {
            crate::logging::emit(
                crate::logging::Level::Warn,
                "tak_ignored",
                || serde_json::json!({"tal_id":ca.tal_id,"error":error}),
            );
            crate::output::report::Warning::new(format!("TAK ignored: {error}"))
                .with_rfc_refs(&[crate::output::report::RfcRef("RFC 9691 §2.3")])
                .with_context(&ca.manifest_rsync_uri)
        }),
        defer,
    ))
}

#[cfg(test)]
#[path = "tak/tests.rs"]
mod tests;
