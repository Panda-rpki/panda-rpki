//! Manifest contribution to CCR, independent of validation-result persistence.
use crate::repository::storage::PackTime;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CcrManifestProjection {
    pub manifest_rsync_uri: String,
    pub manifest_sha256: Vec<u8>,
    pub manifest_size: u64,
    pub manifest_ee_aki: Vec<u8>,
    pub manifest_number_be: Vec<u8>,
    pub manifest_this_update: PackTime,
    pub manifest_sia_locations_der: Vec<Vec<u8>>,
    pub subordinate_skis: Vec<Vec<u8>>,
}

use crate::ccr::manifest_location::select_manifest_signed_object_location;
use crate::model::manifest::ManifestObject;
use crate::model::rc::SubjectInfoAccess;
use crate::validation::publication_point::PublicationPointSnapshot;
use crate::validation::tree::CaInstanceHandle;
use sha2::Digest;

pub(crate) fn from_snapshot(
    ca: &CaInstanceHandle,
    pack: &PublicationPointSnapshot,
    mut subordinate_skis: Vec<Vec<u8>>,
) -> Result<CcrManifestProjection, String> {
    let manifest = ManifestObject::decode_der(&pack.manifest_bytes)
        .map_err(|e| format!("decode manifest for CCR projection failed: {e}"))?;
    let ee = &manifest.signed_object.signed_data.certificates[0].resource_cert;
    let manifest_ee_aki = ee
        .tbs
        .extensions
        .authority_key_identifier
        .clone()
        .ok_or_else(|| "manifest EE certificate missing AuthorityKeyIdentifier".to_string())?;
    let manifest_sia_locations_der = match ee
        .tbs
        .extensions
        .subject_info_access
        .as_ref()
        .ok_or_else(|| "manifest EE certificate missing Subject Information Access".to_string())?
    {
        SubjectInfoAccess::Ee(ee_sia) => vec![select_manifest_signed_object_location(
            &ca.manifest_rsync_uri,
            &ee_sia.access_descriptions,
        )?],
        SubjectInfoAccess::Ca(_) => {
            return Err(
                "manifest EE certificate Subject Information Access has CA variant".to_string(),
            );
        }
    };

    subordinate_skis.sort();
    subordinate_skis.dedup();

    Ok(CcrManifestProjection {
        manifest_rsync_uri: ca.manifest_rsync_uri.clone(),
        manifest_sha256: sha2::Sha256::digest(&pack.manifest_bytes).to_vec(),
        manifest_size: pack.manifest_bytes.len() as u64,
        manifest_ee_aki,
        manifest_number_be: pack.manifest_number_be.clone(),
        manifest_this_update: pack.this_update.clone(),
        manifest_sia_locations_der,
        subordinate_skis,
    })
}
