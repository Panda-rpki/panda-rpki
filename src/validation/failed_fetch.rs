//! RFC 9286 §6.6: immutable, previously validated results, independent of the
//! mutable transport view. A cache edge never authorizes fresh child work.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::ccr::projection::CcrManifestProjection;
use crate::model::{rc::ResourceCertificate, signed_object::RpkiSignedObject};
use crate::output::audit::{AuditObjectKind, AuditObjectResult, PublicationPointAudit};
use crate::repository::storage::{CaIdentity, CaManifestHistory, PackTime, RocksStore};
use crate::validation::objects::{
    AspaAttestation, ObjectsOutput, ObjectsStats, RouterKeyPayload, Vrp,
};
use crate::validation::policy::Policy;
use crate::validation::publication_point::PublicationPointSnapshot;
use crate::validation::tree::{CaCertificateRef, CaInstanceHandle, DiscoveredChildCaInstance};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CachedPublicationPoint {
    pub history: CaManifestHistory,
    context: String,
    verified_at: PackTime,
    pub(crate) effective_until: PackTime,
    vrps: Vec<Vrp>,
    aspas: Vec<AspaAttestation>,
    router_keys: Vec<RouterKeyPayload>,
    stats: ObjectsStats,
    pub audit: PublicationPointAudit,
    pub children: Vec<DiscoveredChildCaInstance>,
    pub ccr: CcrManifestProjection,
}

pub(crate) fn identity(store: &RocksStore, ca: &CaInstanceHandle) -> Result<CaIdentity, String> {
    let der = ca.ca_certificate_der(store)?;
    let cert = ResourceCertificate::decode_der(&der).map_err(|e| e.to_string())?;
    Ok(CaIdentity::from_spki(
        ca.anchor_namespace,
        &cert.tbs.subject_public_key_info,
    ))
}

pub(crate) fn cache_context(
    store: &RocksStore,
    ca: &CaInstanceHandle,
    policy: &Policy,
) -> Result<String, String> {
    // The cache-only marker and traversal depth are control state, not trust context.
    // Hash the validated DER, not a lazy storage reference or a mutable URI lookup.
    let der = ca.ca_certificate_der(store)?;
    let encoded = serde_json::to_vec(&(
        ca.anchor_namespace,
        &ca.tal_id,
        Sha256::digest(&der).as_slice(),
        &ca.ca_certificate_rsync_uri,
        &ca.parent_manifest_rsync_uri,
        &ca.manifest_rsync_uri,
        &ca.manifest_sia_uris,
        &ca.publication_point_rsync_uri,
        &ca.rsync_base_uri,
        &ca.rrdp_notification_uri,
        &ca.effective_ip_resources,
        &ca.effective_as_resources,
        policy,
        policy
            .ta_constraints
            .for_tal(&ca.tal_id)
            .map(|c| c.cache_fingerprint()),
    ))
    .map_err(|e| e.to_string())?;
    Ok(hex::encode(Sha256::digest(encoded)))
}

fn certificate_deadline(bytes: &[u8]) -> Result<OffsetDateTime, String> {
    let (rest, certificate) = X509Certificate::from_der(bytes).map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err("cached certificate has trailing bytes".into());
    }
    Ok(certificate.validity().not_after.to_datetime())
}

fn signed_deadline(bytes: &[u8]) -> Result<OffsetDateTime, String> {
    let parsed = RpkiSignedObject::parse_der(bytes).map_err(|e| e.to_string())?;
    let certificates = parsed
        .signed_data
        .certificates
        .ok_or("cached signed object has no EE")?;
    let ee = certificates
        .first()
        .ok_or("cached signed object has no EE")?;
    certificate_deadline(ee)
}

impl CachedPublicationPoint {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare(
        store: &RocksStore,
        ca: &CaInstanceHandle,
        context: String,
        history: &CaManifestHistory,
        pack: &PublicationPointSnapshot,
        objects: &ObjectsOutput,
        audit: &PublicationPointAudit,
        children: &[DiscoveredChildCaInstance],
        ccr: CcrManifestProjection,
    ) -> Result<Option<Self>, String> {
        if objects.stats.publication_point_dropped {
            return Ok(None);
        }
        let verified_at = pack.verified_at.parse()?;
        let mut deadline = pack
            .next_update
            .parse()?
            .min(certificate_deadline(&ca.ca_certificate_der(store)?)?)
            .min(signed_deadline(&pack.manifest_bytes)?);
        // Only accepted payloads/children constrain their result cache. All
        // parseable CRLs are conservative bounds (including the manifest CRL).
        let audit_by_uri: std::collections::HashMap<_, _> = audit
            .objects
            .iter()
            .map(|e| (e.rsync_uri.as_str(), e))
            .collect();
        for file in &pack.files {
            let entry = audit_by_uri.get(file.rsync_uri.as_str()).copied();
            let Some(entry) = entry.filter(|e| e.result == AuditObjectResult::Ok) else {
                continue;
            };
            let until = match entry.kind {
                AuditObjectKind::Roa | AuditObjectKind::Aspa => signed_deadline(file.bytes()?)?,
                AuditObjectKind::Certificate | AuditObjectKind::RouterCertificate => {
                    certificate_deadline(file.bytes()?)?
                }
                AuditObjectKind::Crl => {
                    crate::model::crl::RpkixCrl::decode_der(file.bytes()?)
                        .map_err(|e| e.to_string())?
                        .next_update
                        .utc
                }
                _ => continue,
            };
            deadline = deadline.min(until);
        }
        for router in &objects.router_keys {
            deadline = deadline.min(router.item_effective_until.parse()?);
        }
        if deadline <= verified_at {
            return Ok(None);
        }
        let mut children = children.to_vec();
        for child in &mut children {
            // Self-contained old certificate; no dependency on current repo bytes.
            let der = child.handle.ca_certificate_der(store)?.into_owned();
            child.handle.ca_certificate = CaCertificateRef::CachedDer(der);
        }
        Ok(Some(Self {
            history: history.clone(),
            context,
            verified_at: pack.verified_at.clone(),
            effective_until: PackTime::from_utc_offset_datetime(deadline),
            vrps: objects.vrps.clone(),
            aspas: objects.aspas.clone(),
            router_keys: objects.router_keys.clone(),
            stats: objects.stats.clone(),
            audit: audit.clone(),
            children,
            ccr,
        }))
    }

    pub(crate) fn context_hash(&self) -> &str {
        &self.context
    }

    pub(crate) fn check(&self, expected_context: &str, now: OffsetDateTime) -> Result<(), String> {
        if self.context != expected_context {
            return Err("failed-fetch cache context changed".into());
        }
        let verified = self.verified_at.parse()?;
        let deadline = self.effective_until.parse()?;
        if now < verified {
            return Err("failed-fetch cache is from the future (clock rollback)".into());
        }
        if now >= deadline || deadline <= verified {
            return Err("failed-fetch cache is stale".into());
        }
        if self.stats.publication_point_dropped {
            return Err("failed-fetch cache contains dropped results".into());
        }
        if self.children.iter().any(|c| !c.handle.is_cache_only()) {
            return Err("failed-fetch cache contains a fresh child edge".into());
        }
        Ok(())
    }

    pub(crate) fn load(
        store: &RocksStore,
        ca: &CaInstanceHandle,
        policy: &Policy,
        now: OffsetDateTime,
    ) -> Result<Self, String> {
        let identity = identity(store, ca)?;
        let context = cache_context(store, ca, policy)?;
        let cached = store
            .get_validated_publication_point(&identity, &context)
            .map_err(|e| e.to_string())?
            .ok_or("no previously validated publication point")?;
        cached.check(&context, now)?;
        Ok(cached)
    }

    pub(crate) fn objects(&self) -> ObjectsOutput {
        ObjectsOutput {
            vrps: self.vrps.clone(),
            aspas: self.aspas.clone(),
            router_keys: self.router_keys.clone(),
            stats: self.stats.clone(),
            warnings: Vec::new(),
            audit: self.audit.objects.clone(),
        }
    }
}

#[cfg(test)]
mod tests;
