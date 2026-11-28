use std::collections::BTreeMap;

use crate::ccr::build::{
    build_aspa_payload_state, build_roa_payload_state, build_router_key_state_from_runtime,
    build_trust_anchor_state,
};
use crate::ccr::encode::encode_manifest_state_payload_der;
use crate::ccr::hash::compute_state_hash;
use crate::ccr::manifest_location::select_manifest_signed_object_location_from_der;
use crate::ccr::model::{
    CcrDigestAlgorithm, ManifestInstance, ManifestState, RpkiCanonicalCacheRepresentation,
};
use crate::model::common::BigUnsigned;
use crate::model::ta::TrustAnchor;
use crate::repository::storage::CcrManifestProjection;
use crate::validation::objects::{AspaAttestation, RouterKeyPayload, Vrp};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CcrManifestContribution {
    pub manifest_rsync_uri: String,
    pub hash: Vec<u8>,
    pub size: u64,
    pub aki: Vec<u8>,
    pub manifest_number_be: Vec<u8>,
    pub this_update: time::OffsetDateTime,
    pub locations_der: Vec<Vec<u8>>,
    pub subordinate_skis: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CcrAccumulatorMemoryStats {
    pub trust_anchor_count: u64,
    pub manifest_count: u64,
    pub estimated_heap_bytes: u64,
    pub string_bytes: u64,
    pub string_capacity_bytes: u64,
    pub vec_payload_bytes: u64,
    pub vec_capacity_bytes: u64,
    pub locations_der_count: u64,
    pub subordinate_ski_count: u64,
    pub btree_key_capacity_bytes: u64,
    pub btree_entry_shallow_bytes: u64,
}

impl CcrManifestContribution {
    fn from_projection(projection: &CcrManifestProjection) -> Result<Self, String> {
        let this_update = projection
            .manifest_this_update
            .parse()
            .map_err(|e| format!("parse projection manifest_this_update failed: {e}"))?;
        Ok(Self {
            manifest_rsync_uri: projection.manifest_rsync_uri.clone(),
            hash: projection.manifest_sha256.clone(),
            size: projection.manifest_size,
            aki: projection.manifest_ee_aki.clone(),
            manifest_number_be: projection.manifest_number_be.clone(),
            this_update,
            locations_der: vec![select_manifest_signed_object_location_from_der(
                &projection.manifest_rsync_uri,
                &projection.manifest_sia_locations_der,
            )?],
            subordinate_skis: projection.subordinate_skis.clone(),
        })
    }

    fn to_manifest_instance(&self) -> ManifestInstance {
        ManifestInstance {
            hash: self.hash.clone(),
            size: self.size,
            aki: self.aki.clone(),
            manifest_number: BigUnsigned {
                bytes_be: self.manifest_number_be.clone(),
            },
            this_update: self.this_update,
            locations: self.locations_der.clone(),
            subordinates: self.subordinate_skis.clone(),
        }
    }

    fn add_memory_stats(&self, stats: &mut CcrAccumulatorMemoryStats) {
        stats.string_bytes += self.manifest_rsync_uri.len() as u64;
        stats.string_capacity_bytes += self.manifest_rsync_uri.capacity() as u64;
        stats.estimated_heap_bytes += self.manifest_rsync_uri.capacity() as u64;

        add_vec_stats(&self.hash, stats);
        add_vec_stats(&self.aki, stats);
        add_vec_stats(&self.manifest_number_be, stats);
        add_vec_of_vec_stats(&self.locations_der, stats);
        add_vec_of_vec_stats(&self.subordinate_skis, stats);
        stats.locations_der_count += self.locations_der.len() as u64;
        stats.subordinate_ski_count += self.subordinate_skis.len() as u64;
    }
}

fn add_vec_stats(value: &Vec<u8>, stats: &mut CcrAccumulatorMemoryStats) {
    stats.vec_payload_bytes += value.len() as u64;
    stats.vec_capacity_bytes += value.capacity() as u64;
    stats.estimated_heap_bytes += value.capacity() as u64;
}

fn add_vec_of_vec_stats(values: &Vec<Vec<u8>>, stats: &mut CcrAccumulatorMemoryStats) {
    let outer_capacity = values.capacity() * std::mem::size_of::<Vec<u8>>();
    stats.vec_payload_bytes += (values.len() * std::mem::size_of::<Vec<u8>>()) as u64;
    stats.vec_capacity_bytes += outer_capacity as u64;
    stats.estimated_heap_bytes += outer_capacity as u64;
    for value in values {
        add_vec_stats(value, stats);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CcrAccumulator {
    trust_anchors: Vec<TrustAnchor>,
    manifests_by_hash: BTreeMap<Vec<u8>, CcrManifestContribution>,
    most_recent_update: time::OffsetDateTime,
}

impl CcrAccumulator {
    pub fn new(trust_anchors: Vec<TrustAnchor>) -> Self {
        Self {
            trust_anchors,
            manifests_by_hash: BTreeMap::new(),
            most_recent_update: time::OffsetDateTime::UNIX_EPOCH,
        }
    }

    pub fn append_manifest_projection(
        &mut self,
        projection: &CcrManifestProjection,
    ) -> Result<(), String> {
        let contribution = CcrManifestContribution::from_projection(projection)?;
        let this_update = contribution.this_update;
        if let Some(existing) = self.manifests_by_hash.get_mut(contribution.hash.as_slice()) {
            if existing.size != contribution.size
                || existing.aki != contribution.aki
                || existing.manifest_number_be != contribution.manifest_number_be
                || existing.this_update != this_update
            {
                return Err(format!(
                    "duplicate manifest hash with conflicting immutable fields for URI: {}",
                    contribution.manifest_rsync_uri
                ));
            }
            existing
                .subordinate_skis
                .extend(contribution.subordinate_skis);
            existing.subordinate_skis.sort_unstable();
            existing.subordinate_skis.dedup();
            existing.locations_der.extend(contribution.locations_der);
            existing.locations_der.sort_unstable();
            existing.locations_der.dedup();
            if contribution.manifest_rsync_uri < existing.manifest_rsync_uri {
                existing.manifest_rsync_uri = contribution.manifest_rsync_uri;
            }
        } else {
            self.manifests_by_hash
                .insert(contribution.hash.clone(), contribution);
        }
        self.most_recent_update = self.most_recent_update.max(this_update);
        Ok(())
    }

    pub fn finish(
        &self,
        produced_at: time::OffsetDateTime,
        vrps: &[Vrp],
        aspas: &[AspaAttestation],
        router_keys: &[RouterKeyPayload],
    ) -> Result<RpkiCanonicalCacheRepresentation, String> {
        let manifest_instances = self
            .manifests_by_hash
            .values()
            .map(CcrManifestContribution::to_manifest_instance)
            .collect::<Vec<_>>();
        let manifest_payload_der = encode_manifest_state_payload_der(&manifest_instances)
            .map_err(|e| format!("manifest state encoding failed: {e}"))?;
        let manifest_state = ManifestState {
            mis: manifest_instances,
            most_recent_update: self.most_recent_update,
            hash: compute_state_hash(&manifest_payload_der),
        };
        let vrp_state = build_roa_payload_state(vrps).map_err(|e| e.to_string())?;
        let aspa_state = build_aspa_payload_state(aspas).map_err(|e| e.to_string())?;
        let ta_state = build_trust_anchor_state(&self.trust_anchors).map_err(|e| e.to_string())?;
        let router_key_state =
            build_router_key_state_from_runtime(router_keys).map_err(|e| e.to_string())?;
        Ok(RpkiCanonicalCacheRepresentation {
            version: 0,
            hash_alg: CcrDigestAlgorithm::Sha256,
            produced_at,
            mfts: Some(manifest_state),
            vrps: Some(vrp_state),
            vaps: Some(aspa_state),
            tas: Some(ta_state),
            rks: Some(router_key_state),
        })
    }

    pub fn manifest_count(&self) -> usize {
        self.manifests_by_hash.len()
    }

    pub fn memory_stats(&self) -> CcrAccumulatorMemoryStats {
        let mut stats = CcrAccumulatorMemoryStats {
            trust_anchor_count: self.trust_anchors.len() as u64,
            manifest_count: self.manifests_by_hash.len() as u64,
            ..CcrAccumulatorMemoryStats::default()
        };
        stats.estimated_heap_bytes +=
            (self.trust_anchors.capacity() * std::mem::size_of::<TrustAnchor>()) as u64;
        for trust_anchor in &self.trust_anchors {
            add_vec_stats(&trust_anchor.tal.raw, &mut stats);
            add_vec_of_string_stats(&trust_anchor.tal.comments, &mut stats);
            stats.vec_payload_bytes +=
                (trust_anchor.tal.ta_uris.len() * std::mem::size_of::<url::Url>()) as u64;
            stats.vec_capacity_bytes +=
                (trust_anchor.tal.ta_uris.capacity() * std::mem::size_of::<url::Url>()) as u64;
            stats.estimated_heap_bytes +=
                (trust_anchor.tal.ta_uris.capacity() * std::mem::size_of::<url::Url>()) as u64;
            for uri in &trust_anchor.tal.ta_uris {
                stats.string_bytes += uri.as_str().len() as u64;
                stats.string_capacity_bytes += uri.as_str().len() as u64;
                stats.estimated_heap_bytes += uri.as_str().len() as u64;
            }
            add_vec_stats(&trust_anchor.tal.subject_public_key_info_der, &mut stats);
            add_vec_stats(&trust_anchor.ta_certificate.raw_der, &mut stats);
            if let Some(uri) = &trust_anchor.resolved_ta_uri {
                stats.string_bytes += uri.as_str().len() as u64;
                stats.string_capacity_bytes += uri.as_str().len() as u64;
                stats.estimated_heap_bytes += uri.as_str().len() as u64;
            }
        }

        stats.btree_entry_shallow_bytes = (self.manifests_by_hash.len()
            * (std::mem::size_of::<Vec<u8>>() + std::mem::size_of::<CcrManifestContribution>()))
            as u64;
        stats.estimated_heap_bytes += stats.btree_entry_shallow_bytes;
        for (key, contribution) in &self.manifests_by_hash {
            stats.btree_key_capacity_bytes += key.capacity() as u64;
            stats.estimated_heap_bytes += key.capacity() as u64;
            contribution.add_memory_stats(&mut stats);
        }
        stats
    }
}

fn add_vec_of_string_stats(values: &Vec<String>, stats: &mut CcrAccumulatorMemoryStats) {
    let outer_capacity = values.capacity() * std::mem::size_of::<String>();
    stats.vec_payload_bytes += (values.len() * std::mem::size_of::<String>()) as u64;
    stats.vec_capacity_bytes += outer_capacity as u64;
    stats.estimated_heap_bytes += outer_capacity as u64;
    for value in values {
        stats.string_bytes += value.len() as u64;
        stats.string_capacity_bytes += value.capacity() as u64;
        stats.estimated_heap_bytes += value.capacity() as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ccr::manifest_location::encode_access_description_der;
    use crate::model::{oid::OID_AD_SIGNED_OBJECT, rc::AccessDescription};
    use crate::repository::storage::PackTime;
    use time::{Duration, OffsetDateTime};

    fn projection(name: &str, subordinate_skis: Vec<Vec<u8>>) -> CcrManifestProjection {
        let uri = format!("rsync://example.test/repo/{name}.mft");
        let location = encode_access_description_der(&AccessDescription {
            access_method_oid: OID_AD_SIGNED_OBJECT.into(),
            access_location: uri.clone(),
        })
        .unwrap();
        CcrManifestProjection {
            manifest_rsync_uri: uri,
            manifest_sha256: vec![1; 32],
            manifest_size: 1000,
            manifest_ee_aki: vec![2; 20],
            manifest_number_be: vec![1],
            manifest_this_update: PackTime::from_utc_offset_datetime(OffsetDateTime::UNIX_EPOCH),
            manifest_sia_locations_der: vec![location],
            subordinate_skis,
        }
    }

    #[test]
    fn duplicate_manifest_merges_locations_and_subordinates_in_either_order() {
        let a = projection("a", vec![vec![1; 20]]);
        let b = projection("b", vec![vec![2; 20], vec![1; 20]]);
        let empty = projection("c", vec![]);
        let fixture = crate::test_support::synthetic_repository();
        let tal =
            crate::model::tal::Tal::decode_bytes(&std::fs::read(fixture.tal()).unwrap()).unwrap();
        let anchor =
            TrustAnchor::bind_der(tal, &std::fs::read(fixture.trust_anchor()).unwrap(), None)
                .unwrap();
        let reduce = |projections: [&CcrManifestProjection; 3]| {
            let mut accumulator = CcrAccumulator::new(vec![anchor.clone()]);
            for projection in projections {
                accumulator.append_manifest_projection(projection).unwrap();
            }
            accumulator
                .finish(OffsetDateTime::UNIX_EPOCH, &[], &[], &[])
                .unwrap()
                .mfts
                .unwrap()
        };
        let forward = reduce([&a, &empty, &b]);
        let reverse = reduce([&b, &empty, &a]);
        assert_eq!(forward.mis, reverse.mis);
        assert_eq!(forward.hash, reverse.hash);
        assert_eq!(forward.mis[0].locations.len(), 3);
        assert_eq!(forward.mis[0].subordinates, [vec![1; 20], vec![2; 20]]);
    }

    #[test]
    fn rejects_conflicting_immutable_manifest_fields() {
        let original = projection("a", vec![]);
        let mut accumulator = CcrAccumulator::new(Vec::new());
        accumulator.append_manifest_projection(&original).unwrap();
        for mutate in [
            (|p: &mut CcrManifestProjection| p.manifest_size += 1)
                as fn(&mut CcrManifestProjection),
            |p| p.manifest_ee_aki[0] = 3,
            |p| p.manifest_number_be = vec![2],
            |p| {
                p.manifest_this_update = PackTime::from_utc_offset_datetime(
                    OffsetDateTime::UNIX_EPOCH + Duration::seconds(1),
                );
            },
        ] {
            let mut conflicting = original.clone();
            mutate(&mut conflicting);
            assert!(
                accumulator
                    .append_manifest_projection(&conflicting)
                    .unwrap_err()
                    .contains("conflicting immutable fields")
            );
        }
        assert_eq!(accumulator.manifests_by_hash.len(), 1);
    }
}
