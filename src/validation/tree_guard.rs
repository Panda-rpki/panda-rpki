use std::collections::{HashMap, hash_map::Entry};

use sha2::{Digest, Sha256};

use crate::model::rc::{Afi, AsIdOrRange, AsIdentifierChoice, IpAddressChoice, IpAddressOrRange};
use crate::output::report::{RfcRef, Warning, WarningCategory};
use crate::validation::tree::{CaInstanceHandle, DiscoveredChildCaInstance, TreeRunConfig};

pub const DEFAULT_MAX_RESOURCE_VARIANTS_PER_CERT: usize = 8;
pub const DEFAULT_MAX_CHILDREN_PER_PARENT_MANIFEST: usize = 16;

#[derive(Clone, Copy)]
struct AncestorNode {
    parent_id: Option<u64>,
    manifest_uri: [u8; 32],
    certificate: [u8; 32],
}

#[derive(Clone, Copy)]
struct ResourceVariant {
    digest: [u8; 32],
    min_depth: usize,
}

enum SlotVariants {
    One(ResourceVariant),
    Many(Vec<ResourceVariant>),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum AdmitDecision {
    Admit,
    SkipDuplicateContext,
    SkipCycle { reason: &'static str },
    SkipResourceVariantLimit { limit: usize },
}

impl AdmitDecision {
    pub(crate) fn warning(self, manifest_uri: &str) -> Option<Warning> {
        let message = match self {
            Self::Admit | Self::SkipDuplicateContext => return None,
            Self::SkipCycle { reason } => reason.to_owned(),
            Self::SkipResourceVariantLimit { limit } => {
                format!("CA certificate resource variant limit ({limit}) reached")
            }
        };
        crate::logging::emit(
            crate::logging::Level::Warn,
            "ca_traversal_skipped",
            || serde_json::json!({"manifest_rsync_uri": manifest_uri, "reason": message}),
        );
        Some(security_warning(message, manifest_uri))
    }
}

fn security_warning(message: String, context: &str) -> Warning {
    Warning::new(message)
        .with_category(WarningCategory::SecurityPolicy)
        .with_rfc_refs(&[RfcRef("RFC 6487 §7.2")])
        .with_context(context)
}

pub(crate) struct TraversalGuard {
    ancestors: Vec<Option<AncestorNode>>,
    cert_slots: HashMap<[u8; 32], SlotVariants>,
    max_resource_variants_per_cert: usize,
    max_children_per_parent_manifest: usize,
}

impl TraversalGuard {
    pub(crate) fn new(config: &TreeRunConfig) -> Self {
        Self {
            ancestors: Vec::new(),
            cert_slots: HashMap::new(),
            max_resource_variants_per_cert: config.max_resource_variants_per_cert,
            max_children_per_parent_manifest: config.max_children_per_parent_manifest,
        }
    }

    pub(crate) fn register_node(
        &mut self,
        node_id: u64,
        parent_id: Option<u64>,
        ca: &CaInstanceHandle,
    ) {
        let index = node_id as usize;
        debug_assert_eq!(self.ancestors.len(), index);
        if self.ancestors.len() <= index {
            self.ancestors.resize(index + 1, None);
        }
        self.ancestors[index] = Some(AncestorNode {
            parent_id,
            manifest_uri: Sha256::digest(ca.manifest_rsync_uri.as_bytes()).into(),
            certificate: cert_identity_digest(ca),
        });
    }

    pub(crate) fn admit_start(&mut self, node_id: u64, ca: &CaInstanceHandle) -> AdmitDecision {
        if ca.depth == 0 {
            return AdmitDecision::Admit;
        }
        let Some(node) = self.ancestors.get(node_id as usize).copied().flatten() else {
            return AdmitDecision::SkipCycle {
                reason: "missing CA traversal ancestry",
            };
        };
        let mut cursor = node.parent_id;
        for _ in 0..self.ancestors.len() {
            let Some(parent_id) = cursor else {
                break;
            };
            let Some(parent) = self.ancestors.get(parent_id as usize).copied().flatten() else {
                break;
            };
            if parent.manifest_uri == node.manifest_uri {
                return AdmitDecision::SkipCycle {
                    reason: "ancestor manifest URI repeated on certification path",
                };
            }
            if parent.certificate == node.certificate {
                return AdmitDecision::SkipCycle {
                    reason: "ancestor CA certificate repeated on certification path",
                };
            }
            cursor = parent.parent_id;
        }
        if cursor.is_some() {
            return AdmitDecision::SkipCycle {
                reason: "invalid CA traversal ancestry",
            };
        }

        let limit = self.max_resource_variants_per_cert;
        if limit == 0 {
            return AdmitDecision::SkipResourceVariantLimit { limit };
        }
        let digest = resources_digest(ca);
        let new_variant = ResourceVariant {
            digest,
            min_depth: ca.depth,
        };
        match self
            .cert_slots
            .entry(cert_slot_digest(ca, &node.certificate))
        {
            Entry::Vacant(slot) => {
                slot.insert(SlotVariants::One(new_variant));
            }
            Entry::Occupied(mut slot) => match slot.get_mut() {
                SlotVariants::One(entry) if entry.digest == digest => {
                    return admit_at_depth(entry, ca.depth);
                }
                SlotVariants::One(entry) => {
                    if limit == 1 {
                        return AdmitDecision::SkipResourceVariantLimit { limit };
                    }
                    let variants = vec![*entry, new_variant];
                    *slot.get_mut() = SlotVariants::Many(variants);
                }
                SlotVariants::Many(entries) => {
                    if let Some(entry) = entries.iter_mut().find(|entry| entry.digest == digest) {
                        return admit_at_depth(entry, ca.depth);
                    }
                    if entries.len() >= limit {
                        return AdmitDecision::SkipResourceVariantLimit { limit };
                    }
                    entries.push(new_variant);
                }
            },
        }
        AdmitDecision::Admit
    }

    pub(crate) fn filter_parent_children_fanout(
        &self,
        parent_manifest_uri: &str,
        mut children: Vec<DiscoveredChildCaInstance>,
    ) -> (Vec<DiscoveredChildCaInstance>, Vec<Warning>) {
        children.sort_by(|a, b| {
            a.handle
                .manifest_rsync_uri
                .cmp(&b.handle.manifest_rsync_uri)
                .then_with(|| {
                    a.discovered_from
                        .child_ca_certificate_rsync_uri
                        .cmp(&b.discovered_from.child_ca_certificate_rsync_uri)
                })
                .then_with(|| {
                    a.discovered_from
                        .child_ca_certificate_sha256_hex
                        .cmp(&b.discovered_from.child_ca_certificate_sha256_hex)
                })
        });
        let limit = self.max_children_per_parent_manifest;
        if children.len() <= limit {
            return (children, Vec::new());
        }

        let mut warnings = Vec::new();
        let mut excess = Vec::new();
        let mut start = 0;
        for group in
            children.chunk_by(|a, b| a.handle.manifest_rsync_uri == b.handle.manifest_rsync_uri)
        {
            let end = start + group.len();
            if group.len() > limit {
                let target = &group[0].handle.manifest_rsync_uri;
                warnings.push(security_warning(
                    format!(
                        "CA child fanout limit ({limit}) for {target} from {parent_manifest_uri}: skipped {} children",
                        group.len() - limit
                    ),
                    parent_manifest_uri,
                ));
                excess.push(start + limit..end);
            }
            start = end;
        }
        if !excess.is_empty() {
            let mut excess = excess.into_iter().peekable();
            let mut index = 0;
            children.retain(|_| {
                if excess.peek().is_some_and(|range| index == range.end) {
                    excess.next();
                }
                let keep = !excess.peek().is_some_and(|range| range.contains(&index));
                index += 1;
                keep
            });
        }
        (children, warnings)
    }
}

fn admit_at_depth(entry: &mut ResourceVariant, depth: usize) -> AdmitDecision {
    if depth >= entry.min_depth {
        return AdmitDecision::SkipDuplicateContext;
    }
    entry.min_depth = depth;
    AdmitDecision::Admit
}

fn cert_identity_digest(ca: &CaInstanceHandle) -> [u8; 32] {
    ca.ca_certificate_sha256_32().unwrap_or_else(|| {
        let mut hash = Sha256::new();
        hash.update(b"invalid_repo_bytes_hex_v1\0");
        if let Some(hex) = ca.ca_certificate_sha256_hex() {
            hash.update(hex.as_bytes());
        }
        hash.finalize().into()
    })
}

fn hash_bytes(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_le_bytes());
    hash.update(value);
}

fn hash_optional_str(hash: &mut Sha256, value: Option<&str>) {
    hash.update([u8::from(value.is_some())]);
    if let Some(value) = value {
        hash_bytes(hash, value.as_bytes());
    }
}

fn cert_slot_digest(ca: &CaInstanceHandle, certificate: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ca_cert_slot_v1\0");
    hash.update(ca.anchor_namespace);
    hash_bytes(&mut hash, ca.tal_id.as_bytes());
    hash.update(certificate);
    hash_optional_str(&mut hash, ca.ca_certificate_rsync_uri.as_deref());
    hash_optional_str(&mut hash, ca.parent_manifest_rsync_uri.as_deref());
    hash_bytes(&mut hash, ca.manifest_rsync_uri.as_bytes());
    hash.update((ca.manifest_sia_uris.len() as u64).to_le_bytes());
    for uri in &ca.manifest_sia_uris {
        hash_bytes(&mut hash, uri.as_bytes());
    }
    hash_bytes(&mut hash, ca.publication_point_rsync_uri.as_bytes());
    hash_bytes(&mut hash, ca.rsync_base_uri.as_bytes());
    hash_optional_str(&mut hash, ca.rrdp_notification_uri.as_deref());
    hash.update([u8::from(ca.is_cache_only())]);
    hash.finalize().into()
}

fn hash_afi(hash: &mut Sha256, afi: Afi) {
    hash.update([match afi {
        Afi::Ipv4 => 4,
        Afi::Ipv6 => 6,
    }]);
}

fn resources_digest(ca: &CaInstanceHandle) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"ca_effective_resources_v1\0");
    hash.update([u8::from(ca.effective_ip_resources.is_some())]);
    if let Some(ip) = &ca.effective_ip_resources {
        hash.update((ip.families.len() as u64).to_le_bytes());
        for family in &ip.families {
            hash_afi(&mut hash, family.afi);
            match &family.choice {
                IpAddressChoice::Inherit => hash.update([0]),
                IpAddressChoice::AddressesOrRanges(items) => {
                    hash.update([1]);
                    hash.update((items.len() as u64).to_le_bytes());
                    for item in items {
                        match item {
                            IpAddressOrRange::Prefix(prefix) => {
                                hash.update([0]);
                                hash_afi(&mut hash, prefix.afi);
                                hash.update(prefix.prefix_len.to_le_bytes());
                                hash_bytes(&mut hash, &prefix.addr);
                            }
                            IpAddressOrRange::Range(range) => {
                                hash.update([1]);
                                hash_bytes(&mut hash, &range.min);
                                hash_bytes(&mut hash, &range.max);
                            }
                        }
                    }
                }
            }
        }
    }
    hash.update([u8::from(ca.effective_as_resources.is_some())]);
    if let Some(resources) = &ca.effective_as_resources {
        hash_as_choice(&mut hash, resources.asnum.as_ref());
        hash_as_choice(&mut hash, resources.rdi.as_ref());
    }
    hash.finalize().into()
}

fn hash_as_choice(hash: &mut Sha256, choice: Option<&AsIdentifierChoice>) {
    match choice {
        None => hash.update([0]),
        Some(AsIdentifierChoice::Inherit) => hash.update([1]),
        Some(AsIdentifierChoice::AsIdsOrRanges(items)) => {
            hash.update([2]);
            hash.update((items.len() as u64).to_le_bytes());
            for item in items {
                match item {
                    AsIdOrRange::Id(id) => {
                        hash.update([0]);
                        hash.update(id.to_le_bytes());
                    }
                    AsIdOrRange::Range { min, max } => {
                        hash.update([1]);
                        hash.update(min.to_le_bytes());
                        hash.update(max.to_le_bytes());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::rc::{AsResourceSet, IpResourceSet};
    use crate::output::audit::DiscoveredFrom;
    use crate::validation::tree::CaCertificateRef;

    fn handle(name: &str, certificate: u8, depth: usize) -> CaInstanceHandle {
        let base = "rsync://example.test/repo/".to_owned();
        let manifest = format!("{base}{name}.mft");
        CaInstanceHandle {
            anchor_namespace: [0; 32],
            depth,
            tal_id: "test".into(),
            parent_manifest_rsync_uri: None,
            ca_certificate: CaCertificateRef::inline_der(vec![certificate]),
            ca_certificate_rsync_uri: None,
            effective_ip_resources: None,
            effective_as_resources: None,
            rsync_base_uri: base.clone(),
            manifest_sia_uris: vec![manifest.clone()],
            manifest_rsync_uri: manifest,
            publication_point_rsync_uri: base,
            rrdp_notification_uri: None,
        }
    }

    fn admit(
        guard: &mut TraversalGuard,
        parent: Option<u64>,
        ca: &CaInstanceHandle,
    ) -> AdmitDecision {
        let id = guard.ancestors.len() as u64;
        guard.register_node(id, parent, ca);
        guard.admit_start(id, ca)
    }

    #[test]
    fn anchors_are_independent_and_both_are_registered() {
        let mut guard = TraversalGuard::new(&TreeRunConfig::default());
        let root = handle("anchor", 0, 0);
        for _ in 0..2 {
            assert_eq!(admit(&mut guard, None, &root), AdmitDecision::Admit);
        }
        assert!(guard.cert_slots.is_empty());
        for parent_id in 0..2 {
            let child = handle("anchor", 1, 1);
            assert!(matches!(
                admit(&mut guard, Some(parent_id), &child),
                AdmitDecision::SkipCycle { .. }
            ));
        }
    }

    #[test]
    fn checks_ancestor_certificates_and_uris_only_on_the_current_path() {
        let mut guard = TraversalGuard::new(&TreeRunConfig::default());
        let root = handle("anchor", 0, 0);
        assert_eq!(admit(&mut guard, None, &root), AdmitDecision::Admit);
        assert_eq!(
            admit(&mut guard, Some(0), &handle("shared", 1, 1)),
            AdmitDecision::Admit
        );
        assert_eq!(
            admit(&mut guard, Some(0), &handle("shared", 2, 1)),
            AdmitDecision::Admit
        );
        for (name, cert) in [("other", 0), ("anchor", 3), ("shared", 4)] {
            let child = handle(name, cert, 2);
            assert!(matches!(
                admit(&mut guard, Some(1), &child),
                AdmitDecision::SkipCycle { .. }
            ));
        }
    }

    #[test]
    fn admits_shallower_equivalent_context_and_bounds_resource_variants() {
        let mut guard = TraversalGuard::new(&TreeRunConfig {
            max_resource_variants_per_cert: 2,
            ..Default::default()
        });
        let mut ca = handle("shared", 1, 3);
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
        assert_eq!(
            admit(&mut guard, None, &ca),
            AdmitDecision::SkipDuplicateContext
        );
        ca.depth = 2;
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
        assert_eq!(
            admit(&mut guard, None, &ca),
            AdmitDecision::SkipDuplicateContext
        );
        ca.effective_ip_resources = Some(IpResourceSet { families: vec![] });
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
        ca.effective_as_resources = Some(AsResourceSet {
            asnum: None,
            rdi: None,
        });
        assert_eq!(
            admit(&mut guard, None, &ca),
            AdmitDecision::SkipResourceVariantLimit { limit: 2 }
        );
    }

    #[test]
    fn slots_are_isolated_by_tal_namespace_and_cache_mode() {
        let mut guard = TraversalGuard::new(&TreeRunConfig::default());
        let mut ca = handle("shared", 1, 1);
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
        ca.ca_certificate = CaCertificateRef::CachedDer(vec![1]);
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
        ca.tal_id = "another".into();
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
        ca.anchor_namespace = [1; 32];
        assert_eq!(admit(&mut guard, None, &ca), AdmitDecision::Admit);
    }

    #[test]
    fn fanout_deduction_is_local_to_each_parent_and_target() {
        let guard = TraversalGuard::new(&TreeRunConfig {
            max_children_per_parent_manifest: 1,
            ..Default::default()
        });
        let child = |name, cert, hash: &str| DiscoveredChildCaInstance {
            handle: handle(name, cert, 1),
            discovered_from: DiscoveredFrom {
                parent_manifest_rsync_uri: String::new(),
                child_ca_certificate_rsync_uri: "child.cer".into(),
                child_ca_certificate_sha256_hex: hash.into(),
            },
            child_entry_projection: None,
        };
        let preferred = child("shared", 1, "a");
        let other = child("other", 2, "b");
        let excess = child("shared", 3, "c");
        let (children, warnings) = guard.filter_parent_children_fanout(
            "first",
            vec![excess.clone(), preferred.clone(), other.clone()],
        );
        assert_eq!(children, [other, preferred]);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].category, WarningCategory::SecurityPolicy);
        assert_eq!(warnings[0].context.as_deref(), Some("first"));
        assert_eq!(
            guard.filter_parent_children_fanout("second", vec![excess.clone()]),
            (vec![excess], Vec::new())
        );
    }
    #[test]
    fn serial_counts_started_instances_and_ignores_over_depth_contexts() {
        use crate::validation::tree::{
            PublicationPointRunResult, PublicationPointRunner, run_tree_serial_audit_multi_root,
        };

        struct Recorder(std::cell::RefCell<Vec<usize>>);

        impl PublicationPointRunner for Recorder {
            fn run_publication_point(
                &self,
                ca: &CaInstanceHandle,
            ) -> Result<PublicationPointRunResult, String> {
                self.0.borrow_mut().push(ca.depth);
                Err("test failure".into())
            }
        }

        let ca = handle("parent", 1, 1);
        let runner = Recorder(std::cell::RefCell::new(Vec::new()));
        let output = run_tree_serial_audit_multi_root(
            vec![
                ca.clone().with_depth(3),
                ca.clone(),
                handle("independent", 2, 1),
            ],
            &runner,
            &TreeRunConfig {
                max_depth: Some(1),
                max_instances: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(output.tree.instances_processed, 0);
        assert_eq!(output.tree.instances_failed, 1);
        assert_eq!(*runner.0.borrow(), [1]);
    }
}
