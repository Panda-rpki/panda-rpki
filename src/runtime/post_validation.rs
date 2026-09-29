// Shared post-validation state and memory/report graph estimation.

fn read_policy(path: Option<&Path>) -> Result<Policy, String> {
    match path {
        None => Ok(Policy::default()),
        Some(p) => {
            let s = std::fs::read_to_string(p)
                .map_err(|e| format!("read policy file failed: {}: {e}", p.display()))?;
            Policy::from_toml_str(&s).map_err(|e| e.to_string())
        }
    }
}

fn unique_rrdp_repos_from_publication_points(
    publication_points: &[crate::output::audit::PublicationPointAudit],
) -> usize {
    use std::collections::HashSet;
    let mut set: HashSet<&str> = HashSet::new();
    for pp in publication_points {
        if let Some(u) = pp.rrdp_notification_uri.as_deref() {
            set.insert(u);
        }
    }
    set.len()
}

fn print_summary_from_shared(validation_time: time::OffsetDateTime, shared: &PostValidationShared) {
    let warning_count = shared.tree_warnings.len()
        + shared
            .publication_points
            .iter()
            .map(|pp| pp.warnings.len())
            .sum::<usize>();
    crate::logging::emit(crate::logging::Level::Info, "validation_summary", || {
        serde_json::json!({
            "validation_time": validation_time.unix_timestamp(),
            "publication_points": shared.instances_processed, "failed": shared.instances_failed,
            "repositories": unique_rrdp_repos_from_publication_points(&shared.publication_points),
            "vrps": shared.vrps.len(), "aspas": shared.aspas.len(), "warnings": warning_count,
        })
    });
    if warning_count > 0 {
        let mut categories: std::collections::BTreeMap<&str, (usize, Vec<serde_json::Value>)> =
            std::collections::BTreeMap::new();
        let warnings = shared
            .tree_warnings
            .iter()
            .map(|warning| {
                (
                    warning.category.as_str(),
                    warning.message.as_str(),
                    warning.context.as_deref(),
                )
            })
            .chain(
                shared
                    .publication_points
                    .iter()
                    .flat_map(|pp| pp.warnings.iter())
                    .map(|warning| {
                        (
                            warning.category.as_str(),
                            warning.message.as_str(),
                            warning.context.as_deref(),
                        )
                    }),
            );
        for (category, message, context) in warnings {
            let entry = categories.entry(category).or_default();
            entry.0 += 1;
            let mut text = crate::logging::redact_text(message);
            let truncated = text.len() > 1024;
            let mut boundary = text.len().min(1024);
            while !text.is_char_boundary(boundary) {
                boundary -= 1;
            }
            text.truncate(boundary);
            if entry.1.len() < 3 {
                entry
                    .1
                    .push(serde_json::json!({"message": text, "truncated": truncated}));
            }
            crate::logging::emit(
                crate::logging::Level::Debug,
                "validation_warning_detail",
                || {
                    serde_json::json!({
                        "category": category, "message": message, "context": context,
                    })
                },
            );
        }
        for (category, (count, examples)) in categories {
            crate::logging::emit(
                crate::logging::Level::Info,
                "validation_warning_category",
                || serde_json::json!({"category": category, "count": count, "examples": examples}),
            );
        }
        crate::logging::emit(crate::logging::Level::Warn, "validation_warnings", || {
            serde_json::json!({
                "count": warning_count, "failed_publication_points": shared.instances_failed,
            })
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PostValidationShared {
    discovery: crate::validation::from_tal::DiscoveredRootCaInstance,
    discoveries: Arc<[crate::validation::from_tal::DiscoveredRootCaInstance]>,
    successful_tal_inputs: Arc<[TalInputSpec]>,
    instances_processed: usize,
    instances_failed: usize,
    tree_warnings: Arc<[crate::output::report::Warning]>,
    vrps: Arc<[crate::validation::objects::Vrp]>,
    aspas: Arc<[crate::validation::objects::AspaAttestation]>,
    router_keys: Arc<[crate::validation::objects::RouterKeyPayload]>,
    publication_points: Arc<[crate::output::audit::PublicationPointAudit]>,
    downloads: Arc<[crate::output::audit::AuditDownloadEvent]>,
    download_stats: crate::output::audit::AuditDownloadStats,
    current_repo_objects: Arc<[crate::repository::current_repo_index::CurrentRepoObject]>,
    ccr_accumulator: Option<CcrAccumulator>,
}

impl PostValidationShared {
    fn from_run_output(out: RunTreeFromTalAuditOutput) -> Self {
        let RunTreeFromTalAuditOutput {
            discovery,
            discoveries,
            successful_tal_inputs,
            tree,
            publication_points,
            downloads,
            download_stats,
            current_repo_objects,
            ccr_accumulator,
        } = out;
        let crate::validation::tree::TreeRunOutput {
            instances_processed,
            instances_failed,
            warnings,
            vrps,
            aspas,
            router_keys,
        } = tree;

        Self {
            discovery,
            discoveries: discoveries.into(),
            successful_tal_inputs: successful_tal_inputs.into(),
            instances_processed,
            instances_failed,
            tree_warnings: warnings.into(),
            vrps: vrps.into(),
            aspas: aspas.into(),
            router_keys: router_keys.into(),
            publication_points: publication_points.into(),
            downloads: downloads.into(),
            download_stats,
            current_repo_objects: current_repo_objects.into(),
            ccr_accumulator,
        }
    }
}

#[derive(Default)]
struct ObjectGraphSectionBuilder {
    name: String,
    item_count: u64,
    shallow_bytes: u64,
    heap_bytes: u64,
    string_count: u64,
    string_bytes: u64,
    string_capacity_bytes: u64,
    vec_count: u64,
    vec_heap_bytes: u64,
    vec_capacity_bytes: u64,
    details: Vec<ObjectGraphMemoryMetric>,
}

impl ObjectGraphSectionBuilder {
    fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    fn items(&mut self, count: usize, item_size: usize) {
        self.item_count += count as u64;
        self.shallow_bytes += (count as u64) * (item_size as u64);
    }

    fn heap_bytes(&mut self, value: usize) {
        self.heap_bytes += value as u64;
    }

    fn string(&mut self, value: &str) {
        self.string_count += 1;
        self.string_bytes += value.len() as u64;
        self.string_capacity_bytes += value.len() as u64;
        self.heap_bytes += value.len() as u64;
    }

    fn owned_string(&mut self, value: &String) {
        self.string_count += 1;
        self.string_bytes += value.len() as u64;
        self.string_capacity_bytes += value.capacity() as u64;
        self.heap_bytes += value.capacity() as u64;
    }

    fn optional_string(&mut self, value: Option<&String>) {
        if let Some(value) = value {
            self.owned_string(value);
        }
    }

    fn vec_header_with_capacity(&mut self, len: usize, capacity: usize, element_size: usize) {
        self.vec_count += 1;
        let payload_bytes = len * element_size;
        let capacity_bytes = capacity * element_size;
        self.vec_heap_bytes += payload_bytes as u64;
        self.vec_capacity_bytes += capacity_bytes as u64;
        self.heap_bytes += capacity_bytes as u64;
    }

    fn byte_vec_owned(&mut self, value: &Vec<u8>) {
        self.vec_header_with_capacity(value.len(), value.capacity(), std::mem::size_of::<u8>());
    }

    fn string_vec_owned(&mut self, values: &Vec<String>) {
        self.vec_header_with_capacity(
            values.len(),
            values.capacity(),
            std::mem::size_of::<String>(),
        );
        for value in values {
            self.owned_string(value);
        }
    }

    fn metric(&mut self, name: impl Into<String>, value: u64) {
        self.details.push(ObjectGraphMemoryMetric {
            name: name.into(),
            value,
        });
    }

    fn finish(self) -> ObjectGraphMemorySection {
        let estimated_bytes = self.shallow_bytes + self.heap_bytes;
        ObjectGraphMemorySection {
            name: self.name,
            item_count: self.item_count,
            shallow_bytes: self.shallow_bytes,
            heap_bytes: self.heap_bytes,
            estimated_bytes,
            string_count: self.string_count,
            string_bytes: self.string_bytes,
            string_capacity_bytes: self.string_capacity_bytes,
            vec_count: self.vec_count,
            vec_heap_bytes: self.vec_heap_bytes,
            vec_capacity_bytes: self.vec_capacity_bytes,
            details: self.details,
        }
    }
}

fn estimate_shared_object_graph(shared: &PostValidationShared) -> ObjectGraphMemorySummary {
    let sections = vec![
        estimate_publication_points_graph(shared.publication_points.as_ref()),
        estimate_vrps_graph(shared.vrps.as_ref()),
        estimate_aspas_graph(shared.aspas.as_ref()),
        estimate_router_keys_graph(shared.router_keys.as_ref()),
        estimate_warnings_graph("tree_warnings", shared.tree_warnings.as_ref()),
        estimate_downloads_graph(shared.downloads.as_ref()),
        estimate_current_repo_objects_graph(shared.current_repo_objects.as_ref()),
        estimate_trust_anchor_graph(shared),
        estimate_ccr_accumulator_graph(shared.ccr_accumulator.as_ref()),
    ];

    let total_estimated_bytes = sections
        .iter()
        .map(|section| section.estimated_bytes)
        .sum::<u64>();
    ObjectGraphMemorySummary {
        captured_at_label: "after_validation".to_string(),
        total_estimated_bytes,
        sections,
        notes: vec![
            "Estimated bytes are Rust object graph approximations based on struct sizes and owned String/Vec payload lengths.".to_string(),
            "The estimate intentionally excludes allocator metadata, fragmentation, freed-but-retained arenas, RocksDB C++ heap, and transient worker allocations.".to_string(),
            "Large RSS minus this estimate points to allocator retention or structures not yet modeled by this telemetry.".to_string(),
        ],
    }
}

fn estimate_publication_points_graph(
    publication_points: &[crate::output::audit::PublicationPointAudit],
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("publication_points");
    builder.items(
        publication_points.len(),
        std::mem::size_of::<crate::output::audit::PublicationPointAudit>(),
    );
    builder.metric("publication_point_count", publication_points.len() as u64);
    let mut object_count = 0u64;
    let mut pp_warning_count = 0u64;
    let mut pp_discovered_from_count = 0u64;
    let mut object_detail_count = 0u64;

    for pp in publication_points {
        builder.owned_string(&pp.rsync_base_uri);
        builder.owned_string(&pp.manifest_rsync_uri);
        builder.owned_string(&pp.publication_point_rsync_uri);
        builder.optional_string(pp.rrdp_notification_uri.as_ref());
        builder.owned_string(&pp.source);
        builder.optional_string(pp.repo_sync_source.as_ref());
        builder.optional_string(pp.repo_sync_phase.as_ref());
        builder.optional_string(pp.repo_sync_error.as_ref());
        builder.owned_string(&pp.repo_terminal_state);
        builder.owned_string(&pp.this_update_rfc3339_utc);
        builder.owned_string(&pp.next_update_rfc3339_utc);
        builder.owned_string(&pp.verified_at_rfc3339_utc);

        if let Some(discovered_from) = &pp.discovered_from {
            pp_discovered_from_count += 1;
            builder.heap_bytes(std::mem::size_of::<crate::output::audit::DiscoveredFrom>());
            builder.owned_string(&discovered_from.parent_manifest_rsync_uri);
            builder.owned_string(&discovered_from.child_ca_certificate_rsync_uri);
            builder.owned_string(&discovered_from.child_ca_certificate_sha256_hex);
        }

        pp_warning_count += pp.warnings.len() as u64;
        builder.vec_header_with_capacity(
            pp.warnings.len(),
            pp.warnings.capacity(),
            std::mem::size_of::<crate::output::audit::AuditWarning>(),
        );
        for warning in &pp.warnings {
            builder.owned_string(&warning.message);
            builder.string_vec_owned(&warning.rfc_refs);
            builder.optional_string(warning.context.as_ref());
        }

        object_count += pp.objects.len() as u64;
        builder.vec_header_with_capacity(
            pp.objects.len(),
            pp.objects.capacity(),
            std::mem::size_of::<crate::output::audit::ObjectAuditEntry>(),
        );
        for object in &pp.objects {
            builder.owned_string(&object.rsync_uri);
            builder.owned_string(&object.sha256_hex);
            if object.detail.is_some() {
                object_detail_count += 1;
            }
            builder.optional_string(object.detail.as_ref());
        }
    }

    builder.metric("object_audit_entry_count", object_count);
    builder.metric("publication_point_warning_count", pp_warning_count);
    builder.metric(
        "publication_point_discovered_from_count",
        pp_discovered_from_count,
    );
    builder.metric("object_detail_count", object_detail_count);
    builder.finish()
}

fn estimate_vrps_graph(vrps: &[crate::validation::objects::Vrp]) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("vrps");
    builder.items(
        vrps.len(),
        std::mem::size_of::<crate::validation::objects::Vrp>(),
    );
    builder.metric("vrp_count", vrps.len() as u64);
    builder.finish()
}

fn estimate_aspas_graph(
    aspas: &[crate::validation::objects::AspaAttestation],
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("aspas");
    builder.items(
        aspas.len(),
        std::mem::size_of::<crate::validation::objects::AspaAttestation>(),
    );
    let mut providers_total = 0u64;
    for aspa in aspas {
        providers_total += aspa.provider_as_ids.len() as u64;
        builder.vec_header_with_capacity(
            aspa.provider_as_ids.len(),
            aspa.provider_as_ids.capacity(),
            std::mem::size_of::<u32>(),
        );
    }
    builder.metric("aspa_count", aspas.len() as u64);
    builder.metric("provider_asn_count", providers_total);
    builder.finish()
}

fn estimate_router_keys_graph(
    router_keys: &[crate::validation::objects::RouterKeyPayload],
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("router_keys");
    builder.items(
        router_keys.len(),
        std::mem::size_of::<crate::validation::objects::RouterKeyPayload>(),
    );
    for router_key in router_keys {
        builder.byte_vec_owned(&router_key.ski);
        builder.byte_vec_owned(&router_key.spki_der);
        builder.owned_string(&router_key.source_object_uri);
        builder.owned_string(&router_key.source_object_hash);
        builder.owned_string(&router_key.source_ee_cert_hash);
    }
    builder.metric("router_key_count", router_keys.len() as u64);
    builder.finish()
}

fn estimate_warnings_graph(
    name: &str,
    warnings: &[crate::output::report::Warning],
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new(name);
    builder.items(
        warnings.len(),
        std::mem::size_of::<crate::output::report::Warning>(),
    );
    for warning in warnings {
        builder.owned_string(&warning.message);
        builder.vec_header_with_capacity(
            warning.rfc_refs.len(),
            warning.rfc_refs.capacity(),
            std::mem::size_of::<crate::output::report::RfcRef>(),
        );
        builder.optional_string(warning.context.as_ref());
    }
    builder.metric("warning_count", warnings.len() as u64);
    builder.finish()
}

fn estimate_downloads_graph(
    downloads: &[crate::output::audit::AuditDownloadEvent],
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("downloads");
    builder.items(
        downloads.len(),
        std::mem::size_of::<crate::output::audit::AuditDownloadEvent>(),
    );
    let mut error_count = 0u64;
    let mut bytes_count = 0u64;
    let mut objects_stat_count = 0u64;
    for event in downloads {
        builder.owned_string(&event.uri);
        builder.owned_string(&event.started_at_rfc3339_utc);
        builder.owned_string(&event.finished_at_rfc3339_utc);
        if event.error.is_some() {
            error_count += 1;
        }
        if event.bytes.is_some() {
            bytes_count += 1;
        }
        if event.objects.is_some() {
            objects_stat_count += 1;
        }
        builder.optional_string(event.error.as_ref());
    }
    builder.metric("download_event_count", downloads.len() as u64);
    builder.metric("download_error_count", error_count);
    builder.metric("download_bytes_field_count", bytes_count);
    builder.metric("download_objects_stat_count", objects_stat_count);
    builder.finish()
}

fn estimate_current_repo_objects_graph(
    objects: &[crate::repository::current_repo_index::CurrentRepoObject],
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("current_repo_objects");
    builder.items(
        objects.len(),
        std::mem::size_of::<crate::repository::current_repo_index::CurrentRepoObject>(),
    );
    let mut object_type_count = 0u64;
    for object in objects {
        builder.owned_string(&object.rsync_uri);
        builder.owned_string(&object.current_hash_hex);
        builder.owned_string(&object.repository_source);
        if object.object_type.is_some() {
            object_type_count += 1;
        }
        builder.optional_string(object.object_type.as_ref());
    }
    builder.metric("current_repo_object_count", objects.len() as u64);
    builder.metric("current_repo_object_type_count", object_type_count);
    builder.finish()
}

fn estimate_trust_anchor_graph(shared: &PostValidationShared) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("trust_anchors_and_tal_inputs");
    builder.items(
        1,
        std::mem::size_of::<crate::validation::from_tal::DiscoveredRootCaInstance>(),
    );
    estimate_discovered_root(&mut builder, &shared.discovery);
    builder.items(
        shared.discoveries.len(),
        std::mem::size_of::<crate::validation::from_tal::DiscoveredRootCaInstance>(),
    );
    for discovery in shared.discoveries.iter() {
        estimate_discovered_root(&mut builder, discovery);
    }
    builder.items(
        shared.successful_tal_inputs.len(),
        std::mem::size_of::<TalInputSpec>(),
    );
    for tal_input in shared.successful_tal_inputs.iter() {
        estimate_tal_input(&mut builder, tal_input);
    }
    builder.metric("discoveries_count", shared.discoveries.len() as u64);
    builder.metric(
        "successful_tal_inputs_count",
        shared.successful_tal_inputs.len() as u64,
    );
    builder.finish()
}

fn estimate_discovered_root(
    builder: &mut ObjectGraphSectionBuilder,
    discovery: &crate::validation::from_tal::DiscoveredRootCaInstance,
) {
    builder.optional_string(discovery.tal_url.as_ref());
    estimate_trust_anchor(builder, &discovery.trust_anchor);
    builder.owned_string(&discovery.ca_instance.rsync_base_uri);
    builder.owned_string(&discovery.ca_instance.manifest_rsync_uri);
    builder.owned_string(&discovery.ca_instance.publication_point_rsync_uri);
    builder.optional_string(discovery.ca_instance.rrdp_notification_uri.as_ref());
}

fn estimate_trust_anchor(
    builder: &mut ObjectGraphSectionBuilder,
    trust_anchor: &crate::model::ta::TrustAnchor,
) {
    builder.byte_vec_owned(&trust_anchor.tal.raw);
    builder.string_vec_owned(&trust_anchor.tal.comments);
    builder.vec_header_with_capacity(
        trust_anchor.tal.ta_uris.len(),
        trust_anchor.tal.ta_uris.capacity(),
        std::mem::size_of::<url::Url>(),
    );
    for uri in &trust_anchor.tal.ta_uris {
        builder.string(uri.as_str());
    }
    builder.byte_vec_owned(&trust_anchor.tal.subject_public_key_info_der);
    builder.byte_vec_owned(&trust_anchor.ta_certificate.raw_der);
    if let Some(uri) = &trust_anchor.resolved_ta_uri {
        builder.string(uri.as_str());
    }
}

fn estimate_tal_input(builder: &mut ObjectGraphSectionBuilder, tal_input: &TalInputSpec) {
    builder.owned_string(&tal_input.tal_id);
    builder.owned_string(&tal_input.rir_id);
    match &tal_input.source {
        crate::scheduler::types::TalSource::Url(url) => builder.owned_string(url),
        crate::scheduler::types::TalSource::DerBytes {
            tal_url,
            tal_bytes,
            ta_der,
        } => {
            builder.owned_string(tal_url);
            builder.byte_vec_owned(tal_bytes);
            builder.byte_vec_owned(ta_der);
        }
        crate::scheduler::types::TalSource::FilePath(path) => {
            builder.string(&path.to_string_lossy());
        }
        crate::scheduler::types::TalSource::FilePathWithTa { tal_path, ta_path } => {
            builder.string(&tal_path.to_string_lossy());
            builder.string(&ta_path.to_string_lossy());
        }
    }
}

fn estimate_ccr_accumulator_graph(
    accumulator: Option<&CcrAccumulator>,
) -> ObjectGraphMemorySection {
    let mut builder = ObjectGraphSectionBuilder::new("ccr_accumulator");
    if let Some(accumulator) = accumulator {
        builder.items(1, std::mem::size_of::<CcrAccumulator>());
        let stats = accumulator.memory_stats();
        builder.heap_bytes(stats.estimated_heap_bytes as usize);
        builder.metric("trust_anchor_count", stats.trust_anchor_count);
        builder.metric("manifest_count", stats.manifest_count);
        builder.metric("string_bytes", stats.string_bytes);
        builder.metric("string_capacity_bytes", stats.string_capacity_bytes);
        builder.metric("vec_payload_bytes", stats.vec_payload_bytes);
        builder.metric("vec_capacity_bytes", stats.vec_capacity_bytes);
        builder.metric("locations_der_count", stats.locations_der_count);
        builder.metric("subordinate_ski_count", stats.subordinate_ski_count);
        builder.metric("btree_key_capacity_bytes", stats.btree_key_capacity_bytes);
        builder.metric("btree_entry_shallow_bytes", stats.btree_entry_shallow_bytes);
    } else {
        builder.metric("manifest_count", 0);
    }
    builder.finish()
}
