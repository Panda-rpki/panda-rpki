// Per-publication-point validation state.
//
// This module intentionally contains only ephemeral state needed while a
// snapshot is being validated. Nothing here is serialized or reused across
// runs; in particular, it is not a validation cache.

struct ChildDiscoveryOutput {
    children: Vec<DiscoveredChildCaInstance>,
    audits: Vec<ObjectAuditEntry>,
    router_keys: Vec<RouterKeyPayload>,
}

#[derive(Clone, Debug)]
struct VerifiedIssuerCrl {
    crl: crate::model::crl::RpkixCrl,
    revoked_serials: std::collections::HashSet<Vec<u8>>,
}

#[derive(Clone, Debug)]
enum IssuerCrlState {
    Pending { bytes: Vec<u8> },
    Verified(VerifiedIssuerCrl),
}

fn load_child_certificate_der_for_discovery<'a>(
    file: &'a PackFile,
    elapsed_nanos: &mut u64,
    count: &mut u64,
) -> Result<&'a [u8], String> {
    let started = std::time::Instant::now();
    let bytes = file
        .bytes()
        .map_err(|e| format!("child certificate bytes load failed: {e}"))?;
    *elapsed_nanos =
        elapsed_nanos.saturating_add(started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64);
    *count = count.saturating_add(1);
    Ok(bytes)
}

fn ca_certificate_der_for_validation<'a>(
    ca: &'a CaInstanceHandle,
    store: &RocksStore,
    timing: Option<&TimingHandle>,
) -> Result<std::borrow::Cow<'a, [u8]>, String> {
    let started = std::time::Instant::now();
    let was_lazy = ca.ca_certificate_sha256_hex().is_some();
    let der = ca.ca_certificate_der(store)?;
    if was_lazy {
        let elapsed = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        if let Some(timing) = timing {
            timing.record_count("ca_certificate_lazy_load_count", 1);
            timing.record_count("ca_certificate_lazy_load_bytes", der.len() as u64);
            timing.record_phase_nanos("ca_certificate_lazy_load_total", elapsed);
        }
    }
    Ok(der)
}

fn select_issuer_crl_uri_for_child<'a>(
    child: &'a crate::model::rc::ResourceCertificate,
    crl_states: &HashMap<String, IssuerCrlState>,
) -> Result<&'a str, String> {
    if crl_states.is_empty() {
        return Err(
            "no CRL available in publication point snapshot (cannot validate certificates) (RFC 9286 §7; RFC 6487 §4.8.6)"
                .to_string(),
        );
    }
    let Some(crldp_uris) = child.tbs.extensions.crl_distribution_points_uris.as_ref() else {
        return Err(
            "child certificate CRLDistributionPoints missing (RFC 6487 §4.8.6)".to_string(),
        );
    };
    for uri in crldp_uris {
        if crl_states.contains_key(uri.as_str()) {
            return Ok(uri.as_str());
        }
    }
    Err(format!(
        "CRL referenced by child certificate CRLDistributionPoints not found in publication point snapshot: {} (RFC 6487 §4.8.6; RFC 9286 §4.2.1)",
        crldp_uris
            .iter()
            .map(|uri| uri.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn ensure_issuer_crl_verified<'a>(
    crl_uri: &str,
    crl_states: &'a mut HashMap<String, IssuerCrlState>,
    issuer_ca_der: &[u8],
) -> Result<&'a VerifiedIssuerCrl, CaPathError> {
    let state = crl_states
        .get_mut(crl_uri)
        .expect("selected CRL must be present in snapshot");
    match state {
        IssuerCrlState::Verified(verified) => Ok(verified),
        IssuerCrlState::Pending { bytes } => {
            let der = std::mem::take(bytes);
            let crl = crate::model::crl::RpkixCrl::decode_der(&der)?;
            crl.verify_signature_with_issuer_certificate_der(issuer_ca_der)?;
            let mut revoked_serials =
                std::collections::HashSet::with_capacity(crl.revoked_certs.len());
            for revoked in &crl.revoked_certs {
                revoked_serials.insert(revoked.serial_number.bytes_be.clone());
            }
            *state = IssuerCrlState::Verified(VerifiedIssuerCrl {
                crl,
                revoked_serials,
            });
            match state {
                IssuerCrlState::Verified(verified) => Ok(verified),
                IssuerCrlState::Pending { .. } => unreachable!(),
            }
        }
    }
}

fn router_asns_for_resource_mode(
    router_asns: &[u32],
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    mode: ResourceValidationMode,
) -> Result<Vec<u32>, String> {
    let Some(resources) = issuer_effective_as else {
        return Err("issuer has no effective AS resources".to_string());
    };
    let contains = |asn: u32| {
        resources.asnum.as_ref().is_some_and(|choice| match choice {
            crate::model::rc::AsIdentifierChoice::Inherit => false,
            crate::model::rc::AsIdentifierChoice::AsIdsOrRanges(items) => {
                items.iter().any(|item| match item {
                    crate::model::rc::AsIdOrRange::Id(id) => *id == asn,
                    crate::model::rc::AsIdOrRange::Range { min, max } => *min <= asn && asn <= *max,
                })
            }
        })
    };
    match mode {
        ResourceValidationMode::Rfc6487 => {
            let outside = router_asns
                .iter()
                .copied()
                .filter(|asn| !contains(*asn))
                .collect::<Vec<_>>();
            if outside.is_empty() {
                Ok(router_asns.to_vec())
            } else {
                Err(format!(
                    "router AS resources are not a subset of issuer effective AS resources: {outside:?}"
                ))
            }
        }
        ResourceValidationMode::ValidationUpdate03 => {
            let filtered = router_asns
                .iter()
                .copied()
                .filter(|asn| contains(*asn))
                .collect::<Vec<_>>();
            if filtered.is_empty() {
                Err("router AS resources have empty validated resource set".to_string())
            } else {
                Ok(filtered)
            }
        }
    }
}
