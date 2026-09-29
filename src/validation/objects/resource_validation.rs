fn choose_crl_uri_for_certificate<'a>(
    crldp_uris: Option<&'a Vec<String>>,
    crl_states: &std::collections::HashMap<String, IssuerCrlState>,
) -> Result<&'a str, ObjectValidateError> {
    if crl_states.is_empty() {
        return Err(ObjectValidateError::MissingCrlInPack);
    }

    let Some(crldp_uris) = crldp_uris else {
        return Err(ObjectValidateError::MissingCrlDpUris);
    };

    for u in crldp_uris {
        let s = u.as_str();
        if crl_states.contains_key(s) {
            return Ok(s);
        }
    }
    Err(ObjectValidateError::CrlNotFound(
        crldp_uris
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    ))
}

fn ensure_issuer_crl_verified(
    crl_rsync_uri: &str,
    crl_states: &mut std::collections::HashMap<String, IssuerCrlState>,
    issuer_ca_der: &[u8],
) -> Result<Arc<VerifiedIssuerCrl>, CertPathError> {
    let entry = crl_states
        .get_mut(crl_rsync_uri)
        .expect("CRL must exist in snapshot");
    match entry {
        IssuerCrlState::Verified(v) => Ok(Arc::clone(v)),
        IssuerCrlState::Pending { bytes } => {
            let der = std::mem::take(bytes);
            let crl =
                crate::model::crl::RpkixCrl::decode_der(&der).map_err(CertPathError::CrlDecode)?;
            crl.verify_signature_with_issuer_certificate_der(issuer_ca_der)
                .map_err(CertPathError::CrlVerify)?;

            let mut revoked_serials: std::collections::HashSet<Vec<u8>> =
                std::collections::HashSet::with_capacity(crl.revoked_certs.len());
            for rc in &crl.revoked_certs {
                revoked_serials.insert(rc.serial_number.bytes_be.clone());
            }

            *entry = IssuerCrlState::Verified(Arc::new(VerifiedIssuerCrl {
                crl,
                revoked_serials,
            }));
            match entry {
                IssuerCrlState::Verified(v) => Ok(Arc::clone(v)),
                _ => unreachable!(),
            }
        }
    }
}

fn validate_ee_resources_subset(
    ee: &ResourceCertificate,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    issuer_resources_index: &IssuerResourcesIndex,
) -> Result<(), ObjectValidateError> {
    if let Some(child_ip) = ee.tbs.extensions.ip_resources.as_ref() {
        let Some(parent_ip) = issuer_effective_ip else {
            return Err(ObjectValidateError::MissingIssuerEffectiveIp);
        };
        if !ip_resources_is_subset_indexed(child_ip, parent_ip, issuer_resources_index) {
            return Err(ObjectValidateError::EeResourcesNotSubset);
        }
    }

    if let Some(child_as) = ee.tbs.extensions.as_resources.as_ref() {
        let Some(parent_as) = issuer_effective_as else {
            return Err(ObjectValidateError::MissingIssuerEffectiveAs);
        };
        if !as_resources_is_subset_indexed(child_as, parent_as, issuer_resources_index) {
            return Err(ObjectValidateError::EeResourcesNotSubset);
        }
    }

    Ok(())
}

#[derive(Debug)]
struct EeVerifiedResources {
    ip: Option<crate::model::rc::IpResourceSet>,
    asn: Option<crate::model::rc::AsResourceSet>,
}

fn validate_ee_resources_for_mode(
    ee: &ResourceCertificate,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    issuer_resources_index: &IssuerResourcesIndex,
    mode: ResourceValidationMode,
) -> Result<EeVerifiedResources, ObjectValidateError> {
    match mode {
        ResourceValidationMode::Rfc6487 => {
            validate_ee_resources_subset(
                ee,
                issuer_effective_ip,
                issuer_effective_as,
                issuer_resources_index,
            )?;
            Ok(EeVerifiedResources {
                ip: ee.tbs.extensions.ip_resources.clone(),
                asn: ee.tbs.extensions.as_resources.clone(),
            })
        }
        ResourceValidationMode::ValidationUpdate03 => {
            let ip = match ee.tbs.extensions.ip_resources.as_ref() {
                Some(child_ip) => Some(intersect_ee_ip_resources_vrs(
                    child_ip,
                    issuer_effective_ip,
                    issuer_resources_index,
                )?),
                None => None,
            };
            let asn = match ee.tbs.extensions.as_resources.as_ref() {
                Some(child_as) => Some(intersect_ee_as_resources_vrs(
                    child_as,
                    issuer_effective_as,
                    issuer_resources_index,
                )?),
                None => None,
            };
            Ok(EeVerifiedResources { ip, asn })
        }
    }
}

fn intersect_ee_ip_resources_vrs(
    child_ip: &crate::model::rc::IpResourceSet,
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_resources_index: &IssuerResourcesIndex,
) -> Result<crate::model::rc::IpResourceSet, ObjectValidateError> {
    if child_ip.has_any_inherit() {
        return Err(ObjectValidateError::EeResourcesNotSubset);
    }
    let _ = issuer_effective_ip;
    let mut families = Vec::new();
    for fam in &child_ip.families {
        let parent_intervals = match fam.afi {
            crate::model::rc::Afi::Ipv4 => issuer_resources_index.ip_v4.as_deref(),
            crate::model::rc::Afi::Ipv6 => issuer_resources_index.ip_v6.as_deref(),
        }
        .unwrap_or(&[]);
        let items = match &fam.choice {
            IpAddressChoice::Inherit => return Err(ObjectValidateError::EeResourcesNotSubset),
            IpAddressChoice::AddressesOrRanges(items) => items,
        };
        let intersections = intersect_ip_items_with_parent_intervals(items, parent_intervals);
        if !intersections.is_empty() {
            families.push(crate::model::rc::IpAddressFamily {
                afi: fam.afi,
                choice: IpAddressChoice::AddressesOrRanges(ip_intervals_to_ranges(
                    fam.afi,
                    &intersections,
                )),
            });
        }
    }
    Ok(crate::model::rc::IpResourceSet { families })
}

fn intersect_ee_as_resources_vrs(
    child_as: &crate::model::rc::AsResourceSet,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
    issuer_resources_index: &IssuerResourcesIndex,
) -> Result<crate::model::rc::AsResourceSet, ObjectValidateError> {
    let _ = issuer_effective_as;
    if matches!(child_as.asnum, Some(AsIdentifierChoice::Inherit))
        || matches!(child_as.rdi, Some(AsIdentifierChoice::Inherit))
    {
        return Err(ObjectValidateError::EeResourcesNotSubset);
    }
    let asnum = child_as.asnum.as_ref().map(|choice| {
        let child_intervals = as_choice_to_merged_intervals(choice);
        AsIdentifierChoice::AsIdsOrRanges(as_intervals_to_items(&intersect_as_intervals(
            &child_intervals,
            issuer_resources_index.asnum.as_deref().unwrap_or(&[]),
        )))
    });
    let rdi = child_as.rdi.as_ref().map(|choice| {
        let child_intervals = as_choice_to_merged_intervals(choice);
        AsIdentifierChoice::AsIdsOrRanges(as_intervals_to_items(&intersect_as_intervals(
            &child_intervals,
            issuer_resources_index.rdi.as_deref().unwrap_or(&[]),
        )))
    });
    Ok(crate::model::rc::AsResourceSet { asnum, rdi })
}

fn roa_to_vrps_with_vrs(
    roa: &RoaObject,
    ee_vrs_ip: Option<&crate::model::rc::IpResourceSet>,
) -> Result<Vec<Vrp>, ObjectValidateError> {
    let vrps = roa_to_vrps(roa);
    let Some(ee_vrs_ip) = ee_vrs_ip else {
        return Err(ObjectValidateError::EeResourcesNotSubset);
    };
    for vrp in &vrps {
        let rc_prefix = roa_prefix_to_rc_prefix(&vrp.prefix);
        if !ee_vrs_ip.contains_prefix(&rc_prefix) {
            return Err(ObjectValidateError::EeResourcesNotSubset);
        }
    }
    Ok(vrps)
}

fn validate_aspa_customer_in_vrs(
    aspa: &AspaObject,
    ee_vrs_as: Option<&crate::model::rc::AsResourceSet>,
) -> Result<(), ObjectValidateError> {
    let Some(ee_vrs_as) = ee_vrs_as else {
        return Err(ObjectValidateError::EeResourcesNotSubset);
    };
    if !as_resource_set_contains_asn(ee_vrs_as, aspa.aspa.customer_as_id) {
        return Err(ObjectValidateError::EeResourcesNotSubset);
    }
    Ok(())
}

fn as_resource_set_contains_asn(resources: &crate::model::rc::AsResourceSet, asn: u32) -> bool {
    let Some(choice) = resources.asnum.as_ref() else {
        return false;
    };
    match choice {
        AsIdentifierChoice::Inherit => false,
        AsIdentifierChoice::AsIdsOrRanges(items) => items.iter().any(|item| match item {
            crate::model::rc::AsIdOrRange::Id(id) => *id == asn,
            crate::model::rc::AsIdOrRange::Range { min, max } => *min <= asn && asn <= *max,
        }),
    }
}

fn roa_prefix_to_rc_prefix(prefix: &IpPrefix) -> RcIpPrefix {
    let afi = match prefix.afi {
        RoaAfi::Ipv4 => crate::model::rc::Afi::Ipv4,
        RoaAfi::Ipv6 => crate::model::rc::Afi::Ipv6,
    };
    let mut addr = prefix.addr.to_vec();
    addr.truncate(afi.octets_len());
    RcIpPrefix {
        afi,
        prefix_len: prefix.prefix_len,
        addr,
    }
}

fn as_resources_is_subset_indexed(
    child: &AsResourceSet,
    parent: &AsResourceSet,
    idx: &IssuerResourcesIndex,
) -> bool {
    let _ = parent;
    as_choice_subset_indexed(child.asnum.as_ref(), idx.asnum.as_deref())
        && as_choice_subset_indexed(child.rdi.as_ref(), idx.rdi.as_deref())
}

fn as_choice_subset_indexed(
    child: Option<&AsIdentifierChoice>,
    parent_intervals: Option<&[(u32, u32)]>,
) -> bool {
    let Some(child) = child else {
        return true;
    };
    let Some(parent_intervals) = parent_intervals else {
        return false;
    };

    if matches!(child, AsIdentifierChoice::Inherit) {
        return false;
    }

    let child_intervals = as_choice_to_merged_intervals(child);
    for (cmin, cmax) in &child_intervals {
        if !as_interval_is_covered(parent_intervals, *cmin, *cmax) {
            return false;
        }
    }
    true
}

fn as_choice_to_merged_intervals(choice: &AsIdentifierChoice) -> Vec<(u32, u32)> {
    let mut v = Vec::new();
    match choice {
        AsIdentifierChoice::Inherit => {}
        AsIdentifierChoice::AsIdsOrRanges(items) => {
            for item in items {
                match item {
                    crate::model::rc::AsIdOrRange::Id(id) => v.push((*id, *id)),
                    crate::model::rc::AsIdOrRange::Range { min, max } => v.push((*min, *max)),
                }
            }
        }
    }
    v.sort_by_key(|(a, _)| *a);
    merge_as_intervals(&v)
}

fn merge_as_intervals(v: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (min, max) in v {
        let Some(last) = out.last_mut() else {
            out.push((*min, *max));
            continue;
        };
        if *min <= last.1.saturating_add(1) {
            last.1 = last.1.max(*max);
            continue;
        }
        out.push((*min, *max));
    }
    out
}

fn as_interval_is_covered(parent: &[(u32, u32)], min: u32, max: u32) -> bool {
    for (pmin, pmax) in parent {
        if *pmin <= min && max <= *pmax {
            return true;
        }
        if *pmin > min {
            break;
        }
    }
    false
}

fn ip_resources_is_subset_indexed(
    child: &crate::model::rc::IpResourceSet,
    parent: &crate::model::rc::IpResourceSet,
    idx: &IssuerResourcesIndex,
) -> bool {
    let _ = parent;

    for fam in &child.families {
        let parent_intervals = match fam.afi {
            crate::model::rc::Afi::Ipv4 => idx.ip_v4.as_deref(),
            crate::model::rc::Afi::Ipv6 => idx.ip_v6.as_deref(),
        };
        let Some(parent_intervals) = parent_intervals else {
            return false;
        };
        let items = match &fam.choice {
            IpAddressChoice::Inherit => return false,
            IpAddressChoice::AddressesOrRanges(items) => items,
        };

        let mut child_intervals: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for item in items {
            match item {
                IpAddressOrRange::Prefix(p) => child_intervals.push(prefix_to_range(p)),
                IpAddressOrRange::Range(r) => child_intervals.push((r.min.clone(), r.max.clone())),
            }
        }
        if child_intervals.is_empty() {
            continue;
        }
        child_intervals.sort_by(|(a, _), (b, _)| a.cmp(b));
        merge_ip_intervals_in_place(&mut child_intervals);
        if !intervals_are_covered(parent_intervals, &child_intervals) {
            return false;
        }
    }
    true
}

fn ip_items_to_merged_intervals(
    items: &[crate::model::rc::IpAddressOrRange],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut intervals = Vec::new();
    for item in items {
        match item {
            IpAddressOrRange::Prefix(p) => intervals.push(prefix_to_range(p)),
            IpAddressOrRange::Range(r) => intervals.push((r.min.clone(), r.max.clone())),
        }
    }
    intervals.sort_by(|(a, _), (b, _)| a.cmp(b));
    merge_ip_intervals_in_place(&mut intervals);
    intervals
}

fn intersect_ip_items_with_parent_intervals(
    items: &[crate::model::rc::IpAddressOrRange],
    parent_intervals: &[(Vec<u8>, Vec<u8>)],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let child_intervals = ip_items_to_merged_intervals(items);
    let mut out = Vec::new();
    let mut parent_index = 0usize;
    for (child_min, child_max) in &child_intervals {
        while parent_index < parent_intervals.len()
            && parent_intervals[parent_index].1.as_slice() < child_min.as_slice()
        {
            parent_index += 1;
        }
        let mut scan = parent_index;
        while scan < parent_intervals.len()
            && parent_intervals[scan].0.as_slice() <= child_max.as_slice()
        {
            let (parent_min, parent_max) = &parent_intervals[scan];
            let min = if bytes_leq(child_min, parent_min) {
                parent_min.clone()
            } else {
                child_min.clone()
            };
            let max = if bytes_leq(child_max, parent_max) {
                child_max.clone()
            } else {
                parent_max.clone()
            };
            if bytes_leq(&min, &max) {
                out.push((min, max));
            }
            scan += 1;
        }
    }
    merge_ip_intervals_in_place(&mut out);
    out
}

fn ip_intervals_to_ranges(
    afi: crate::model::rc::Afi,
    intervals: &[(Vec<u8>, Vec<u8>)],
) -> Vec<crate::model::rc::IpAddressOrRange> {
    intervals
        .iter()
        .map(|(min, max)| {
            IpAddressOrRange::Range(crate::model::rc::IpAddressRange {
                min: normalize_ip_bytes(afi, min),
                max: normalize_ip_bytes(afi, max),
            })
        })
        .collect()
}

fn normalize_ip_bytes(afi: crate::model::rc::Afi, bytes: &[u8]) -> Vec<u8> {
    let target_len = afi.octets_len();
    if bytes.len() == target_len {
        return bytes.to_vec();
    }
    let mut out = vec![0u8; target_len];
    let copy_len = bytes.len().min(target_len);
    out[..copy_len].copy_from_slice(&bytes[..copy_len]);
    out
}

fn intersect_as_intervals(child: &[(u32, u32)], parent: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut parent_index = 0usize;
    for (child_min, child_max) in child {
        while parent_index < parent.len() && parent[parent_index].1 < *child_min {
            parent_index += 1;
        }
        let mut scan = parent_index;
        while scan < parent.len() && parent[scan].0 <= *child_max {
            let min = (*child_min).max(parent[scan].0);
            let max = (*child_max).min(parent[scan].1);
            if min <= max {
                out.push((min, max));
            }
            scan += 1;
        }
    }
    merge_as_intervals(&out)
}

fn as_intervals_to_items(intervals: &[(u32, u32)]) -> Vec<crate::model::rc::AsIdOrRange> {
    intervals
        .iter()
        .map(|(min, max)| {
            if min == max {
                crate::model::rc::AsIdOrRange::Id(*min)
            } else {
                crate::model::rc::AsIdOrRange::Range {
                    min: *min,
                    max: *max,
                }
            }
        })
        .collect()
}

fn merge_ip_intervals_in_place(v: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    if v.is_empty() {
        return;
    }
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(v.len());
    for (min, max) in v.drain(..) {
        let Some(last) = out.last_mut() else {
            out.push((min, max));
            continue;
        };
        if bytes_leq(&min, &last.1) || bytes_is_next(&min, &last.1) {
            if bytes_leq(&last.1, &max) {
                last.1 = max;
            }
            continue;
        }
        out.push((min, max));
    }
    *v = out;
}

fn intervals_are_covered(parent: &[(Vec<u8>, Vec<u8>)], child: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let mut i = 0usize;
    for (cmin, cmax) in child {
        while i < parent.len() && parent[i].1.as_slice() < cmin.as_slice() {
            i += 1;
        }
        if i >= parent.len() {
            return false;
        }
        let (pmin, pmax) = &parent[i];
        if !bytes_leq(pmin, cmin) || !bytes_leq(cmax, pmax) {
            return false;
        }
    }
    true
}

fn prefix_to_range(prefix: &RcIpPrefix) -> (Vec<u8>, Vec<u8>) {
    let mut min = prefix.addr.clone();
    let mut max = prefix.addr.clone();
    let bitlen = prefix.afi.ub();
    let plen = prefix.prefix_len.min(bitlen);
    for bit in plen..bitlen {
        let byte = (bit / 8) as usize;
        let offset = 7 - (bit % 8);
        let mask = 1u8 << offset;
        min[byte] &= !mask;
        max[byte] |= mask;
    }
    (min, max)
}

fn bytes_leq(a: &[u8], b: &[u8]) -> bool {
    a <= b
}

fn bytes_is_next(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut carry: u16 = 1;
    for i in (0..b.len()).rev() {
        let sum = (b[i] as u16) + carry;
        let expected = (sum & 0xFF) as u8;
        carry = sum >> 8;
        if a[i] != expected {
            return false;
        }
    }
    true
}

fn build_issuer_resources_index(
    issuer_effective_ip: Option<&crate::model::rc::IpResourceSet>,
    issuer_effective_as: Option<&crate::model::rc::AsResourceSet>,
) -> IssuerResourcesIndex {
    let mut idx = IssuerResourcesIndex::default();

    if let Some(ip) = issuer_effective_ip {
        let mut v4: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut v6: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for fam in &ip.families {
            let ent = match fam.afi {
                crate::model::rc::Afi::Ipv4 => &mut v4,
                crate::model::rc::Afi::Ipv6 => &mut v6,
            };
            match &fam.choice {
                IpAddressChoice::Inherit => {
                    // Effective resources should not contain inherit; leave empty so subset fails.
                }
                IpAddressChoice::AddressesOrRanges(items) => {
                    for item in items {
                        match item {
                            IpAddressOrRange::Prefix(p) => ent.push(prefix_to_range(p)),
                            IpAddressOrRange::Range(r) => ent.push((r.min.clone(), r.max.clone())),
                        }
                    }
                }
            }
        }
        if !v4.is_empty() {
            v4.sort_by(|(a, _), (b, _)| a.cmp(b));
            merge_ip_intervals_in_place(&mut v4);
            idx.ip_v4 = Some(v4);
        }
        if !v6.is_empty() {
            v6.sort_by(|(a, _), (b, _)| a.cmp(b));
            merge_ip_intervals_in_place(&mut v6);
            idx.ip_v6 = Some(v6);
        }
    }

    if let Some(asr) = issuer_effective_as {
        if let Some(choice) = asr.asnum.as_ref()
            && !matches!(choice, AsIdentifierChoice::Inherit)
        {
            idx.asnum = Some(as_choice_to_merged_intervals(choice));
        }
        if let Some(choice) = asr.rdi.as_ref()
            && !matches!(choice, AsIdentifierChoice::Inherit)
        {
            idx.rdi = Some(as_choice_to_merged_intervals(choice));
        }
    }

    idx
}

fn roa_to_vrps(roa: &RoaObject) -> Vec<Vrp> {
    let asn = roa.roa.as_id;
    let mut out = Vec::new();
    for fam in &roa.roa.ip_addr_blocks {
        for entry in &fam.addresses {
            let max_length = entry.max_length.unwrap_or(entry.prefix.prefix_len);
            out.push(Vrp {
                asn,
                prefix: entry.prefix.clone(),
                max_length,
            });
        }
    }
    out
}

#[allow(dead_code)]
fn roa_afi_to_string(afi: RoaAfi) -> &'static str {
    match afi {
        RoaAfi::Ipv4 => "ipv4",
        RoaAfi::Ipv6 => "ipv6",
    }
}
