// IP interval normalization, intersection, and coverage helpers.

fn ip_resources_by_afi_items(
    set: &IpResourceSet,
) -> Result<
    std::collections::BTreeMap<crate::model::rc::Afi, Vec<crate::model::rc::IpAddressOrRange>>,
    CaPathError,
> {
    let mut m: std::collections::BTreeMap<
        crate::model::rc::Afi,
        Vec<crate::model::rc::IpAddressOrRange>,
    > = std::collections::BTreeMap::new();
    for fam in &set.families {
        match &fam.choice {
            IpAddressChoice::Inherit => return Err(CaPathError::InheritWithoutParentResources),
            IpAddressChoice::AddressesOrRanges(items) => {
                m.insert(fam.afi, items.clone());
            }
        }
    }
    Ok(m)
}

fn ip_resources_to_merged_intervals_by_afi(
    set: &IpResourceSet,
) -> HashMap<crate::model::rc::Afi, Vec<(Vec<u8>, Vec<u8>)>> {
    let mut m: HashMap<crate::model::rc::Afi, Vec<(Vec<u8>, Vec<u8>)>> = HashMap::new();

    for fam in &set.families {
        match &fam.choice {
            IpAddressChoice::Inherit => {
                // When used in subset checks, treat inherit as "all" by leaving it absent.
                // Resolution should have happened earlier.
            }
            IpAddressChoice::AddressesOrRanges(items) => {
                let ent = m.entry(fam.afi).or_default();
                for item in items {
                    match item {
                        crate::model::rc::IpAddressOrRange::Prefix(p) => {
                            let (min, max) = prefix_to_range(p);
                            ent.push((min, max));
                        }
                        crate::model::rc::IpAddressOrRange::Range(r) => {
                            ent.push((r.min.clone(), r.max.clone()));
                        }
                    }
                }
            }
        }
    }

    for (_afi, v) in m.iter_mut() {
        v.sort_by(|(a, _), (b, _)| a.cmp(b));
        *v = merge_ip_intervals(v);
    }

    m
}

fn ip_family_items_subset_with_parent_intervals(
    child_items: &[crate::model::rc::IpAddressOrRange],
    parent_intervals: &[(Vec<u8>, Vec<u8>)],
) -> bool {
    if parent_intervals.is_empty() {
        return false;
    }

    let mut child_intervals: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for item in child_items {
        match item {
            crate::model::rc::IpAddressOrRange::Prefix(p) => {
                child_intervals.push(prefix_to_range(p))
            }
            crate::model::rc::IpAddressOrRange::Range(r) => {
                child_intervals.push((r.min.clone(), r.max.clone()))
            }
        }
    }
    child_intervals.sort_by(|(a, _), (b, _)| a.cmp(b));
    let child_intervals = merge_ip_intervals(&child_intervals);

    for (cmin, cmax) in &child_intervals {
        if !interval_is_covered(parent_intervals, cmin, cmax) {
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
            crate::model::rc::IpAddressOrRange::Prefix(p) => intervals.push(prefix_to_range(p)),
            crate::model::rc::IpAddressOrRange::Range(r) => {
                intervals.push((r.min.clone(), r.max.clone()))
            }
        }
    }
    intervals.sort_by(|(a, _), (b, _)| a.cmp(b));
    merge_ip_intervals(&intervals)
}

fn intersect_ip_items_with_parent_intervals(
    items: &[crate::model::rc::IpAddressOrRange],
    parent_intervals: &[(Vec<u8>, Vec<u8>)],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let child_intervals = ip_items_to_merged_intervals(items);
    intersect_ip_intervals(&child_intervals, parent_intervals)
}

fn intersect_ip_intervals(
    child_intervals: &[(Vec<u8>, Vec<u8>)],
    parent_intervals: &[(Vec<u8>, Vec<u8>)],
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut parent_index = 0usize;
    for (child_min, child_max) in child_intervals {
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
    merge_ip_intervals(&out)
}

fn ip_intervals_to_ranges(
    afi: crate::model::rc::Afi,
    intervals: &[(Vec<u8>, Vec<u8>)],
) -> Vec<crate::model::rc::IpAddressOrRange> {
    intervals
        .iter()
        .map(|(min, max)| {
            crate::model::rc::IpAddressOrRange::Range(crate::model::rc::IpAddressRange {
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

fn intervals_changed<T: PartialEq>(left: &[T], right: &[T]) -> bool {
    left != right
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

fn merge_ip_intervals(v: &[(Vec<u8>, Vec<u8>)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (min, max) in v {
        let Some(last) = out.last_mut() else {
            out.push((min.clone(), max.clone()));
            continue;
        };

        if bytes_leq(min, &increment_bytes(&last.1)) {
            if bytes_leq(&last.1, max) {
                last.1 = max.clone();
            }
            continue;
        }

        out.push((min.clone(), max.clone()));
    }
    out
}

fn interval_is_covered(parent: &[(Vec<u8>, Vec<u8>)], min: &[u8], max: &[u8]) -> bool {
    for (pmin, pmax) in parent {
        if bytes_leq(pmin, min) && bytes_leq(max, pmax) {
            return true;
        }
        if pmin.as_slice() > min {
            break;
        }
    }
    false
}

fn prefix_to_range(prefix: &crate::model::rc::IpPrefix) -> (Vec<u8>, Vec<u8>) {
    let mut min = prefix.addr.clone();
    let mut max = prefix.addr.clone();

    let bitlen = match prefix.afi {
        crate::model::rc::Afi::Ipv4 => 32u16,
        crate::model::rc::Afi::Ipv6 => 128u16,
    };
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
