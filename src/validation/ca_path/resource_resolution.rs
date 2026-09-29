// Effective IP/AS resource resolution and interval helpers.

#[derive(Clone, Debug)]
struct ResourceResolution {
    effective_ip_resources: Option<IpResourceSet>,
    effective_as_resources: Option<AsResourceSet>,
    warnings: ResourceValidationWarnings,
}

fn resolve_child_resources(
    child_ip: Option<&IpResourceSet>,
    issuer_effective_ip: Option<&IpResourceSet>,
    child_as: Option<&AsResourceSet>,
    issuer_effective_as: Option<&AsResourceSet>,
    issuer_resources_index: &IssuerEffectiveResourcesIndex,
    mode: ResourceValidationMode,
) -> Result<ResourceResolution, CaPathError> {
    match mode {
        ResourceValidationMode::Rfc6487 => Ok(ResourceResolution {
            effective_ip_resources: resolve_child_ip_resources_indexed(
                child_ip,
                issuer_effective_ip,
                issuer_resources_index.parent_ip_by_afi_items.as_ref(),
                &issuer_resources_index.parent_ip_merged_intervals,
            )?,
            effective_as_resources: resolve_child_as_resources_indexed(
                child_as,
                issuer_effective_as,
                issuer_resources_index.parent_asnum_intervals.as_deref(),
                issuer_resources_index.parent_rdi_intervals.as_deref(),
            )?,
            warnings: ResourceValidationWarnings::default(),
        }),
        ResourceValidationMode::ValidationUpdate03 => {
            let (effective_ip_resources, ip_reduced_by_vrs, ip_vrs_empty) =
                resolve_child_ip_resources_vrs(
                    child_ip,
                    issuer_effective_ip,
                    issuer_resources_index.parent_ip_by_afi_items.as_ref(),
                    &issuer_resources_index.parent_ip_merged_intervals,
                )?;
            let (effective_as_resources, as_reduced_by_vrs, as_vrs_empty) =
                resolve_child_as_resources_vrs(
                    child_as,
                    issuer_effective_as,
                    issuer_resources_index.parent_asnum_intervals.as_deref(),
                    issuer_resources_index.parent_rdi_intervals.as_deref(),
                )?;
            Ok(ResourceResolution {
                effective_ip_resources,
                effective_as_resources,
                warnings: ResourceValidationWarnings {
                    ip_reduced_by_vrs,
                    as_reduced_by_vrs,
                    ip_vrs_empty,
                    as_vrs_empty,
                },
            })
        }
    }
}

#[cfg(test)]
fn resolve_child_ip_resources(
    child_ip: Option<&IpResourceSet>,
    issuer_effective: Option<&IpResourceSet>,
) -> Result<Option<IpResourceSet>, CaPathError> {
    let precomputed_parent_by_afi = issuer_effective
        .map(ip_resources_by_afi_items)
        .transpose()?;
    let precomputed_parent_intervals = issuer_effective
        .map(ip_resources_to_merged_intervals_by_afi)
        .unwrap_or_default();
    resolve_child_ip_resources_indexed(
        child_ip,
        issuer_effective,
        precomputed_parent_by_afi.as_ref(),
        &precomputed_parent_intervals,
    )
}

fn resolve_child_ip_resources_indexed(
    child_ip: Option<&IpResourceSet>,
    issuer_effective: Option<&IpResourceSet>,
    parent_by_afi: Option<
        &BTreeMap<crate::model::rc::Afi, Vec<crate::model::rc::IpAddressOrRange>>,
    >,
    parent_intervals_by_afi: &HashMap<crate::model::rc::Afi, Vec<(Vec<u8>, Vec<u8>)>>,
) -> Result<Option<IpResourceSet>, CaPathError> {
    let Some(child_ip) = child_ip else {
        return Ok(None);
    };

    let Some(_parent) = issuer_effective else {
        if child_ip.has_any_inherit() {
            return Err(CaPathError::InheritWithoutParentResources);
        }
        // With no parent effective resources, we cannot validate subset.
        return Err(CaPathError::ResourcesNotSubset);
    };

    // Resolve per-AFI inherit, producing an effective set with no inherit.
    let parent_by_afi = parent_by_afi.ok_or(CaPathError::InheritWithoutParentResources)?;
    let mut out_families: Vec<crate::model::rc::IpAddressFamily> = Vec::new();

    for fam in &child_ip.families {
        match &fam.choice {
            IpAddressChoice::Inherit => {
                let items = parent_by_afi
                    .get(&fam.afi)
                    .ok_or(CaPathError::InheritWithoutParentResources)?;
                out_families.push(crate::model::rc::IpAddressFamily {
                    afi: fam.afi,
                    choice: IpAddressChoice::AddressesOrRanges(items.clone()),
                });
            }
            IpAddressChoice::AddressesOrRanges(items) => {
                // Subset check against parent union for that AFI.
                let parent_intervals = parent_intervals_by_afi
                    .get(&fam.afi)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if !ip_family_items_subset_with_parent_intervals(items, parent_intervals) {
                    return Err(CaPathError::ResourcesNotSubset);
                }
                out_families.push(crate::model::rc::IpAddressFamily {
                    afi: fam.afi,
                    choice: IpAddressChoice::AddressesOrRanges(items.clone()),
                });
            }
        }
    }

    Ok(Some(IpResourceSet {
        families: out_families,
    }))
}

fn resolve_child_ip_resources_vrs(
    child_ip: Option<&IpResourceSet>,
    issuer_effective: Option<&IpResourceSet>,
    parent_by_afi: Option<
        &BTreeMap<crate::model::rc::Afi, Vec<crate::model::rc::IpAddressOrRange>>,
    >,
    parent_intervals_by_afi: &HashMap<crate::model::rc::Afi, Vec<(Vec<u8>, Vec<u8>)>>,
) -> Result<(Option<IpResourceSet>, bool, bool), CaPathError> {
    let Some(child_ip) = child_ip else {
        return Ok((None, false, false));
    };
    if child_ip.has_any_inherit() && issuer_effective.is_none() {
        return Err(CaPathError::InheritWithoutParentResources);
    }

    let parent_by_afi = parent_by_afi.unwrap_or_else(|| {
        static EMPTY: std::sync::OnceLock<
            BTreeMap<crate::model::rc::Afi, Vec<crate::model::rc::IpAddressOrRange>>,
        > = std::sync::OnceLock::new();
        EMPTY.get_or_init(BTreeMap::new)
    });
    let mut out_families = Vec::new();
    let mut reduced = false;
    let mut saw_declared = false;

    for fam in &child_ip.families {
        match &fam.choice {
            IpAddressChoice::Inherit => {
                let items = parent_by_afi
                    .get(&fam.afi)
                    .ok_or(CaPathError::InheritWithoutParentResources)?;
                out_families.push(crate::model::rc::IpAddressFamily {
                    afi: fam.afi,
                    choice: IpAddressChoice::AddressesOrRanges(items.clone()),
                });
            }
            IpAddressChoice::AddressesOrRanges(items) => {
                saw_declared = saw_declared || !items.is_empty();
                let parent_intervals = parent_intervals_by_afi
                    .get(&fam.afi)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let intersections =
                    intersect_ip_items_with_parent_intervals(items, parent_intervals);
                let child_intervals = ip_items_to_merged_intervals(items);
                if intervals_changed(&child_intervals, &intersections) {
                    reduced = true;
                }
                if !intersections.is_empty() {
                    out_families.push(crate::model::rc::IpAddressFamily {
                        afi: fam.afi,
                        choice: IpAddressChoice::AddressesOrRanges(ip_intervals_to_ranges(
                            fam.afi,
                            &intersections,
                        )),
                    });
                }
            }
        }
    }

    let empty = saw_declared && out_families.is_empty();
    Ok((
        Some(IpResourceSet {
            families: out_families,
        }),
        reduced,
        empty,
    ))
}

#[cfg(test)]
fn resolve_child_as_resources(
    child_as: Option<&AsResourceSet>,
    issuer_effective: Option<&AsResourceSet>,
) -> Result<Option<AsResourceSet>, CaPathError> {
    let precomputed_asnum = issuer_effective
        .and_then(|resources| resources.asnum.as_ref().map(as_choice_to_merged_intervals));
    let precomputed_rdi = issuer_effective
        .and_then(|resources| resources.rdi.as_ref().map(as_choice_to_merged_intervals));
    resolve_child_as_resources_indexed(
        child_as,
        issuer_effective,
        precomputed_asnum.as_deref(),
        precomputed_rdi.as_deref(),
    )
}

fn resolve_child_as_resources_indexed(
    child_as: Option<&AsResourceSet>,
    issuer_effective: Option<&AsResourceSet>,
    parent_asnum_intervals: Option<&[(u32, u32)]>,
    parent_rdi_intervals: Option<&[(u32, u32)]>,
) -> Result<Option<AsResourceSet>, CaPathError> {
    let Some(child_as) = child_as else {
        return Ok(None);
    };
    let Some(parent) = issuer_effective else {
        if matches!(child_as.asnum, Some(AsIdentifierChoice::Inherit))
            || matches!(child_as.rdi, Some(AsIdentifierChoice::Inherit))
        {
            return Err(CaPathError::InheritWithoutParentResources);
        }
        return Err(CaPathError::ResourcesNotSubset);
    };

    let asnum = match child_as.asnum.as_ref() {
        None => None,
        Some(AsIdentifierChoice::Inherit) => parent
            .asnum
            .clone()
            .ok_or(CaPathError::InheritWithoutParentResources)
            .map(Some)?,
        Some(_) => {
            if !as_choice_subset_with_parent_intervals(
                child_as.asnum.as_ref(),
                parent.asnum.as_ref(),
                parent_asnum_intervals,
            ) {
                return Err(CaPathError::ResourcesNotSubset);
            }
            child_as.asnum.clone()
        }
    };

    let rdi = match child_as.rdi.as_ref() {
        None => None,
        Some(AsIdentifierChoice::Inherit) => parent
            .rdi
            .clone()
            .ok_or(CaPathError::InheritWithoutParentResources)
            .map(Some)?,
        Some(_) => {
            if !as_choice_subset_with_parent_intervals(
                child_as.rdi.as_ref(),
                parent.rdi.as_ref(),
                parent_rdi_intervals,
            ) {
                return Err(CaPathError::ResourcesNotSubset);
            }
            child_as.rdi.clone()
        }
    };

    Ok(Some(AsResourceSet { asnum, rdi }))
}

fn resolve_child_as_resources_vrs(
    child_as: Option<&AsResourceSet>,
    issuer_effective: Option<&AsResourceSet>,
    parent_asnum_intervals: Option<&[(u32, u32)]>,
    parent_rdi_intervals: Option<&[(u32, u32)]>,
) -> Result<(Option<AsResourceSet>, bool, bool), CaPathError> {
    let Some(child_as) = child_as else {
        return Ok((None, false, false));
    };
    if issuer_effective.is_none()
        && (matches!(child_as.asnum, Some(AsIdentifierChoice::Inherit))
            || matches!(child_as.rdi, Some(AsIdentifierChoice::Inherit)))
    {
        return Err(CaPathError::InheritWithoutParentResources);
    }

    let (asnum, asnum_reduced, asnum_empty) = resolve_as_choice_vrs(
        child_as.asnum.as_ref(),
        issuer_effective.and_then(|p| p.asnum.as_ref()),
        parent_asnum_intervals,
    )?;
    let (rdi, rdi_reduced, rdi_empty) = resolve_as_choice_vrs(
        child_as.rdi.as_ref(),
        issuer_effective.and_then(|p| p.rdi.as_ref()),
        parent_rdi_intervals,
    )?;
    Ok((
        Some(AsResourceSet { asnum, rdi }),
        asnum_reduced || rdi_reduced,
        asnum_empty || rdi_empty,
    ))
}

fn resolve_as_choice_vrs(
    child: Option<&AsIdentifierChoice>,
    parent: Option<&AsIdentifierChoice>,
    parent_intervals_hint: Option<&[(u32, u32)]>,
) -> Result<(Option<AsIdentifierChoice>, bool, bool), CaPathError> {
    let Some(child) = child else {
        return Ok((None, false, false));
    };
    match child {
        AsIdentifierChoice::Inherit => {
            let parent = parent
                .cloned()
                .ok_or(CaPathError::InheritWithoutParentResources)?;
            Ok((Some(parent), false, false))
        }
        AsIdentifierChoice::AsIdsOrRanges(_) => {
            let child_intervals = as_choice_to_merged_intervals(child);
            let parent_intervals;
            let parent_intervals = match parent_intervals_hint {
                Some(v) => v,
                None => {
                    parent_intervals = parent
                        .map(as_choice_to_merged_intervals)
                        .unwrap_or_default();
                    parent_intervals.as_slice()
                }
            };
            let intersections = intersect_as_intervals(&child_intervals, parent_intervals);
            let reduced = child_intervals != intersections;
            let empty = !child_intervals.is_empty() && intersections.is_empty();
            Ok((
                Some(AsIdentifierChoice::AsIdsOrRanges(as_intervals_to_items(
                    &intersections,
                ))),
                reduced,
                empty,
            ))
        }
    }
}

fn as_choice_subset_with_parent_intervals(
    child: Option<&AsIdentifierChoice>,
    parent: Option<&AsIdentifierChoice>,
    parent_intervals_hint: Option<&[(u32, u32)]>,
) -> bool {
    let Some(child) = child else {
        return true;
    };
    let Some(parent) = parent else {
        return false;
    };

    // Treat inherit as "all of parent" here; actual resolution is handled elsewhere.
    if matches!(child, AsIdentifierChoice::Inherit) {
        return true;
    }
    if matches!(parent, AsIdentifierChoice::Inherit) {
        return true;
    }

    let child_intervals = as_choice_to_merged_intervals(child);
    let owned_parent_intervals;
    let parent_intervals = match parent_intervals_hint {
        Some(intervals) => intervals,
        None => {
            owned_parent_intervals = as_choice_to_merged_intervals(parent);
            owned_parent_intervals.as_slice()
        }
    };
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
    v.sort_by_key(|(a, _b)| *a);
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
