#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestHistoryCandidate {
    pub identity: CaIdentity,
    pub manifest_sia_uris: Vec<String>,
    pub history: CaManifestHistory,
}

fn manifest_filename(uri: &str) -> &str {
    uri.split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
}

fn manifest_filename_changed(old: &CaManifestHistory, current_sia: &[String]) -> bool {
    !current_sia
        .iter()
        .any(|uri| manifest_filename(uri) == old.reference_filename)
}

/// Pure policy shared by staging and the locked commit. No state is reset
/// until the whole publication point has passed validation.
fn checked_manifest_history(
    old: Option<&CaManifestHistory>,
    candidate: &ManifestHistoryCandidate,
) -> Result<CaManifestHistory, ManifestFreshError> {
    let mut next = candidate.history.clone();
    if !candidate
        .manifest_sia_uris
        .iter()
        .any(|uri| uri == &next.manifest_rsync_uri)
    {
        return Err(ManifestFreshError::IssuerCaLoadFailed {
            detail: "selected manifest URI absent from verified CA SIA".into(),
        });
    }
    next.validate_internal()?;
    next.reference_filename = manifest_filename(&next.manifest_rsync_uri).into();
    next.generation = 1;
    if let Some(old) = old {
        old.validate_internal()?;
        let renamed = manifest_filename_changed(old, &candidate.manifest_sia_uris);
        if !renamed {
            next.reference_filename = old.reference_filename.clone();
            if next.manifest_rsync_uri == old.manifest_rsync_uri
                && next.manifest_sha256 == old.manifest_sha256
                && next.manifest_number_be == old.manifest_number_be
                && next.manifest_this_update == old.manifest_this_update
            {
                // The same signed file can be revalidated, but never reset a
                // reference name or bypass current validity / location checks.
                return Ok(old.clone());
            }
            if cmp_minimal_be_unsigned(&next.manifest_number_be, &old.manifest_number_be)
                != Ordering::Greater
            {
                return Err(ManifestFreshError::ManifestNumberNotIncreasing {
                    old_hex: hex::encode_upper(&old.manifest_number_be),
                    new_hex: hex::encode_upper(&next.manifest_number_be),
                });
            }
        }
        next.generation =
            old.generation
                .checked_add(1)
                .ok_or_else(|| StorageError::InvalidData {
                    entity: "ca_manifest",
                    detail: "history generation exhausted".into(),
                })?;
        if next
            .manifest_this_update
            .parse()
            .expect("validated candidate time")
            <= old
                .manifest_this_update
                .parse()
                .expect("validated history time")
        {
            return Err(ManifestFreshError::ThisUpdateNotIncreasing {
                old_rfc3339_utc: old.manifest_this_update.rfc3339_utc.clone(),
                new_rfc3339_utc: next.manifest_this_update.rfc3339_utc.clone(),
            });
        }
    }
    next.validate_internal()?;
    Ok(next)
}

#[cfg(test)]
pub(crate) fn commit_manifest_history(
    store: &RocksStore,
    candidate: &ManifestHistoryCandidate,
) -> Result<(CaManifestHistory, Option<Warning>), ManifestFreshError> {
    commit_manifest_history_with_cache(store, candidate, None, None)
}

pub(crate) fn commit_manifest_history_with_cache(
    store: &RocksStore,
    candidate: &ManifestHistoryCandidate,
    cache_context: Option<&str>,
    cache: Option<crate::validation::failed_fetch::CachedPublicationPoint>,
) -> Result<(CaManifestHistory, Option<Warning>), ManifestFreshError> {
    let mut warning = None;
    let history = store.update_ca_manifest_history_and_cache(
        &candidate.identity,
        cache_context,
        cache,
        |old| {
            let next = checked_manifest_history(old, candidate)?;
            warning = old.and_then(|old| {
                rename_warning_for_history(
                    old,
                    &candidate.identity,
                    &candidate.manifest_sia_uris,
                    &candidate.history.manifest_rsync_uri,
                )
            });
            Ok::<_, ManifestFreshError>(next)
        },
    )?;
    Ok((history, warning))
}

pub(crate) fn manifest_rename_warning(
    store: &RocksStore,
    identity: &CaIdentity,
    current_sia: &[String],
    selected_uri: &str,
) -> Result<Option<Warning>, ManifestFreshError> {
    let Some(old) = store.get_ca_manifest_history(identity)? else {
        return Ok(None);
    };
    Ok(rename_warning_for_history(
        &old,
        identity,
        current_sia,
        selected_uri,
    ))
}

fn rename_warning_for_history(
    old: &CaManifestHistory,
    identity: &CaIdentity,
    current_sia: &[String],
    selected_uri: &str,
) -> Option<Warning> {
    if !manifest_filename_changed(old, current_sia) {
        return None;
    }
    Some(Warning::new(format!(
        "manifest filename changed: ca={}:{} old={} selected={} current_sia={:?} old_number={} old_this_update={} (RFC 9981 §2–3)",
        hex::encode(identity.anchor_namespace), hex::encode(identity.spki_sha256), old.reference_filename,
        selected_uri, current_sia, hex::encode_upper(&old.manifest_number_be), old.manifest_this_update.rfc3339_utc
    )).with_category(crate::output::report::WarningCategory::SecurityPolicy).with_context(selected_uri))
}

fn validate_manifest_sia_location(
    manifest: &ManifestObject,
    actual_uri: &str,
) -> Result<(), ManifestFreshError> {
    let ee = &manifest.signed_object.signed_data.certificates[0];
    if ee
        .sia_signed_object_uris
        .iter()
        .any(|uri| uri == actual_uri)
    {
        return Ok(());
    }
    Err(ManifestFreshError::ManifestSiaUriMismatch {
        actual_uri: actual_uri.into(),
        signed_object_uris: ee.sia_signed_object_uris.clone(),
    })
}
