// Manifest URI and embedded certificate validation helpers.

fn cmp_minimal_be_unsigned(a: &[u8], b: &[u8]) -> Ordering {
    // Compare two minimal big-endian byte strings as unsigned integers.
    // (Leading zeros are not expected; callers store minimal big-endian.)
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn join_rsync_dir_and_file(base: &str, file_name: &str) -> String {
    if base.ends_with('/') {
        format!("{base}{file_name}")
    } else {
        format!("{base}/{file_name}")
    }
}

fn rsync_uri_is_under_publication_point(uri: &str, publication_point_rsync_uri: &str) -> bool {
    let pp = if publication_point_rsync_uri.ends_with('/') {
        publication_point_rsync_uri.to_string()
    } else {
        format!("{publication_point_rsync_uri}/")
    };
    uri.starts_with(&pp)
}

fn validate_manifest_embedded_ee_cert_path(
    manifest: &ManifestObject,
    files: &[crate::repository::storage::PackFile],
    issuer_ca_der: &[u8],
    issuer_ca_rsync_uri: Option<&str>,
    validation_time: time::OffsetDateTime,
) -> Result<(), ManifestFreshError> {
    let ee = &manifest.signed_object.signed_data.certificates[0];

    let crl_files = files
        .iter()
        .filter(|f| f.rsync_uri.ends_with(".crl"))
        .collect::<Vec<_>>();
    if crl_files.is_empty() {
        return Err(ManifestFreshError::NoCrlFiles);
    }

    let Some(crldp_uris) = ee
        .resource_cert
        .tbs
        .extensions
        .crl_distribution_points_uris
        .as_ref()
    else {
        return Err(ManifestFreshError::EeCrlDpMissing);
    };

    for u in crldp_uris {
        let s = u.as_str();
        if let Some(f) = crl_files.iter().find(|f| f.rsync_uri == s) {
            let crl_bytes = f.bytes().map_err(|e| ManifestFreshError::MissingFile {
                rsync_uri: format!("{s} ({e})"),
            })?;
            let issuer_ca = crate::model::rc::ResourceCertificate::decode_der(issuer_ca_der)
                .map_err(CertPathError::IssuerDecode)?;
            let (rem, issuer_spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(
                &issuer_ca.tbs.subject_public_key_info,
            )
            .map_err(|e| CertPathError::IssuerSpkiParse(e.to_string()))?;
            if !rem.is_empty() {
                return Err(CertPathError::IssuerSpkiTrailingBytes(rem.len()).into());
            }
            let issuer_crl =
                crate::model::crl::RpkixCrl::decode_der(crl_bytes).map_err(CertPathError::from)?;
            let revoked_serials = issuer_crl
                .revoked_certs
                .iter()
                .map(|rc| rc.serial_number.bytes_be.clone())
                .collect::<std::collections::HashSet<_>>();
            validate_signed_object_ee_cert_path_fast(
                ee,
                &issuer_ca,
                &issuer_spki,
                &issuer_crl,
                &revoked_serials,
                issuer_ca_rsync_uri,
                Some(f.rsync_uri.as_str()),
                validation_time,
            )?;
            return Ok(());
        }
    }

    Err(ManifestFreshError::EeCrlNotFound(
        crldp_uris
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>()
            .join(", "),
    ))
}
