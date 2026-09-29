// CA path resource and certificate validation tests.

use super::*;
use crate::model::common::X509NameDer;
use crate::model::oid::OID_CP_IPADDR_ASNUMBER;
use crate::model::rc::{
    Afi, AsIdOrRange, AsIdentifierChoice, AsResourceSet, IpAddressChoice, IpAddressFamily,
    IpAddressOrRange, IpPrefix, IpResourceSet,
};
use crate::model::rc::{
    BasicConstraintsProfile, CertificatePoliciesProfile, RcExtensions, ResourceCertKind,
    ResourceCertificate, RpkixTbsCertificate,
};
use der_parser::num_bigint::BigUint;
use std::process::Command;
fn dummy_cert(
    kind: ResourceCertKind,
    subject_dn: &str,
    issuer_dn: &str,
    ski: Option<Vec<u8>>,
    aki: Option<Vec<u8>>,
    aia: Option<Vec<&str>>,
    crldp: Option<Vec<&str>>,
) -> ResourceCertificate {
    let aia = aia.map(|v| v.into_iter().map(|s| s.to_string()).collect::<Vec<_>>());
    let crldp = crldp.map(|v| v.into_iter().map(|s| s.to_string()).collect::<Vec<_>>());

    ResourceCertificate {
        raw_der: Vec::new(),
        kind,
        tbs: RpkixTbsCertificate {
            version: 2,
            serial_number: BigUint::from(1u8),
            signature_algorithm: "1.2.840.113549.1.1.11".to_string(),
            issuer_name: X509NameDer(issuer_dn.as_bytes().to_vec()),
            subject_name: X509NameDer(subject_dn.as_bytes().to_vec()),
            validity_not_before: time::OffsetDateTime::UNIX_EPOCH,
            validity_not_after: time::OffsetDateTime::UNIX_EPOCH,
            subject_public_key_info: Vec::new(),
            extensions: RcExtensions {
                basic_constraints_ca: kind == ResourceCertKind::Ca,
                basic_constraints: (kind == ResourceCertKind::Ca).then_some(
                    BasicConstraintsProfile {
                        ca: true,
                        critical: true,
                        path_len_constraint: None,
                    },
                ),
                subject_key_identifier: ski,
                authority_key_identifier: aki,
                crl_distribution_points_uris: crldp,
                ca_issuers_uris: aia,
                subject_info_access: None,
                certificate_policies_oid: (kind == ResourceCertKind::Ca)
                    .then_some(OID_CP_IPADDR_ASNUMBER.to_string()),
                certificate_policies: (kind == ResourceCertKind::Ca).then_some(
                    CertificatePoliciesProfile {
                        policy_oid: OID_CP_IPADDR_ASNUMBER.to_string(),
                        qualifier_oids: Vec::new(),
                    },
                ),
                extension_oids: Vec::new(),
                ip_resources: None,
                as_resources: None,
            },
        },
    }
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn write_cert_der_with_addext(dir: &std::path::Path, addext: Option<&str>) -> Vec<u8> {
    assert!(openssl_available(), "openssl is required for this test");
    let key = dir.join("k.pem");
    let cert = dir.join("c.pem");
    let der = dir.join("c.der");

    let mut cmd = Command::new("openssl");
    cmd.arg("req")
        .arg("-x509")
        .arg("-newkey")
        .arg("rsa:2048")
        .arg("-nodes")
        .arg("-keyout")
        .arg(&key)
        .arg("-subj")
        .arg("/CN=ku")
        .arg("-days")
        .arg("1")
        .arg("-out")
        .arg(&cert);
    if let Some(ext) = addext {
        cmd.arg("-addext").arg(ext);
    }
    let out = cmd.output().expect("openssl req");
    assert!(
        out.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = Command::new("openssl")
        .arg("x509")
        .arg("-in")
        .arg(&cert)
        .arg("-outform")
        .arg("DER")
        .arg("-out")
        .arg(&der)
        .output()
        .expect("openssl x509");
    assert!(
        out.status.success(),
        "openssl x509 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read(&der).expect("read der")
}

fn gen_issuer_and_child_der(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    assert!(openssl_available(), "openssl is required for this test");
    let issuer_key = dir.join("issuer.key");
    let issuer_csr = dir.join("issuer.csr");
    let issuer_pem = dir.join("issuer.pem");
    let issuer_der = dir.join("issuer.der");

    let child_key = dir.join("child.key");
    let child_csr = dir.join("child.csr");
    let child_pem = dir.join("child.pem");
    let child_der = dir.join("child.der");

    let other_key = dir.join("other.key");
    let other_csr = dir.join("other.csr");
    let other_pem = dir.join("other.pem");
    let other_der = dir.join("other.der");

    let run = |cmd: &mut Command| {
        let out = cmd.output().expect("run openssl");
        assert!(
            out.status.success(),
            "command failed: {:?}\nstderr={}",
            cmd,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // Issuer self-signed.
    run(Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&issuer_key)
        .arg("2048"));
    run(Command::new("openssl")
        .args(["req", "-new", "-key"])
        .arg(&issuer_key)
        .args(["-subj", "/CN=issuer", "-out"])
        .arg(&issuer_csr));
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&issuer_csr)
        .args(["-signkey"])
        .arg(&issuer_key)
        .args(["-days", "1", "-out"])
        .arg(&issuer_pem));
    run(Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&issuer_pem)
        .args(["-outform", "DER", "-out"])
        .arg(&issuer_der));

    // Child signed by issuer.
    run(Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&child_key)
        .arg("2048"));
    run(Command::new("openssl")
        .args(["req", "-new", "-key"])
        .arg(&child_key)
        .args(["-subj", "/CN=child", "-out"])
        .arg(&child_csr));
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&child_csr)
        .args(["-CA"])
        .arg(&issuer_pem)
        .args(["-CAkey"])
        .arg(&issuer_key)
        .args(["-CAcreateserial", "-days", "1", "-out"])
        .arg(&child_pem));
    run(Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&child_pem)
        .args(["-outform", "DER", "-out"])
        .arg(&child_der));

    // Other self-signed issuer.
    run(Command::new("openssl")
        .args(["genrsa", "-out"])
        .arg(&other_key)
        .arg("2048"));
    run(Command::new("openssl")
        .args(["req", "-new", "-key"])
        .arg(&other_key)
        .args(["-subj", "/CN=other", "-out"])
        .arg(&other_csr));
    run(Command::new("openssl")
        .args(["x509", "-req", "-in"])
        .arg(&other_csr)
        .args(["-signkey"])
        .arg(&other_key)
        .args(["-days", "1", "-out"])
        .arg(&other_pem));
    run(Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&other_pem)
        .args(["-outform", "DER", "-out"])
        .arg(&other_der));

    (
        std::fs::read(&issuer_der).expect("read issuer der"),
        std::fs::read(&child_der).expect("read child der"),
        std::fs::read(&other_der).expect("read other der"),
    )
}

#[test]
fn resolve_child_ip_resources_rejects_inherit_without_parent_effective_resources() {
    let child = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::Inherit,
        }],
    };
    let err = resolve_child_ip_resources(Some(&child), None).unwrap_err();
    assert!(matches!(err, CaPathError::InheritWithoutParentResources));
}

#[test]
fn resolve_child_ip_resources_rejects_non_inherit_without_parent_effective_resources() {
    let child = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![]),
        }],
    };
    let err = resolve_child_ip_resources(Some(&child), None).unwrap_err();
    assert!(matches!(err, CaPathError::ResourcesNotSubset));
}

#[test]
fn ip_resources_by_afi_items_rejects_inherit_families() {
    let parent = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv6,
            choice: IpAddressChoice::Inherit,
        }],
    };
    let err = ip_resources_by_afi_items(&parent).unwrap_err();
    assert!(matches!(err, CaPathError::InheritWithoutParentResources));
}

#[test]
fn resolve_child_as_resources_rejects_inherit_without_parent_effective_resources() {
    let child = AsResourceSet {
        asnum: Some(AsIdentifierChoice::Inherit),
        rdi: None,
    };
    let err = resolve_child_as_resources(Some(&child), None).unwrap_err();
    assert!(matches!(err, CaPathError::InheritWithoutParentResources));
}

#[test]
fn validation_update_03_intersects_overclaiming_child_ip_resources() {
    let issuer = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 24,
                addr: vec![10, 0, 0, 0],
            })]),
        }],
    };
    let child = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 23,
                addr: vec![10, 0, 0, 0],
            })]),
        }],
    };
    let index = IssuerEffectiveResourcesIndex::from_effective_resources(Some(&issuer), None)
        .expect("index");
    let resolved = resolve_child_resources(
        Some(&child),
        Some(&issuer),
        None,
        None,
        &index,
        ResourceValidationMode::ValidationUpdate03,
    )
    .expect("vrs resolution");
    assert!(resolved.warnings.ip_reduced_by_vrs);
    assert!(!resolved.warnings.ip_vrs_empty);
    let effective = resolved.effective_ip_resources.expect("effective ip");
    assert!(effective.families[0].contains_prefix(&IpPrefix {
        afi: Afi::Ipv4,
        prefix_len: 24,
        addr: vec![10, 0, 0, 0],
    }));
    assert!(!effective.families[0].contains_prefix(&IpPrefix {
        afi: Afi::Ipv4,
        prefix_len: 24,
        addr: vec![10, 0, 1, 0],
    }));
}

#[test]
fn validation_update_03_keeps_empty_vrs_instead_of_rejecting_child_ca() {
    let issuer = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 24,
                addr: vec![10, 0, 0, 0],
            })]),
        }],
    };
    let child = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 24,
                addr: vec![192, 0, 2, 0],
            })]),
        }],
    };
    let index = IssuerEffectiveResourcesIndex::from_effective_resources(Some(&issuer), None)
        .expect("index");
    let strict_err = resolve_child_resources(
        Some(&child),
        Some(&issuer),
        None,
        None,
        &index,
        ResourceValidationMode::Rfc6487,
    )
    .unwrap_err();
    assert!(matches!(strict_err, CaPathError::ResourcesNotSubset));

    let resolved = resolve_child_resources(
        Some(&child),
        Some(&issuer),
        None,
        None,
        &index,
        ResourceValidationMode::ValidationUpdate03,
    )
    .expect("vrs resolution");
    assert!(resolved.warnings.ip_reduced_by_vrs);
    assert!(resolved.warnings.ip_vrs_empty);
    assert!(
        resolved
            .effective_ip_resources
            .expect("effective ip")
            .families
            .is_empty()
    );
}

#[test]
fn validation_update_03_intersects_overclaiming_child_as_resources() {
    let issuer = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range {
                min: 64500,
                max: 64510,
            },
        ])),
        rdi: None,
    };
    let child = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range {
                min: 64505,
                max: 64520,
            },
        ])),
        rdi: None,
    };
    let index = IssuerEffectiveResourcesIndex::from_effective_resources(None, Some(&issuer))
        .expect("index");
    let resolved = resolve_child_resources(
        None,
        None,
        Some(&child),
        Some(&issuer),
        &index,
        ResourceValidationMode::ValidationUpdate03,
    )
    .expect("vrs resolution");
    assert!(resolved.warnings.as_reduced_by_vrs);
    assert!(!resolved.warnings.as_vrs_empty);
    let effective = resolved.effective_as_resources.expect("effective as");
    assert_eq!(
        effective.asnum,
        Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range {
                min: 64505,
                max: 64510,
            },
        ]))
    );
}

#[test]
fn validation_update_03_records_all_resource_warning_summary_parts() {
    let issuer_ip = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 24,
                addr: vec![10, 0, 0, 0],
            })]),
        }],
    };
    let child_ip = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 24,
                addr: vec![192, 0, 2, 0],
            })]),
        }],
    };
    let issuer_as = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range {
                min: 64500,
                max: 64510,
            },
        ])),
        rdi: None,
    };
    let child_as = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range {
                min: 64520,
                max: 64530,
            },
        ])),
        rdi: None,
    };
    let index =
        IssuerEffectiveResourcesIndex::from_effective_resources(Some(&issuer_ip), Some(&issuer_as))
            .expect("index");

    let resolved = resolve_child_resources(
        Some(&child_ip),
        Some(&issuer_ip),
        Some(&child_as),
        Some(&issuer_as),
        &index,
        ResourceValidationMode::ValidationUpdate03,
    )
    .expect("vrs resolution");

    assert!(resolved.warnings.ip_reduced_by_vrs);
    assert!(resolved.warnings.ip_vrs_empty);
    assert!(resolved.warnings.as_reduced_by_vrs);
    assert!(resolved.warnings.as_vrs_empty);
    assert_eq!(
        resolved.warnings.summary(),
        "ip_reduced_by_vrs,as_reduced_by_vrs,ip_vrs_empty,as_vrs_empty"
    );
    assert!(!resolved.warnings.is_empty());
}

#[test]
fn child_aki_mismatch_is_rejected() {
    let issuer = dummy_cert(
        ResourceCertKind::Ca,
        "CN=issuer",
        "CN=issuer",
        Some(vec![1]),
        None,
        None,
        None,
    );
    let child = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        Some(vec![9]),
        Some(vec!["rsync://example.test/issuer.cer"]),
        Some(vec!["rsync://example.test/issuer.crl"]),
    );
    let err = validate_child_aki_matches_issuer_ski(&child, &issuer).unwrap_err();
    assert!(matches!(err, CaPathError::ChildAkiMismatch), "{err}");
}

#[test]
fn child_aia_missing_is_rejected() {
    let _issuer = dummy_cert(
        ResourceCertKind::Ca,
        "CN=issuer",
        "CN=issuer",
        Some(vec![1]),
        None,
        None,
        None,
    );
    let child = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        Some(vec![1]),
        None,
        Some(vec!["rsync://example.test/issuer.crl"]),
    );
    let err = validate_child_aia_points_to_issuer_uri(&child, "rsync://example.test/issuer.cer")
        .unwrap_err();
    assert!(matches!(err, CaPathError::ChildAiaMissing), "{err}");

    // Also cover issuer ski missing.
    let issuer_missing_ski = dummy_cert(
        ResourceCertKind::Ca,
        "CN=issuer",
        "CN=issuer",
        None,
        None,
        None,
        None,
    );
    let err = validate_child_aki_matches_issuer_ski(&child, &issuer_missing_ski).unwrap_err();
    assert!(matches!(err, CaPathError::IssuerSkiMissing), "{err}");
}

#[test]
fn child_aia_issuer_uri_mismatch_is_rejected() {
    let _issuer = dummy_cert(
        ResourceCertKind::Ca,
        "CN=issuer",
        "CN=issuer",
        Some(vec![1]),
        None,
        None,
        None,
    );
    let child = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        Some(vec![1]),
        Some(vec!["rsync://example.test/other.cer"]),
        Some(vec!["rsync://example.test/issuer.crl"]),
    );
    let err = validate_child_aia_points_to_issuer_uri(&child, "rsync://example.test/issuer.cer")
        .unwrap_err();
    assert!(
        matches!(err, CaPathError::ChildAiaIssuerUriMismatch),
        "{err}"
    );
}

#[test]
fn child_crldp_mismatch_is_rejected() {
    let issuer = dummy_cert(
        ResourceCertKind::Ca,
        "CN=issuer",
        "CN=issuer",
        Some(vec![1]),
        None,
        None,
        None,
    );
    let child = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        Some(vec![1]),
        Some(vec!["rsync://example.test/issuer.cer"]),
        None,
    );
    let err =
        validate_child_crldp_contains_issuer_crl_uri(&child, "rsync://example.test/issuer.crl")
            .unwrap_err();
    assert!(matches!(err, CaPathError::ChildCrlDpMissing), "{err}");

    let child = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        Some(vec![1]),
        Some(vec!["rsync://example.test/issuer.cer"]),
        Some(vec!["rsync://example.test/other.crl"]),
    );
    let err =
        validate_child_crldp_contains_issuer_crl_uri(&child, "rsync://example.test/issuer.crl")
            .unwrap_err();
    assert!(matches!(err, CaPathError::ChildCrlDpUriMismatch), "{err}");

    // Cover child AKI missing.
    let child_missing_aki = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        None,
        Some(vec!["rsync://example.test/issuer.cer"]),
        Some(vec!["rsync://example.test/issuer.crl"]),
    );
    let err = validate_child_aki_matches_issuer_ski(&child_missing_aki, &issuer).unwrap_err();
    assert!(matches!(err, CaPathError::ChildAkiMissing), "{err}");
}

#[test]
fn child_binding_checks_accept_when_matching() {
    let issuer = dummy_cert(
        ResourceCertKind::Ca,
        "CN=issuer",
        "CN=issuer",
        Some(vec![1]),
        None,
        None,
        None,
    );
    let child = dummy_cert(
        ResourceCertKind::Ca,
        "CN=child",
        "CN=issuer",
        Some(vec![2]),
        Some(vec![1]),
        Some(vec!["rsync://example.test/issuer.cer"]),
        Some(vec!["rsync://example.test/issuer.crl"]),
    );
    validate_child_aki_matches_issuer_ski(&child, &issuer).expect("aki ok");
    validate_child_aia_points_to_issuer_uri(&child, "rsync://example.test/issuer.cer")
        .expect("aia ok");
    validate_child_crldp_contains_issuer_crl_uri(&child, "rsync://example.test/issuer.crl")
        .expect("crldp ok");
}

#[test]
fn validate_child_ca_key_usage_accepts_only_keycertsign_and_crlsign_critical() {
    let td = tempfile::tempdir().expect("tempdir");
    let der =
        write_cert_der_with_addext(td.path(), Some("keyUsage = critical, keyCertSign, cRLSign"));
    let cert = parse_x509_cert(&der).expect("x509 parse ok");
    validate_child_ca_key_usage(&cert).expect("key usage ok");
}

#[test]
fn validate_child_ca_key_usage_rejects_missing_noncritical_and_invalid_bits() {
    let td = tempfile::tempdir().expect("tempdir");
    let missing = write_cert_der_with_addext(td.path(), None);
    let cert = parse_x509_cert(&missing).expect("x509 parse ok");
    let err = validate_child_ca_key_usage(&cert).unwrap_err();
    assert!(matches!(err, CaPathError::KeyUsageMissing), "{err}");

    let td = tempfile::tempdir().expect("tempdir");
    let noncritical =
        write_cert_der_with_addext(td.path(), Some("keyUsage = keyCertSign, cRLSign"));
    let cert = parse_x509_cert(&noncritical).expect("x509 parse ok");
    let err = validate_child_ca_key_usage(&cert).unwrap_err();
    assert!(matches!(err, CaPathError::KeyUsageNotCritical), "{err}");

    let td = tempfile::tempdir().expect("tempdir");
    let invalid = write_cert_der_with_addext(
        td.path(),
        Some("keyUsage = critical, keyCertSign, cRLSign, digitalSignature"),
    );
    let cert = parse_x509_cert(&invalid).expect("x509 parse ok");
    let err = validate_child_ca_key_usage(&cert).unwrap_err();
    assert!(matches!(err, CaPathError::KeyUsageInvalidBits), "{err}");
}

#[test]
fn verify_cert_signature_with_issuer_accepts_valid_chain_and_rejects_wrong_issuer() {
    let td = tempfile::tempdir().expect("tempdir");
    let (issuer, child, other) = gen_issuer_and_child_der(td.path());
    let issuer_cert = parse_x509_cert(&issuer).expect("x509 parse issuer");
    let child_cert = parse_x509_cert(&child).expect("x509 parse child");
    verify_child_signature(&child_cert, &issuer_cert.tbs_certificate.subject_pki)
        .expect("signature ok");
    let other_cert = parse_x509_cert(&other).expect("x509 parse other");
    let err =
        verify_child_signature(&child_cert, &other_cert.tbs_certificate.subject_pki).unwrap_err();
    assert!(
        matches!(err, CaPathError::ChildSignatureInvalid(_)),
        "{err}"
    );
}

#[test]
fn issuer_effective_resources_index_and_indexed_resolvers_cover_success_and_failure_paths() {
    use crate::model::rc::{AsIdOrRange, IpPrefix};

    let parent_ip = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 8,
                addr: vec![10, 0, 0, 0],
            })]),
        }],
    };
    let parent_as = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range {
                min: 64500,
                max: 64599,
            },
        ])),
        rdi: Some(AsIdentifierChoice::AsIdsOrRanges(vec![AsIdOrRange::Id(
            65000,
        )])),
    };
    let idx =
        IssuerEffectiveResourcesIndex::from_effective_resources(Some(&parent_ip), Some(&parent_as))
            .expect("index builds");
    assert_eq!(
        idx.parent_ip_by_afi_items.as_ref().map(|v| v.len()),
        Some(1)
    );
    assert_eq!(idx.parent_ip_merged_intervals.len(), 1);
    assert_eq!(
        idx.parent_asnum_intervals.as_ref().map(|v| v.len()),
        Some(1)
    );
    assert_eq!(idx.parent_rdi_intervals.as_ref().map(|v| v.len()), Some(1));

    let child_ip_subset = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 16,
                addr: vec![10, 1, 0, 0],
            })]),
        }],
    };
    assert!(
        resolve_child_ip_resources_indexed(
            Some(&child_ip_subset),
            Some(&parent_ip),
            idx.parent_ip_by_afi_items.as_ref(),
            &idx.parent_ip_merged_intervals,
        )
        .expect("subset should resolve")
        .is_some()
    );

    let child_ip_bad = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 16,
                addr: vec![11, 0, 0, 0],
            })]),
        }],
    };
    let err = resolve_child_ip_resources_indexed(
        Some(&child_ip_bad),
        Some(&parent_ip),
        idx.parent_ip_by_afi_items.as_ref(),
        &idx.parent_ip_merged_intervals,
    )
    .unwrap_err();
    assert!(matches!(err, CaPathError::ResourcesNotSubset));

    let child_as_subset = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![AsIdOrRange::Id(
            64542,
        )])),
        rdi: Some(AsIdentifierChoice::AsIdsOrRanges(vec![AsIdOrRange::Id(
            65000,
        )])),
    };
    assert!(
        resolve_child_as_resources_indexed(
            Some(&child_as_subset),
            Some(&parent_as),
            idx.parent_asnum_intervals.as_deref(),
            idx.parent_rdi_intervals.as_deref(),
        )
        .expect("subset as resolves")
        .is_some()
    );

    let child_as_bad = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![AsIdOrRange::Id(
            65123,
        )])),
        rdi: None,
    };
    let err = resolve_child_as_resources_indexed(
        Some(&child_as_bad),
        Some(&parent_as),
        idx.parent_asnum_intervals.as_deref(),
        idx.parent_rdi_intervals.as_deref(),
    )
    .unwrap_err();
    assert!(matches!(err, CaPathError::ResourcesNotSubset));
}

#[test]
fn resolve_child_ip_and_as_resources_success_paths() {
    use crate::model::rc::{AsIdOrRange, IpAddressOrRange, IpPrefix};

    let parent_ip = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 8,
                addr: vec![10, 0, 0, 0],
            })]),
        }],
    };

    let child_ip_inherit = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::Inherit,
        }],
    };
    let eff = resolve_child_ip_resources(Some(&child_ip_inherit), Some(&parent_ip))
        .expect("inherit resolves")
        .expect("some ip");
    assert_eq!(eff.families.len(), 1);
    assert!(matches!(
        eff.families[0].choice,
        IpAddressChoice::AddressesOrRanges(_)
    ));

    let child_ip_subset = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 16,
                addr: vec![10, 1, 0, 0],
            })]),
        }],
    };
    resolve_child_ip_resources(Some(&child_ip_subset), Some(&parent_ip))
        .expect("subset ok")
        .expect("some");

    let child_ip_bad = IpResourceSet {
        families: vec![IpAddressFamily {
            afi: Afi::Ipv4,
            choice: IpAddressChoice::AddressesOrRanges(vec![IpAddressOrRange::Prefix(IpPrefix {
                afi: Afi::Ipv4,
                prefix_len: 16,
                addr: vec![11, 0, 0, 0],
            })]),
        }],
    };
    let err = resolve_child_ip_resources(Some(&child_ip_bad), Some(&parent_ip)).unwrap_err();
    assert!(matches!(err, CaPathError::ResourcesNotSubset), "{err}");

    let parent_as = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![
            AsIdOrRange::Range { min: 1, max: 100 },
        ])),
        rdi: None,
    };
    let child_as_inherit = AsResourceSet {
        asnum: Some(AsIdentifierChoice::Inherit),
        rdi: None,
    };
    let eff_as = resolve_child_as_resources(Some(&child_as_inherit), Some(&parent_as))
        .expect("inherit as")
        .expect("some");
    assert_eq!(eff_as.asnum, parent_as.asnum);

    let child_as_subset = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![AsIdOrRange::Id(50)])),
        rdi: None,
    };
    resolve_child_as_resources(Some(&child_as_subset), Some(&parent_as))
        .expect("subset as")
        .expect("some");

    let child_as_bad = AsResourceSet {
        asnum: Some(AsIdentifierChoice::AsIdsOrRanges(vec![AsIdOrRange::Id(
            200,
        )])),
        rdi: None,
    };
    let err = resolve_child_as_resources(Some(&child_as_bad), Some(&parent_as)).unwrap_err();
    assert!(matches!(err, CaPathError::ResourcesNotSubset), "{err}");
}
