// DER parsing helpers for certificate extensions and resources.

fn algorithm_identifier_value(
    ai: &x509_parser::x509::AlgorithmIdentifier<'_>,
) -> AlgorithmIdentifierValue {
    let parameters = ai.parameters.as_ref().map(|p| AlgorithmParametersValue {
        class: p.class(),
        tag: p.tag(),
        data: p.as_bytes().to_vec(),
    });
    // NOTE(perf): Avoid `to_id_string()` allocations for the algorithms we expect
    // in RPKI resource certificates. Fall back to `to_id_string()` for unexpected
    // algorithms (mostly error paths).
    let oid = if ai.algorithm.as_bytes() == OID_SHA256_WITH_RSA_ENCRYPTION_RAW {
        OID_SHA256_WITH_RSA_ENCRYPTION.to_string()
    } else {
        ai.algorithm.to_id_string()
    };
    AlgorithmIdentifierValue { oid, parameters }
}

fn parse_extensions_parse(
    exts: &[X509Extension<'_>],
) -> Result<RcExtensionsParsed, ResourceCertificateParseError> {
    let mut basic_constraints: Vec<BasicConstraintsProfile> = Vec::new();
    let mut ski: Vec<(Vec<u8>, bool)> = Vec::new();
    let mut aki: Vec<(AuthorityKeyIdentifierParsed, bool)> = Vec::new();
    let mut crldp: Vec<(CrlDistributionPointsParsed, bool)> = Vec::new();
    let mut aia: Vec<(AuthorityInfoAccessParsed, bool)> = Vec::new();
    let mut sia: Vec<(SubjectInfoAccessParsed, bool)> = Vec::new();
    let mut cert_policies: Vec<(Vec<CertificatePoliciesProfile>, bool)> = Vec::new();
    let mut extension_oids: Vec<String> = Vec::with_capacity(exts.len());

    let mut ip_resources: Vec<(IpResourceSet, bool)> = Vec::new();
    let mut as_resources: Vec<(AsResourceSet, bool)> = Vec::new();

    for ext in exts {
        let oid = ext.oid.as_bytes();
        extension_oids.push(ext.oid.to_id_string());
        if oid == OID_BASIC_CONSTRAINTS_RAW {
            let ParsedExtension::BasicConstraints(bc) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "basicConstraints parse failed".into(),
                ));
            };
            basic_constraints.push(BasicConstraintsProfile {
                ca: bc.ca,
                critical: ext.critical,
                path_len_constraint: bc.path_len_constraint,
            });
        } else if oid == OID_SUBJECT_KEY_IDENTIFIER_RAW {
            let ParsedExtension::SubjectKeyIdentifier(s) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "subjectKeyIdentifier parse failed".into(),
                ));
            };
            ski.push((s.0.to_vec(), ext.critical));
        } else if oid == OID_AUTHORITY_KEY_IDENTIFIER_RAW {
            let ParsedExtension::AuthorityKeyIdentifier(a) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "authorityKeyIdentifier parse failed".into(),
                ));
            };
            aki.push((
                AuthorityKeyIdentifierParsed {
                    key_identifier: a.key_identifier.as_ref().map(|k| k.0.to_vec()),
                    has_authority_cert_issuer: a.authority_cert_issuer.is_some(),
                    has_authority_cert_serial: a.authority_cert_serial.is_some(),
                },
                ext.critical,
            ));
        } else if oid == OID_CRL_DISTRIBUTION_POINTS_RAW {
            let ParsedExtension::CRLDistributionPoints(p) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "cRLDistributionPoints parse failed".into(),
                ));
            };
            crldp.push((parse_crldp_parse(p)?, ext.critical));
        } else if oid == OID_AUTHORITY_INFO_ACCESS_RAW {
            let ParsedExtension::AuthorityInfoAccess(p) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "authorityInfoAccess parse failed".into(),
                ));
            };
            aia.push((parse_aia_parse(p.accessdescs.as_slice())?, ext.critical));
        } else if oid == OID_SUBJECT_INFO_ACCESS_RAW {
            let ParsedExtension::SubjectInfoAccess(s) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "subjectInfoAccess parse failed".into(),
                ));
            };
            sia.push((parse_sia_parse(s.accessdescs.as_slice())?, ext.critical));
        } else if oid == OID_CERTIFICATE_POLICIES_RAW {
            let ParsedExtension::CertificatePolicies(cp) = ext.parsed_extension() else {
                return Err(ResourceCertificateParseError::Parse(
                    "certificatePolicies parse failed".into(),
                ));
            };
            let mut policies: Vec<CertificatePoliciesProfile> = Vec::with_capacity(cp.len());
            for p in cp.iter() {
                let b = p.policy_id.as_bytes();
                let policy_oid = if b == OID_CP_IPADDR_ASNUMBER_RAW {
                    OID_CP_IPADDR_ASNUMBER.to_string()
                } else {
                    p.policy_id.to_id_string()
                };
                let qualifier_oids = p
                    .policy_qualifiers
                    .as_ref()
                    .map(|qualifiers| {
                        qualifiers
                            .iter()
                            .map(|qualifier| qualifier.policy_qualifier_id.to_id_string())
                            .collect()
                    })
                    .unwrap_or_default();
                policies.push(CertificatePoliciesProfile {
                    policy_oid,
                    qualifier_oids,
                });
            }
            cert_policies.push((policies, ext.critical));
        } else if oid == OID_IP_ADDR_BLOCKS_RAW {
            let parsed = IpResourceSet::decode_extn_value(ext.value)
                .map_err(|_e| ResourceCertificateParseError::InvalidIpResourcesEncoding)?;
            ip_resources.push((parsed, ext.critical));
        } else if oid == OID_AUTONOMOUS_SYS_IDS_RAW {
            let parsed = AsResourceSet::decode_extn_value(ext.value)
                .map_err(|_e| ResourceCertificateParseError::InvalidAsResourcesEncoding)?;
            as_resources.push((parsed, ext.critical));
        }
    }

    Ok(RcExtensionsParsed {
        basic_constraints,
        subject_key_identifier: ski,
        authority_key_identifier: aki,
        crl_distribution_points: crldp,
        authority_info_access: aia,
        subject_info_access: sia,
        certificate_policies: cert_policies,
        extension_oids,
        ip_resources,
        as_resources,
    })
}

fn parse_aia_parse(
    access: &[x509_parser::extensions::AccessDescription<'_>],
) -> Result<AuthorityInfoAccessParsed, ResourceCertificateParseError> {
    let mut ca_issuers_uris: Vec<String> = Vec::new();
    let mut ca_issuers_access_location_not_uri = false;

    for ad in access {
        if ad.access_method.as_bytes() != OID_AD_CA_ISSUERS_RAW {
            continue;
        }
        let uri = match &ad.access_location {
            x509_parser::extensions::GeneralName::URI(u) => u,
            _ => {
                ca_issuers_access_location_not_uri = true;
                continue;
            }
        };
        ca_issuers_uris.push(uri.to_string());
    }

    Ok(AuthorityInfoAccessParsed {
        ca_issuers_uris,
        ca_issuers_access_location_not_uri,
    })
}

fn parse_crldp_parse(
    crldp: &x509_parser::extensions::CRLDistributionPoints<'_>,
) -> Result<CrlDistributionPointsParsed, ResourceCertificateParseError> {
    let mut out: Vec<CrlDistributionPointParsed> = Vec::new();
    for p in crldp.iter() {
        let mut full_name_uris: Vec<String> = Vec::new();
        let mut full_name_not_uri = false;
        let mut full_name_present = false;
        let mut name_relative_to_crl_issuer_present = false;
        let mut distribution_point_present = false;

        if let Some(dp) = &p.distribution_point {
            distribution_point_present = true;
            match dp {
                x509_parser::extensions::DistributionPointName::FullName(names) => {
                    full_name_present = true;
                    for n in names {
                        match n {
                            x509_parser::extensions::GeneralName::URI(u) => {
                                full_name_uris.push(u.to_string());
                            }
                            _ => {
                                full_name_not_uri = true;
                            }
                        }
                    }
                }
                x509_parser::extensions::DistributionPointName::NameRelativeToCRLIssuer(_) => {
                    name_relative_to_crl_issuer_present = true;
                }
            }
        }

        out.push(CrlDistributionPointParsed {
            distribution_point_present,
            reasons_present: p.reasons.is_some(),
            crl_issuer_present: p.crl_issuer.is_some(),
            name_relative_to_crl_issuer_present,
            full_name_uris,
            full_name_not_uri,
            full_name_present,
        });
    }
    Ok(CrlDistributionPointsParsed {
        distribution_points: out,
    })
}

fn parse_sia_parse(
    access: &[x509_parser::extensions::AccessDescription<'_>],
) -> Result<SubjectInfoAccessParsed, ResourceCertificateParseError> {
    let mut all = Vec::with_capacity(access.len());
    let mut signed_object_uris: Vec<String> = Vec::new();
    let mut signed_object_access_location_not_uri = false;

    for ad in access {
        let access_method_oid = if ad.access_method.as_bytes() == OID_AD_CA_REPOSITORY_RAW {
            OID_AD_CA_REPOSITORY.to_string()
        } else if ad.access_method.as_bytes() == OID_AD_RPKI_MANIFEST_RAW {
            OID_AD_RPKI_MANIFEST.to_string()
        } else if ad.access_method.as_bytes() == OID_AD_RPKI_NOTIFY_RAW {
            OID_AD_RPKI_NOTIFY.to_string()
        } else if ad.access_method.as_bytes() == OID_AD_SIGNED_OBJECT_RAW {
            OID_AD_SIGNED_OBJECT.to_string()
        } else {
            ad.access_method.to_id_string()
        };
        let is_signed_object = access_method_oid == OID_AD_SIGNED_OBJECT;
        let uri = match &ad.access_location {
            x509_parser::extensions::GeneralName::URI(u) => u,
            _ => {
                if is_signed_object {
                    signed_object_access_location_not_uri = true;
                }
                continue;
            }
        };
        if is_signed_object {
            signed_object_uris.push(uri.to_string());
        }
        all.push(AccessDescription {
            access_method_oid,
            access_location: uri.to_string(),
        });
    }

    Ok(SubjectInfoAccessParsed {
        access_descriptions: all,
        signed_object_uris,
        signed_object_access_location_not_uri,
    })
}

fn parse_ip_addr_blocks(ext_value: &[u8]) -> Result<IpResourceSet, ()> {
    let (rem, obj) = parse_der(ext_value).map_err(|_| ())?;
    if !rem.is_empty() {
        return Err(());
    }
    let seq = obj.as_sequence().map_err(|_| ())?;
    let mut families = Vec::with_capacity(seq.len());
    for fam in seq {
        let fam_seq = fam.as_sequence().map_err(|_| ())?;
        if fam_seq.len() != 2 {
            return Err(());
        }
        let af_bytes = fam_seq[0].as_slice().map_err(|_| ())?;
        if af_bytes.len() != 2 {
            return Err(());
        }
        let afi = match af_bytes {
            [0x00, 0x01] => Afi::Ipv4,
            [0x00, 0x02] => Afi::Ipv6,
            _ => return Err(()),
        };

        let choice = match &fam_seq[1].content {
            BerObjectContent::Null => IpAddressChoice::Inherit,
            BerObjectContent::Sequence(_) => {
                let items_seq = fam_seq[1].as_sequence().map_err(|_| ())?;
                let mut items = Vec::with_capacity(items_seq.len());
                for item in items_seq {
                    items.push(parse_ip_address_or_range(afi, item)?);
                }
                IpAddressChoice::AddressesOrRanges(items)
            }
            _ => return Err(()),
        };
        families.push(IpAddressFamily { afi, choice });
    }
    Ok(IpResourceSet { families })
}

fn parse_ip_address_or_range(afi: Afi, obj: &DerObject<'_>) -> Result<IpAddressOrRange, ()> {
    match &obj.content {
        BerObjectContent::BitString(_, _) => {
            Ok(IpAddressOrRange::Prefix(parse_ip_prefix(afi, obj)?))
        }
        BerObjectContent::Sequence(_) => {
            let seq = obj.as_sequence().map_err(|_| ())?;
            if seq.len() != 2 {
                return Err(());
            }
            let min = parse_ip_address_bound(afi, &seq[0], false)?;
            let max = parse_ip_address_bound(afi, &seq[1], true)?;
            Ok(IpAddressOrRange::Range(IpAddressRange { min, max }))
        }
        _ => Err(()),
    }
}

fn parse_ip_prefix(afi: Afi, obj: &DerObject<'_>) -> Result<IpPrefix, ()> {
    let (unused_bits, bytes) = match &obj.content {
        BerObjectContent::BitString(unused, bso) => (*unused, bso.data.to_vec()),
        _ => return Err(()),
    };
    if unused_bits > 7 {
        return Err(());
    }
    if !bytes.is_empty() && unused_bits != 0 {
        let mask = (1u8 << unused_bits) - 1;
        if (bytes[bytes.len() - 1] & mask) != 0 {
            return Err(());
        }
    } else if bytes.is_empty() && unused_bits != 0 {
        return Err(());
    }
    let prefix_len = (bytes.len() * 8)
        .checked_sub(unused_bits as usize)
        .ok_or(())? as u16;
    if prefix_len > afi.ub() {
        return Err(());
    }
    let addr = canonicalize_prefix_addr(afi, prefix_len, &bytes);
    Ok(IpPrefix {
        afi,
        prefix_len,
        addr,
    })
}

/// Parse an RFC 3779 `IPAddress` BIT STRING into an address-like byte array.
///
/// When used as an `IPAddressRange` endpoint, RFC 3779 allows endpoints to be encoded with
/// fewer than `ub` bits. In that case, the missing bits are interpreted as 0s for the lower
/// bound and 1s for the upper bound. This is essential to correctly interpret ranges that
/// are expressed on non-octet boundaries.
fn parse_ip_address_bound(
    afi: Afi,
    obj: &DerObject<'_>,
    fill_remaining_ones: bool,
) -> Result<Vec<u8>, ()> {
    let (unused_bits, bytes) = match &obj.content {
        BerObjectContent::BitString(unused, bso) => (*unused, bso.data.to_vec()),
        _ => return Err(()),
    };
    if unused_bits > 7 {
        return Err(());
    }
    if !bytes.is_empty() && unused_bits != 0 {
        let mask = (1u8 << unused_bits) - 1;
        if (bytes[bytes.len() - 1] & mask) != 0 {
            return Err(());
        }
    } else if bytes.is_empty() && unused_bits != 0 {
        return Err(());
    }

    let bit_len: u16 = (bytes.len() * 8)
        .checked_sub(unused_bits as usize)
        .ok_or(())?
        .try_into()
        .map_err(|_| ())?;
    if bit_len > afi.ub() {
        return Err(());
    }

    let mut out = vec![0u8; afi.octets_len()];
    let copy_len = bytes.len().min(out.len());
    out[..copy_len].copy_from_slice(&bytes[..copy_len]);

    if fill_remaining_ones {
        if bit_len == 0 {
            out.fill(0xFF);
            return Ok(out);
        }

        let last_bit = (bit_len - 1) as usize;
        let last_byte = last_bit / 8;
        let rem = (bit_len % 8) as u8;

        if rem != 0 && last_byte < out.len() {
            // Set the (8-rem) trailing bits in the last byte to 1.
            let mask: u8 = (1u8 << (8 - rem)) - 1;
            out[last_byte] |= mask;
        }
        for b in out.iter_mut().skip(last_byte + 1) {
            *b = 0xFF;
        }
    }

    Ok(out)
}

fn parse_as_identifiers(ext_value: &[u8]) -> Result<AsResourceSet, ()> {
    let (rem, obj) = parse_der(ext_value).map_err(|_| ())?;
    if !rem.is_empty() {
        return Err(());
    }
    let seq = obj.as_sequence().map_err(|_| ())?;
    let mut asnum: Option<AsIdentifierChoice> = None;
    let mut rdi: Option<AsIdentifierChoice> = None;
    for item in seq {
        if item.class() != Class::ContextSpecific {
            return Err(());
        }
        match item.tag() {
            Tag(0) => {
                if asnum.is_some() {
                    return Err(());
                }
                let inner = parse_explicit_inner(item)?;
                asnum = Some(parse_as_identifier_choice(&inner)?);
            }
            Tag(1) => {
                if rdi.is_some() {
                    return Err(());
                }
                let inner = parse_explicit_inner(item)?;
                rdi = Some(parse_as_identifier_choice(&inner)?);
            }
            _ => return Err(()),
        }
    }
    Ok(AsResourceSet { asnum, rdi })
}

fn parse_explicit_inner<'a>(obj: &'a DerObject<'a>) -> Result<DerObject<'a>, ()> {
    let inner_der = obj.as_slice().map_err(|_| ())?;
    let (rem, inner) = parse_der(inner_der).map_err(|_| ())?;
    if !rem.is_empty() {
        return Err(());
    }
    Ok(inner)
}

fn parse_as_identifier_choice(obj: &DerObject<'_>) -> Result<AsIdentifierChoice, ()> {
    match &obj.content {
        BerObjectContent::Null => Ok(AsIdentifierChoice::Inherit),
        BerObjectContent::Sequence(_) => {
            let seq = obj.as_sequence().map_err(|_| ())?;
            let mut items = Vec::with_capacity(seq.len());
            for item in seq {
                items.push(parse_as_id_or_range(item)?);
            }
            Ok(AsIdentifierChoice::AsIdsOrRanges(items))
        }
        _ => Err(()),
    }
}

fn parse_as_id_or_range(obj: &DerObject<'_>) -> Result<AsIdOrRange, ()> {
    match &obj.content {
        BerObjectContent::Integer(_) => {
            let v = obj.as_u64().map_err(|_| ())?;
            if v > u32::MAX as u64 {
                return Err(());
            }
            Ok(AsIdOrRange::Id(v as u32))
        }
        BerObjectContent::Sequence(_) => {
            let seq = obj.as_sequence().map_err(|_| ())?;
            if seq.len() != 2 {
                return Err(());
            }
            let min = seq[0].as_u64().map_err(|_| ())?;
            let max = seq[1].as_u64().map_err(|_| ())?;
            if min > u32::MAX as u64 || max > u32::MAX as u64 || min > max {
                return Err(());
            }
            Ok(AsIdOrRange::Range {
                min: min as u32,
                max: max as u32,
            })
        }
        _ => Err(()),
    }
}

fn canonicalize_prefix_addr(afi: Afi, prefix_len: u16, bytes: &[u8]) -> Vec<u8> {
    let full_len = afi.octets_len();
    let mut addr = vec![0u8; full_len];
    let copy_len = bytes.len().min(full_len);
    addr[..copy_len].copy_from_slice(&bytes[..copy_len]);

    if prefix_len == 0 {
        return addr;
    }

    let last_prefix_bit = (prefix_len - 1) as usize;
    let last_prefix_byte = last_prefix_bit / 8;
    let rem = (prefix_len % 8) as u8;
    if rem != 0 && last_prefix_byte < addr.len() {
        let mask: u8 = 0xFF << (8 - rem);
        addr[last_prefix_byte] &= mask;
    }
    addr
}

fn prefix_covers(resource: &IpPrefix, subject: &IpPrefix) -> bool {
    if resource.afi != subject.afi {
        return false;
    }
    if resource.prefix_len > subject.prefix_len {
        return false;
    }
    let n = resource.prefix_len as usize;
    let whole = n / 8;
    let rem = (n % 8) as u8;
    if resource.addr.len() != subject.addr.len() {
        return false;
    }
    if resource.addr[..whole] != subject.addr[..whole] {
        return false;
    }
    if rem == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - rem);
    (resource.addr[whole] & mask) == (subject.addr[whole] & mask)
}

fn prefix_range(afi: Afi, p: &IpPrefix) -> (u128, u128) {
    let mut base_bytes = [0u8; 16];
    match afi {
        Afi::Ipv4 => {
            base_bytes[12..].copy_from_slice(&p.addr[..4]);
        }
        Afi::Ipv6 => {
            base_bytes.copy_from_slice(&p.addr[..16]);
        }
    }
    let base = u128::from_be_bytes(base_bytes);
    let host_bits = (afi.ub() - p.prefix_len) as u32;
    if host_bits == 0 {
        return (base, base);
    }
    let mask = (1u128 << host_bits) - 1;
    (base, base | mask)
}

fn range_covers_prefix(afi: Afi, r: &IpAddressRange, p: &IpPrefix) -> bool {
    let (p_min, p_max) = prefix_range(afi, p);
    let r_min = bytes_to_u128(afi, &r.min);
    let r_max = bytes_to_u128(afi, &r.max);
    r_min <= p_min && p_max <= r_max
}

fn bytes_to_u128(afi: Afi, bytes: &[u8]) -> u128 {
    let mut out = [0u8; 16];
    match afi {
        Afi::Ipv4 => {
            let copy_len = bytes.len().min(4);
            out[12..12 + copy_len].copy_from_slice(&bytes[..copy_len]);
        }
        Afi::Ipv6 => {
            let copy_len = bytes.len().min(16);
            out[..copy_len].copy_from_slice(&bytes[..copy_len]);
        }
    }
    u128::from_be_bytes(out)
}
