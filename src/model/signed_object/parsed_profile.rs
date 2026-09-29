// SignedData profile validation and EE certificate checks.

impl RpkiSignedObjectParsed {
    pub fn validate_profile(self) -> Result<RpkiSignedObject, SignedObjectValidateError> {
        self.validate_profile_with_strict_name(false)
    }

    pub fn validate_profile_with_strict_name(
        self,
        strict_name: bool,
    ) -> Result<RpkiSignedObject, SignedObjectValidateError> {
        if self.content_info_content_type != OID_SIGNED_DATA {
            return Err(SignedObjectValidateError::InvalidContentInfoContentType(
                self.content_info_content_type,
            ));
        }

        let signed_data = validate_signed_data_profile(self.signed_data, strict_name)?;

        Ok(RpkiSignedObject {
            raw_der: self.raw_der,
            content_info_content_type: OID_SIGNED_DATA.to_string(),
            signed_data,
        })
    }
}

fn parse_signed_data_from_contentinfo_cursor(
    seq: &mut CmsReader<'_>,
) -> Result<SignedDataParsed, SignedObjectParseError> {
    let inner_der = seq.take_explicit_der(0xA0).map_err(|_e| {
        SignedObjectParseError::Parse("ContentInfo.content must be [0] EXPLICIT".into())
    })?;
    let mut r = CmsReader::new(inner_der, seq.mode);
    let signed_data_seq = r
        .take_sequence()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
    if !r.is_empty() {
        return Err(SignedObjectParseError::Parse(
            "trailing bytes inside ContentInfo.content".into(),
        ));
    }
    parse_signed_data_cursor(signed_data_seq)
}

fn parse_signed_data_cursor(
    mut seq: CmsReader<'_>,
) -> Result<SignedDataParsed, SignedObjectParseError> {
    let version = seq
        .take_uint_u64()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;

    let digest_set_bytes = seq
        .take_tag(0x31)
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
    let mut digest_set = CmsReader::new(digest_set_bytes, seq.mode);
    let mut digest_algorithms: Vec<AlgorithmIdentifierParsed> = Vec::new();
    while !digest_set.is_empty() {
        let alg = digest_set
            .take_sequence()
            .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
        let (oid, params_ok) = parse_algorithm_identifier_cursor(alg)?;
        digest_algorithms.push(AlgorithmIdentifierParsed { oid, params_ok });
    }

    let encap_content_info = parse_encapsulated_content_info_cursor(
        seq.take_sequence()
            .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?,
    )?;

    let mut certificates: Option<Vec<Vec<u8>>> = None;
    let mut crls_present = false;
    let mut signer_infos: Option<Vec<SignerInfoParsed>> = None;

    while !seq.is_empty() {
        let tag = seq
            .peek_tag()
            .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
        match tag {
            0xA0 => {
                if certificates.is_some() {
                    return Err(SignedObjectParseError::Parse(
                        "SignedData.certificates appears more than once".into(),
                    ));
                }
                let content = seq
                    .take_tag(0xA0)
                    .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
                certificates = Some(split_der_objects(content, seq.mode)?);
            }
            0xA1 => {
                crls_present = true;
                seq.skip_any()
                    .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
            }
            0x31 => {
                if signer_infos.is_some() {
                    return Err(SignedObjectParseError::Parse(
                        "SignedData.signerInfos appears more than once".into(),
                    ));
                }
                let set_bytes = seq
                    .take_tag(0x31)
                    .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
                signer_infos = Some(parse_signer_infos_set_cursor(set_bytes, seq.mode)?);
            }
            _ => {
                return Err(SignedObjectParseError::Parse(
                    "unexpected field in SignedData".into(),
                ));
            }
        }
    }

    let signer_infos = signer_infos
        .ok_or_else(|| SignedObjectParseError::Parse("SignedData.signerInfos missing".into()))?;

    Ok(SignedDataParsed {
        version,
        digest_algorithms,
        encap_content_info,
        certificates,
        crls_present,
        signer_infos,
    })
}

fn parse_encapsulated_content_info_cursor(
    mut seq: CmsReader<'_>,
) -> Result<EncapsulatedContentInfoParsed, SignedObjectParseError> {
    if seq.is_empty() {
        return Err(SignedObjectParseError::Parse(
            "EncapsulatedContentInfo must be SEQUENCE of 1..2".into(),
        ));
    }

    let econtent_type = take_oid_string(&mut seq)?;

    let econtent = if seq.is_empty() {
        None
    } else {
        let inner_der = seq.take_explicit_der(0xA0).map_err(|_e| {
            SignedObjectParseError::Parse(
                "EncapsulatedContentInfo.eContent must be [0] EXPLICIT".into(),
            )
        })?;
        let mut inner = CmsReader::new(inner_der, seq.mode);
        let octets = inner
            .take_octet_string()
            .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
        if !inner.is_empty() {
            return Err(SignedObjectParseError::Parse(
                "trailing bytes inside EncapsulatedContentInfo.eContent".into(),
            ));
        }
        Some(octets)
    };
    if !seq.is_empty() {
        return Err(SignedObjectParseError::Parse(
            "EncapsulatedContentInfo must be SEQUENCE of 1..2".into(),
        ));
    }

    Ok(EncapsulatedContentInfoParsed {
        econtent_type,
        econtent,
    })
}

fn split_der_objects(
    mut input: &[u8],
    mode: CmsParseMode,
) -> Result<Vec<Vec<u8>>, SignedObjectParseError> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    while !input.is_empty() {
        let (_tag, _value, rem) =
            cms_take_tlv(input, mode).map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
        let consumed = input.len() - rem.len();
        out.push(input[..consumed].to_vec());
        input = rem;
    }
    Ok(out)
}

fn parse_signer_infos_set_cursor(
    set_bytes: &[u8],
    mode: CmsParseMode,
) -> Result<Vec<SignerInfoParsed>, SignedObjectParseError> {
    let mut set = CmsReader::new(set_bytes, mode);
    let mut out: Vec<SignerInfoParsed> = Vec::new();
    while !set.is_empty() {
        let si = set
            .take_sequence()
            .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
        out.push(parse_signer_info_cursor(si)?);
    }
    Ok(out)
}

fn validate_ee_certificate(
    der: &[u8],
    strict_name: bool,
) -> Result<ResourceEeCertificate, SignedObjectValidateError> {
    let (rem, cert) = X509Certificate::from_der(der)
        .map_err(|e| SignedObjectValidateError::EeCertificateParse(e.to_string()))?;
    if !rem.is_empty() {
        return Err(SignedObjectValidateError::EeCertificateParse(format!(
            "trailing bytes after EE certificate DER: {}",
            rem.len()
        )));
    }

    let rc = match ResourceCertificate::from_der(der) {
        Ok(v) => v,
        Err(e) => {
            return match e {
                crate::model::rc::ResourceCertificateDecodeError::Validate(
                    crate::model::rc::ResourceCertificateProfileError::SignedObjectSiaNotUri,
                ) => Err(SignedObjectValidateError::EeCertificateSignedObjectSiaNotUri),
                crate::model::rc::ResourceCertificateDecodeError::Validate(
                    crate::model::rc::ResourceCertificateProfileError::SignedObjectSiaNoRsync,
                ) => Err(SignedObjectValidateError::EeCertificateSignedObjectSiaNoRsync),
                _ => Err(SignedObjectValidateError::EeCertificateParse(e.to_string())),
            };
        }
    };
    rc.validate_rfc6487_profile(ResourceCertificateRole::SignedObjectEe)
        .map_err(|e| SignedObjectValidateError::EeCertificateParse(e.to_string()))?;
    if strict_name {
        rc.validate_strict_name_profile()
            .map_err(|e| SignedObjectValidateError::EeCertificateParse(e.to_string()))?;
    }

    let ski = rc
        .tbs
        .extensions
        .subject_key_identifier
        .clone()
        .ok_or(SignedObjectValidateError::EeCertificateMissingSki)?;

    let spki_der = rc.tbs.subject_public_key_info.clone();
    let (rem, spki) = SubjectPublicKeyInfo::from_der(&spki_der)
        .map_err(|e| SignedObjectValidateError::EeCertificateParse(e.to_string()))?;
    if !rem.is_empty() {
        return Err(SignedObjectValidateError::EeCertificateParse(
            "trailing bytes after EE SubjectPublicKeyInfo DER".to_string(),
        ));
    }
    let parsed_pk = spki.parsed().map_err(|_e| {
        SignedObjectValidateError::EeCertificateParse(
            "unsupported EE public key algorithm".to_string(),
        )
    })?;
    let (rsa_public_modulus, rsa_public_exponent) = match parsed_pk {
        PublicKey::RSA(rsa) => {
            let modulus = strip_leading_zeros(rsa.modulus).to_vec();
            let exponent = strip_leading_zeros(rsa.exponent).to_vec();
            let _ = rsa.try_exponent().map_err(|_e| {
                SignedObjectValidateError::EeCertificateParse("invalid EE RSA exponent".to_string())
            })?;
            (modulus, exponent)
        }
        _ => {
            return Err(SignedObjectValidateError::EeCertificateParse(
                "unsupported EE public key algorithm".to_string(),
            ));
        }
    };

    let sia = rc
        .tbs
        .extensions
        .subject_info_access
        .as_ref()
        .ok_or(SignedObjectValidateError::EeCertificateMissingSia)?;
    let signed_object_uris: Vec<String> = match sia {
        SubjectInfoAccess::Ee(ee) => ee.signed_object_uris.clone(),
        SubjectInfoAccess::Ca(_ca) => Vec::new(),
    };
    if signed_object_uris.is_empty() {
        return Err(SignedObjectValidateError::EeCertificateMissingSignedObjectSia);
    }
    if !signed_object_uris.iter().any(|u| u.starts_with("rsync://")) {
        return Err(SignedObjectValidateError::EeCertificateSignedObjectSiaNoRsync);
    }

    Ok(ResourceEeCertificate {
        raw_der: der.to_vec(),
        subject_key_identifier: ski,
        spki_der,
        rsa_public_modulus,
        rsa_public_exponent,
        tbs_certificate_der: cert.tbs_certificate.as_ref().to_vec(),
        signature_bytes: cert.signature_value.data.to_vec(),
        key_usage_summary: summarize_ee_key_usage(&cert),
        sia_signed_object_uris: signed_object_uris,
        resource_cert: rc,
    })
}

fn summarize_ee_key_usage(cert: &X509Certificate<'_>) -> EeKeyUsageSummary {
    for ext in cert.extensions() {
        if ext.oid.as_bytes() == OID_KEY_USAGE_RAW {
            match ext.parsed_extension() {
                ParsedExtension::KeyUsage(ku) => {
                    if !ext.critical {
                        return EeKeyUsageSummary::NotCritical;
                    }
                    let ok = ku.digital_signature()
                        && !ku.key_cert_sign()
                        && !ku.crl_sign()
                        && !ku.non_repudiation()
                        && !ku.key_encipherment()
                        && !ku.data_encipherment()
                        && !ku.key_agreement()
                        && !ku.encipher_only()
                        && !ku.decipher_only();
                    return if ok {
                        EeKeyUsageSummary::DigitalSignatureOnly
                    } else {
                        EeKeyUsageSummary::InvalidBits
                    };
                }
                other => {
                    return EeKeyUsageSummary::ParseError(format!(
                        "unexpected parsed keyUsage extension: {other:?}"
                    ));
                }
            }
        }
    }

    EeKeyUsageSummary::Missing
}

fn parse_signer_info_cursor(
    mut seq: CmsReader<'_>,
) -> Result<SignerInfoParsed, SignedObjectParseError> {
    let version = seq
        .take_uint_u64()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;

    let (sid_tag, sid_bytes) = seq
        .take_any()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
    let sid = if (sid_tag & 0xC0) == 0x80 && (sid_tag & 0x1F) == 0 {
        SignerIdentifierParsed::SubjectKeyIdentifier(sid_bytes.to_vec())
    } else {
        SignerIdentifierParsed::Other
    };

    let digest_alg_seq = seq
        .take_sequence()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
    let (digest_oid, digest_params_ok) = parse_algorithm_identifier_cursor(digest_alg_seq)?;
    let digest_algorithm = AlgorithmIdentifierParsed {
        oid: digest_oid,
        params_ok: digest_params_ok,
    };

    let mut signed_attrs_content: Option<Vec<u8>> = None;
    let mut signed_attrs_der_for_signature: Option<Vec<u8>> = None;

    if seq
        .peek_tag()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?
        == 0xA0
    {
        let (tag, full_tlv, value) = seq
            .take_any_full()
            .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
        if tag != 0xA0 {
            return Err(SignedObjectParseError::Parse(
                "SignerInfo.signedAttrs must be [0] IMPLICIT".into(),
            ));
        }
        signed_attrs_content = Some(value.to_vec());
        signed_attrs_der_for_signature = Some(make_signed_attrs_der_for_signature(full_tlv)?);
    }

    let sig_alg_seq = seq
        .take_sequence()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
    let (signature_oid, signature_params_ok) = parse_algorithm_identifier_cursor(sig_alg_seq)?;
    let signature_algorithm = AlgorithmIdentifierParsed {
        oid: signature_oid,
        params_ok: signature_params_ok,
    };

    let signature = seq
        .take_octet_string()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?
        .to_vec();

    let unsigned_attrs_present = !seq.is_empty();

    Ok(SignerInfoParsed {
        version,
        sid,
        digest_algorithm,
        signature_algorithm,
        signed_attrs_content,
        signed_attrs_der_for_signature,
        unsigned_attrs_present,
        signature,
    })
}

fn validate_signed_data_profile(
    signed_data: SignedDataParsed,
    strict_name: bool,
) -> Result<SignedDataProfiled, SignedObjectValidateError> {
    if signed_data.version != 3 {
        return Err(SignedObjectValidateError::InvalidSignedDataVersion(
            signed_data.version,
        ));
    }

    if signed_data.digest_algorithms.len() != 1 {
        return Err(SignedObjectValidateError::InvalidDigestAlgorithmsCount(
            signed_data.digest_algorithms.len(),
        ));
    }
    let digest_alg = &signed_data.digest_algorithms[0];
    if digest_alg.oid != OID_SHA256 {
        return Err(SignedObjectValidateError::InvalidDigestAlgorithm(
            digest_alg.oid.clone(),
        ));
    }

    if signed_data.crls_present {
        return Err(SignedObjectValidateError::CrlsPresent);
    }

    let econtent = signed_data
        .encap_content_info
        .econtent
        .clone()
        .ok_or(SignedObjectValidateError::EContentMissing)?;
    if econtent.is_empty() {
        return Err(SignedObjectValidateError::EContentMissing);
    }
    let encap_content_info = EncapsulatedContentInfo {
        econtent_type: signed_data.encap_content_info.econtent_type.clone(),
        econtent: econtent.clone(),
    };

    let certs = signed_data
        .certificates
        .as_ref()
        .ok_or(SignedObjectValidateError::CertificatesMissing)?;
    if certs.len() != 1 {
        return Err(SignedObjectValidateError::InvalidCertificatesCount(
            certs.len(),
        ));
    }
    let ee = validate_ee_certificate(&certs[0], strict_name)?;

    if signed_data.signer_infos.len() != 1 {
        return Err(SignedObjectValidateError::InvalidSignerInfosCount(
            signed_data.signer_infos.len(),
        ));
    }
    let signer = &signed_data.signer_infos[0];

    if signer.version != 3 {
        return Err(SignedObjectValidateError::InvalidSignerInfoVersion(
            signer.version,
        ));
    }
    let sid_ski = match &signer.sid {
        SignerIdentifierParsed::SubjectKeyIdentifier(ski) => ski.clone(),
        SignerIdentifierParsed::Other => {
            return Err(SignedObjectValidateError::InvalidSignerIdentifier);
        }
    };

    if signer.digest_algorithm.oid != OID_SHA256 {
        return Err(SignedObjectValidateError::InvalidSignerInfoDigestAlgorithm(
            signer.digest_algorithm.oid.clone(),
        ));
    }

    let signed_attrs_content = signer
        .signed_attrs_content
        .as_deref()
        .ok_or(SignedObjectValidateError::SignedAttrsMissing)?;
    let signed_attrs_der_for_signature = signer
        .signed_attrs_der_for_signature
        .clone()
        .ok_or(SignedObjectValidateError::SignedAttrsMissing)?;
    let signed_attrs = parse_signed_attrs_implicit(signed_attrs_content)?;

    if signer.unsigned_attrs_present {
        return Err(SignedObjectValidateError::UnsignedAttrsPresent);
    }

    if !signer.signature_algorithm.params_ok {
        return Err(SignedObjectValidateError::InvalidSignatureAlgorithmParameters);
    }
    let signature_algorithm = signer.signature_algorithm.oid.clone();
    if signature_algorithm != OID_RSA_ENCRYPTION
        && signature_algorithm != OID_SHA256_WITH_RSA_ENCRYPTION
    {
        return Err(SignedObjectValidateError::InvalidSignatureAlgorithm(
            signature_algorithm,
        ));
    }

    if sid_ski != ee.subject_key_identifier {
        return Err(SignedObjectValidateError::SidSkiMismatch);
    }
    if signed_attrs.content_type != encap_content_info.econtent_type {
        return Err(SignedObjectValidateError::ContentTypeAttrMismatch {
            econtent_type: encap_content_info.econtent_type.clone(),
            attr_content_type: signed_attrs.content_type.clone(),
        });
    }

    let computed = digest::digest(&digest::SHA256, &encap_content_info.econtent);
    if computed.as_ref() != signed_attrs.message_digest.as_slice() {
        return Err(SignedObjectValidateError::MessageDigestMismatch);
    }

    Ok(SignedDataProfiled {
        version: 3,
        digest_algorithms: vec![OID_SHA256.to_string()],
        encap_content_info,
        certificates: vec![ee.clone()],
        crls_present: false,
        signer_infos: vec![SignerInfoProfiled {
            version: 3,
            sid_ski,
            digest_algorithm: OID_SHA256.to_string(),
            signature_algorithm: signer.signature_algorithm.oid.clone(),
            signed_attrs,
            unsigned_attrs_present: false,
            signature: signer.signature.clone(),
            signed_attrs_der_for_signature,
        }],
    })
}
