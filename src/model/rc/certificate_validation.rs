// Resource certificate profile validation and strict-name checks.

impl ResourceCertificate {
    /// Parse step of scheme A (`parse → validate → verify`).
    pub fn parse_der(
        der: &[u8],
    ) -> Result<ResourceCertificateParsed, ResourceCertificateParseError> {
        let (rem, cert) = X509Certificate::from_der(der)
            .map_err(|e| ResourceCertificateParseError::Parse(e.to_string()))?;
        if !rem.is_empty() {
            return Err(ResourceCertificateParseError::TrailingBytes(rem.len()));
        }

        let validity_not_before = asn1_time_to_model(cert.validity().not_before);
        let validity_not_after = asn1_time_to_model(cert.validity().not_after);

        let subject_public_key_info = cert.tbs_certificate.subject_pki.raw.to_vec();

        let signature_algorithm = algorithm_identifier_value(&cert.signature_algorithm);
        let tbs_signature_algorithm = algorithm_identifier_value(&cert.tbs_certificate.signature);
        let extensions = parse_extensions_parse(cert.extensions())?;

        Ok(ResourceCertificateParsed {
            raw_der: der.to_vec(),
            version: cert.version(),
            serial_number: cert.tbs_certificate.serial.clone(),
            signature_algorithm,
            tbs_signature_algorithm,
            issuer_name: X509NameDer(cert.issuer().as_raw().to_vec()),
            subject_name: X509NameDer(cert.subject().as_raw().to_vec()),
            validity_not_before,
            validity_not_after,
            subject_public_key_info,
            extensions,
        })
    }

    /// Profile validate step of scheme A (`parse → validate → verify`).
    ///
    /// `ResourceCertificate` is already profile-validated when constructed via `decode_der()` /
    /// `ResourceCertificateParsed::validate_profile()`.
    pub fn validate_profile(&self) -> Result<(), ResourceCertificateProfileError> {
        Ok(())
    }

    pub fn validate_rfc6487_profile(
        &self,
        role: ResourceCertificateRole,
    ) -> Result<(), ResourceCertificateProfileError> {
        let role_name = match role {
            ResourceCertificateRole::TrustAnchor => "trust anchor CA",
            ResourceCertificateRole::Ca => "CA",
            ResourceCertificateRole::SignedObjectEe => "signed-object EE",
            ResourceCertificateRole::RouterEe => "router EE",
        };
        let ca_role = matches!(
            role,
            ResourceCertificateRole::TrustAnchor | ResourceCertificateRole::Ca
        );

        if ca_role {
            let constraints = self
                .tbs
                .extensions
                .basic_constraints
                .as_ref()
                .ok_or(ResourceCertificateProfileError::BasicConstraintsMissing)?;
            if !constraints.critical {
                return Err(ResourceCertificateProfileError::BasicConstraintsCriticality);
            }
            if !constraints.ca {
                return Err(ResourceCertificateProfileError::BasicConstraintsCaFalse);
            }
            if constraints.path_len_constraint.is_some() {
                return Err(ResourceCertificateProfileError::BasicConstraintsPathLenPresent);
            }
        } else if self.tbs.extensions.basic_constraints.is_some() {
            return Err(ResourceCertificateProfileError::BasicConstraintsEeMustOmit);
        }

        for oid in &self.tbs.extensions.extension_oids {
            if !is_permitted_extension(oid, role) {
                return Err(ResourceCertificateProfileError::DisallowedExtension {
                    role: role_name,
                    oid: oid.clone(),
                });
            }
        }

        let policies = self
            .tbs
            .extensions
            .certificate_policies
            .as_ref()
            .ok_or(ResourceCertificateProfileError::CertificatePoliciesMissing)?;
        if policies.policy_oid != OID_CP_IPADDR_ASNUMBER {
            return Err(ResourceCertificateProfileError::InvalidCertificatePolicy(
                policies.policy_oid.clone(),
            ));
        }
        if policies.qualifier_oids.len() > 1 {
            return Err(ResourceCertificateProfileError::CertificatePoliciesTooManyQualifiers);
        }
        if let Some(qualifier_oid) = policies.qualifier_oids.first()
            && qualifier_oid != OID_QT_CPS
        {
            return Err(
                ResourceCertificateProfileError::CertificatePoliciesInvalidQualifier(
                    qualifier_oid.clone(),
                ),
            );
        }

        if self
            .tbs
            .extensions
            .as_resources
            .as_ref()
            .is_some_and(|resources| resources.rdi.is_some())
        {
            return Err(ResourceCertificateProfileError::AsResourcesRdiPresent);
        }

        Ok(())
    }

    pub fn validate_strict_name_profile(&self) -> Result<(), ResourceCertificateProfileError> {
        validate_strict_rpki_name(&self.tbs.issuer_name, "issuer")?;
        validate_strict_rpki_name(&self.tbs.subject_name, "subject")?;
        Ok(())
    }

    /// Decode a resource certificate (`parse + validate`).
    pub fn decode_der(der: &[u8]) -> Result<Self, ResourceCertificateDecodeError> {
        Ok(Self::parse_der(der)?.validate_profile()?)
    }

    pub fn decode_der_with_strict_name(der: &[u8]) -> Result<Self, ResourceCertificateDecodeError> {
        let cert = Self::decode_der(der)?;
        cert.validate_strict_name_profile()?;
        Ok(cert)
    }

    /// Backwards-compatible helper (historical name).
    pub fn from_der(der: &[u8]) -> Result<Self, ResourceCertificateError> {
        Self::decode_der(der)
    }
}

fn is_permitted_extension(oid: &str, role: ResourceCertificateRole) -> bool {
    matches!(
        oid,
        OID_BASIC_CONSTRAINTS
            | OID_KEY_USAGE
            | OID_SUBJECT_KEY_IDENTIFIER
            | OID_AUTHORITY_KEY_IDENTIFIER
            | OID_CRL_DISTRIBUTION_POINTS
            | OID_AUTHORITY_INFO_ACCESS
            | OID_SUBJECT_INFO_ACCESS
            | OID_CERTIFICATE_POLICIES
            | OID_IP_ADDR_BLOCKS
            | OID_AUTONOMOUS_SYS_IDS
    ) || (role == ResourceCertificateRole::RouterEe && oid == OID_EXTENDED_KEY_USAGE)
}

fn validate_strict_rpki_name(
    name: &X509NameDer,
    role: &'static str,
) -> Result<(), ResourceCertificateProfileError> {
    let mut name_seq = DerReader::new(name.as_raw())
        .take_sequence()
        .map_err(|e| ResourceCertificateProfileError::StrictName { role, detail: e })?;

    let mut common_name_count = 0usize;
    let mut serial_number_count = 0usize;

    while !name_seq.is_empty() {
        let set_bytes = name_seq
            .take_tag(0x31)
            .map_err(|e| ResourceCertificateProfileError::StrictName { role, detail: e })?;
        let mut rdn_set = DerReader::new(set_bytes);
        if rdn_set.is_empty() {
            return Err(ResourceCertificateProfileError::StrictName {
                role,
                detail: "RelativeDistinguishedName SET is empty".to_string(),
            });
        }

        while !rdn_set.is_empty() {
            let mut attr = rdn_set
                .take_sequence()
                .map_err(|e| ResourceCertificateProfileError::StrictName { role, detail: e })?;
            let oid = attr
                .take_tag(0x06)
                .map_err(|e| ResourceCertificateProfileError::StrictName { role, detail: e })?;
            let (value_tag, _value) = attr
                .take_any()
                .map_err(|e| ResourceCertificateProfileError::StrictName { role, detail: e })?;
            if !attr.is_empty() {
                return Err(ResourceCertificateProfileError::StrictName {
                    role,
                    detail: "AttributeTypeAndValue must be SEQUENCE of 2".to_string(),
                });
            }

            match *oid {
                // 2.5.4.3 commonName
                [0x55, 0x04, 0x03] => {
                    common_name_count += 1;
                    if value_tag != 0x13 {
                        return Err(ResourceCertificateProfileError::StrictName {
                            role,
                            detail: format!(
                                "commonName must be PrintableString, got tag 0x{value_tag:02X}"
                            ),
                        });
                    }
                }
                // 2.5.4.5 serialNumber
                [0x55, 0x04, 0x05] => {
                    serial_number_count += 1;
                    if value_tag != 0x13 {
                        return Err(ResourceCertificateProfileError::StrictName {
                            role,
                            detail: format!(
                                "serialNumber must be PrintableString, got tag 0x{value_tag:02X}"
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    if common_name_count != 1 {
        return Err(ResourceCertificateProfileError::StrictName {
            role,
            detail: format!("commonName must appear exactly once, got {common_name_count}"),
        });
    }
    if serial_number_count > 1 {
        return Err(ResourceCertificateProfileError::StrictName {
            role,
            detail: format!("serialNumber must appear at most once, got {serial_number_count}"),
        });
    }
    Ok(())
}
