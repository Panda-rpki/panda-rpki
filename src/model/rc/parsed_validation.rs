// Parsed certificate and extension profile validation.

impl ResourceCertificateParsed {
    pub fn validate_profile(self) -> Result<ResourceCertificate, ResourceCertificateProfileError> {
        let version = match self.version {
            X509Version::V3 => 2u32,
            _ => return Err(ResourceCertificateProfileError::InvalidVersion),
        };

        self.validity_not_before
            .validate_encoding_rfc5280("notBefore")?;
        self.validity_not_after
            .validate_encoding_rfc5280("notAfter")?;

        if self.signature_algorithm != self.tbs_signature_algorithm {
            return Err(ResourceCertificateProfileError::SignatureAlgorithmMismatch);
        }
        if self.signature_algorithm.oid != OID_SHA256_WITH_RSA_ENCRYPTION {
            return Err(ResourceCertificateProfileError::UnsupportedSignatureAlgorithm);
        }
        if !self.signature_algorithm.params_absent_or_null() {
            return Err(ResourceCertificateProfileError::InvalidSignatureAlgorithmParameters);
        }

        let is_self_signed = self.issuer_name == self.subject_name;
        let extensions = self.extensions.validate_profile(is_self_signed)?;
        let kind = if extensions.basic_constraints_ca {
            ResourceCertKind::Ca
        } else {
            ResourceCertKind::Ee
        };

        Ok(ResourceCertificate {
            raw_der: self.raw_der,
            tbs: RpkixTbsCertificate {
                version,
                serial_number: self.serial_number,
                signature_algorithm: self.signature_algorithm.oid,
                issuer_name: self.issuer_name,
                subject_name: self.subject_name,
                validity_not_before: self.validity_not_before.utc,
                validity_not_after: self.validity_not_after.utc,
                subject_public_key_info: self.subject_public_key_info,
                extensions,
            },
            kind,
        })
    }
}

impl RcExtensionsParsed {
    pub fn validate_profile(
        self,
        is_self_signed: bool,
    ) -> Result<RcExtensions, ResourceCertificateProfileError> {
        // NOTE(perf): `self` is consumed. Prefer moving decoded fields out rather than cloning,
        // especially for large resource sets and URI lists.
        let RcExtensionsParsed {
            basic_constraints,
            subject_key_identifier,
            authority_key_identifier,
            crl_distribution_points,
            authority_info_access,
            subject_info_access,
            certificate_policies,
            extension_oids,
            ip_resources,
            as_resources,
        } = self;

        if basic_constraints.len() > 1 {
            return Err(ResourceCertificateProfileError::DuplicateExtension(
                "basicConstraints",
            ));
        }
        let basic_constraints = basic_constraints.into_iter().next();
        let basic_constraints_ca = basic_constraints.as_ref().is_some_and(|bc| bc.ca);

        let subject_key_identifier = match subject_key_identifier.len() {
            0 => None,
            1 => {
                let (ski, critical) = subject_key_identifier.into_iter().next().expect("len==1");
                if critical {
                    return Err(ResourceCertificateProfileError::SkiCriticality);
                }
                Some(ski)
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "subjectKeyIdentifier",
                ));
            }
        };

        let authority_key_identifier = match authority_key_identifier.len() {
            0 => {
                if is_self_signed {
                    None
                } else {
                    return Err(ResourceCertificateProfileError::AkiMissing);
                }
            }
            1 => {
                let (aki, critical) = authority_key_identifier.into_iter().next().expect("len==1");
                if critical {
                    return Err(ResourceCertificateProfileError::AkiCriticality);
                }
                if aki.has_authority_cert_issuer {
                    return Err(ResourceCertificateProfileError::AkiAuthorityCertIssuerPresent);
                }
                if aki.has_authority_cert_serial {
                    return Err(ResourceCertificateProfileError::AkiAuthorityCertSerialPresent);
                }
                let keyid = aki.key_identifier;
                if is_self_signed {
                    if let (Some(keyid), Some(ski)) =
                        (keyid.as_ref(), subject_key_identifier.as_ref())
                        && keyid != ski
                    {
                        return Err(ResourceCertificateProfileError::AkiSelfSignedNotEqualSki);
                    }
                } else if keyid.is_none() {
                    return Err(ResourceCertificateProfileError::AkiMissing);
                }
                keyid
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "authorityKeyIdentifier",
                ));
            }
        };

        let crl_distribution_points_uris = match crl_distribution_points.len() {
            0 => {
                if is_self_signed {
                    None
                } else {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsMissing);
                }
            }
            1 => {
                let (crldp, critical) = crl_distribution_points.into_iter().next().expect("len==1");
                if critical {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsCriticality);
                }
                if is_self_signed {
                    return Err(
                        ResourceCertificateProfileError::CrlDistributionPointsSelfSignedMustOmit,
                    );
                }
                if crldp.distribution_points.len() != 1 {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsNotSingle);
                }
                let dp = crldp
                    .distribution_points
                    .into_iter()
                    .next()
                    .expect("len==1");
                if dp.reasons_present {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsHasReasons);
                }
                if dp.crl_issuer_present {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsHasCrlIssuer);
                }
                if !dp.distribution_point_present {
                    return Err(
                        ResourceCertificateProfileError::CrlDistributionPointsNoDistributionPoint,
                    );
                }
                if dp.name_relative_to_crl_issuer_present || !dp.full_name_present {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsInvalidName);
                }
                if dp.full_name_not_uri {
                    return Err(
                        ResourceCertificateProfileError::CrlDistributionPointsFullNameNotUri,
                    );
                }
                if !dp.full_name_uris.iter().any(|u| u.starts_with("rsync://")) {
                    return Err(ResourceCertificateProfileError::CrlDistributionPointsNoRsync);
                }
                Some(dp.full_name_uris)
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "cRLDistributionPoints",
                ));
            }
        };

        let ca_issuers_uris = match authority_info_access.len() {
            0 => {
                if is_self_signed {
                    None
                } else {
                    return Err(ResourceCertificateProfileError::AuthorityInfoAccessMissing);
                }
            }
            1 => {
                let (aia, critical) = authority_info_access.into_iter().next().expect("len==1");
                if critical {
                    return Err(ResourceCertificateProfileError::AuthorityInfoAccessCriticality);
                }
                if is_self_signed {
                    return Err(
                        ResourceCertificateProfileError::AuthorityInfoAccessSelfSignedMustOmit,
                    );
                }
                if aia.ca_issuers_access_location_not_uri {
                    return Err(
                        ResourceCertificateProfileError::AuthorityInfoAccessCaIssuersNotUri,
                    );
                }
                if aia.ca_issuers_uris.is_empty() {
                    return Err(
                        ResourceCertificateProfileError::AuthorityInfoAccessMissingCaIssuers,
                    );
                }
                if !aia
                    .ca_issuers_uris
                    .iter()
                    .any(|u| u.starts_with("rsync://"))
                {
                    return Err(ResourceCertificateProfileError::AuthorityInfoAccessNoRsync);
                }
                Some(aia.ca_issuers_uris)
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "authorityInfoAccess",
                ));
            }
        };

        let subject_info_access = match subject_info_access.len() {
            0 => None,
            1 => {
                let (sia, critical) = subject_info_access.into_iter().next().expect("len==1");
                if critical {
                    return Err(ResourceCertificateProfileError::SiaCriticality);
                }
                if sia.signed_object_access_location_not_uri {
                    return Err(ResourceCertificateProfileError::SignedObjectSiaNotUri);
                }
                if !sia.signed_object_uris.is_empty()
                    && !sia
                        .signed_object_uris
                        .iter()
                        .any(|u| u.starts_with("rsync://"))
                {
                    return Err(ResourceCertificateProfileError::SignedObjectSiaNoRsync);
                }
                if sia.signed_object_uris.is_empty() {
                    Some(SubjectInfoAccess::Ca(SubjectInfoAccessCa {
                        access_descriptions: sia.access_descriptions,
                    }))
                } else {
                    Some(SubjectInfoAccess::Ee(SubjectInfoAccessEe {
                        signed_object_uris: sia.signed_object_uris,
                        access_descriptions: sia.access_descriptions,
                    }))
                }
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "subjectInfoAccess",
                ));
            }
        };

        let certificate_policies = match certificate_policies.len() {
            0 => None,
            1 => {
                let (policies, critical) = certificate_policies.into_iter().next().expect("len==1");
                if !critical {
                    return Err(ResourceCertificateProfileError::CertificatePoliciesCriticality);
                }
                if policies.len() != 1 {
                    return Err(ResourceCertificateProfileError::InvalidCertificatePolicy(
                        "expected exactly one policy".into(),
                    ));
                }
                let policy = policies.into_iter().next().expect("len==1");
                if policy.policy_oid != OID_CP_IPADDR_ASNUMBER {
                    return Err(ResourceCertificateProfileError::InvalidCertificatePolicy(
                        policy.policy_oid,
                    ));
                }
                Some(policy)
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "certificatePolicies",
                ));
            }
        };

        let ip_resources = match ip_resources.len() {
            0 => None,
            1 => {
                let (ip, critical) = ip_resources.into_iter().next().expect("len==1");
                if !critical {
                    return Err(ResourceCertificateProfileError::IpResourcesCriticality);
                }
                Some(ip)
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "ipAddrBlocks",
                ));
            }
        };

        let as_resources = match as_resources.len() {
            0 => None,
            1 => {
                let (asn, critical) = as_resources.into_iter().next().expect("len==1");
                if !critical {
                    return Err(ResourceCertificateProfileError::AsResourcesCriticality);
                }
                Some(asn)
            }
            _ => {
                return Err(ResourceCertificateProfileError::DuplicateExtension(
                    "autonomousSysIds",
                ));
            }
        };

        Ok(RcExtensions {
            basic_constraints_ca,
            basic_constraints,
            subject_key_identifier,
            authority_key_identifier,
            crl_distribution_points_uris,
            ca_issuers_uris,
            subject_info_access,
            certificate_policies_oid: certificate_policies
                .as_ref()
                .map(|_| OID_CP_IPADDR_ASNUMBER.to_string()),
            certificate_policies,
            extension_oids,
            ip_resources,
            as_resources,
        })
    }
}
