// Strict RPKI name profile tests.

#[cfg(test)]
mod strict_name_tests {
    use super::*;

    fn name_with_attrs(attrs: &[(&[u8], u8, &[u8])]) -> X509NameDer {
        let mut rdns = Vec::new();
        for (oid, tag, value) in attrs {
            let mut attr = Vec::new();
            attr.extend(der_tlv(0x06, oid));
            attr.extend(der_tlv(*tag, value));
            let attr = der_tlv(0x30, &attr);
            let rdn = der_tlv(0x31, &attr);
            rdns.extend(rdn);
        }
        X509NameDer(der_tlv(0x30, &rdns))
    }

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        encode_len(value.len(), &mut out);
        out.extend_from_slice(value);
        out
    }

    fn encode_len(len: usize, out: &mut Vec<u8>) {
        if len < 0x80 {
            out.push(len as u8);
            return;
        }
        let mut bytes = Vec::new();
        let mut value = len;
        while value > 0 {
            bytes.push((value & 0xFF) as u8);
            value >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }

    #[test]
    fn strict_name_accepts_printable_common_name_and_serial_number() {
        let name = name_with_attrs(&[
            (&[0x55, 0x04, 0x03], 0x13, b"CN1"),
            (&[0x55, 0x04, 0x05], 0x13, b"SN1"),
        ]);
        validate_strict_rpki_name(&name, "subject").expect("strict name");
    }

    #[test]
    fn strict_name_rejects_utf8_common_name() {
        let name = name_with_attrs(&[(&[0x55, 0x04, 0x03], 0x0C, b"CN1")]);
        let err = validate_strict_rpki_name(&name, "subject").expect_err("strict name fails");
        assert!(err.to_string().contains("PrintableString"), "{err}");
    }

    #[test]
    fn strict_name_rejects_duplicate_common_name() {
        let name = name_with_attrs(&[
            (&[0x55, 0x04, 0x03], 0x13, b"CN1"),
            (&[0x55, 0x04, 0x03], 0x13, b"CN2"),
        ]);
        let err = validate_strict_rpki_name(&name, "subject").expect_err("strict name fails");
        assert!(err.to_string().contains("exactly once"), "{err}");
    }

    #[test]
    fn profile_rejects_rfc8360_v2_policy_oid() {
        let extensions = RcExtensionsParsed {
            basic_constraints: vec![BasicConstraintsProfile {
                ca: true,
                critical: true,
                path_len_constraint: None,
            }],
            subject_key_identifier: Vec::new(),
            authority_key_identifier: Vec::new(),
            crl_distribution_points: Vec::new(),
            authority_info_access: Vec::new(),
            subject_info_access: Vec::new(),
            certificate_policies: vec![(
                vec![CertificatePoliciesProfile {
                    policy_oid: "1.3.6.1.5.5.7.14.3".to_string(),
                    qualifier_oids: Vec::new(),
                }],
                true,
            )],
            extension_oids: Vec::new(),
            ip_resources: Vec::new(),
            as_resources: Vec::new(),
        };

        let err = extensions
            .validate_profile(true)
            .expect_err("v2 policy OID must remain invalid");
        assert!(
            matches!(&err, ResourceCertificateProfileError::InvalidCertificatePolicy(oid) if oid == "1.3.6.1.5.5.7.14.3"),
            "{err}"
        );
    }
}
