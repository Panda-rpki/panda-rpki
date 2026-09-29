// CMS reader and BER/DER content parsing primitives.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmsParseMode {
    BerCompatible,
    DerStrict,
}

struct CmsReader<'a> {
    buf: &'a [u8],
    mode: CmsParseMode,
}

impl<'a> CmsReader<'a> {
    fn new(buf: &'a [u8], mode: CmsParseMode) -> Self {
        Self { buf, mode }
    }

    fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    fn remaining_len(&self) -> usize {
        self.buf.len()
    }

    fn peek_tag(&self) -> Result<u8, String> {
        let (_rem, any) = parse_any(self.buf, self.mode)?;
        header_to_single_byte_tag(&any.header)
    }

    fn take_any(&mut self) -> Result<(u8, &'a [u8]), String> {
        let (rem, any) = parse_any(self.buf, self.mode)?;
        let tag = header_to_single_byte_tag(&any.header)?;
        self.buf = rem;
        Ok((tag, any.data))
    }

    fn take_any_full(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), String> {
        let (rem, any) = parse_any(self.buf, self.mode)?;
        let consumed = self.buf.len() - rem.len();
        let full = &self.buf[..consumed];
        let tag = header_to_single_byte_tag(&any.header)?;
        self.buf = rem;
        Ok((tag, full, any.data))
    }

    fn skip_any(&mut self) -> Result<(), String> {
        let _ = self.take_any()?;
        Ok(())
    }

    fn take_tag(&mut self, expected_tag: u8) -> Result<&'a [u8], String> {
        let (tag, value) = self.take_any()?;
        if tag != expected_tag {
            return Err(format!(
                "unexpected tag: got 0x{tag:02X}, expected 0x{expected_tag:02X}"
            ));
        }
        Ok(value)
    }

    fn take_sequence(&mut self) -> Result<CmsReader<'a>, String> {
        let value = self.take_tag(0x30)?;
        Ok(CmsReader::new(value, self.mode))
    }

    fn take_octet_string(&mut self) -> Result<Vec<u8>, String> {
        let (rem, any) = parse_any(self.buf, self.mode)?;
        let tag = header_to_single_byte_tag(&any.header)?;
        if self.mode == CmsParseMode::DerStrict && tag != 0x04 {
            return Err(format!(
                "unexpected tag in DER strict mode: got 0x{tag:02X}, expected 0x04"
            ));
        }
        if tag != 0x04 && tag != 0x24 {
            return Err(format!("unexpected tag: got 0x{tag:02X}, expected 0x04"));
        }
        let octets = flatten_octet_string(any, self.mode)?;
        self.buf = rem;
        Ok(octets)
    }

    fn take_uint_u64(&mut self) -> Result<u64, String> {
        let value = self.take_tag(0x02)?;
        der_uint_from_bytes(value)
    }

    fn take_explicit_der(&mut self, expected_outer_tag: u8) -> Result<&'a [u8], String> {
        let inner_der = self.take_tag(expected_outer_tag)?;
        let (_tag, _value, rem) = cms_take_tlv(inner_der, self.mode)?;
        if !rem.is_empty() {
            return Err("trailing bytes inside EXPLICIT value".into());
        }
        Ok(inner_der)
    }
}

fn parse_signed_object_content_info(
    raw_der: &[u8],
    parse_der: &[u8],
    mode: CmsParseMode,
) -> Result<RpkiSignedObjectParsed, SignedObjectParseError> {
    let mut r = CmsReader::new(parse_der, mode);
    let mut content_info_seq = r
        .take_sequence()
        .map_err(|e| SignedObjectParseError::Parse(e.to_string()))?;
    if !r.is_empty() {
        return Err(SignedObjectParseError::TrailingBytes(r.remaining_len()));
    }

    let content_type = take_oid_string(&mut content_info_seq)?;
    let signed_data = parse_signed_data_from_contentinfo_cursor(&mut content_info_seq)?;
    if !content_info_seq.is_empty() {
        return Err(SignedObjectParseError::Parse(
            "ContentInfo must be a SEQUENCE of 2 elements".into(),
        ));
    }

    Ok(RpkiSignedObjectParsed {
        raw_der: raw_der.to_vec(),
        content_info_content_type: content_type,
        signed_data,
    })
}

fn parse_any<'a>(input: &'a [u8], mode: CmsParseMode) -> Result<(&'a [u8], Any<'a>), String> {
    match mode {
        CmsParseMode::BerCompatible => {
            Any::from_ber(input).map_err(|e| format!("BER parse error: {e}"))
        }
        CmsParseMode::DerStrict => {
            Any::from_der(input).map_err(|e| format!("DER parse error: {e}"))
        }
    }
}

fn header_to_single_byte_tag(header: &Header<'_>) -> Result<u8, String> {
    let tag_no = header.tag().0;
    if tag_no > 30 {
        return Err(format!("high-tag-number form not supported: {tag_no}"));
    }
    Ok(((header.class() as u8) << 6)
        | if header.constructed() { 0x20 } else { 0x00 }
        | tag_no as u8)
}

fn cms_take_tlv(input: &[u8], mode: CmsParseMode) -> Result<(u8, &[u8], &[u8]), String> {
    let (rem, any) = parse_any(input, mode)?;
    let tag = header_to_single_byte_tag(&any.header)?;
    Ok((tag, any.data, rem))
}

fn flatten_octet_string(any: Any<'_>, mode: CmsParseMode) -> Result<Vec<u8>, String> {
    if any.class() != Class::Universal || any.tag() != Tag::OctetString {
        return Err("expected OCTET STRING".into());
    }
    if !any.header.constructed() {
        return Ok(any.data.to_vec());
    }
    if mode == CmsParseMode::DerStrict {
        return Err("constructed OCTET STRING is not allowed in DER strict mode".into());
    }
    let mut out = Vec::new();
    let mut input = any.data;
    while !input.is_empty() {
        let (rem, child) = Any::from_ber(input).map_err(|e| format!("BER parse error: {e}"))?;
        out.extend(flatten_octet_string(child, mode)?);
        input = rem;
    }
    Ok(out)
}
