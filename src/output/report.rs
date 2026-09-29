#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RfcRef(pub &'static str);

/// Stable categories for warnings written to audit reports and exported metrics.
///
/// New warning sites should use a specific category when one is available.  The
/// default preserves the behaviour and schema of existing callers while making
/// their metric label explicit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WarningCategory {
    #[default]
    Unclassified,
    BerCompatibleCmsEncoding,
    Transport,
    RrdpProtocol,
    SecurityPolicy,
    Certificate,
    ManifestCrl,
    ObjectValidation,
}

impl WarningCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unclassified => "unclassified",
            Self::BerCompatibleCmsEncoding => "ber_compatible_cms_encoding",
            Self::Transport => "transport",
            Self::RrdpProtocol => "rrdp_protocol",
            Self::SecurityPolicy => "security_policy",
            Self::Certificate => "certificate",
            Self::ManifestCrl => "manifest_crl",
            Self::ObjectValidation => "object_validation",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub message: String,
    pub category: WarningCategory,
    pub rfc_refs: Vec<RfcRef>,
    pub context: Option<String>,
}

impl Warning {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            category: WarningCategory::Unclassified,
            rfc_refs: Vec::new(),
            context: None,
        }
    }

    pub fn with_category(mut self, category: WarningCategory) -> Self {
        self.category = category;
        self
    }

    pub fn with_rfc_refs(mut self, refs: &[RfcRef]) -> Self {
        self.rfc_refs.extend_from_slice(refs);
        self
    }

    pub fn with_context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }
}
