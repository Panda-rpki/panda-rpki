use serde::{Deserialize, Serialize};

use crate::ta_constraints::TaConstraintsByTal;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SyncPreference {
    #[default]
    RrdpThenRsync,
    RsyncOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum SignedObjectFailurePolicy {
    #[default]
    DropObject,
    DropPublicationPoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ResourceValidationMode {
    #[serde(rename = "validation-update-03")]
    #[default]
    ValidationUpdate03,
    #[serde(rename = "rfc6487")]
    Rfc6487,
}

impl ResourceValidationMode {
    pub fn parse_cli_value(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "validation-update-03" => Ok(Self::ValidationUpdate03),
            "rfc6487" => Ok(Self::Rfc6487),
            value => Err(format!(
                "unknown resource validation mode: {value}; supported: validation-update-03,rfc6487"
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StrictPolicy {
    pub name: bool,
    #[serde(alias = "cms-der")]
    pub cms_der: bool,
    #[serde(alias = "signed-attrs")]
    pub signed_attrs: bool,
}

impl StrictPolicy {
    pub fn none() -> Self {
        Self::default()
    }

    pub fn all() -> Self {
        Self {
            name: true,
            cms_der: true,
            signed_attrs: true,
        }
    }

    pub fn parse_cli_spec(spec: Option<&str>) -> Result<Self, String> {
        let Some(spec) = spec else {
            return Ok(Self::all());
        };
        let spec = spec.trim();
        if spec.is_empty() || spec == "all" {
            return Ok(Self::all());
        }
        if spec == "none" {
            return Ok(Self::none());
        }

        let mut out = Self::none();
        for raw in spec.split(',') {
            let item = raw.trim();
            match item {
                "name" => out.name = true,
                "cms-der" | "cms_der" => out.cms_der = true,
                "signed-attrs" | "signed_attrs" => out.signed_attrs = true,
                "all" => out = Self::all(),
                "none" => out = Self::none(),
                "" => return Err("empty strict policy name".to_string()),
                _ => {
                    return Err(format!(
                        "unknown strict policy: {item}; supported: name,cms-der,signed-attrs,all,none"
                    ));
                }
            }
        }
        Ok(out)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct Policy {
    pub sync_preference: SyncPreference,
    pub signed_object_failure_policy: SignedObjectFailurePolicy,
    pub resource_validation_mode: ResourceValidationMode,
    pub strict: StrictPolicy,
    /// Locally configured, per-TAL EE certificate resource constraints.  They
    /// are intentionally CLI/runtime-only rather than policy-file input.
    #[serde(skip)]
    pub ta_constraints: TaConstraintsByTal,
    /// Per-attempt root validation facts, never a policy-file input.
    #[serde(skip)]
    pub tak_observations_dir: Option<std::path::PathBuf>,
    #[serde(skip)]
    pub tak_defer_successors: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyParseError {
    #[error("policy TOML parse error: {0}")]
    Toml(String),
}

impl Policy {
    pub fn from_toml_str(s: &str) -> Result<Self, PolicyParseError> {
        toml::from_str(s).map_err(|e| PolicyParseError::Toml(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_policy_parses_cli_specs() {
        assert_eq!(
            StrictPolicy::parse_cli_spec(None).unwrap(),
            StrictPolicy::all()
        );
        assert_eq!(
            StrictPolicy::parse_cli_spec(Some("name,signed-attrs")).unwrap(),
            StrictPolicy {
                name: true,
                cms_der: false,
                signed_attrs: true,
            }
        );
        assert_eq!(
            StrictPolicy::parse_cli_spec(Some("none")).unwrap(),
            StrictPolicy::none()
        );
        assert!(StrictPolicy::parse_cli_spec(Some("bogus")).is_err());
    }

    #[test]
    fn resource_validation_mode_parses_cli_values() {
        assert_eq!(
            ResourceValidationMode::parse_cli_value("validation-update-03").unwrap(),
            ResourceValidationMode::ValidationUpdate03
        );
        assert_eq!(
            ResourceValidationMode::parse_cli_value("rfc6487").unwrap(),
            ResourceValidationMode::Rfc6487
        );
        assert!(ResourceValidationMode::parse_cli_value("bogus").is_err());
    }

    #[test]
    fn policy_toml_accepts_strict_table() {
        let policy = Policy::from_toml_str(
            r#"
            [strict]
            name = true
            cms_der = true
            signed_attrs = false
            "#,
        )
        .expect("parse policy");
        assert_eq!(
            policy.strict,
            StrictPolicy {
                name: true,
                cms_der: true,
                signed_attrs: false,
            }
        );
    }

    #[test]
    fn policy_toml_accepts_public_kebab_case_strict_keys() {
        let policy = Policy::from_toml_str(
            r#"
            [strict]
            name = true
            cms-der = true
            signed-attrs = false
            "#,
        )
        .expect("parse public strict keys");
        assert_eq!(
            policy.strict,
            StrictPolicy {
                name: true,
                cms_der: true,
                signed_attrs: false,
            }
        );
    }

    #[test]
    fn policy_toml_accepts_resource_validation_mode() {
        let policy = Policy::from_toml_str(
            r#"
            resource_validation_mode = "rfc6487"
            "#,
        )
        .expect("parse policy");
        assert_eq!(
            policy.resource_validation_mode,
            ResourceValidationMode::Rfc6487
        );
    }
}
