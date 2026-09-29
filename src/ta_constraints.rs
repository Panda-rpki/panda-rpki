//! Locally configured constraints for the resources carried by RPKI EE
//! certificates. The configuration format follows
//! draft-ietf-sidrops-constraining-rpki-trust-anchors.

include!("ta_constraints/implementation.rs");

#[cfg(test)]
#[path = "ta_constraints/tests.rs"]
mod tests;
