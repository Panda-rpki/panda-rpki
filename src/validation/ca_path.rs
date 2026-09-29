#![allow(clippy::too_many_arguments, clippy::type_complexity)]

include!("ca_path/types_and_validation.rs");
include!("ca_path/certificate_checks.rs");
include!("ca_path/resource_resolution.rs");
include!("ca_path/ip_resources.rs");
include!("ca_path/increment.rs");

#[cfg(test)]
#[path = "ca_path/tests.rs"]
mod tests;
