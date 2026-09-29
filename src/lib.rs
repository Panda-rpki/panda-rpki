//! RFC-scoped RPKI validation core.
//!
//! The supported integration surface is the validation CLI. Implementation
//! modules are grouped by repository, scheduling, validation, and output.

#![warn(unsafe_code)]

pub mod ccr;
pub mod cli;
mod daemon;
pub mod logging;
pub mod model;
pub mod output;
pub mod repository;
pub mod runtime;
pub mod scheduler;
pub mod ta_constraints;
pub mod validation;

#[cfg(test)]
pub(crate) mod test_support;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
