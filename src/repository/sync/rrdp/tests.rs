// RRDP tests are grouped by parsing, delta application, and synchronization.
include!("tests_parts/parsing.rs");
include!("tests_parts/delta_apply.rs");
include!("tests_parts/sync.rs");
include!("tests_parts/edge_cases.rs");
include!("tests_parts/desynchronization.rs");
