pub mod accumulator;
pub mod build;
pub mod compare_view;
pub mod decode;
pub mod encode;
pub mod export;
pub mod hash;
pub(crate) mod manifest_location;
pub mod model;
pub mod verify;

pub use accumulator::{CcrAccumulator, CcrManifestContribution};
pub use build::{
    CcrBuildError, build_aspa_payload_state, build_roa_payload_state,
    build_router_key_state_from_runtime, build_trust_anchor_state,
};
pub use compare_view::{
    VapCompareRow, VrpCompareRow, build_vap_compare_rows, build_vrp_compare_rows,
    canonical_vrp_prefix, decode_ccr_compare_views, write_vap_csv, write_vrp_csv,
};
pub use decode::{CcrDecodeError, decode_content_info};
pub use encode::{CcrEncodeError, encode_content_info};
pub use export::{CcrExportError, write_ccr_file};
pub use hash::{compute_state_hash, verify_state_hash};
pub use model::{
    AspaPayloadSet, AspaPayloadState, CcrContentInfo, CcrDigestAlgorithm, ManifestInstance,
    ManifestState, RoaPayloadSet, RoaPayloadState, RouterKey, RouterKeySet, RouterKeyState,
    RpkiCanonicalCacheRepresentation, TrustAnchorState,
};
pub use verify::{
    CcrVerifyError, CcrVerifySummary, extract_vrp_rows, verify_against_report_json_path,
    verify_content_info, verify_content_info_bytes,
};
pub mod projection;
