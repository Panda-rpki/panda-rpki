use crate::ccr::encode::{CcrEncodeError, encode_content_info};
use crate::ccr::model::{CcrContentInfo, RpkiCanonicalCacheRepresentation};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum CcrExportError {
    #[error("encode CCR failed: {0}")]
    Encode(#[from] CcrEncodeError),
    #[error("write CCR file failed: {0}: {1}")]
    Write(String, String),
}

pub fn write_ccr_file(
    path: &Path,
    ccr: &RpkiCanonicalCacheRepresentation,
) -> Result<(), CcrExportError> {
    let der = encode_content_info(&CcrContentInfo::new(ccr.clone()))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            CcrExportError::Write(path.display().to_string(), error.to_string())
        })?;
    }
    std::fs::write(path, der)
        .map_err(|error| CcrExportError::Write(path.display().to_string(), error.to_string()))
}
