//! Test-only, self-generated RPKI publication point.
//!
//! This intentionally keeps published RIR repository objects out of the Panda RPKI
//! source tree. The generator makes fresh keys and RFC-shaped objects for each
//! test process, so the tests neither contact nor redistribute production RPKI
//! data.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

pub(crate) struct SyntheticRepositoryFixture {
    _directory: tempfile::TempDir,
    root: PathBuf,
}

impl SyntheticRepositoryFixture {
    pub(crate) fn case_repository(&self, case: &str) -> PathBuf {
        self.root.join("cases").join(case).join("repository")
    }

    pub(crate) fn tal(&self) -> PathBuf {
        self.root.join("tal/custom.tal")
    }

    pub(crate) fn trust_anchor(&self) -> PathBuf {
        self.root.join("ta/custom-ta.cer")
    }

    pub(crate) fn ta_variant(&self, name: &str) -> PathBuf {
        self.root.join("ta-variants").join(format!("{name}.cer"))
    }
}

pub(crate) fn synthetic_repository() -> &'static SyntheticRepositoryFixture {
    static FIXTURE: OnceLock<SyntheticRepositoryFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let directory = tempfile::tempdir().expect("create synthetic fixture directory");
        let root = directory.path().join("repository");
        let status = Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/generate_repository.py"))
            .arg("--output")
            .arg(&root)
            .status()
            .expect("start synthetic RPKI fixture generator");
        assert!(status.success(), "synthetic RPKI fixture generator failed");
        SyntheticRepositoryFixture {
            _directory: directory,
            root,
        }
    })
}
