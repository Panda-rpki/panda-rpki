#![allow(clippy::too_many_arguments)]

use crate::model::aspa::{AspaDecodeError, AspaObject, AspaValidateError};
use crate::model::manifest::ManifestObject;
use crate::model::rc::{
    AsIdentifierChoice, AsResourceSet, IpAddressChoice, IpAddressOrRange, IpPrefix as RcIpPrefix,
    ResourceCertificate,
};
use crate::model::roa::{IpPrefix, RoaAfi, RoaDecodeError, RoaObject, RoaValidateError};
use crate::model::signed_object::{RpkiSignedObject, SignedObjectVerifyError};
use crate::output::analysis::timing::TimingHandle;
use crate::output::audit::{
    AuditObjectKind, AuditObjectResult, ObjectAuditEntry, sha256_hex_from_32,
};
use crate::output::report::{RfcRef, Warning, WarningCategory};
use crate::repository::storage::{PackFile, PackTime};
use crate::scheduler::config::ParallelPhase2Config;
use crate::scheduler::object_worker::{
    ObjectTaskExecutor, ObjectWorkerPool, ObjectWorkerSubmitError,
};
use crate::validation::cert_path::{CertPathError, validate_signed_object_ee_cert_path_fast};
use crate::validation::manifest::PublicationPointData;
use crate::validation::policy::{Policy, ResourceValidationMode, SignedObjectFailurePolicy};
use crate::validation::publication_point::PublicationPointSnapshot;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x509_parser::prelude::FromDer;
use x509_parser::x509::SubjectPublicKeyInfo;

include!("objects/outputs.rs");
include!("objects/serial_processing.rs");
include!("objects/parallel_processing.rs");
include!("objects/parallel_stage.rs");
include!("objects/object_validation.rs");
include!("objects/resource_validation.rs");
