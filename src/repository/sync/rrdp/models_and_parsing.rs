// RRDP error/state models and notification/delta parsing.

#[derive(Debug, thiserror::Error)]
pub enum RrdpError {
    #[error("RRDP XML must be US-ASCII encoded (RFC 8182 §3.5.1.3, §3.5.2.3), got non-ASCII bytes")]
    NotAscii,

    #[error("RRDP XML parse error: {0} (RFC 8182 §3.5.1.3, §3.5.2.3)")]
    Xml(String),

    #[error(
        "RRDP root element must be <notification>, <snapshot>, or <delta>, got <{0}> (RFC 8182 §3.5.1.3, §3.5.2.3, §3.5.3.3)"
    )]
    UnexpectedRoot(String),

    #[error("RRDP XML namespace must be {RRDP_XMLNS}, got {0} (RFC 8182 §3.5.1.3, §3.5.2.3)")]
    InvalidNamespace(String),

    #[error("RRDP version must be 1, got {0} (RFC 8182 §3.5.1.3, §3.5.2.3)")]
    InvalidVersion(String),

    #[error("RRDP session_id invalid UUID: {0} (RFC 8182 §3.5.1.3)")]
    InvalidSessionId(String),

    #[error("RRDP serial invalid unsigned integer: {0} (RFC 8182 §3.5.1.3)")]
    InvalidSerial(String),

    #[error("notification must contain exactly one <snapshot> element (RFC 8182 §3.5.1.3)")]
    SnapshotCountInvalid,

    #[error("snapshot/@uri missing (RFC 8182 §3.5.1.3)")]
    SnapshotUriMissing,

    #[error("snapshot/@hash missing (RFC 8182 §3.5.1.3)")]
    SnapshotHashMissing,

    #[error("snapshot/@hash must be hex encoding of SHA-256, got {0} (RFC 8182 §3.5.1.3)")]
    SnapshotHashInvalid(String),

    #[error("delta/@serial missing in notification (RFC 8182 §3.5.1.3)")]
    DeltaRefSerialMissing,

    #[error("delta/@uri missing in notification (RFC 8182 §3.5.1.3)")]
    DeltaRefUriMissing,

    #[error("delta/@hash missing in notification (RFC 8182 §3.5.1.3)")]
    DeltaRefHashMissing,

    #[error("delta/@hash must be hex encoding of SHA-256, got {0} (RFC 8182 §3.5.1.3)")]
    DeltaRefHashInvalid(String),

    #[error("delta/@serial duplicates in notification: {0} (RFC 8182 §3.5.1.3)")]
    DeltaRefSerialDuplicate(u64),

    #[error(
        "delta/@serial must be <= notification/@serial: delta={delta_serial} notification={notification_serial} (RFC 8182 §3.5.1.3)"
    )]
    DeltaRefSerialTooHigh {
        delta_serial: u64,
        notification_serial: u64,
    },

    #[error(
        "notification contains deltas but does not end at notification/@serial: max_delta={max_delta_serial} notification={notification_serial} (RFC 8182 §3.5.1.3)"
    )]
    DeltaRefChainDoesNotEndAtNotificationSerial {
        max_delta_serial: u64,
        notification_serial: u64,
    },

    #[error(
        "notification delta chain not contiguous: missing serial={missing_serial} (range {min_serial}..{notification_serial}) (RFC 8182 §3.5.1.3)"
    )]
    DeltaRefChainNotContiguous {
        min_serial: u64,
        notification_serial: u64,
        missing_serial: u64,
    },

    #[error("snapshot file hash mismatch (RFC 8182 §3.5.1.3)")]
    SnapshotHashMismatch,

    #[error("snapshot session_id mismatch: expected {expected}, got {got} (RFC 8182 §3.5.2.3)")]
    SnapshotSessionIdMismatch { expected: String, got: String },

    #[error("snapshot serial mismatch: expected {expected}, got {got} (RFC 8182 §3.5.2.3)")]
    SnapshotSerialMismatch { expected: u64, got: u64 },

    #[error("delta file hash mismatch (RFC 8182 §3.4.2; RFC 8182 §3.5.1.3)")]
    DeltaHashMismatch,

    #[error("delta session_id mismatch: expected {expected}, got {got} (RFC 8182 §3.5.3.3)")]
    DeltaSessionIdMismatch { expected: String, got: String },

    #[error("delta serial mismatch: expected {expected}, got {got} (RFC 8182 §3.5.3.3)")]
    DeltaSerialMismatch { expected: u64, got: u64 },

    #[error("notification serial moved backwards: old={old} new={new} (RFC 8182 §3.4.1)")]
    NotificationSerialRollback { old: u64, new: u64 },

    #[error("delta publish without @hash for existing object: {rsync_uri} (RFC 8182 §3.4.2)")]
    DeltaPublishWithoutHashForExisting { rsync_uri: String },

    #[error(
        "delta withdraw/replace target not from this repository server: {rsync_uri} (RFC 8182 §3.4.2)"
    )]
    DeltaTargetNotFromRepository { rsync_uri: String },

    #[error("delta withdraw/replace target missing in local cache: {rsync_uri} (RFC 8182 §3.4.2)")]
    DeltaTargetMissing { rsync_uri: String },

    #[error("delta withdraw/replace target hash mismatch: {rsync_uri} (RFC 8182 §3.4.2)")]
    DeltaTargetHashMismatch { rsync_uri: String },

    #[error("publish/@uri missing (RFC 8182 §3.5.2.3)")]
    PublishUriMissing,

    #[error("publish element missing base64 content (RFC 8182 §3.5.2.3)")]
    PublishContentMissing,

    #[error("publish base64 decode failed (RFC 8182 §3.5.2.3): {0}")]
    PublishBase64(String),

    #[error("delta file <publish> missing @uri (RFC 8182 §3.5.3.3)")]
    DeltaPublishUriMissing,

    #[error("delta file <publish> base64 content missing (RFC 8182 §3.5.3.3)")]
    DeltaPublishContentMissing,

    #[error("delta file <publish> base64 decode failed (RFC 8182 §3.5.3.3): {0}")]
    DeltaPublishBase64(String),

    #[error(
        "delta file <publish> @hash must be hex encoding of SHA-256, got {0} (RFC 8182 §3.5.3.3)"
    )]
    DeltaPublishHashInvalid(String),

    #[error("delta file <withdraw> missing @uri (RFC 8182 §3.5.3.3)")]
    DeltaWithdrawUriMissing,

    #[error("delta file <withdraw> missing @hash (RFC 8182 §3.5.3.3)")]
    DeltaWithdrawHashMissing,

    #[error(
        "delta file <withdraw> @hash must be hex encoding of SHA-256, got {0} (RFC 8182 §3.5.3.3)"
    )]
    DeltaWithdrawHashInvalid(String),

    #[error("delta file <withdraw> must not contain text content (RFC 8182 §3.5.3.3)")]
    DeltaWithdrawUnexpectedContent,

    #[error("delta file must contain at least one publish/withdraw element (RFC 8182 §3.5.3.3)")]
    DeltaNoElements,

    #[error("delta file contains unexpected element <{0}> (RFC 8182 §3.5.3.3)")]
    DeltaUnexpectedElement(String),

    #[error("invalid RRDP {resource} URI: {detail} (RFC 9674 §3.2)")]
    InvalidRrdpUri {
        resource: RrdpResourceKind,
        detail: String,
    },

    #[error(
        "RRDP {resource} URI crosses notification origin: notification={notification_origin}, resource={resource_origin} (RFC 9674 §3.2)"
    )]
    CrossOriginReference {
        resource: RrdpResourceKind,
        notification_origin: String,
        resource_origin: String,
    },

    #[error(
        "RRDP {resource} redirect crosses notification origin: notification={notification_origin}, redirect={redirect_origin} (RFC 9674 §3.2)"
    )]
    CrossOriginRedirect {
        resource: RrdpResourceKind,
        notification_origin: String,
        redirect_origin: String,
    },

    #[error("RRDP {resource} redirect has no Location header (RFC 9674 §3.2)")]
    RedirectLocationMissing { resource: RrdpResourceKind },

    #[error("RRDP {resource} redirect Location is invalid: {location} (RFC 9674 §3.2)")]
    InvalidRedirectLocation {
        resource: RrdpResourceKind,
        location: String,
    },

    #[error("RRDP {resource} redirect limit exceeded ({max}) (RFC 9674 §3.2)")]
    RedirectLimitExceeded {
        resource: RrdpResourceKind,
        max: usize,
    },
}

impl RrdpError {
    pub fn is_cross_origin_violation(&self) -> bool {
        matches!(
            self,
            Self::CrossOriginReference { .. } | Self::CrossOriginRedirect { .. }
        )
    }
}

/// RFC 9674 §3.2 compares scheme, host name, and port. `Url` normalizes an
/// omitted well-known port, so `https://example/` and `https://example:443/`
/// intentionally have the same effective origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrdpOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl fmt::Display for RrdpOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}:{}", self.scheme, self.host, self.port)
    }
}

impl RrdpOrigin {
    pub fn parse(uri: &str, resource: RrdpResourceKind) -> Result<Self, RrdpError> {
        let url = Url::parse(uri).map_err(|e| RrdpError::InvalidRrdpUri {
            resource,
            detail: e.to_string(),
        })?;
        Self::from_url(&url, resource)
    }

    pub fn from_url(url: &Url, resource: RrdpResourceKind) -> Result<Self, RrdpError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(RrdpError::InvalidRrdpUri {
                resource,
                detail: format!("unsupported scheme {}", url.scheme()),
            });
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(RrdpError::InvalidRrdpUri {
                resource,
                detail: "userinfo is not permitted".to_string(),
            });
        }
        let host = url.host_str().ok_or_else(|| RrdpError::InvalidRrdpUri {
            resource,
            detail: "host is missing".to_string(),
        })?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| RrdpError::InvalidRrdpUri {
                resource,
                detail: "port is missing or unknown".to_string(),
            })?;
        Ok(Self {
            scheme: url.scheme().to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RrdpSyncError {
    #[error("{0}")]
    Rrdp(#[from] RrdpError),

    #[error("fetch failed: {0}")]
    Fetch(String),

    #[error("storage error: {0}")]
    Storage(String),
}

#[derive(Debug, thiserror::Error)]
pub enum RrdpFetchError {
    #[error("{0}")]
    Rrdp(#[from] RrdpError),

    #[error("{0}")]
    Fetch(String),
}

pub type RrdpSyncResult<T> = Result<T, RrdpSyncError>;

pub trait Fetcher: Send + Sync {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String>;

    fn fetch_to_writer(&self, uri: &str, out: &mut dyn Write) -> Result<u64, String> {
        let bytes = self.fetch(uri)?;
        out.write_all(&bytes)
            .map_err(|e| format!("write sink failed: {e}"))?;
        Ok(bytes.len() as u64)
    }

    /// RRDP-only fetch path. Implementations that do not perform HTTP may use
    /// the compatibility default; HTTP implementations must enforce redirect
    /// origin checks before issuing the next request.
    fn fetch_rrdp(
        &self,
        _resource: RrdpResourceKind,
        uri: &str,
        _notification_origin: &RrdpOrigin,
    ) -> Result<Vec<u8>, RrdpFetchError> {
        self.fetch(uri).map_err(RrdpFetchError::Fetch)
    }

    fn fetch_rrdp_to_writer(
        &self,
        _resource: RrdpResourceKind,
        uri: &str,
        _notification_origin: &RrdpOrigin,
        out: &mut dyn Write,
    ) -> Result<u64, RrdpFetchError> {
        self.fetch_to_writer(uri, out)
            .map_err(RrdpFetchError::Fetch)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RrdpState {
    pub session_id: String,
    pub serial: u64,
    #[serde(default)]
    pub delta_hashes: std::collections::BTreeMap<u64, [u8; 32]>,
}

impl RrdpState {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        serde_cbor::to_vec(self).map_err(|e| e.to_string())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        serde_cbor::from_slice(bytes).map_err(|e| e.to_string())
    }
}

pub(crate) fn load_rrdp_local_state(
    store: &RocksStore,
    notification_uri: &str,
) -> Result<Option<RrdpState>, String> {
    if let Some(record) = store
        .get_rrdp_source_record(notification_uri)
        .map_err(|e| e.to_string())?
        && let (Some(session_id), Some(serial)) = (record.last_session_id, record.last_serial)
    {
        return Ok(Some(RrdpState {
            session_id,
            serial,
            delta_hashes: record.last_delta_hashes,
        }));
    }

    Ok(None)
}

pub(crate) fn persist_rrdp_local_state(
    store: &RocksStore,
    notification_uri: &str,
    notification: &Notification,
    sync_state: Option<RrdpSourceSyncState>,
) -> Result<(), String> {
    let mut record = build_rrdp_source_record_on_success(
        store,
        notification_uri,
        &notification.session_id.to_string(),
        notification.serial,
        sync_state,
        Some(&notification.snapshot_uri),
        Some(&hex::encode(notification.snapshot_hash_sha256)),
    )?;
    // Retain only the previous successful notification window (RFC 9697 §3),
    // rather than accumulating an unbounded history for a long-lived session.
    record.last_delta_hashes = notification
        .deltas
        .iter()
        .map(|delta| (delta.serial, delta.hash_sha256))
        .collect();
    store
        .put_rrdp_source_record(&record)
        .map_err(|error| error.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationSnapshot {
    pub session_id: Uuid,
    pub serial: u64,
    pub snapshot_uri: String,
    pub snapshot_hash_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationDeltaRef {
    pub serial: u64,
    pub uri: String,
    pub hash_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notification {
    pub session_id: Uuid,
    pub serial: u64,
    pub snapshot_uri: String,
    pub snapshot_hash_sha256: [u8; 32],
    /// Deltas referenced by the notification file, sorted by serial ascending.
    ///
    /// If present, this list is guaranteed to be contiguous and to end at `serial`
    /// (RFC 8182 §3.5.1.3).
    pub deltas: Vec<NotificationDeltaRef>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaElement {
    Publish {
        uri: String,
        hash_sha256: Option<[u8; 32]>,
        bytes: Vec<u8>,
    },
    Withdraw {
        uri: String,
        hash_sha256: [u8; 32],
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaFile {
    pub session_id: Uuid,
    pub serial: u64,
    pub elements: Vec<DeltaElement>,
}

pub fn parse_notification(xml: &[u8]) -> Result<Notification, RrdpError> {
    let doc = parse_rrdp_xml(xml)?;
    let root = doc.root_element();
    if root.tag_name().name() != "notification" {
        return Err(RrdpError::UnexpectedRoot(
            root.tag_name().name().to_string(),
        ));
    }
    validate_root_common(&root)?;

    let session_id = parse_uuid_attr(&root, "session_id")?;
    let serial = parse_u64_attr(&root, "serial")?;

    let snapshots: Vec<_> = root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "snapshot")
        .collect();
    if snapshots.len() != 1 {
        return Err(RrdpError::SnapshotCountInvalid);
    }
    let snapshot = snapshots[0];

    let snapshot_uri = snapshot
        .attribute("uri")
        .ok_or(RrdpError::SnapshotUriMissing)?
        .to_string();
    let snapshot_hash_hex = snapshot
        .attribute("hash")
        .ok_or(RrdpError::SnapshotHashMissing)?;
    let snapshot_hash_sha256 = parse_sha256_hex_snapshot(snapshot_hash_hex)?;

    let mut deltas: Vec<NotificationDeltaRef> = Vec::new();
    for d in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "delta")
    {
        let delta_serial = d
            .attribute("serial")
            .ok_or(RrdpError::DeltaRefSerialMissing)?;
        let delta_serial = parse_u64_str(delta_serial)?;
        if delta_serial > serial {
            return Err(RrdpError::DeltaRefSerialTooHigh {
                delta_serial,
                notification_serial: serial,
            });
        }
        let uri = d.attribute("uri").ok_or(RrdpError::DeltaRefUriMissing)?;
        let hash = d.attribute("hash").ok_or(RrdpError::DeltaRefHashMissing)?;
        let hash_sha256 = parse_sha256_hex_delta_ref(hash)?;

        deltas.push(NotificationDeltaRef {
            serial: delta_serial,
            uri: uri.to_string(),
            hash_sha256,
        });
    }

    if !deltas.is_empty() {
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        let mut min_serial = u64::MAX;
        let mut max_serial = 0u64;
        for d in &deltas {
            if !seen.insert(d.serial) {
                return Err(RrdpError::DeltaRefSerialDuplicate(d.serial));
            }
            min_serial = min_serial.min(d.serial);
            max_serial = max_serial.max(d.serial);
        }
        if max_serial != serial {
            return Err(RrdpError::DeltaRefChainDoesNotEndAtNotificationSerial {
                max_delta_serial: max_serial,
                notification_serial: serial,
            });
        }
        for s in min_serial..=serial {
            if !seen.contains(&s) {
                return Err(RrdpError::DeltaRefChainNotContiguous {
                    min_serial,
                    notification_serial: serial,
                    missing_serial: s,
                });
            }
        }
        deltas.sort_by_key(|d| d.serial);
    }

    Ok(Notification {
        session_id,
        serial,
        snapshot_uri,
        snapshot_hash_sha256,
        deltas,
    })
}

pub fn parse_notification_snapshot(xml: &[u8]) -> Result<NotificationSnapshot, RrdpError> {
    let n = parse_notification(xml)?;
    Ok(NotificationSnapshot {
        session_id: n.session_id,
        serial: n.serial,
        snapshot_uri: n.snapshot_uri,
        snapshot_hash_sha256: n.snapshot_hash_sha256,
    })
}

/// Validate every URI embedded in a notification before reading mutable local
/// RRDP state or fetching a snapshot/delta. RFC 9674 §3.2 requires the
/// notification, snapshot, and all delta URIs to share one origin.
pub fn validate_notification_references(
    notification_uri: &str,
    notification: &Notification,
) -> Result<RrdpOrigin, RrdpError> {
    let notification_origin = RrdpOrigin::parse(notification_uri, RrdpResourceKind::Notification)?;
    validate_reference_origin(
        &notification_origin,
        &notification.snapshot_uri,
        RrdpResourceKind::Snapshot,
    )?;
    for delta in &notification.deltas {
        validate_reference_origin(&notification_origin, &delta.uri, RrdpResourceKind::Delta)?;
    }
    Ok(notification_origin)
}

fn validate_reference_origin(
    notification_origin: &RrdpOrigin,
    uri: &str,
    resource: RrdpResourceKind,
) -> Result<(), RrdpError> {
    let resource_origin = RrdpOrigin::parse(uri, resource)?;
    if &resource_origin != notification_origin {
        crate::logging::progress::emit!(
            "rrdp_cross_origin_rejected",
            serde_json::json!({
                "resource": resource.to_string(),
                "notification_origin": notification_origin.to_string(),
                "resource_origin": resource_origin.to_string(),
                "reason": "direct_reference",
                "rfc": "RFC 9674 §3.2",
            }),
        );
        return Err(RrdpError::CrossOriginReference {
            resource,
            notification_origin: notification_origin.to_string(),
            resource_origin: resource_origin.to_string(),
        });
    }
    Ok(())
}

pub fn parse_delta_file(xml: &[u8]) -> Result<DeltaFile, RrdpError> {
    let doc = parse_rrdp_xml(xml)?;
    let root = doc.root_element();
    if root.tag_name().name() != "delta" {
        return Err(RrdpError::UnexpectedRoot(
            root.tag_name().name().to_string(),
        ));
    }
    validate_root_common(&root)?;

    let session_id = parse_uuid_attr(&root, "session_id")?;
    let serial = parse_u64_attr(&root, "serial")?;

    let mut elements: Vec<DeltaElement> = Vec::new();
    for child in root.children().filter(|n| n.is_element()) {
        match child.tag_name().name() {
            "publish" => {
                let uri = child
                    .attribute("uri")
                    .ok_or(RrdpError::DeltaPublishUriMissing)?
                    .to_string();
                let hash_sha256 = child
                    .attribute("hash")
                    .map(parse_sha256_hex_delta_publish)
                    .transpose()?;

                let content_b64 =
                    collect_element_text(&child).ok_or(RrdpError::DeltaPublishContentMissing)?;
                let content_b64 = strip_all_ascii_whitespace(&content_b64);
                if content_b64.is_empty() {
                    return Err(RrdpError::DeltaPublishContentMissing);
                }
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(content_b64.as_bytes())
                    .map_err(|e| RrdpError::DeltaPublishBase64(e.to_string()))?;

                elements.push(DeltaElement::Publish {
                    uri,
                    hash_sha256,
                    bytes,
                });
            }
            "withdraw" => {
                let uri = child
                    .attribute("uri")
                    .ok_or(RrdpError::DeltaWithdrawUriMissing)?
                    .to_string();
                let hash = child
                    .attribute("hash")
                    .ok_or(RrdpError::DeltaWithdrawHashMissing)?;
                let hash_sha256 = parse_sha256_hex_delta_withdraw(hash)?;

                if let Some(s) = collect_element_text(&child)
                    && !strip_all_ascii_whitespace(&s).is_empty()
                {
                    return Err(RrdpError::DeltaWithdrawUnexpectedContent);
                }

                elements.push(DeltaElement::Withdraw { uri, hash_sha256 });
            }
            other => return Err(RrdpError::DeltaUnexpectedElement(other.to_string())),
        }
    }

    if elements.is_empty() {
        return Err(RrdpError::DeltaNoElements);
    }

    Ok(DeltaFile {
        session_id,
        serial,
        elements,
    })
}
