// RRDP test group: parsing.

use super::*;
use crate::output::analysis::timing::{TimingHandle, TimingMeta};
use crate::repository::current_repo_index::CurrentRepoIndex;
use crate::repository::storage::RocksStore;
use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;

struct MapFetcher {
    map: HashMap<String, Vec<u8>>,
}

impl Fetcher for MapFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        self.map
            .get(uri)
            .cloned()
            .ok_or_else(|| format!("not found: {uri}"))
    }
}

struct SleepyFetcher {
    inner: MapFetcher,
    sleep_uri: String,
    sleep: Duration,
}

impl Fetcher for SleepyFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        if uri == self.sleep_uri {
            std::thread::sleep(self.sleep);
        }
        self.inner.fetch(uri)
    }
}

struct WriterOnlyFetcher {
    map: HashMap<String, Vec<u8>>,
}

impl Fetcher for WriterOnlyFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        Err(format!("unexpected buffered fetch: {uri}"))
    }

    fn fetch_to_writer(&self, uri: &str, out: &mut dyn std::io::Write) -> Result<u64, String> {
        let bytes = self
            .map
            .get(uri)
            .ok_or_else(|| format!("not found: {uri}"))?;
        out.write_all(bytes)
            .map_err(|e| format!("write sink failed: {e}"))?;
        Ok(bytes.len() as u64)
    }
}

struct NonAsciiWriterFetcher;

impl Fetcher for NonAsciiWriterFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        Err(format!("unexpected buffered fetch: {uri}"))
    }

    fn fetch_to_writer(&self, _uri: &str, out: &mut dyn std::io::Write) -> Result<u64, String> {
        out.write_all(&[0x80])
            .map_err(|e| format!("write sink failed: {e}"))?;
        Err("snapshot body contains non-ASCII bytes".to_string())
    }
}

fn assert_current_object(store: &RocksStore, uri: &str, expected: &[u8]) {
    assert_eq!(
        store
            .load_current_object_bytes_by_uri(uri)
            .expect("load current object"),
        Some(expected.to_vec())
    );
}

fn notification_xml(
    session_id: &str,
    serial: u64,
    snapshot_uri: &str,
    snapshot_hash: &str,
) -> Vec<u8> {
    format!(
            r#"<notification xmlns="{RRDP_XMLNS}" version="1" session_id="{session_id}" serial="{serial}"><snapshot uri="{snapshot_uri}" hash="{snapshot_hash}"/></notification>"#
        )
        .into_bytes()
}

fn notification_xml_with_deltas(
    session_id: &str,
    serial: u64,
    snapshot_uri: &str,
    snapshot_hash: &str,
    deltas: &[(&str, u64, &str, &str)],
) -> Vec<u8> {
    let mut out = format!(
        r#"<notification xmlns="{RRDP_XMLNS}" version="1" session_id="{session_id}" serial="{serial}"><snapshot uri="{snapshot_uri}" hash="{snapshot_hash}"/>"#
    );
    for (_name, delta_serial, uri, hash) in deltas {
        out.push_str(&format!(
            r#"<delta serial="{delta_serial}" uri="{uri}" hash="{hash}"/>"#
        ));
    }
    out.push_str("</notification>");
    out.into_bytes()
}

fn snapshot_xml(session_id: &str, serial: u64, published: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = format!(
        r#"<snapshot xmlns="{RRDP_XMLNS}" version="1" session_id="{session_id}" serial="{serial}">"#
    );
    for (uri, bytes) in published {
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        out.push_str(&format!(r#"<publish uri="{uri}">{b64}</publish>"#));
    }
    out.push_str("</snapshot>");
    out.into_bytes()
}

#[test]
fn fetch_snapshot_into_tempfile_streams_and_validates_hash() {
    let snapshot_uri = "https://example.test/snapshot.xml";
    let snapshot = b"<snapshot xmlns=\"http://www.ripe.net/rpki/rrdp\" version=\"1\"/>".to_vec();
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(&sha2::Sha256::digest(&snapshot));
    let fetcher = WriterOnlyFetcher {
        map: HashMap::from([(snapshot_uri.to_string(), snapshot.clone())]),
    };
    let origin = RrdpOrigin::parse(snapshot_uri, RrdpResourceKind::Notification).expect("origin");

    let (mut file, bytes_written) =
        fetch_snapshot_into_tempfile(&fetcher, snapshot_uri, &expected_hash, &origin)
            .expect("fetch snapshot into tempfile");
    assert_eq!(bytes_written, snapshot.len() as u64);
    let mut got = Vec::new();
    file.as_file_mut()
        .read_to_end(&mut got)
        .expect("read tempfile");
    assert_eq!(got, snapshot);

    let mut wrong_hash = expected_hash;
    wrong_hash[0] ^= 0xff;
    let err =
        fetch_snapshot_into_tempfile(&fetcher, snapshot_uri, &wrong_hash, &origin).unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::SnapshotHashMismatch)
    ));
}

#[test]
fn fetch_snapshot_into_tempfile_maps_stream_non_ascii_error() {
    let err = fetch_snapshot_into_tempfile(
        &NonAsciiWriterFetcher,
        "https://example.test/snapshot.xml",
        &[0u8; 32],
        &RrdpOrigin::parse(
            "https://example.test/notification.xml",
            RrdpResourceKind::Notification,
        )
        .expect("origin"),
    )
    .unwrap_err();
    assert!(matches!(err, RrdpSyncError::Rrdp(RrdpError::NotAscii)));
}

#[test]
fn timing_rrdp_repo_step_spans_cover_snapshot_fetch_duration() {
    let temp = tempfile::tempdir().expect("tempdir");
    let store_dir = temp.path().join("db");
    let store = RocksStore::open(&store_dir).expect("open rocksdb");

    let notification_uri = "https://example.test/notification.xml";
    let snapshot_uri = "https://example.test/snapshot.xml";
    let published_uri = "rsync://example.test/repo/a.mft";
    let published_bytes = b"x";
    let session_id = "550e8400-e29b-41d4-a716-446655440000";

    let snapshot = snapshot_xml(session_id, 1, &[(published_uri, published_bytes)]);
    let snapshot_hash = hex::encode(sha2::Sha256::digest(&snapshot));
    let notif = notification_xml(session_id, 1, snapshot_uri, &snapshot_hash);

    let mut map = HashMap::new();
    map.insert(snapshot_uri.to_string(), snapshot);
    let fetcher = SleepyFetcher {
        inner: MapFetcher { map },
        sleep_uri: snapshot_uri.to_string(),
        sleep: Duration::from_millis(25),
    };

    let timing = TimingHandle::new(TimingMeta {
        recorded_at_utc_rfc3339: "2026-02-28T00:00:00Z".to_string(),
        validation_time_utc_rfc3339: "2026-02-28T00:00:00Z".to_string(),
        tal_url: None,
        db_path: Some(store_dir.to_string_lossy().into_owned()),
    });

    sync_from_notification_snapshot_with_timing(
        &store,
        notification_uri,
        &notif,
        &fetcher,
        Some(&timing),
    )
    .expect("rrdp snapshot sync ok");

    let timing_path = temp.path().join("timing.json");
    timing.write_json(&timing_path, 200).expect("write timing");
    let rep: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&timing_path).expect("read timing"))
            .expect("parse timing");

    let want = format!("{notification_uri}::fetch_snapshot");
    let steps = rep
        .get("top_rrdp_repo_steps")
        .and_then(|v| v.as_array())
        .expect("top_rrdp_repo_steps array");
    let entry = steps
        .iter()
        .find(|e| e.get("key").and_then(|k| k.as_str()) == Some(want.as_str()))
        .unwrap_or_else(|| panic!("missing timing step entry for {want}"));
    let nanos = entry
        .get("total_nanos")
        .and_then(|v| v.as_u64())
        .expect("total_nanos");
    assert!(
        nanos >= 20_000_000,
        "expected fetch_snapshot timing to include the fetch duration; got {nanos}ns"
    );
}

#[test]
fn parse_notification_snapshot_rejects_non_ascii() {
    let mut xml = b"<notification/>".to_vec();
    xml.push(0x80);
    let err = parse_notification_snapshot(&xml).unwrap_err();
    assert!(matches!(err, RrdpError::NotAscii));
}

#[test]
fn parse_notification_snapshot_parses_valid_minimal_notification() {
    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let snapshot_uri = "https://example.net/snapshot.xml";
    let hash = "00".repeat(32);
    let xml = notification_xml(sid, 7, snapshot_uri, &hash);
    let n = parse_notification_snapshot(&xml).expect("parse");
    assert_eq!(n.session_id, Uuid::parse_str(sid).unwrap());
    assert_eq!(n.serial, 7);
    assert_eq!(n.snapshot_uri, snapshot_uri);
    assert_eq!(hex::encode(n.snapshot_hash_sha256), hash);
}

#[test]
fn parse_notification_parses_deltas_and_validates_contiguity() {
    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let snapshot_uri = "https://example.net/snapshot.xml";
    let hash = "00".repeat(32);
    let d_hash_2 = "11".repeat(32);
    let d_hash_3 = "22".repeat(32);
    // Provide deltas in reverse order to ensure we sort.
    let xml = notification_xml_with_deltas(
        sid,
        3,
        snapshot_uri,
        &hash,
        &[
            ("d3", 3, "https://example.net/delta-3.xml", &d_hash_3),
            ("d2", 2, "https://example.net/delta-2.xml", &d_hash_2),
        ],
    );
    let n = parse_notification(&xml).expect("parse notification");
    assert_eq!(n.serial, 3);
    assert_eq!(n.deltas.len(), 2);
    assert_eq!(n.deltas[0].serial, 2);
    assert_eq!(n.deltas[1].serial, 3);
    assert_eq!(n.deltas[0].uri, "https://example.net/delta-2.xml");
    assert_eq!(hex::encode(n.deltas[1].hash_sha256), d_hash_3);
}

#[test]
fn parse_notification_rejects_non_contiguous_deltas() {
    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let snapshot_uri = "https://example.net/snapshot.xml";
    let hash = "00".repeat(32);
    let d_hash_1 = "11".repeat(32);
    let d_hash_3 = "22".repeat(32);
    // Missing delta serial 2.
    let xml = notification_xml_with_deltas(
        sid,
        3,
        snapshot_uri,
        &hash,
        &[
            ("d3", 3, "https://example.net/delta-3.xml", &d_hash_3),
            ("d1", 1, "https://example.net/delta-1.xml", &d_hash_1),
        ],
    );
    let err = parse_notification(&xml).unwrap_err();
    assert!(matches!(err, RrdpError::DeltaRefChainNotContiguous { .. }));
}

fn delta_xml(session_id: &str, serial: u64, elements: &[&str]) -> Vec<u8> {
    let mut out = format!(
        r#"<delta xmlns="{RRDP_XMLNS}" version="1" session_id="{session_id}" serial="{serial}">"#
    );
    for e in elements {
        out.push_str(e);
    }
    out.push_str("</delta>");
    out.into_bytes()
}

#[test]
fn parse_delta_file_parses_publish_and_withdraw() {
    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let serial = 3u64;
    let publish_bytes = b"abc";
    let publish_b64 = base64::engine::general_purpose::STANDARD.encode(publish_bytes);
    let withdraw_hash = "33".repeat(32);

    let xml = delta_xml(
        sid,
        serial,
        &[
            &format!(r#"<publish uri="rsync://example.net/repo/a.mft">{publish_b64}</publish>"#),
            &format!(r#"<withdraw uri="rsync://example.net/repo/b.cer" hash="{withdraw_hash}"/>"#),
        ],
    );

    let d = parse_delta_file(&xml).expect("parse delta");
    assert_eq!(d.session_id, Uuid::parse_str(sid).unwrap());
    assert_eq!(d.serial, serial);
    assert_eq!(d.elements.len(), 2);
    match &d.elements[0] {
        DeltaElement::Publish {
            uri,
            hash_sha256,
            bytes,
        } => {
            assert_eq!(uri, "rsync://example.net/repo/a.mft");
            assert_eq!(*hash_sha256, None);
            assert_eq!(bytes, publish_bytes);
        }
        _ => panic!("expected publish"),
    }
    match &d.elements[1] {
        DeltaElement::Withdraw { uri, hash_sha256 } => {
            assert_eq!(uri, "rsync://example.net/repo/b.cer");
            assert_eq!(hex::encode(hash_sha256), withdraw_hash);
        }
        _ => panic!("expected withdraw"),
    }
}

#[test]
fn parse_delta_file_rejects_withdraw_with_content() {
    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let serial = 1u64;
    let withdraw_hash = "33".repeat(32);
    let xml = delta_xml(
        sid,
        serial,
        &[&format!(
            r#"<withdraw uri="rsync://example.net/repo/b.cer" hash="{withdraw_hash}">AA==</withdraw>"#
        )],
    );
    let err = parse_delta_file(&xml).unwrap_err();
    assert!(matches!(err, RrdpError::DeltaWithdrawUnexpectedContent));
}
