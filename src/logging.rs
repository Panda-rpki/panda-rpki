//! Process-wide diagnostic output. Validation artifacts never use this sink.
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};
pub(crate) mod artifact;
pub(crate) mod observer;
mod text;

static CONTEXT: Mutex<Option<serde_json::Value>> = Mutex::new(None);

pub(crate) fn set_context(run_id: &str, run_seq: Option<u64>) {
    *CONTEXT.lock().unwrap_or_else(|error| error.into_inner()) = Some(serde_json::json!({
        "run_id": run_id, "run_seq": run_seq,
    }));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Level {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

static FILTER: AtomicU8 = AtomicU8::new(Level::Info as u8);
static JSON: AtomicU8 = AtomicU8::new(0);
static OUTPUT_LOCK: Mutex<()> = Mutex::new(());

pub fn parse_level(value: &str) -> Result<u8, String> {
    match value {
        "off" => Ok(0),
        "error" => Ok(1),
        "warn" => Ok(2),
        "info" => Ok(3),
        "debug" => Ok(4),
        "trace" => Ok(5),
        _ => Err(format!(
            "invalid log level: {value}; expected off|error|warn|info|debug|trace"
        )),
    }
}

pub fn configure(level: &str, format: &str) -> Result<(), String> {
    let filter = parse_level(level)?;
    let json = match format {
        "text" => 0,
        "json" => 1,
        _ => return Err(format!("invalid log format: {format}; expected text|json")),
    };
    FILTER.store(filter, Ordering::Relaxed);
    JSON.store(json, Ordering::Relaxed);
    Ok(())
}

pub fn enabled(level: Level) -> bool {
    level as u8 <= FILTER.load(Ordering::Relaxed)
}

pub(crate) fn redact_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let lower = text.to_ascii_lowercase();
    let mut cursor = 0;
    while cursor < text.len() {
        let Some(relative_start) = ["https://", "http://", "rsync://"]
            .iter()
            .filter_map(|scheme| lower[cursor..].find(scheme).map(|start| (start, *scheme)))
            .min_by_key(|(start, _)| *start)
            .map(|(start, _)| start)
        else {
            output.push_str(&text[cursor..]);
            break;
        };
        let start = cursor + relative_start;
        output.push_str(&text[cursor..start]);
        let token_end = text[start..]
            .find(char::is_whitespace)
            .map(|offset| start + offset)
            .unwrap_or(text.len());
        let raw = &text[start..token_end];
        let core = raw.trim_end_matches(|ch: char| ",.;:!?)]}'\"".contains(ch));
        let suffix = &raw[core.len()..];
        let redacted = url::Url::parse(core).map(|mut uri| {
            let _ = uri.set_username("");
            let _ = uri.set_password(None);
            uri.set_query(None);
            uri.set_fragment(None);
            uri.to_string()
        });
        output.push_str(&redacted.unwrap_or_else(|_| "[redacted-uri]".to_string()));
        output.push_str(suffix);
        cursor = token_end;
    }
    // Free-form error strings can contain credentials outside a URL. Prefer
    // dropping that text to guessing how much of an opaque credential to keep.
    let lower = output.to_ascii_lowercase();
    for name in [
        "password",
        "token",
        "authorization",
        "cookie",
        "secret",
        "api_key",
    ] {
        for (start, _) in lower.match_indices(name) {
            let suffix = lower[start + name.len()..].trim_start_matches([' ', '\"', '\'']);
            if suffix.starts_with('=') || suffix.starts_with(':') {
                return "[redacted-sensitive-text]".to_string();
            }
        }
    }
    output
}

fn redact(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = redact_text(text),
        serde_json::Value::Array(items) => items.iter_mut().for_each(redact),
        serde_json::Value::Object(fields) => {
            for (key, value) in fields {
                if ["password", "token", "authorization", "cookie", "secret"]
                    .iter()
                    .any(|word| key.to_ascii_lowercase().contains(word))
                {
                    *value = serde_json::Value::String("[redacted]".into());
                } else {
                    redact(value);
                }
            }
        }
        _ => {}
    }
}

/// Payload creation is lazy, so disabled diagnostics do not allocate JSON.
#[track_caller]
pub fn emit(level: Level, event: &str, payload: impl FnOnce() -> serde_json::Value) {
    let _ = emit_to(
        FILTER.load(Ordering::Relaxed),
        JSON.load(Ordering::Relaxed) != 0,
        level,
        event,
        payload,
        |line| {
            let _guard = OUTPUT_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            std::io::stderr().lock().write_all(line)
        },
    );
}

#[track_caller]
fn emit_to(
    filter: u8,
    json: bool,
    level: Level,
    event: &str,
    payload: impl FnOnce() -> serde_json::Value,
    sink: impl FnOnce(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    if level as u8 > filter {
        return Ok(());
    }
    let timestamp = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut fields = payload();
    if let Some(context) = CONTEXT
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .as_ref()
        && let Some(fields) = fields.as_object_mut()
        && let Some(context) = context.as_object()
    {
        fields.extend(context.clone());
    }
    redact(&mut fields);
    let source = std::panic::Location::caller();
    let record = serde_json::json!({
        "timestamp": timestamp,
        "level": format!("{level:?}").to_lowercase(),
        "event": event,
        "fields": fields,
        "source": {"file": source.file(), "line": source.line()},
    });
    let line = if json {
        format!("{record}\n")
    } else {
        if event == "validation_stage_completed" && record["fields"]["phase"] == "initializing" {
            return Ok(());
        }
        let message = text::render(&timestamp, level, event, &record["fields"]);
        format!(
            "{} [{}:{}]\n",
            message.trim_end_matches('\n'),
            source.file(),
            source.line()
        )
    };
    sink(line.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn forwarded_record(json: bool) -> String {
        let mut output = String::new();
        emit_to(
            3,
            json,
            Level::Info,
            "validation_completed",
            || serde_json::json!({"elapsed_ms":1000}),
            |line| {
                output = String::from_utf8(line.to_vec()).unwrap();
                Ok(())
            },
        )
        .unwrap();
        output
    }

    #[test]
    fn source_location_survives_forwarding_and_matches_both_formats() {
        let expected_line = line!() + 1;
        let raw = forwarded_record(true);
        let record: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(record["source"]["file"], file!());
        assert_eq!(record["source"]["line"], expected_line);
        let expected_line = line!() + 1;
        let text = forwarded_record(false);
        assert!(text.ends_with(&format!("[{}:{expected_line}]\n", file!())));
    }

    #[test]
    fn text_redacts_before_rendering_and_json_keeps_initializing() {
        emit_to(
            3,
            false,
            Level::Warn,
            "http_fetch_failed",
            || {
                serde_json::json!({
                    "error": "fetch https://alice:pw@example.test/a?private=yes\nfailed"
                })
            },
            |line| {
                let line = std::str::from_utf8(line).unwrap();
                assert!(line.contains("WARN HTTP download failed"));
                assert!(!line.contains("alice"));
                assert!(!line.contains("private=yes"));
                assert_eq!(line.lines().count(), 1);
                Ok(())
            },
        )
        .unwrap();
        for json in [false, true] {
            let written = std::cell::Cell::new(false);
            emit_to(
                3,
                json,
                Level::Info,
                "validation_stage_completed",
                || serde_json::json!({"phase": "initializing", "elapsed_ms": 0}),
                |_| {
                    written.set(true);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(written.get(), json);
        }
    }

    #[test]
    fn mixed_case_urls_and_opaque_credentials_are_redacted() {
        assert_eq!(
            redact_text("HTTPS://alice:pw@example.test/a?token=x#f"),
            "https://example.test/a"
        );
        assert_eq!(redact_text("password=opaque"), "[redacted-sensitive-text]");
        assert_eq!(
            redact_text("Authorization: Bearer opaque"),
            "[redacted-sensitive-text]"
        );
    }

    #[test]
    fn every_threshold_filters_before_payload_and_sink() {
        for filter in 0..=5 {
            for level in [
                Level::Error,
                Level::Warn,
                Level::Info,
                Level::Debug,
                Level::Trace,
            ] {
                let called = std::cell::Cell::new(false);
                let written = std::cell::Cell::new(false);
                emit_to(
                    filter,
                    true,
                    level,
                    "test",
                    || {
                        called.set(true);
                        serde_json::json!({})
                    },
                    |_| {
                        written.set(true);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(called.get(), level as u8 <= filter);
                assert_eq!(written.get(), called.get());
            }
        }
    }

    #[test]
    fn sink_failure_is_reported_without_panic_and_text_is_one_line() {
        let result = emit_to(
            5,
            false,
            Level::Error,
            "failure",
            || serde_json::json!({"message":"one\ntwo"}),
            |line| {
                assert_eq!(line.iter().filter(|&&c| c == b'\n').count(), 1);
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            },
        );
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn concurrent_json_records_are_complete_and_parseable() {
        let buffer = Mutex::new(Vec::new());
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let buffer = &buffer;
                scope.spawn(move || {
                    for seq in 0..100 {
                        emit_to(
                            5,
                            true,
                            Level::Info,
                            "parallel",
                            || serde_json::json!({"worker":worker,"seq":seq}),
                            |line| buffer.lock().unwrap().write_all(line),
                        )
                        .unwrap();
                    }
                });
            }
        });
        let data = String::from_utf8(buffer.into_inner().unwrap()).unwrap();
        let records: Vec<serde_json::Value> = data
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 800);
        let ids: std::collections::BTreeSet<_> = records
            .iter()
            .map(|r| {
                (
                    r["fields"]["worker"].as_u64().unwrap(),
                    r["fields"]["seq"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(ids.len(), 800);
    }

    #[test]
    fn levels_have_threshold_order_and_reject_mistakes() {
        for (index, name) in ["off", "error", "warn", "info", "debug", "trace"]
            .iter()
            .enumerate()
        {
            assert_eq!(parse_level(name).unwrap(), index as u8);
        }
        assert!(parse_level("verbose").is_err());
    }

    #[test]
    fn diagnostics_redact_uri_credentials_and_nested_secrets() {
        let mut value = serde_json::json!({"error": "fetch https://alice:secret@example.test/x?token=private#fragment failed", "nested": [{"authorization": "secret"}]});
        redact(&mut value);
        assert_eq!(value["error"], "fetch https://example.test/x failed");
        assert_eq!(value["nested"][0]["authorization"], "[redacted]");
    }

    #[test]
    fn diagnostics_redact_punctuated_and_multiple_urls() {
        let mut value = serde_json::json!({
            "message": "(https://alice:secret@example.test/a?token=x#f), rsync://bob:pw@example.test/m/;"
        });
        redact(&mut value);
        assert_eq!(
            value["message"],
            "(https://example.test/a), rsync://example.test/m/;"
        );
    }

    #[test]
    fn invalid_configuration_does_not_change_filter() {
        let before = FILTER.load(Ordering::Relaxed);
        assert!(configure("trace", "xml").is_err());
        assert_eq!(FILTER.load(Ordering::Relaxed), before);
    }
}
pub(crate) mod progress;

macro_rules! warning {
    ($($args:tt)*) => {
        crate::logging::emit(crate::logging::Level::Warn, "runtime_warning", || serde_json::json!({"message": format!($($args)*)}))
    };
}
pub(crate) use warning;
