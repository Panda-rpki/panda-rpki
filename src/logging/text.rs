use super::Level;
use serde_json::Value;

fn string<'a>(fields: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    fields[key]
        .as_str()
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
}

fn number(fields: &Value, key: &str) -> String {
    fields[key]
        .as_u64()
        .map(|value| value.to_string())
        .unwrap_or_else(|| "an unknown number of".into())
}

fn duration(fields: &Value, key: &str) -> String {
    fields[key]
        .as_u64()
        .map(|value| format!("{:.1} seconds", value as f64 / 1000.0))
        .unwrap_or_else(|| "an unknown duration".into())
}

fn reason(fields: &Value) -> String {
    let raw = string(
        fields,
        "error",
        string(
            fields,
            "message",
            string(fields, "rrdp_error", "No further details were reported."),
        ),
    );
    let shortened: String = raw.chars().take(240).collect();
    if raw.chars().count() > 240 {
        format!("{shortened}… (use JSON logging for the full diagnostic)")
    } else {
        shortened
    }
}

fn repository(fields: &Value) -> &str {
    string(
        fields,
        "notify_uri",
        string(
            fields,
            "manifest_rsync_uri",
            string(fields, "uri", "the repository"),
        ),
    )
}

fn phase(fields: &Value) -> (&'static str, &'static str) {
    match fields["phase"].as_str() {
        Some("state_store_open") => (
            "Opening the saved repository state",
            "Opened the saved repository state",
        ),
        Some("runtime_setup") => ("Preparing the validator", "Prepared the validator"),
        Some("trust_anchor_discovery") => ("Loading trust anchors", "Loaded trust anchors"),
        Some("online_validation") => (
            "Synchronizing repositories and validating objects",
            "Finished synchronizing repositories and validating objects",
        ),
        Some("result_output") => ("Writing validation results", "Wrote validation results"),
        Some("vrp_csv_conversion") => ("Exporting VRPs to CSV", "Exported VRPs to CSV"),
        _ => ("Initializing validation", "Finished initialization"),
    }
}

fn progress(fields: &Value) -> String {
    let mut sentence = format!(
        "{}; {} elapsed.",
        phase(fields).0,
        duration(fields, "elapsed_ms")
    );
    if fields["phase"] == "online_validation" {
        if let Some(completed) = fields["counters"]["publication_points_completed"].as_u64() {
            let stale = fields["statistics_age_ms"]
                .as_u64()
                .is_some_and(|age| age > 2000);
            sentence.push_str(&if stale {
                format!(" The last update reported {completed} publication points processed.")
            } else {
                format!(" Processed {completed} publication points so far.")
            });
        }
        if let Some(inflight) = fields["repository_attempts_inflight"]
            .as_u64()
            .filter(|count| *count > 0)
        {
            sentence.push_str(&if inflight == 1 {
                " 1 repository sync attempt is still in progress.".into()
            } else {
                format!(" {inflight} repository sync attempts are still in progress.")
            });
        }
    }
    if fields["progress_stalled"] == true {
        sentence.push_str(" No completed work has been observed for at least 30 seconds; this does not necessarily mean the validator is stuck.");
    }
    sentence
}

fn category(fields: &Value) -> &'static str {
    match fields["category"].as_str() {
        Some("transport") => "network access",
        Some("rrdp_protocol") => "RRDP protocol checks",
        Some("security_policy") => "security policy checks",
        Some("certificate") => "certificate validation",
        Some("manifest_crl") => "manifest and CRL checks",
        Some("object_validation") => "signed object validation",
        Some("ber_compatible_cms_encoding") => "accepted BER-compatible CMS encoding",
        _ => "issues without a recorded category",
    }
}

fn message(event: &str, fields: &Value) -> String {
    match event {
        "validation_started" => format!(
            "Starting validation with {} synchronization across {} trust anchors.",
            string(fields, "sync_mode", "the configured"),
            number(fields, "tal_count")
        ),
        "validation_completed" => format!(
            "Validation completed in {}.",
            duration(fields, "elapsed_ms")
        ),
        "validation_failed" => format!(
            "Validation failed after {}: {}",
            duration(fields, "elapsed_ms"),
            reason(fields)
        ),
        "command_failed" => format!("Command failed: {}", reason(fields)),
        "validation_summary" => format!(
            "Validation produced {} VRPs and {} ASPA records from {} publication points.",
            number(fields, "vrps"),
            number(fields, "aspas"),
            number(fields, "publication_points")
        ),
        "validation_progress" => progress(fields),
        "validation_stage_started" => format!("{}.", phase(fields).0),
        "validation_stage_completed" => format!(
            "{} in {}.",
            phase(fields).1,
            duration(fields, "phase_elapsed_ms")
        ),
        "validation_stage_failed" => format!(
            "Validation stopped while {} after {}.",
            phase(fields).0.to_ascii_lowercase(),
            duration(fields, "phase_elapsed_ms")
        ),
        "trust_anchor_started" => format!(
            "Loading trust anchor {}.",
            string(fields, "tal_id", "with an unknown ID")
        ),
        "trust_anchor_completed" => format!(
            "Trust anchor {} is ready.",
            string(fields, "tal_id", "with an unknown ID")
        ),
        "trust_anchor_failed" => format!(
            "Could not load trust anchor {}: {}",
            string(fields, "tal_id", "with an unknown ID"),
            reason(fields)
        ),
        "artifact_write_started" => {
            format!("Writing {}.", string(fields, "path", "the output file"))
        }
        "artifact_write_completed" => format!(
            "Saved {} in {}.",
            string(fields, "path", "the output file"),
            duration(fields, "elapsed_ms")
        ),
        "artifact_write_failed" => format!(
            "Could not write {}: {}",
            string(fields, "path", "the output file"),
            reason(fields)
        ),
        "validation_warnings" => format!(
            "Validation reported {} warnings. Review the affected repositories and objects before interpreting the results.",
            number(fields, "count")
        ),
        "validation_warning_category" => format!(
            "Recorded {} warnings about {}.",
            number(fields, "count"),
            category(fields)
        ),
        "validation_warning_detail" | "validation_warning" | "runtime_warning" => reason(fields),
        "object_failed" => format!("Object validation failed: {}", reason(fields)),
        "rrdp_sync_attempt" => format!("Fetching repository updates from {}.", repository(fields)),
        "rrdp_sync_success" => format!(
            "Updated {} in {}.",
            repository(fields),
            duration(fields, "duration_ms")
        ),
        "rrdp_sync_failed" => format!(
            "Could not update {} using RRDP: {}",
            repository(fields),
            reason(fields)
        ),
        "repo_terminal_failure" => format!(
            "Could not process {}: {}",
            repository(fields),
            reason(fields)
        ),
        "http_fetch_failed" => format!(
            "HTTP download failed for {}: {}",
            repository(fields),
            reason(fields)
        ),
        "rrdp_delta_fallback" => format!(
            "Could not apply incremental updates from {}; trying a snapshot instead. {}",
            repository(fields),
            reason(fields)
        ),
        "rrdp_session_desynchronized" => format!(
            "RRDP delta {} from {} changed its hash within the same session; recovering with the latest snapshot.",
            number(fields, "serial"),
            repository(fields)
        ),
        "rrdp_cross_origin_rejected" => format!(
            "Rejected the RRDP {} because its origin ({}) differs from the notification origin ({}).",
            string(fields, "resource", "resource"),
            string(fields, "resource_origin", "unknown"),
            string(fields, "notification_origin", "unknown")
        ),
        "rrdp_failed_fallback_rsync" => format!(
            "RRDP failed for {}; trying rsync instead. {}",
            repository(fields),
            reason(fields)
        ),
        "rrdp_sync_selected" => format!(
            "Using {} synchronization for {}.",
            string(fields, "mode", "the selected"),
            repository(fields)
        ),
        "ta_certificate_selected" => format!(
            "Selected the cached trust anchor for {} because it is preferred to the downloaded certificate ({}).",
            string(fields, "tal_id", "the configured anchor"),
            string(fields, "reason", "TA tiebreaker")
        ),
        "rrdp_download_completed" => format!(
            "Finished downloading repository data from {}.",
            repository(fields)
        ),
        "daemon_started" => format!(
            "Daemon started. Runs will be stored in {}; waiting {} seconds between runs.",
            string(fields, "state_root", "the configured directory"),
            number(fields, "interval_secs")
        ),
        "daemon_state_recovered" => format!(
            "Resuming saved daemon state after run {}.",
            number(fields, "last_run_seq")
        ),
        "daemon_run_started" => format!(
            "Starting the next validation run. Follow its progress in {}.",
            string(fields, "validator_log", "validator.log")
        ),
        "daemon_child_started" => "The validator process has started.".into(),
        "daemon_run_completed" if fields["success"] == true => format!(
            "Run completed successfully in {}.",
            duration(fields, "wall_ms")
        ),
        "daemon_run_completed" => format!(
            "Run failed after {}: {}",
            duration(fields, "wall_ms"),
            reason(fields)
        ),
        "daemon_sleeping" => format!(
            "The next run will start in {} seconds.",
            number(fields, "interval_secs")
        ),
        "daemon_retention_applied" => format!(
            "Removed {} old run directories; keeping the latest {} runs.",
            fields["removed_runs"]
                .as_array()
                .map(|runs| runs.len().to_string())
                .unwrap_or_else(|| "an unknown number of".into()),
            number(fields, "retain_runs")
        ),
        "daemon_exited" => format!(
            "Daemon stopped after {} runs, including {} failed runs.",
            number(fields, "runs_completed"),
            number(fields, "failed_runs")
        ),
        "daemon_stop_requested" => "Shutdown requested. Waiting for the validator to stop.".into(),
        "daemon_child_terminate" => "Asking the validator process to terminate.".into(),
        "daemon_child_kill" => {
            "The validator did not stop within the grace period; forcing it to exit.".into()
        }
        _ => {
            let description = if ["error", "message", "rrdp_error"]
                .iter()
                .any(|key| fields[*key].as_str().is_some())
            {
                reason(fields)
            } else {
                "An internal diagnostic was recorded; use JSON logging for details.".into()
            };
            format!("{description} [diagnostic: {event}]")
        }
    }
}

pub(super) fn render(timestamp: &str, level: Level, event: &str, fields: &Value) -> String {
    let context = fields["run_seq"]
        .as_u64()
        .map(|sequence| format!(" [run {sequence}]"))
        .unwrap_or_default();
    let sentence = message(event, fields);
    let escaped: String = sentence
        .chars()
        .flat_map(|character| {
            if character.is_control() {
                character.escape_default().collect::<Vec<_>>()
            } else {
                vec![character]
            }
        })
        .collect();
    format!(
        "{timestamp} {}{context} {escaped}\n",
        format!("{level:?}").to_uppercase()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn starting_a_run_is_a_sentence_not_a_field_dump() {
        let line = render(
            "now",
            Level::Info,
            "validation_started",
            &json!({
                "run_seq":230,"sync_mode":"delta","tal_count":5,"run_id":"hidden-uuid",
                "phase2_workers":8,"unexpected":{"secret_internal_detail":55}
            }),
        );
        assert_eq!(
            line,
            "now INFO [run 230] Starting validation with delta synchronization across 5 trust anchors.\n"
        );
    }

    #[test]
    fn progress_selects_only_useful_facts() {
        let fields = json!({"phase":"online_validation","elapsed_ms":10005,
            "counters":{"publication_points_completed":32000,"ready_queue":999},
            "repository_attempts_inflight":3,"repository_objects_written":456,
            "statistics_age_ms":200,"slowest_event":"hidden","run_id":"hidden"});
        assert_eq!(
            message("validation_progress", &fields),
            "Synchronizing repositories and validating objects; 10.0 seconds elapsed. Processed 32000 publication points so far. 3 repository sync attempts are still in progress."
        );
    }

    #[test]
    fn stale_and_stalled_progress_does_not_claim_deadlock_or_completion() {
        let fields = json!({"phase":"online_validation","elapsed_ms":40000,
            "counters":{"publication_points_completed":0},"statistics_age_ms":5000,"progress_stalled":true});
        let sentence = progress(&fields);
        assert!(sentence.contains("last update reported 0 publication points"));
        assert!(sentence.contains("does not necessarily mean"));
        assert!(!sentence.contains("sync attempts"));
        assert!(
            !progress(&json!({"phase":"state_store_open","elapsed_ms":10000}))
                .contains("publication points")
        );
    }

    #[test]
    fn errors_are_bounded_and_cannot_inject_lines() {
        let line = render(
            "now",
            Level::Warn,
            "repo_terminal_failure",
            &json!({"notify_uri":"https://example.test/notification.xml","error":format!("bad\n\r\u{1b}{}", "证书".repeat(300))}),
        );
        assert_eq!(line.lines().count(), 1);
        assert!(line.contains("bad\\n\\r\\u{1b}"));
        assert!(line.contains("use JSON logging"));
        assert!(!line.contains("cached"));
    }

    #[test]
    fn stages_outputs_and_results_have_independent_wording() {
        assert_eq!(
            message(
                "validation_stage_completed",
                &json!({"phase":"state_store_open","phase_elapsed_ms":339,"repository_objects_written":0})
            ),
            "Opened the saved repository state in 0.3 seconds."
        );
        assert_eq!(
            message(
                "artifact_write_completed",
                &json!({"path":"/data/vrps.csv","elapsed_ms":133,"bytes":999})
            ),
            "Saved /data/vrps.csv in 0.1 seconds."
        );
        assert_eq!(
            message(
                "validation_summary",
                &json!({"vrps":1012510,"aspas":3007,"publication_points":54463})
            ),
            "Validation produced 1012510 VRPs and 3007 ASPA records from 54463 publication points."
        );
        assert_eq!(
            message(
                "daemon_sleeping",
                &json!({"interval_secs":60,"next_run_at_unix":123456})
            ),
            "The next run will start in 60 seconds."
        );
    }

    #[test]
    fn unknown_diagnostics_keep_the_message_not_arbitrary_fields() {
        assert_eq!(
            message(
                "extension_notice",
                &json!({"message":"A custom check failed.","arbitrary":99})
            ),
            "A custom check failed. [diagnostic: extension_notice]"
        );
        assert!(message("validation_completed", &json!({})).contains("unknown duration"));
    }

    #[test]
    fn common_events_never_fall_back_to_technical_identifiers() {
        let fields = json!({"error":"Connection refused.","notify_uri":"https://example.test/n.xml",
            "duration_ms":1000,"elapsed_ms":1000,"phase_elapsed_ms":1000,"wall_ms":1000,
            "tal_id":"ripe","path":"/data/result.ccr","count":2,"last_run_seq":229,
            "validator_log":"/data/validator.log","removed_runs":["run_1"],"retain_runs":10,
            "runs_completed":3,"failed_runs":0,"success":true,"state_root":"/data","interval_secs":60});
        for event in [
            "validation_failed",
            "command_failed",
            "validation_stage_started",
            "validation_stage_failed",
            "trust_anchor_started",
            "trust_anchor_completed",
            "trust_anchor_failed",
            "artifact_write_started",
            "artifact_write_failed",
            "validation_warnings",
            "validation_warning_detail",
            "runtime_warning",
            "rrdp_sync_attempt",
            "rrdp_sync_success",
            "rrdp_sync_failed",
            "repo_terminal_failure",
            "http_fetch_failed",
            "rrdp_delta_fallback",
            "rrdp_session_desynchronized",
            "rrdp_cross_origin_rejected",
            "rrdp_sync_selected",
            "ta_certificate_selected",
            "rrdp_download_completed",
            "daemon_started",
            "daemon_state_recovered",
            "daemon_run_started",
            "daemon_child_started",
            "daemon_run_completed",
            "daemon_retention_applied",
            "daemon_exited",
            "daemon_stop_requested",
            "daemon_child_terminate",
            "daemon_child_kill",
        ] {
            let sentence = message(event, &fields);
            assert!(!sentence.contains("diagnostic:"), "{event}: {sentence}");
            assert!(!sentence.contains("run_id"));
        }
        assert!(
            message(
                "daemon_run_completed",
                &json!({"success":false,"wall_ms":1000,"error":"Stopped."})
            )
            .starts_with("Run failed")
        );
        for name in [
            "transport",
            "rrdp_protocol",
            "security_policy",
            "certificate",
            "manifest_crl",
            "object_validation",
            "ber_compatible_cms_encoding",
            "unclassified",
        ] {
            assert!(
                message(
                    "validation_warning_category",
                    &json!({"category":name,"count":2})
                )
                .starts_with("Recorded 2 warnings about ")
            );
        }
        for name in [
            "state_store_open",
            "runtime_setup",
            "trust_anchor_discovery",
            "online_validation",
            "result_output",
            "vrp_csv_conversion",
            "initializing",
        ] {
            assert!(!message("validation_stage_started", &json!({"phase":name})).contains('_'));
        }
    }
}
