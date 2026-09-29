//! Process CPU time and peak memory metrics.
use serde::Serialize;
use std::fs;
use std::path::Path;
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProcessMetrics {
    time_wrapper_used: bool,
    time_output_path: Option<String>,
    user_seconds: Option<f64>,
    system_seconds: Option<f64>,
    cpu_percent: Option<f64>,
    elapsed_raw: Option<String>,
    max_rss_kb: Option<u64>,
    exit_status_from_time: Option<i32>,
    parse_error: Option<String>,
}
pub(super) fn collect_process_metrics(
    time_wrapper_used: bool,
    time_output_path: &Path,
) -> ProcessMetrics {
    if !time_wrapper_used {
        return ProcessMetrics {
            time_wrapper_used,
            time_output_path: None,
            user_seconds: None,
            system_seconds: None,
            cpu_percent: None,
            elapsed_raw: None,
            max_rss_kb: None,
            exit_status_from_time: None,
            parse_error: None,
        };
    }

    let mut metrics = ProcessMetrics {
        time_wrapper_used,
        time_output_path: Some(time_output_path.to_string_lossy().into_owned()),
        user_seconds: None,
        system_seconds: None,
        cpu_percent: None,
        elapsed_raw: None,
        max_rss_kb: None,
        exit_status_from_time: None,
        parse_error: None,
    };

    let text = match fs::read_to_string(time_output_path) {
        Ok(text) => text,
        Err(err) => {
            metrics.parse_error = Some(format!(
                "read process time output failed: {}: {err}",
                time_output_path.display()
            ));
            return metrics;
        }
    };

    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("User time (seconds):") {
            metrics.user_seconds = value.trim().parse::<f64>().ok();
        } else if let Some(value) = line.strip_prefix("System time (seconds):") {
            metrics.system_seconds = value.trim().parse::<f64>().ok();
        } else if let Some(value) = line.strip_prefix("Percent of CPU this job got:") {
            metrics.cpu_percent = value.trim().trim_end_matches('%').parse::<f64>().ok();
        } else if let Some(value) =
            line.strip_prefix("Elapsed (wall clock) time (h:mm:ss or m:ss):")
        {
            metrics.elapsed_raw = Some(value.trim().to_string());
        } else if let Some(value) = line.strip_prefix("Maximum resident set size (kbytes):") {
            metrics.max_rss_kb = value.trim().parse::<u64>().ok();
        } else if let Some(value) = line.strip_prefix("Exit status:") {
            metrics.exit_status_from_time = value.trim().parse::<i32>().ok();
        }
    }
    metrics
}
