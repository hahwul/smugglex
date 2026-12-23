use crate::scanner::BLOCKED;
use serde::{Deserialize, Serialize};

/// Confidence level for a vulnerability detection
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Strong evidence of vulnerability
    High,
    /// Moderate evidence of vulnerability
    Medium,
    /// Weak or uncertain evidence of vulnerability
    Low,
}

/// Result of a vulnerability check
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct CheckResult {
    /// Type of smuggling check performed (e.g., "CL.TE", "TE.CL")
    pub check_type: String,
    /// Whether the target was found vulnerable
    pub vulnerable: bool,
    /// Index of the payload that triggered detection
    pub payload_index: Option<usize>,
    /// HTTP status line from the baseline (normal) request
    pub normal_status: String,
    /// HTTP status line from the attack request, if available
    pub attack_status: Option<String>,
    /// Baseline request duration in milliseconds
    pub normal_duration_ms: u64,
    /// Attack request duration in milliseconds, if available
    pub attack_duration_ms: Option<u64>,
    /// ISO 8601 timestamp of when the check was performed
    pub timestamp: String,
    /// Raw HTTP payload that triggered detection
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Confidence level of the detection
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Concrete signals that contributed to the detection (e.g.,
    /// "status_504", "timing_anomaly:3.5x", "body_divergence_vs_control",
    /// "header_divergence_vs_control:2", "extreme_timing"). Empty when not
    /// vulnerable. Lets users audit *why* a finding was reported and
    /// corroborate manually.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detection_signals: Vec<String>,
    /// Diagnostic notes about the scan run itself, distinct from
    /// vulnerability evidence: why a check stopped early
    /// ("early_termination:header_reactive_stall", "blocked_or_rate_limited"),
    /// was not run ("skipped:cl_te_confirmed"), or left payloads out
    /// ("skipped_payloads:header_reactive=4").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

impl CheckResult {
    /// Placeholder result for a check that errored out before it could measure a
    /// baseline (connection failure, TLS error, etc.). Reported as non-vulnerable
    /// with the underlying error preserved as a `check_failed:` diagnostic so it
    /// is never silently dropped from JSON output or the exit-code contract.
    pub fn failed(check_type: &str, error: impl std::fmt::Display) -> Self {
        CheckResult {
            check_type: check_type.to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status: "CHECK_FAILED".to_string(),
            attack_status: None,
            normal_duration_ms: 0,
            attack_duration_ms: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: vec![format!("check_failed: {}", error)],
        }
    }

    /// Result of a check that was not run, so that it is never missing from the
    /// report without an explanation.
    pub fn skipped(check_type: &str, reason: &str) -> Self {
        CheckResult {
            normal_status: "SKIPPED".to_string(),
            diagnostics: vec![format!("skipped:{reason}")],
            ..Self::failed(check_type, "")
        }
    }
}

/// Whether the target blocked the scan that produced `checks`, which leaves it
/// incomplete.
pub fn stopped_by_block(checks: &[CheckResult]) -> bool {
    checks
        .iter()
        .any(|check| check.diagnostics.iter().any(|note| note == BLOCKED))
}

/// Fingerprint information for JSON output
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct FingerprintInfo {
    /// Name of the detected reverse proxy or CDN
    pub detected_proxy: String,
    /// Value of the Server response header
    pub server_header: Option<String>,
    /// Value of the Via response header
    pub via_header: Option<String>,
    /// Value of the X-Powered-By response header
    pub powered_by: Option<String>,
}

/// Overall scan results
#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResults {
    /// Target URL that was scanned
    pub target: String,
    /// HTTP method used for attack requests
    pub method: String,
    /// ISO 8601 timestamp of the scan
    pub timestamp: String,
    /// Proxy/CDN fingerprint info, if fingerprinting was enabled
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<FingerprintInfo>,
    /// Results of each individual smuggling check
    pub checks: Vec<CheckResult>,
    /// Error message if the target scan failed (e.g. connection or parsing error).
    /// When present, `checks` will usually be empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Summary statistics for a batch of scan results.
/// Useful for AI agents and scripts to get a quick overview without iterating.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BatchSummary {
    /// Total number of targets that were processed (including errors)
    pub total_targets: usize,
    /// Number of targets on which at least one vulnerability was confirmed
    pub vulnerable_targets: usize,
    /// Total number of individual check runs across all targets
    pub total_checks: usize,
    /// Total number of checks that reported vulnerable=true
    pub vulnerable_checks: usize,
}

/// Envelope for machine-readable (JSON) output when scanning multiple targets,
/// or when using --json. Provides both detailed per-target results and a summary.
#[derive(Debug, Serialize, Deserialize)]
pub struct BatchScanResults {
    /// smugglex version that produced this output
    #[serde(skip_serializing_if = "Option::is_none")]
    pub smugglex_version: Option<String>,
    /// ISO 8601 timestamp when the batch run completed
    pub timestamp: String,
    /// Per-target results (one entry per attempted target)
    pub results: Vec<ScanResults>,
    /// Aggregate statistics
    pub summary: BatchSummary,
    /// Error for a batch-level input/usage failure where no target result can
    /// carry the message (for example, an empty target list or invalid option).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
