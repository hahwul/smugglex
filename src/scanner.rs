use crate::error::{Result, SmugglexError};
use crate::http::{CappedResponse, DEFAULT_BODY_CAP, send_request_bytes, send_request_capped};
use crate::model::{CheckResult, Confidence};
use crate::payloads::{PayloadTier, ProbeDirection, get_te_header_variations_for};
use crate::utils::{export_payload, parse_status_code};
use chrono::Utc;
use colored::*;
use indicatif::ProgressBar;
use std::time::Duration;

mod session;

pub use session::{
    BLOCK_RECHECK_INTERVAL, BLOCK_RECHECK_PAUSE, BLOCK_STREAK, BLOCKED, ScanSession,
};
pub(crate) use session::{ordinary_headers, transfer_encoding_lines};

/// Multiplier applied to baseline timing to determine anomaly threshold
pub const TIMING_MULTIPLIER: u128 = 3;
/// Minimum response delay in milliseconds to consider as suspicious
pub const MIN_DELAY_MS: u128 = 1000;

/// A response exhibits a timing anomaly when it is both slower than the
/// baseline-derived `timing_threshold` AND past the absolute `MIN_DELAY_MS`
/// floor. This single definition is shared by detection, confirmation, and
/// confidence scoring so those three never silently disagree.
fn has_timing_anomaly(millis: u128, timing_threshold: u128) -> bool {
    millis > timing_threshold && millis > MIN_DELAY_MS
}
/// Default number of baseline requests for timing measurement
pub const DEFAULT_BASELINE_COUNT: usize = 3;
/// Number of retries used to confirm a detected vulnerability.
/// A larger value enables strict-majority confirmation (>N/2) which reduces
/// false positives caused by single transient spikes.
pub const CONFIRMATION_RETRIES: usize = 3;
/// Absolute buffer in milliseconds added to the *maximum* baseline duration
/// when computing the timing threshold. Protects against noisy baselines where
/// natural per-request variance approaches the smuggling-induced delay.
pub const BASELINE_NOISE_BUFFER_MS: u128 = 500;
/// Ratio (control_ms * 100 / attack_ms) at or above which a control request is
/// considered "suspiciously similar" to the attack. When the smuggling-stripped
/// control takes nearly as long as the attack, the slowness was not caused by
/// the smuggling artifacts and the finding is rejected as a false positive.
pub const CONTROL_SIMILARITY_PCT: u128 = 60;
/// Number of differential control samples to send. Three observations let the
/// scanner distinguish a repeatable slow control from one transient timeout
/// without letting that outlier suppress a real finding.
pub const CONTROL_SAMPLES: usize = 3;
/// Body-size ratio (smaller_len * 100 / larger_len) at or below which the attack
/// and control responses are considered structurally different. A large body
/// divergence is a strong smuggling signal that overrides the timing/status
/// similarity FP rule.
pub const CONTROL_BODY_DIVERGENCE_PCT: u128 = 75;
/// Minimum body size (bytes) required on both sides before the body-divergence
/// rule kicks in. Avoids tripping the heuristic on near-empty responses where
/// a few bytes of difference are noise.
pub const CONTROL_BODY_MIN_BYTES: usize = 32;
/// Number of fresh follow-up GET probes sent after confirmation+control to
/// detect proxy↔backend desync that persists past the attack — the classic
/// "second-request" smuggling signature.
pub const FOLLOWUP_PROBE_COUNT: usize = 3;
/// When this many consecutive payloads in the same check all detect AND get
/// rejected by the control-FP rule, abandon the rest of the check. The
/// backend is producing the same shape-dependent anomaly for every payload
/// variant, so further iteration is wasted scan time and a strong signal
/// that the responses are not smuggling-induced. Recorded as a `diagnostics`
/// note on the CheckResult.
pub const CONSECUTIVE_FP_REJECTIONS_LIMIT: usize = 3;
/// Interleaved control → probe rounds that must all agree before a probe with
/// an aligned control is reported.
pub const PAIRED_ROUNDS: usize = 3;
/// How much slower than the slowest baseline a probe with an aligned control has
/// to be, and by how much each probe must trail its own control. The paired
/// rounds rule out jitter, so this can sit well below `MIN_DELAY_MS` and catch
/// back-ends whose body timeout is under a second.
pub const PAIRED_DELTA_MS: u128 = 300;
/// Slow aligned controls after which a check is abandoned: the target stalls on
/// the header itself, so every further technique would only cost two timeouts.
pub const HEADER_REACTIVE_LIMIT: usize = 2;

/// Diagnostic of a second-request probe that found every request answered
/// differently, plant or not.
pub(crate) const TARGET_STATE_CHANGED: &str = "target_state_changed";
/// Diagnostic of a second-request probe whose first plant changed a later answer
/// and whose second one did not.
const SECOND_REQUEST_UNCONFIRMED: &str = "second_request_unconfirmed";
/// Diagnostic of a check that gave up on Transfer-Encoding probes.
pub(crate) const HEADER_REACTIVE_STALL: &str = "early_termination:header_reactive_stall";
/// Reason given for payloads left out because of an earlier such check.
pub(crate) const HEADER_REACTIVE: &str = "header_reactive";

/// Parameters for running vulnerability checks
pub struct CheckParams<'a> {
    /// Progress bar for displaying scan status
    pub pb: &'a ProgressBar,
    /// Name of the check type (e.g., "CL.TE", "TE.CL")
    pub check_name: &'a str,
    /// Target hostname
    pub host: &'a str,
    /// Target port number
    pub port: u16,
    /// Request path on the target
    pub path: &'a str,
    /// List of raw HTTP attack payloads to test
    pub attack_requests: Vec<Vec<u8>>,
    /// Socket timeout in seconds
    pub timeout: u64,
    /// Whether to print verbose debug output
    pub verbose: bool,
    /// Whether to use TLS for connections
    pub use_tls: bool,
    /// Directory to export successful payloads to
    pub export_dir: Option<&'a str>,
    /// Index of the current check (for progress display)
    pub current_check: usize,
    /// Total number of checks to run (for progress display)
    pub total_checks: usize,
    /// Delay in milliseconds between requests
    pub delay: u64,
    /// Number of baseline requests for timing measurement (values < 1 are clamped to 1)
    pub baseline_count: usize,
}

struct VulnerabilityInfo {
    status: String,
    status_code: Option<u16>,
    duration: Duration,
    /// Size of the semantic response body in bytes (post-headers and, for
    /// chunked responses, excluding transfer framing).
    /// Used to detect structural divergence between attack and control responses.
    body_length: BodyLength,
    /// Fingerprint of response headers that frequently shift on desync
    /// (Content-Type, Server, Content-Length value). Compared between attack
    /// and control as an orthogonal divergence signal alongside body length.
    header_fingerprint: ResponseHeaderFingerprint,
    /// Whether the full request was sent but no response arrived before the
    /// read timeout. Connect and write timeouts are not detection signals.
    is_connection_timeout: bool,
}

/// Compact fingerprint of response headers used for divergence comparison.
/// Stores lowercased values for case-insensitive comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ResponseHeaderFingerprint {
    content_type: Option<String>,
    server: Option<String>,
    content_length: Option<String>,
}

impl ResponseHeaderFingerprint {
    /// Parse the header section of an HTTP response into a comparison fingerprint.
    fn from_response(response: &str) -> Self {
        let head = match response.split_once("\r\n\r\n") {
            Some((h, _)) => h,
            None => response,
        };
        let mut fp = ResponseHeaderFingerprint::default();
        for line in head.lines() {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                // Lowercase values only for the headers we track.
                if name.eq_ignore_ascii_case("content-type") {
                    fp.content_type = Some(value.trim().to_ascii_lowercase());
                } else if name.eq_ignore_ascii_case("server") {
                    fp.server = Some(value.trim().to_ascii_lowercase());
                } else if name.eq_ignore_ascii_case("content-length") {
                    fp.content_length = Some(value.trim().to_ascii_lowercase());
                }
            }
        }
        fp
    }

    /// Count of fields where attack and control disagree. A bare presence vs
    /// absence counts as a disagreement.
    fn divergence_count(&self, other: &Self) -> u32 {
        let mut diff = 0u32;
        if self.content_type != other.content_type {
            diff += 1;
        }
        if self.server != other.server {
            diff += 1;
        }
        if self.content_length != other.content_length {
            diff += 1;
        }
        diff
    }
}

/// Offset of the first occurrence of `needle` in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Size of a semantic response body, as far as it is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct BodyLength {
    bytes: usize,
    /// False when reading stopped at the body cap and the response declared no
    /// length: the body then has at least `bytes` bytes.
    exact: bool,
}

impl BodyLength {
    const fn exact(bytes: usize) -> Self {
        Self { bytes, exact: true }
    }

    fn of(response: &CappedResponse) -> Self {
        Self {
            bytes: response.body_length,
            exact: response.body_length_exact,
        }
    }
}

/// Send a request whose response only matters for its status, headers, timing and
/// body length. Bodies are read up to [`DEFAULT_BODY_CAP`], so a scan does not
/// download a large page once per probe.
///
/// Every side of a comparison (baseline, probe, control, follow-up) has to go
/// through here, or the cap itself would show up as a difference. The one request
/// that must not is a plant (see [`send_plant`]).
async fn send_probe(
    host: &str,
    port: u16,
    request: &[u8],
    timeout: u64,
    verbose: bool,
    use_tls: bool,
) -> Result<CappedResponse> {
    send_request_capped(
        host,
        port,
        request,
        timeout,
        verbose,
        use_tls,
        DEFAULT_BODY_CAP,
    )
    .await
}

/// Extract the semantic response body length, excluding HTTP chunk framing.
/// Returns the raw post-header length when the response is malformed or a
/// chunked body cannot be decoded, preserving useful evidence for truncated
/// responses without mistaking framing bytes for application content.
pub(crate) fn response_body_length(response: &str) -> usize {
    let Some((head, body)) = response.split_once("\r\n\r\n") else {
        return 0;
    };
    let is_chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|encoding| encoding.trim().eq_ignore_ascii_case("chunked"))
        })
    });
    if is_chunked {
        parse_chunked_message(body.as_bytes()).map_or(body.len(), |message| message.payload_len)
    } else {
        body.len()
    }
}

/// Extent of the complete chunked message at the start of a body.
struct ChunkedMessage {
    /// Offset just past the final CRLF, trailers included.
    end: usize,
    /// Decoded payload size, without chunk framing.
    payload_len: usize,
}

fn parse_chunked_message(body: &[u8]) -> Option<ChunkedMessage> {
    let mut offset = 0usize;
    let mut total = 0usize;

    loop {
        let line_end = body[offset..]
            .windows(2)
            .position(|window| window == b"\r\n")?
            .checked_add(offset)?;
        let mut size = &body[offset..line_end];
        while size
            .first()
            .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            size = &size[1..];
        }
        size = size.split(|&byte| byte == b';').next().unwrap_or_default();
        while size.last().is_some_and(|byte| matches!(byte, b' ' | b'\t')) {
            size = &size[..size.len() - 1];
        }
        let size = usize::from_str_radix(std::str::from_utf8(size).ok()?, 16).ok()?;
        offset = line_end.checked_add(2)?;

        if size == 0 {
            let trailer_len = if body[offset..].starts_with(b"\r\n") {
                2
            } else {
                find_bytes(&body[offset..], b"\r\n\r\n")? + 4
            };
            return Some(ChunkedMessage {
                end: offset + trailer_len,
                payload_len: total,
            });
        }

        let chunk_end = offset.checked_add(size)?;
        let framed_end = chunk_end.checked_add(2)?;
        if framed_end > body.len() || &body[chunk_end..framed_end] != b"\r\n" {
            return None;
        }
        total = total.checked_add(size)?;
        offset = framed_end;
    }
}

#[derive(Debug, Clone)]
struct BaselineMeasurement {
    status: String,
    /// Representative HTTP status code from the successful baseline probes.
    status_code: Option<u16>,
    /// Median baseline duration.
    duration: Duration,
    /// Maximum duration among responses matching the representative status.
    /// Used to derive a noise-aware timing threshold without letting a
    /// transient gateway error inflate the threshold for normal responses.
    max_duration: Duration,
    /// Median semantic response body length for the representative status.
    /// Used by follow-up probes to detect post-attack body divergence.
    body_length: BodyLength,
    /// One status observation per attempted baseline request. Failed or
    /// malformed responses remain `None` so timeout-status voting uses the
    /// full sample count instead of treating a lone surviving 408/504 as a
    /// majority after other probes fail.
    status_observations: Vec<Option<u16>>,
}

impl BaselineMeasurement {
    /// Whether a sample was answered with this status line. A sample without a
    /// status says nothing about later answers without one: the target may have
    /// dropped a single connection back then and drop all of them now. Only a
    /// target that never sent a status is compared by the line itself.
    fn has_seen(&self, status_line: &str) -> bool {
        match parse_status_code(status_line) {
            Some(code) => self.status_observations.contains(&Some(code)),
            None => {
                self.status_observations.iter().all(Option::is_none) && self.status == status_line
            }
        }
    }
}

/// One successful method-matched baseline response. The surrounding vector
/// retains failed attempts as `None` so status voting still uses every probe.
struct MethodBaselineSample {
    duration: Duration,
    status_code: Option<u16>,
}

/// True when the majority of baseline attempts return gateway-timeout codes (408/504).
/// Used to suppress status-only smuggling signals on backends that naturally return those codes.
/// Failed or malformed attempts remain in the denominator, so a single transient timeout does not suppress the signal.
fn baseline_majority_timeout(baseline_status_codes: &[Option<u16>]) -> bool {
    if baseline_status_codes.is_empty() {
        return false;
    }
    let timeouts = baseline_status_codes
        .iter()
        .filter(|c| matches!(c, Some(408) | Some(504)))
        .count();
    timeouts * 2 > baseline_status_codes.len()
}

/// Select the modal known status code, preferring a known code over malformed
/// observations when their counts tie.
fn modal_status_code(status_codes: &[Option<u16>]) -> Option<u16> {
    let mut modal_known_status = None;
    let mut modal_known_count = 0usize;
    let mut tied_known_status = false;
    for status_code in status_codes.iter().flatten() {
        let count = status_codes
            .iter()
            .filter(|candidate| **candidate == Some(*status_code))
            .count();
        if count > modal_known_count {
            modal_known_status = Some(*status_code);
            modal_known_count = count;
            tied_known_status = false;
        } else if count == modal_known_count && modal_known_status != Some(*status_code) {
            tied_known_status = true;
        }
    }
    if tied_known_status {
        return None;
    }
    let malformed_count = status_codes
        .iter()
        .filter(|status_code| status_code.is_none())
        .count();
    (modal_known_count >= malformed_count)
        .then_some(modal_known_status)
        .flatten()
}

/// Median of a non-empty slice of durations. Mutates input by sorting.
fn median_duration(durations: &mut [Duration]) -> Duration {
    debug_assert!(!durations.is_empty(), "median of empty slice");
    durations.sort();
    durations[durations.len() / 2]
}

/// Extract the HTTP method (first whitespace-delimited token of the first line)
/// from a raw request payload. Returns uppercased method. Accepts raw bytes
/// because a payload may carry non-UTF-8 obfuscation bytes; the method token is
/// ASCII, so a lossy view suffices to read it.
fn payload_method(payload: &[u8]) -> String {
    let text = String::from_utf8_lossy(payload);
    text.lines()
        .next()
        .and_then(|l| l.split_whitespace().next())
        .map(|m| m.to_ascii_uppercase())
        .unwrap_or_else(|| "GET".to_string())
}

/// Read the first `Host` header from a generated request. The socket hostname
/// can differ from the HTTP authority when `--vhost` or `--raw-request` is used.
fn payload_authority(payload: &[u8]) -> Option<&str> {
    let head_end = payload
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap_or(payload.len());
    payload[..head_end]
        .split(|&byte| byte == b'\n')
        .skip(1)
        .find_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&byte| byte == b':')?;
            if !line[..colon].eq_ignore_ascii_case(b"host") {
                return None;
            }
            std::str::from_utf8(&line[colon + 1..])
                .ok()
                .map(str::trim_ascii)
                .filter(|value| !value.is_empty())
        })
}

/// Normalize a possibly-obfuscated header name for framing comparisons.
///
/// The payload corpus deliberately includes separators, control bytes, and
/// percent-encoded characters inside framing names. Ignoring non-letters and
/// decoding ASCII percent escapes lets the control request remove those
/// framing variants without treating unrelated names such as
/// `Content-Encoding` or `X-Content-Length-Policy` as framing headers.
fn normalized_header_name(name: &str) -> String {
    fn hex_value(byte: u8) -> Option<u8> {
        (byte as char).to_digit(16).map(|d| d as u8)
    }

    let bytes = name.as_bytes();
    let mut normalized = String::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                index += 3;
                (high << 4) | low
            } else {
                index += 1;
                continue;
            }
        } else {
            let byte = bytes[index];
            index += 1;
            byte
        };

        if byte.is_ascii_alphabetic() {
            normalized.push(byte.to_ascii_lowercase() as char);
        }
    }
    normalized
}

fn is_transfer_encoding_header_name(name: &str) -> bool {
    let normalized = normalized_header_name(name);
    // `nsfer-Encoding` is part of the existing obfuscation corpus. A single
    // junk character after the canonical name is also intentionally covered by
    // the corpus (`Transfer-Encoding x`). Do not use a broad substring match:
    // application headers such as `X-Transfer-Encoding` are not framing.
    normalized == "transferencoding"
        || normalized == "nsferencoding"
        || (normalized.starts_with("transferencoding")
            && normalized.len() == "transferencoding".len() + 1)
}

/// Detect a Transfer-Encoding field in a possibly malformed header line.
/// Some corpus cases use bare CR as a line separator or split the field name
/// from its colon across a folded line; inspect both the literal name and
/// CR-separated fragments so the differential control can remove the artifact.
fn header_line_contains_transfer_encoding(line: &str) -> bool {
    let literal_name = line.split_once(':').map_or(line, |(name, _)| name);
    is_transfer_encoding_header_name(literal_name)
        || line.split('\r').any(|fragment| {
            let name = fragment.split_once(':').map_or(fragment, |(name, _)| name);
            is_transfer_encoding_header_name(name)
        })
}

/// Detect a Content-Length field in malformed or folded header lines so a
/// differential control never keeps an obfuscated framing value alongside the
/// benign Content-Length it re-emits.
fn header_line_contains_content_length(line: &str) -> bool {
    let literal_name = line.split_once(':').map_or(line, |(name, _)| name);
    is_content_length_header_name(literal_name)
        || line.split('\r').any(|fragment| {
            let name = fragment.split_once(':').map_or(fragment, |(name, _)| name);
            is_content_length_header_name(name)
        })
}

fn is_content_length_header_name(name: &str) -> bool {
    normalized_header_name(name) == "contentlength"
}

/// A well-formed request without a body: the baseline of a route, and the request
/// every follow-up repeats to see whether the route still answers the same way.
/// `headers` are complete header lines (see [`ordinary_headers`]).
fn baseline_request(method: &str, path: &str, authority: &str, headers: &str) -> String {
    let content_length = if method == "GET" {
        ""
    } else {
        "Content-Length: 0\r\n"
    };
    format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\n{headers}Connection: close\r\n{content_length}\r\n"
    )
}

/// Send `baseline_count` copies of a baseline request concurrently.
async fn send_baseline_requests(
    params: &CheckParams<'_>,
    request: &str,
) -> Vec<Result<CappedResponse>> {
    // Clamp to a minimum of 1 to avoid empty-slice panic and meaningless thresholds.
    let requests = (0..params.baseline_count.max(1)).map(|_| {
        send_probe(
            params.host,
            params.port,
            request.as_bytes(),
            params.timeout,
            params.verbose,
            params.use_tls,
        )
    });
    futures::future::join_all(requests).await
}

/// Send shape-matched baseline probes that mirror the attack method but carry no
/// smuggling artifacts (Content-Length: 0, empty body). Used to augment the GET
/// baseline so timing thresholds account for backend's natural per-method
/// latency overhead. Failed attempts remain `None` for status voting, while
/// successful response durations augment the timing threshold.
async fn method_matched_baseline_samples(
    params: &CheckParams<'_>,
    request: &str,
) -> Vec<Option<MethodBaselineSample>> {
    send_baseline_requests(params, request)
        .await
        .into_iter()
        .map(|result| {
            result.ok().map(|answer| MethodBaselineSample {
                status_code: parse_status_code(answer.response.lines().next().unwrap_or_default()),
                duration: answer.duration,
            })
        })
        .collect()
}

/// Aggregate the concurrent baseline probe results into a [`BaselineMeasurement`].
///
/// Failed probes (connection reset, timeout, EOF on a flaky network) are
/// dropped rather than aborting the whole measurement — discarding the
/// surviving samples over a single transient failure would turn an otherwise
/// viable check into a false negative. Only when *every* probe failed is an
/// error returned, since there is then nothing to measure against. Failed
/// attempts remain visible in `status_observations` even though they do not
/// contribute timing samples.
fn aggregate_baseline(results: Vec<Result<CappedResponse>>) -> Result<BaselineMeasurement> {
    let mut samples: Vec<(String, Duration, Option<u16>, BodyLength)> =
        Vec::with_capacity(results.len());
    let mut status_observations = Vec::with_capacity(results.len());
    let mut last_error: Option<SmugglexError> = None;

    for result in results {
        match result {
            Ok(answer) => {
                let status_line = answer.response.lines().next().unwrap_or("");
                let status_code = parse_status_code(status_line);
                status_observations.push(status_code);
                samples.push((
                    status_line.to_string(),
                    answer.duration,
                    status_code,
                    BodyLength::of(&answer),
                ));
            }
            Err(e) => {
                status_observations.push(None);
                last_error = Some(e);
            }
        }
    }

    if samples.is_empty() {
        return Err(last_error.unwrap_or_else(|| {
            SmugglexError::Io("baseline measurement produced no samples".into())
        }));
    }

    // A response arriving last is not a representative baseline: one
    // transient gateway error or dynamic body can otherwise become the oracle
    // for every follow-up comparison. Use the modal status code and median body
    // length from the representative status instead.
    //
    // Prefer a known status code when it ties with malformed samples. A single
    // unparseable response must not erase an otherwise usable baseline and
    // disable all status-based follow-up comparisons.
    let status_code = modal_status_code(&status_observations);
    let mut durations: Vec<Duration> = if let Some(status_code) = status_code {
        samples
            .iter()
            .filter(|(_, _, sample_status, _)| *sample_status == Some(status_code))
            .map(|(_, duration, _, _)| *duration)
            .collect()
    } else {
        samples
            .iter()
            .map(|(_, duration, _, _)| *duration)
            .collect()
    };
    if durations.is_empty() {
        durations = samples
            .iter()
            .map(|(_, duration, _, _)| *duration)
            .collect();
    }
    let max_duration = durations.iter().copied().max().unwrap_or_default();
    let median = median_duration(&mut durations);
    let status = status_code
        .and_then(|status_code| {
            samples
                .iter()
                .find(|(_, _, sample_status, _)| *sample_status == Some(status_code))
        })
        .or_else(|| samples.first())
        .map(|(status, _, _, _)| status.clone())
        .unwrap_or_default();
    let mut body_lengths: Vec<BodyLength> = if let Some(status_code) = status_code {
        samples
            .iter()
            .filter(|(_, _, sample_status, _)| *sample_status == Some(status_code))
            .map(|(_, _, _, length)| *length)
            .collect()
    } else {
        samples.iter().map(|(_, _, _, length)| *length).collect()
    };
    if body_lengths.is_empty() {
        body_lengths = samples.iter().map(|(_, _, _, length)| *length).collect();
    }
    body_lengths.sort_unstable();
    let body_length = body_lengths[body_lengths.len() / 2];

    Ok(BaselineMeasurement {
        status,
        status_code,
        duration: median,
        max_duration,
        body_length,
        status_observations,
    })
}

struct PayloadCheckParams<'a> {
    host: &'a str,
    port: u16,
    attack_request: &'a [u8],
    timeout: u64,
    verbose: bool,
    use_tls: bool,
    timing_threshold: u128,
    baseline_status_codes: &'a [Option<u16>],
}

impl<'a> PayloadCheckParams<'a> {
    fn new(params: &CheckParams<'a>, attack_request: &'a [u8], timing: &'a TimingContext) -> Self {
        Self {
            host: params.host,
            port: params.port,
            attack_request,
            timeout: params.timeout,
            verbose: params.verbose,
            use_tls: params.use_tls,
            timing_threshold: timing.timing_threshold,
            baseline_status_codes: &timing.attack_status_observations,
        }
    }
}

/// True for a 408/504 that the baseline does not already produce by itself.
fn is_new_timeout_status(status_code: Option<u16>, baseline_status_codes: &[Option<u16>]) -> bool {
    matches!(status_code, Some(408 | 504)) && !baseline_majority_timeout(baseline_status_codes)
}

/// Send `request` and describe what came back. A response-wait timeout is an
/// observation; every other transport failure is returned as an error because it
/// says nothing about how the target frames the request.
async fn observe_request(
    params: &PayloadCheckParams<'_>,
    request: &[u8],
) -> Result<VulnerabilityInfo> {
    match send_probe(
        params.host,
        params.port,
        request,
        params.timeout,
        params.verbose,
        params.use_tls,
    )
    .await
    {
        Ok(answer) => {
            let status_line = answer.response.lines().next().unwrap_or("");
            Ok(VulnerabilityInfo {
                status: status_line.to_string(),
                status_code: parse_status_code(status_line),
                duration: answer.duration,
                body_length: BodyLength::of(&answer),
                header_fingerprint: ResponseHeaderFingerprint::from_response(&answer.response),
                is_connection_timeout: false,
            })
        }
        Err(SmugglexError::Timeout(_)) => Ok(VulnerabilityInfo {
            status: "Connection Timeout".to_string(),
            status_code: None,
            duration: Duration::from_secs(params.timeout),
            body_length: BodyLength::exact(0),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: true,
        }),
        Err(e) => Err(e),
    }
}

/// Whether a payload without an aligned control was answered late enough, or not
/// at all, to be worth confirming.
fn is_suspicious(params: &PayloadCheckParams<'_>, info: &VulnerabilityInfo) -> bool {
    info.is_connection_timeout
        || is_new_timeout_status(info.status_code, params.baseline_status_codes)
        || has_timing_anomaly(info.duration.as_millis(), params.timing_threshold)
}

/// The closest request to a probe that gives no server a reason to wait.
pub(crate) struct AlignedControl {
    /// Framing disagreement the probe tests.
    pub(crate) direction: ProbeDirection,
    /// Raw control request.
    pub(crate) request: Vec<u8>,
}

/// One Content-Length header field of a request head.
struct ContentLengthField {
    /// The declared length, or `None` when it is not a plain decimal number
    /// (`+6`, `6e0`, `0x06`, …).
    value: Option<usize>,
    /// Where the value sits in the head, without surrounding whitespace.
    span: std::ops::Range<usize>,
}

fn content_length_fields(head: &[u8]) -> Vec<ContentLengthField> {
    let mut fields = Vec::new();
    let mut line_start = 0;
    for line in head.split_inclusive(|&byte| byte == b'\n') {
        let start = line_start;
        line_start += line.len();
        let is_request_line = start == 0;
        if is_request_line || !header_line_contains_content_length(&String::from_utf8_lossy(line)) {
            continue;
        }
        let value_start = line
            .iter()
            .position(|&byte| byte == b':')
            .map_or(line.len(), |colon| colon + 1);
        let raw = &line[value_start..];
        let trimmed = raw.trim_ascii();
        let span_start = start + value_start + (raw.len() - raw.trim_ascii_start().len());
        let value = trimmed
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| std::str::from_utf8(trimmed).ok()?.parse().ok())
            .flatten();
        fields.push(ContentLengthField {
            value,
            span: span_start..span_start + trimmed.len(),
        });
    }
    fields
}

/// The length a request head declares. `None` when it has no Content-Length, when
/// a value is not a plain decimal number, or when duplicates disagree: parsers
/// read those differently, so no single value aligns both framings.
fn declared_content_length(fields: &[ContentLengthField]) -> Option<usize> {
    let declared = fields.first()?.value?;
    fields
        .iter()
        .all(|field| field.value == Some(declared))
        .then_some(declared)
}

/// Derive the aligned control of a TE/CL probe: every header byte is kept,
/// including the obfuscated Transfer-Encoding line(s), and only the
/// Content-Length number and the body change so that both framings agree.
///
/// A target that stalls on this control reacts to the headers (WAF tarpit, slow
/// handling of TE+CL requests), not to a framing disagreement. A control without
/// the Transfer-Encoding header cannot tell the two apart.
///
/// Returns `None` when both framings already agree, when the body is not chunked,
/// when the Content-Length has no single decimal value, or when it exceeds the
/// body: a server that frames by Content-Length alone would wait for the missing
/// bytes, so the direction of the disagreement is undefined.
pub(crate) fn build_aligned_control(payload: &[u8]) -> Option<AlignedControl> {
    let (head, body) = payload.split_at(find_bytes(payload, b"\r\n\r\n")? + 4);
    let fields = content_length_fields(head);
    let declared = declared_content_length(&fields)?;

    let known = ProbeDirection::ALL
        .into_iter()
        .find(|direction| direction.probe_framing() == (declared, body));
    let (direction, content_length, control_body) = if let Some(direction) = known {
        let (content_length, control_body) = direction.aligned_framing();
        (direction, content_length, control_body)
    } else {
        if !head_contains_transfer_encoding(head) {
            return None;
        }
        let end = parse_chunked_message(body)?.end;
        let direction = if declared < end {
            ProbeDirection::ClTe
        } else if declared > end && declared <= body.len() {
            ProbeDirection::TeCl
        } else {
            return None;
        };
        (direction, end, &body[..end])
    };

    let request = replace_content_length(
        head,
        &fields,
        content_length.to_string().as_bytes(),
        control_body,
    );
    Some(AlignedControl { direction, request })
}

/// Rebuild a request from `head` with every Content-Length number in `fields`
/// replaced and a new body attached. All other bytes are copied verbatim, and
/// leading zeros are kept so an obfuscated spelling such as `006` stays one.
fn replace_content_length(
    head: &[u8],
    fields: &[ContentLengthField],
    content_length: &[u8],
    body: &[u8],
) -> Vec<u8> {
    let mut request = Vec::with_capacity(head.len() + content_length.len() + body.len());
    let mut copied = 0;
    for field in fields {
        let digits = &head[field.span.clone()];
        let zeros = digits.iter().take_while(|&&byte| byte == b'0').count();
        request.extend_from_slice(&head[copied..field.span.start]);
        request.extend_from_slice(&digits[..zeros.min(digits.len() - 1)]);
        request.extend_from_slice(content_length);
        copied = field.span.end;
    }
    request.extend_from_slice(&head[copied..]);
    request.extend_from_slice(body);
    request
}

fn head_contains_transfer_encoding(head: &[u8]) -> bool {
    String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .any(header_line_contains_transfer_encoding)
}

/// True for a TE.CL-direction request: bytes follow a complete chunked message.
/// A CL.TE target keeps those bytes on its shared back-end connection, where they
/// corrupt another client's request, so they must not be sent to a target already
/// known to be vulnerable to CL.TE.
pub fn leaves_chunked_residue(payload: &[u8]) -> bool {
    if let Some(aligned) = build_aligned_control(payload) {
        return aligned.direction == ProbeDirection::TeCl;
    }
    let Some(head_end) = find_bytes(payload, b"\r\n\r\n") else {
        return false;
    };
    let (head, body) = payload.split_at(head_end + 4);
    head_contains_transfer_encoding(head)
        && parse_chunked_message(body).is_some_and(|message| message.end < body.len())
}

/// True for a request whose complete chunked message is longer than its
/// Content-Length says, or may be read that way when the length is missing or
/// oddly spelled. The counterpart of [`leaves_chunked_residue`]: a TE.CL target
/// forwards the whole message, and the part beyond the Content-Length stays on
/// its shared back-end connection. The `cl-te` probes are not affected, because
/// their invalid chunk size keeps such a front-end from forwarding them.
fn leaves_length_residue(payload: &[u8]) -> bool {
    let Some(head_end) = find_bytes(payload, b"\r\n\r\n") else {
        return false;
    };
    let (head, body) = payload.split_at(head_end + 4);
    let Some(message) = parse_chunked_message(body) else {
        return false;
    };
    let fields = content_length_fields(head);
    head_contains_transfer_encoding(head)
        && (fields.is_empty()
            || fields
                .iter()
                .any(|field| field.value.is_none_or(|value| value < message.end)))
}

/// True when `payload` would strand bytes on the back-end connection of a target
/// already known to be vulnerable in `direction`. The finding is established by
/// then, so such a request would only put other clients at risk.
pub fn strands_bytes(payload: &[u8], direction: ProbeDirection) -> bool {
    match direction {
        ProbeDirection::ClTe => leaves_chunked_residue(payload),
        ProbeDirection::TeCl => leaves_length_residue(payload),
    }
}

/// True when a request never ends its header block or declares more body bytes
/// than it carries. Every server waits for the rest of the former, and every
/// server that frames by Content-Length waits for the rest of the latter,
/// vulnerable or not, so the resulting timeout cannot be told apart from a
/// desync. Mutation can turn a valid probe into such a request.
pub fn is_truncated_request(payload: &[u8]) -> bool {
    let Some(head_end) = find_bytes(payload, b"\r\n\r\n") else {
        return true;
    };
    let (head, body) = payload.split_at(head_end + 4);
    // Which of several conflicting values a server uses is unknown, so any of
    // them can make it wait.
    content_length_fields(head)
        .iter()
        .any(|field| field.value.is_some_and(|value| value > body.len()))
}

/// What the interleaved control → probe rounds add to a finding.
struct PairedEvidence {
    direction: ProbeDirection,
    /// Smallest lead of a control over the probe sent right after it.
    min_delta: Duration,
}

/// [`observe_request`] for a confirmation round: one transport error is retried,
/// because a single reset among seven requests must not discard a finding.
async fn observe_for_confirmation(
    params: &PayloadCheckParams<'_>,
    request: &[u8],
) -> Result<VulnerabilityInfo> {
    match observe_request(params, request).await {
        Err(_) => observe_request(params, request).await,
        observed => observed,
    }
}

/// Verdict on a probe that has an aligned control.
enum PairedOutcome {
    /// The probe was not slow, or a paired round did not reproduce it.
    Clean,
    /// The aligned control stalled as well, and not because request bodies are slow
    /// here: the target reacts to the headers.
    HeaderReactive,
    Confirmed(VulnerabilityInfo, PairedEvidence),
}

/// True when a response took longer than `threshold_ms`, never came, or is a
/// gateway timeout the baseline does not produce.
fn is_stalled(
    params: &PayloadCheckParams<'_>,
    info: &VulnerabilityInfo,
    threshold_ms: u128,
) -> bool {
    info.is_connection_timeout
        || is_new_timeout_status(info.status_code, params.baseline_status_codes)
        || info.duration.as_millis() > threshold_ms
}

/// Whether an ordinary request with a body of the same size, but without a
/// Transfer-Encoding header, is slow as well.
async fn plain_body_is_slow(params: &PayloadCheckParams<'_>, threshold_ms: u128) -> Result<bool> {
    let request = build_control_request(params.attack_request);
    let plain = observe_for_confirmation(params, request.as_bytes()).await?;
    Ok(is_stalled(params, &plain, threshold_ms))
}

/// Judge the answer to a probe (`info`) and, if it stalled, confirm it with
/// `PAIRED_ROUNDS` interleaved control → probe rounds. Every control must be fast
/// and every probe slow.
///
/// The baseline requests have no body, so on a route that does slow work for
/// every body (a login form, an upload) the control exceeds `slow_threshold`
/// too. That says nothing about the framing: the threshold is raised to what a
/// well-framed body costs here, for this probe and for the rest of the check,
/// and a desync still has to be slower than that.
///
/// Interleaving matters: a target that slows down or starts blocking during the
/// scan affects the control and the probe alike, whereas a block of retries
/// followed by a block of controls can straddle such a change.
async fn check_paired_payload(
    params: &PayloadCheckParams<'_>,
    aligned: &AlignedControl,
    mut info: VulnerabilityInfo,
    slow_threshold: &mut u128,
) -> Result<PairedOutcome> {
    if !is_stalled(params, &info, *slow_threshold) {
        return Ok(PairedOutcome::Clean);
    }

    let mut durations = vec![info.duration];
    let mut min_delta = Duration::MAX;
    for _ in 0..PAIRED_ROUNDS {
        let control = observe_for_confirmation(params, &aligned.request).await?;
        if is_stalled(params, &control, *slow_threshold) {
            let answered = !is_stalled(params, &control, u128::MAX);
            if !answered || !plain_body_is_slow(params, *slow_threshold).await? {
                return Ok(PairedOutcome::HeaderReactive);
            }
            *slow_threshold = control.duration.as_millis() + PAIRED_DELTA_MS;
            if !is_stalled(params, &info, *slow_threshold) {
                return Ok(PairedOutcome::Clean);
            }
        }
        let probe = observe_for_confirmation(params, params.attack_request).await?;
        let delta = probe.duration.saturating_sub(control.duration);
        // A 408/504 the control does not get is evidence on its own; any other
        // probe has to trail its control by a clear margin.
        let reproduced = is_stalled(params, &probe, *slow_threshold)
            && (is_new_timeout_status(probe.status_code, params.baseline_status_codes)
                || delta.as_millis() >= PAIRED_DELTA_MS);
        if !reproduced {
            return Ok(PairedOutcome::Clean);
        }
        durations.push(probe.duration);
        min_delta = min_delta.min(delta);
    }

    // The median dampens a single transient spike in the reported latency.
    info.duration = median_duration(&mut durations);
    Ok(PairedOutcome::Confirmed(
        info,
        PairedEvidence {
            direction: aligned.direction,
            min_delta,
        },
    ))
}

/// Outcome of vulnerability confirmation across retries.
struct ConfirmationResult {
    confirmed: bool,
    /// Attack durations from confirmation retries that reproduced the SAME
    /// signal as the initial detection (foreign-signal retries are excluded so
    /// they can't skew the reported median). Combined with the initial
    /// detection's duration by the caller.
    durations: Vec<Duration>,
}

/// Observation from a "control" request — a smuggling-stripped sibling of the
/// attack payload used to validate that the detected anomaly is caused by the
/// smuggling artifacts themselves, not by the backend's general behavior for
/// requests of this shape.
#[derive(Clone)]
struct ControlObservation {
    duration: Duration,
    status_code: Option<u16>,
    body_length: BodyLength,
    header_fingerprint: ResponseHeaderFingerprint,
    is_connection_timeout: bool,
}

/// True when a payload carries smuggling-specific markers that the control
/// comparison knows how to strip. Plain HTTP requests (no TE artifact) and
/// Upgrade/HTTP-2-shaped payloads are excluded because stripping wouldn't
/// produce a meaningful control.
fn payload_eligible_for_control(payload: &[u8]) -> bool {
    let text = String::from_utf8_lossy(payload);
    let head_end = text.find("\r\n\r\n").unwrap_or(text.len());
    let head = &text[..head_end];

    // Skip Upgrade-based / HTTP/2-shaped payloads — stripping TE does not
    // disable the H2C/H2 smuggling vector, so a control would not be a
    // meaningful reference.
    let request_line = head.lines().next().unwrap_or_default();
    let is_http2_request = request_line
        .split_whitespace()
        .any(|token| token.eq_ignore_ascii_case("HTTP/2") || token.starts_with("HTTP/2."));
    let has_upgrade_header = head.lines().skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| normalized_header_name(name) == "upgrade")
    });
    if is_http2_request || has_upgrade_header {
        return false;
    }

    // Apply control only to payloads that actually carry TE-related artifacts.
    // Inspect header names rather than searching the whole header block so a
    // path or an unrelated `X-Transfer-Encoding` header cannot opt a payload
    // into a misleading control comparison.
    head_contains_transfer_encoding(head.as_bytes())
}

/// Maximum bytes of synthetic body padding emitted by the control request.
/// Caps the request size to avoid sending large payloads even if the attack
/// declared a huge Content-Length.
const CONTROL_BODY_MAX_BYTES: usize = 4096;

/// Build a "control" version of `payload` with smuggling artifacts removed.
///
/// Fallback for payloads without an aligned control (see
/// [`build_aligned_control`]), e.g. the odd Content-Length values of `cl-edge`.
///
/// Drops any Transfer-Encoding header (including common obfuscated variants)
/// and the original Content-Length / body, then re-emits a well-formed request
/// with a benign body whose size matches the original attack body length
/// (capped at `CONTROL_BODY_MAX_BYTES`). Matching the body size is important
/// for shape parity — some backends route requests through different code
/// paths based on body length, and a zero-length control would not reflect
/// that timing.
///
/// All other headers (Host, Cookie, custom headers, Connection, etc.) are
/// preserved so the backend processes a request shaped as closely as possible
/// to the attack minus the smuggling-specific bits. A `Transfer-Encoding` token
/// is also removed from `Connection`, because that hop-by-hop token can keep a
/// parser discrepancy active after the framing header itself is stripped.
pub(crate) fn build_control_request(payload: &[u8]) -> String {
    // The control request is always pure ASCII (it strips the smuggling-specific
    // headers and re-emits a benign body), so a lossy view of the attack payload
    // is sufficient to read its headers even when the payload carries raw
    // obfuscation bytes.
    let text = String::from_utf8_lossy(payload);
    let head = match text.find("\r\n\r\n") {
        Some(idx) => &text[..idx],
        None => text.as_ref(),
    };
    // Measure the body length from the RAW bytes, not the lossy view: a non-ASCII
    // body byte renders as the 3-byte U+FFFD sequence in `text`, which would
    // inflate the control's Content-Length and skew the body-divergence FP
    // comparison. (Today's payloads have ASCII bodies, so this is hardening
    // against a future extended-ASCII body.)
    let original_body_len = payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| payload.len() - (idx + 4))
        .unwrap_or(0);

    let mut kept: Vec<String> = Vec::new();
    let mut skip_continuation = false;
    for (i, line) in head.lines().enumerate() {
        if i == 0 {
            kept.push(line.to_string());
            continue;
        }
        if skip_continuation
            && line
                .as_bytes()
                .first()
                .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
        {
            continue;
        }
        skip_continuation = false;

        if header_line_contains_transfer_encoding(line) || header_line_contains_content_length(line)
        {
            // The line may contain a bare-CR or folded framing-header spelling.
            // Drop the entire malformed field to keep the control from
            // accidentally preserving the parser discrepancy.
            skip_continuation = true;
            continue;
        }

        let Some((header_name, _)) = line.split_once(':') else {
            kept.push(line.to_string());
            continue;
        };
        if normalized_header_name(header_name) == "connection" {
            let (_, value) = line.split_once(':').expect("header name was split above");
            let tokens: Vec<&str> = value.split(',').collect();
            let filtered: Vec<&str> = tokens
                .iter()
                .copied()
                .filter(|token| !token.trim().eq_ignore_ascii_case("transfer-encoding"))
                .collect();
            if filtered.len() != tokens.len() {
                if filtered.is_empty() {
                    continue;
                }
                let colon = line.find(':').expect("header name was split above");
                kept.push(format!(
                    "{}: {}",
                    &line[..colon],
                    filtered
                        .iter()
                        .map(|token| token.trim())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                continue;
            }
        }
        kept.push(line.to_string());
    }

    // Match the original body size (capped) with benign ASCII padding so the
    // backend takes the same shape-conditional code paths it would for the
    // attack, minus the smuggling tricks.
    let body_len = original_body_len.min(CONTROL_BODY_MAX_BYTES);
    let mut result = String::with_capacity(payload.len());
    for line in kept {
        result.push_str(&line);
        result.push_str("\r\n");
    }
    result.push_str(&format!("Content-Length: {}\r\n\r\n", body_len));
    if body_len > 0 {
        result.extend(std::iter::repeat_n('x', body_len));
    }
    result
}

/// Send a single control request and observe its timing/status/body. Returns
/// `None` if the network layer errored in a way the caller cannot reason about.
async fn observe_control_once(
    params: &PayloadCheckParams<'_>,
    control_request: &str,
) -> Option<ControlObservation> {
    match send_probe(
        params.host,
        params.port,
        control_request.as_bytes(),
        params.timeout,
        params.verbose,
        params.use_tls,
    )
    .await
    {
        Ok(answer) => {
            let status_line = answer.response.lines().next().unwrap_or("");
            Some(ControlObservation {
                duration: answer.duration,
                status_code: parse_status_code(status_line),
                body_length: BodyLength::of(&answer),
                header_fingerprint: ResponseHeaderFingerprint::from_response(&answer.response),
                is_connection_timeout: false,
            })
        }
        Err(SmugglexError::Timeout(_) | SmugglexError::RequestDeliveryTimeout(_)) => {
            Some(ControlObservation {
                duration: Duration::from_secs(params.timeout),
                status_code: None,
                body_length: BodyLength::exact(0),
                header_fingerprint: ResponseHeaderFingerprint::default(),
                is_connection_timeout: true,
            })
        }
        Err(_) => None,
    }
}

/// Send `CONTROL_SAMPLES` control requests and aggregate them conservatively:
/// duration is the median of responses unless transport timeouts form a
/// majority, body/header fields come from the modal known non-5xx status,
/// and a timeout status is retained only when it forms a majority of all
/// requested samples. This keeps a single transient control failure from
/// suppressing a repeatable attack signal.
///
/// Multiple samples protect against single-control flukes (a transient fast
/// response that would otherwise let a real FP slip through) at the cost of one
/// extra request per confirmed vulnerability.
async fn observe_control(
    params: &PayloadCheckParams<'_>,
    control_request: &str,
) -> Option<ControlObservation> {
    let mut samples: Vec<ControlObservation> = Vec::with_capacity(CONTROL_SAMPLES);
    for _ in 0..CONTROL_SAMPLES {
        if let Some(obs) = observe_control_once(params, control_request).await {
            samples.push(obs);
        }
    }
    if samples.is_empty() {
        return None;
    }
    let transport_timeout_count = samples.iter().filter(|s| s.is_connection_timeout).count();
    let transport_timeout_majority = transport_timeout_count * 2 > CONTROL_SAMPLES;
    let mut durations: Vec<Duration> = samples
        .iter()
        .filter(|sample| transport_timeout_majority || !sample.is_connection_timeout)
        .map(|sample| sample.duration)
        .collect();
    if durations.is_empty() {
        return None;
    }
    let duration = median_duration(&mut durations);
    let structural_samples = control_structure_samples(&samples);
    let mut body_lengths: Vec<BodyLength> = structural_samples
        .iter()
        .map(|sample| sample.body_length)
        .collect();
    body_lengths.sort_unstable();
    let body_length = body_lengths[body_lengths.len() / 2];
    let header_fingerprint = modal_control_header_fingerprint(&structural_samples);
    let timeout_status_count = samples
        .iter()
        .filter(|sample| matches!(sample.status_code, Some(408 | 504)))
        .count();
    let status_samples: Vec<ControlObservation> = if timeout_status_count * 2 > CONTROL_SAMPLES {
        samples
    } else {
        samples
            .into_iter()
            .filter(|sample| !matches!(sample.status_code, Some(408 | 504)))
            .collect()
    };
    let status_code = if status_samples.is_empty() {
        None
    } else {
        let status_idx = control_structure_index(&status_samples);
        control_status_code(&status_samples, status_idx)
    };
    Some(ControlObservation {
        duration,
        status_code,
        body_length,
        header_fingerprint,
        is_connection_timeout: transport_timeout_majority,
    })
}

/// Select the response cohort representing normal control behavior: prefer
/// the modal known non-5xx status, then all known non-5xx responses, and only
/// fall back to every sample when no such response exists.
fn control_structure_samples(samples: &[ControlObservation]) -> Vec<&ControlObservation> {
    let statuses: Vec<Option<u16>> = samples.iter().map(|sample| sample.status_code).collect();
    if let Some(status_code) = modal_status_code(&statuses)
        && status_code < 500
    {
        let matching: Vec<&ControlObservation> = samples
            .iter()
            .filter(|sample| sample.status_code == Some(status_code))
            .collect();
        if !matching.is_empty() {
            return matching;
        }
    }

    let non_server_errors: Vec<&ControlObservation> = samples
        .iter()
        .filter(|sample| sample.status_code.is_some_and(|code| code < 500))
        .collect();
    if non_server_errors.is_empty() {
        samples.iter().collect()
    } else {
        non_server_errors
    }
}

/// Choose the most common control header fingerprint. With ties, preserve the
/// first observed shape to keep selection deterministic.
fn modal_control_header_fingerprint(samples: &[&ControlObservation]) -> ResponseHeaderFingerprint {
    let mut selected = None;
    let mut selected_count = 0usize;
    for sample in samples {
        let count = samples
            .iter()
            .filter(|candidate| candidate.header_fingerprint == sample.header_fingerprint)
            .count();
        if count > selected_count {
            selected = Some(&sample.header_fingerprint);
            selected_count = count;
        }
    }
    selected.cloned().unwrap_or_default()
}

fn control_structure_index(samples: &[ControlObservation]) -> usize {
    samples
        .iter()
        .enumerate()
        .filter(|(_, sample)| sample.status_code.is_some_and(|code| code < 500))
        .min_by_key(|(_, sample)| sample.duration)
        .or_else(|| {
            samples
                .iter()
                .enumerate()
                .min_by_key(|(_, sample)| sample.duration)
        })
        .map(|(index, _)| index)
        .unwrap_or(0)
}

fn control_status_code(samples: &[ControlObservation], structural_idx: usize) -> Option<u16> {
    samples
        .iter()
        .find_map(|sample| sample.status_code.filter(|code| matches!(*code, 408 | 504)))
        .or_else(|| {
            samples
                .get(structural_idx)
                .and_then(|sample| sample.status_code)
        })
}

/// Aggregated observation from `FOLLOWUP_PROBE_COUNT` post-attack follow-up
/// GETs, used to detect persistent proxy↔backend desync that outlives the
/// attack request itself.
struct FollowupObservation {
    /// Number of follow-up probes whose response diverged from baseline (by
    /// status code or substantial body-length difference).
    diverging: usize,
    /// Total number of follow-up probes actually sent (failures excluded).
    total: usize,
    /// True when this observation came from the unconditional second-request
    /// desync probe (i.e., the attack itself carried no direct anomaly and the
    /// finding rests entirely on follow-up corruption). Used to emit the
    /// `second_request_desync` signal.
    second_request: bool,
}

impl FollowupObservation {
    fn has_divergence(&self) -> bool {
        self.diverging > 0
    }

    /// Whether the follow-up divergence is corroborated strongly enough to
    /// override a control-based false-positive verdict. A single flaky probe —
    /// one transient timeout or a lone status change — must NOT be enough, or a
    /// uniformly slow backend (exactly the population the control check exists
    /// to reject) gets promoted to a confirmed finding on one fluke. So the
    /// main path requires a *majority* of the probes to diverge. The
    /// unconditional second-request path already proves reproduction across two
    /// independent plant+probe sequences, so a single divergence counts there
    /// (it does not currently flow through the control FP check, but the guard
    /// keeps the contract correct if it ever does).
    fn has_corroborated_divergence(&self) -> bool {
        if self.second_request {
            self.diverging > 0
        } else {
            // One successful response after the other probes failed is not
            // corroboration. A strict majority is meaningful only when at
            // least two observations survived the transport layer.
            self.total >= 2 && self.diverging * 2 > self.total
        }
    }
}

/// Repeat the baseline GET `FOLLOWUP_PROBE_COUNT` times on fresh connections and
/// count how many returned a response that diverges from the baseline
/// (status code differs, or body length differs structurally per
/// `bodies_diverge`). Each probe uses `Connection: close` so the scanner does
/// not reuse the attack socket — divergence here therefore reflects state
/// shared between the proxy and the backend pool, the canonical desync
/// signature for HTTP request smuggling.
async fn observe_followup_divergence(
    params: &PayloadCheckParams<'_>,
    timing: &TimingContext,
) -> FollowupObservation {
    let baseline = &timing.baseline;
    let mut diverging = 0usize;
    let mut total = 0usize;
    for _ in 0..FOLLOWUP_PROBE_COUNT {
        let res = send_probe(
            params.host,
            params.port,
            timing.baseline_request.as_bytes(),
            params.timeout,
            params.verbose,
            params.use_tls,
        )
        .await;
        match res {
            Ok(answer) => {
                total += 1;
                let status_line = answer.response.lines().next().unwrap_or("");
                let status_code = parse_status_code(status_line);
                // Use structural status/body checks that exclude flake-prone 5xx
                // and malformed responses so a transient gateway error cannot
                // count as desync divergence.
                let status_diverged = followup_status_diverged(status_code, baseline.status_code);
                let body_diverged = followup_body_diverged(
                    status_code,
                    baseline.status_code,
                    BodyLength::of(&answer),
                    baseline.body_length,
                );
                if status_diverged || body_diverged {
                    diverging += 1;
                }
            }
            // A follow-up response timeout is counted toward the total (the
            // request was sent and observed) but NOT toward divergence. On a uniformly slow
            // backend every follow-up times out; counting those as divergence
            // would let `has_corroborated_divergence` (a majority rule) trip and
            // override the control-based false-positive verdict — promoting a
            // merely-slow backend to a confirmed finding, exactly the population
            // the control check exists to reject. Counting it toward the total
            // only makes it *harder* to reach the divergence majority, which is
            // the conservative choice, and mirrors
            // `count_structural_followup_divergence`, which ignores timeouts.
            Err(SmugglexError::Timeout(_)) => {
                total += 1;
            }
            Err(_) => {
                // Other connection errors aren't reliable signals — skip.
            }
        }
    }
    FollowupObservation {
        diverging,
        total,
        second_request: false,
    }
}

/// True when a follow-up probe status structurally diverges from the baseline:
/// it differs from the baseline status AND neither side is a 5xx gateway/server error.
/// 5xx responses (502/503/504) are flake-prone and already covered by the
/// timing/status confirmation path, so excluding them keeps the unconditional
/// second-request probe from firing on transient upstream errors.
fn followup_status_diverged(status_code: Option<u16>, baseline_status: Option<u16>) -> bool {
    match status_code {
        // A divergence can only be established against a *known* baseline. If the
        // baseline status was unparseable (`None`), a follow-up that merely parses
        // (e.g. a normal `200`) must not be treated as diverged — otherwise every
        // clean follow-up would look like a shift and trivially corroborate a
        // false positive.
        Some(c) if c < 500 => {
            baseline_status.is_some_and(|b| b < 500) && status_code != baseline_status
        }
        _ => false,
    }
}

fn followup_body_diverged(
    status_code: Option<u16>,
    baseline_status: Option<u16>,
    body_length: BodyLength,
    baseline_body_length: BodyLength,
) -> bool {
    // A malformed response or a transient 5xx error page is not reliable body
    // evidence. Require both sides to have a known, non-5xx status before a
    // size difference can corroborate a persistent desynchronization.
    status_code.is_some_and(|code| code < 500)
        && baseline_status.is_some_and(|code| code < 500)
        && bodies_diverge(body_length, baseline_body_length)
}

/// Repeat the baseline GET like [`observe_followup_divergence`] and count how many
/// returned a response that *structurally* diverges from the baseline — a
/// non-5xx status change (per `followup_status_diverged`) or a body-length
/// divergence (per `bodies_diverge`). Stricter than `observe_followup_divergence`
/// because it backs the unconditional second-request probe, where there is no
/// prior anomaly to corroborate the finding.
/// Returns `(diverging, completed)`: how many of the `FOLLOWUP_PROBE_COUNT`
/// probes structurally diverged from baseline, and how many actually got a
/// response (the real denominator — a probe that errored/timed out never
/// completed, so it must not be counted as part of the total either).
async fn count_structural_followup_divergence(
    params: &PayloadCheckParams<'_>,
    timing: &TimingContext,
) -> (usize, usize) {
    let baseline = &timing.baseline;
    let mut diverging = 0usize;
    let mut completed = 0usize;
    for _ in 0..FOLLOWUP_PROBE_COUNT {
        if let Ok(answer) = send_probe(
            params.host,
            params.port,
            timing.baseline_request.as_bytes(),
            params.timeout,
            params.verbose,
            params.use_tls,
        )
        .await
        {
            completed += 1;
            let status_line = answer.response.lines().next().unwrap_or("");
            let status_code = parse_status_code(status_line);
            // Skip 5xx responses entirely — gateway/server errors are
            // flake-prone (overload, transient upstream failures) and are
            // handled by the timing/status confirmation path, not the
            // second-request probe. This also prevents a small 5xx error-page
            // body from tripping the body-divergence check below.
            if matches!(status_code, Some(c) if c >= 500) {
                continue;
            }
            if followup_status_diverged(status_code, baseline.status_code)
                || followup_body_diverged(
                    status_code,
                    baseline.status_code,
                    BodyLength::of(&answer),
                    baseline.body_length,
                )
            {
                diverging += 1;
            }
        }
    }
    (diverging, completed)
}

/// Send a request for what it leaves on the back-end connection and return the
/// status of its answer, if it has one. The whole response is read: hanging up
/// early can make a proxy drop the very connection the plant is meant to poison.
async fn send_plant(params: &PayloadCheckParams<'_>, request: &[u8]) -> Result<Option<u16>> {
    let (response, _) = send_request_bytes(
        params.host,
        params.port,
        request,
        params.timeout,
        params.verbose,
        params.use_tls,
    )
    .await?;
    Ok(parse_status_code(
        response.lines().next().unwrap_or_default(),
    ))
}

/// Whether the answer to a plant looks like a server turned it down. It has, and
/// left nothing of it on a connection, if ordinary requests with and without a
/// body are not answered alike. A route that answers one of them this way objects
/// to the body, and may well have read the plant as intended.
fn looks_refused(status: Option<u16>) -> bool {
    status.is_none_or(|code| matches!(code, 400..=499 | 501))
}

/// Result of the second-request probe.
enum SecondRequestOutcome {
    /// Follow-up requests stayed clean.
    Clean,
    /// They diverged after the first plant only. That may be a blip, or a
    /// front-end whose threads keep their own back-end connections, so that the
    /// follow-ups reach the planted one by chance.
    NotReproduced,
    /// None of the first follow-up requests was answered.
    Unanswered,
    /// Follow-ups diverged after a benign plant too: the target itself changed
    /// during the scan (blocked, rate limited), so the divergence proves nothing.
    TargetStateChanged,
    Desync(FollowupObservation),
}

/// Unconditional second-request desync probe, run only when the main payload
/// loop found no direct anomaly. Some CL.TE desyncs return a perfectly normal
/// response to the smuggling request itself and only corrupt the *following*
/// request on the shared proxy↔backend connection (the classic "second-request"
/// smuggling signature).
///
/// `params.attack_request` is the plant: it leaves a few bytes on the back-end
/// connection of a CL.TE target. `benign_plant` is the same request with both
/// framings aligned, so it leaves nothing. The sequence is plant, benign, plant,
/// each followed by fresh GETs. The caller has just sent the first plant.
///
/// - both plant sequences must diverge from the baseline, which rules out a
///   transient response change;
/// - the benign sequence between them must not, which rules out a target that
///   started answering every request differently. It runs after the first plant so
///   that it also catches a block triggered by that plant, and only when the
///   first plant diverged, so a clean target costs one sequence.
async fn probe_second_request_desync(
    params: &PayloadCheckParams<'_>,
    benign_plant: &[u8],
    timing: &TimingContext,
) -> SecondRequestOutcome {
    let first = count_structural_followup_divergence(params, timing).await;
    match first {
        (_, 0) => return SecondRequestOutcome::Unanswered,
        (0, _) => return SecondRequestOutcome::Clean,
        _ => {}
    }

    // The answers to these plants are irrelevant: the main loop has already
    // established that the target shows no direct anomaly.
    let _ = send_plant(params, benign_plant).await;
    let benign = count_structural_followup_divergence(params, timing).await;
    if benign.0 > 0 {
        return SecondRequestOutcome::TargetStateChanged;
    }

    let _ = send_plant(params, params.attack_request).await;
    let second = count_structural_followup_divergence(params, timing).await;
    if second.0 == 0 {
        return SecondRequestOutcome::NotReproduced;
    }
    SecondRequestOutcome::Desync(FollowupObservation {
        diverging: first.0.min(second.0),
        total: first.1.min(second.1),
        second_request: true,
    })
}

/// True if attack and control responses have structurally different bodies
/// (the smaller body is less than `CONTROL_BODY_DIVERGENCE_PCT`% of the larger).
///
/// Requires the LARGER body to exceed `CONTROL_BODY_MIN_BYTES` so divergence
/// is only claimed when there is enough material on at least one side to be
/// confident the difference is structural — both sides being tiny (e.g., empty
/// or minimal error pages) carries too little signal.
///
/// A smaller side that is only a lower bound proves nothing: the rest of that
/// body was not read and may well close the gap.
fn bodies_diverge(attack_body: BodyLength, control_body: BodyLength) -> bool {
    let larger = attack_body.max(control_body).bytes;
    let smaller = attack_body.min(control_body);
    if larger < CONTROL_BODY_MIN_BYTES || !smaller.exact {
        return false;
    }
    let smaller = smaller.bytes as u128;
    let larger = larger as u128;
    smaller.saturating_mul(100) < larger.saturating_mul(CONTROL_BODY_DIVERGENCE_PCT)
}

/// Decide whether the control response is "suspiciously similar" to the attack
/// response, indicating the detected signal stems from the backend's natural
/// behavior for this request shape rather than from smuggling artifacts.
fn control_indicates_false_positive(
    attack: &VulnerabilityInfo,
    control: &ControlObservation,
    followup: Option<&FollowupObservation>,
    timing_threshold: u128,
) -> bool {
    // ESCAPE: post-attack follow-up GETs diverged from baseline → backend state
    // was perturbed by the attack and persisted into a subsequent request.
    // This is the canonical "second-request" smuggling signature and overrides
    // any timing/status FP rule — but only when *corroborated* (a majority of
    // probes diverged). A single flaky follow-up (one transient timeout or a
    // lone 5xx) must not override the control rejection, otherwise a uniformly
    // slow backend is promoted to a finding on one fluke.
    if followup.is_some_and(|f| f.has_corroborated_divergence()) {
        return false;
    }

    // ESCAPE: attack and control returned structurally different response
    // bodies → the smuggling artifacts changed how the backend interpreted the
    // request (the canonical desync signature). Keep the finding regardless of
    // timing/status similarity. An attack that timed out has no response, so its
    // empty body and headers are not a difference in either escape.
    if !attack.is_connection_timeout && bodies_diverge(attack.body_length, control.body_length) {
        return false;
    }

    // ESCAPE: response header set diverges between attack and control. A change
    // in Content-Type, Server, or the Content-Length header value is a strong
    // signal that the backend interpreted the request differently — i.e. a
    // desync — even when body lengths happen to be similar.
    if !attack.is_connection_timeout
        && attack
            .header_fingerprint
            .divergence_count(&control.header_fingerprint)
            >= 2
    {
        return false;
    }

    // A majority of control transport timeouts leaves no reliable response to
    // compare. Do not treat one attack timeout as differential evidence against
    // that unavailable baseline.
    if control.is_connection_timeout {
        return true;
    }

    // Both attack and control returned a gateway-timeout status → the backend
    // returns 408/504 for this shape independent of smuggling artifacts.
    let attack_is_timeout_status = matches!(attack.status_code, Some(408) | Some(504));
    let control_is_timeout_status = matches!(control.status_code, Some(408) | Some(504));
    if attack_is_timeout_status && control_is_timeout_status {
        return true;
    }

    // ESCAPE: a status-only finding (fast 408/504, no timing anomaly) against a
    // control that answered cleanly (2xx/3xx, no timeouts). The status flip is
    // the signal; the timing-similarity rule below only judges slowness. 4xx/5xx
    // controls are ambiguous (parse rejection, flapping backend) and fall through.
    if is_status_only(attack, timing_threshold)
        && !control.is_connection_timeout
        && control.status_code.is_some_and(|c| (200..400).contains(&c))
    {
        return false;
    }

    // Control duration is within CONTROL_SIMILARITY_PCT% of the attack duration
    // → the slowness is intrinsic to the request shape, not the smuggling.
    let attack_ms = attack.duration.as_millis();
    let control_ms = control.duration.as_millis();
    attack_ms > 0
        && control_ms.saturating_mul(100) >= attack_ms.saturating_mul(CONTROL_SIMILARITY_PCT)
}

/// "Status-only": detection fired on a 408/504 status WITHOUT a timing anomaly.
/// A timing anomaly requires BOTH duration > timing_threshold AND duration >
/// MIN_DELAY_MS (see `has_timing_anomaly`), so "no timing
/// anomaly" is the negation of that conjunction — not merely
/// `duration <= timing_threshold`.
fn is_status_only(info: &VulnerabilityInfo, timing_threshold: u128) -> bool {
    !info.is_connection_timeout
        && matches!(info.status_code, Some(408) | Some(504))
        && !has_timing_anomaly(info.duration.as_millis(), timing_threshold)
}

/// Whether a confirmation retry reproduced the SAME anomaly signal as the
/// initial detection. Each category requires its own signal to recur:
/// - timing-initial: a timing anomaly that is NOT a response-wait timeout. A
///   response-wait timeout has duration == the full timeout (so it trivially
///   clears the threshold) yet is a different signal — counting it would
///   confirm a merely-overloaded backend as a timing finding.
/// - status-only-initial: a status-only (408/504 without timing anomaly) retry.
/// - response-timeout-initial: the request was sent but the response stalled.
fn retry_reproduces_initial(
    initial_is_timeout: bool,
    initial_is_status_only: bool,
    retry: &VulnerabilityInfo,
    timing_threshold: u128,
) -> bool {
    if initial_is_timeout {
        retry.is_connection_timeout
    } else if initial_is_status_only {
        is_status_only(retry, timing_threshold)
    } else {
        has_timing_anomaly(retry.duration.as_millis(), timing_threshold)
            && !retry.is_connection_timeout
    }
}

/// Confirm a detected vulnerability by retrying CONFIRMATION_RETRIES times.
/// - Connection-level timeouts: ALL retries must reproduce (strict; networks are noisy).
/// - Status-only (408/504 without timing anomaly): ALL retries must reproduce —
///   intermittent gateway-timeout responses are a common non-smuggling cause
///   and would otherwise pass strict-majority on a single fluke.
/// - Status+timing or timing-only signals: strict majority (>N/2) must reproduce,
///   counting only retries that reproduced the timing signal (not transport timeouts).
async fn confirm_vulnerability(
    params: &PayloadCheckParams<'_>,
    initial: &VulnerabilityInfo,
) -> ConfirmationResult {
    // "Status-only" means detection fired on the 408/504 status WITHOUT a timing
    // anomaly. A timing anomaly requires BOTH duration > timing_threshold AND
    // duration > MIN_DELAY_MS (see `has_timing_anomaly`), so "no
    // timing anomaly" is the negation of that conjunction — not merely
    // `duration <= timing_threshold`. The old check missed the gray zone where
    // timing_threshold < duration <= MIN_DELAY_MS, wrongly applying lenient
    // strict-majority confirmation to what is really a status-only signal.
    let initial_is_status_only = is_status_only(initial, params.timing_threshold);

    let mut durations = Vec::with_capacity(CONFIRMATION_RETRIES);
    // A retry only counts toward "reproduced" when it fires via the SAME signal
    // as the initial detection — not merely *some* signal. This matters for the
    // timing category too: a response-timeout retry has duration == the full
    // timeout (so it trivially clears the timing threshold) but is a different
    // signal, not the timing anomaly we detected. Counting such foreign-signal
    // retries would silently promote a merely-overloaded backend to a confirmed,
    // high-confidence timing finding.
    let mut matching_retries = 0usize;
    for _ in 0..CONFIRMATION_RETRIES {
        if let Ok(info) = observe_request(params, params.attack_request).await
            && is_suspicious(params, &info)
        {
            // Only same-signal retries count toward confirmation AND feed the
            // reported median duration. A foreign-signal retry (e.g. a response
            // timeout during a timing confirmation) has duration ==
            // the full timeout; collecting it would inflate the latency the
            // finding reports (and its confidence) even though it did not
            // reproduce the detected signal.
            if retry_reproduces_initial(
                initial.is_connection_timeout,
                initial_is_status_only,
                &info,
                params.timing_threshold,
            ) {
                matching_retries += 1;
                durations.push(info.duration);
            }
        }
    }

    // Both branches key off matching_retries (same-signal reproduction): strict
    // categories require unanimity, a timing anomaly a strict majority.
    let confirmed = if initial.is_connection_timeout || initial_is_status_only {
        matching_retries == CONFIRMATION_RETRIES
    } else {
        matching_retries * 2 > CONFIRMATION_RETRIES
    };

    ConfirmationResult {
        confirmed,
        durations,
    }
}

/// True when the baseline shows enough natural variance (spread between max
/// and median exceeding `BASELINE_NOISE_BUFFER_MS`) that pure timing
/// detections become unreliable. Used to demote confidence — the finding
/// still stands but is reported as Low so users know to verify manually.
fn baseline_is_noisy(median: Duration, max: Duration) -> bool {
    max.as_millis() > median.as_millis() + BASELINE_NOISE_BUFFER_MS
}

/// Compute confidence level based on the nature of the detection signals.
///
/// `timing_threshold` is the per-target dynamic threshold; the absolute floor
/// (`MIN_DELAY_MS * 2`) prevents fast targets where any timing-detected attack
/// would trivially exceed `threshold * 2` from always reaching High confidence.
///
/// `baseline_noisy` reflects whether the baseline carries enough variance that
/// a pure-timing signal cannot be trusted at face value — such detections are
/// demoted to Low so the user knows to corroborate manually.
///
/// `paired` tells that the probe trailed its aligned control in every round. A
/// front-end usually waits longer for the back-end than the scanner does, so a
/// real desync tends to end in our own timeout. Silence alone could also be a
/// block or a lost connection; between controls that were answered it is not.
fn compute_confidence(
    info: &VulnerabilityInfo,
    timing_threshold: u128,
    baseline_noisy: bool,
    paired: bool,
) -> Confidence {
    if info.is_connection_timeout {
        return if paired {
            Confidence::Medium
        } else {
            Confidence::Low
        };
    }

    let is_timeout_status = matches!(info.status_code, Some(408) | Some(504));
    let attack_millis = info.duration.as_millis();
    let is_timing_anomaly = has_timing_anomaly(attack_millis, timing_threshold);
    let is_extreme_timing = timing_threshold > 0
        && attack_millis > timing_threshold * 2
        && attack_millis > MIN_DELAY_MS * 2;

    // Demote timing-only detections from a noisy baseline to Low — the timing
    // delta isn't reliable evidence on its own.
    if baseline_noisy && !is_timeout_status && !is_extreme_timing {
        return Confidence::Low;
    }

    if (is_timeout_status && is_timing_anomaly) || is_extreme_timing {
        Confidence::High
    } else {
        Confidence::Medium
    }
}

/// Collect the discrete signals that contributed to detection, for transparency.
/// Returned as human-readable tags; ordering is stable across runs.
fn collect_detection_signals(
    info: &VulnerabilityInfo,
    normal_duration: Duration,
    timing_threshold: u128,
    baseline_noisy: bool,
    control: Option<&ControlObservation>,
    followup: Option<&FollowupObservation>,
) -> Vec<String> {
    let mut signals = Vec::new();
    if info.is_connection_timeout {
        signals.push("connection_timeout".to_string());
    }
    match info.status_code {
        Some(408) => signals.push("status_408".to_string()),
        Some(504) => signals.push("status_504".to_string()),
        _ => {}
    }
    let attack_ms = info.duration.as_millis();
    let normal_ms = normal_duration.as_millis();
    if has_timing_anomaly(attack_ms, timing_threshold) {
        let ratio = if normal_ms > 0 {
            attack_ms as f64 / normal_ms as f64
        } else {
            attack_ms as f64 / 1.0
        };
        signals.push(format!("timing_anomaly:{:.1}x", ratio));
    }
    if timing_threshold > 0 && attack_ms > timing_threshold * 2 && attack_ms > MIN_DELAY_MS * 2 {
        signals.push("extreme_timing".to_string());
    }
    if baseline_noisy {
        signals.push("baseline_noisy".to_string());
    }
    if let Some(c) = control
        && !info.is_connection_timeout
    {
        if bodies_diverge(info.body_length, c.body_length) {
            signals.push("body_divergence_vs_control".to_string());
        }
        let header_diff = info
            .header_fingerprint
            .divergence_count(&c.header_fingerprint);
        if header_diff >= 2 {
            signals.push(format!("header_divergence_vs_control:{}", header_diff));
        }
    }
    if let Some(f) = followup {
        if f.has_divergence() {
            signals.push(format!("followup_divergence:{}/{}", f.diverging, f.total));
        }
        if f.second_request {
            signals.push("second_request_desync".to_string());
        }
    }
    signals
}

/// A confirmed finding carried out of the attack loop.
struct VulnerabilityFinding {
    payload_index: usize,
    payload: Vec<u8>,
    info: VulnerabilityInfo,
    /// Observation of the framing-stripped control (payloads without an aligned
    /// control only).
    control: Option<ControlObservation>,
    followup: Option<FollowupObservation>,
    /// Desync direction, when the payload tests a single one.
    direction: Option<ProbeDirection>,
    /// Smallest lead of the aligned control over the probe.
    min_delta: Option<Duration>,
}

/// Build the final `CheckResult` from collected scan state.
fn build_check_result(
    check_name: &str,
    timing: &TimingContext,
    vulnerability: Option<VulnerabilityFinding>,
    diagnostics: Vec<String>,
) -> (CheckResult, Option<(usize, Vec<u8>)>) {
    let normal_status = timing.baseline.status.clone();
    let normal_duration = timing.baseline.duration;
    let (timing_threshold, baseline_noisy) = (timing.timing_threshold, timing.baseline_noisy);
    if let Some(finding) = vulnerability {
        let VulnerabilityFinding {
            payload_index: idx,
            payload,
            info,
            ..
        } = finding;
        let confidence = compute_confidence(
            &info,
            timing_threshold,
            baseline_noisy,
            finding.min_delta.is_some(),
        );
        let mut detection_signals = collect_detection_signals(
            &info,
            normal_duration,
            timing_threshold,
            baseline_noisy,
            finding.control.as_ref(),
            finding.followup.as_ref(),
        );
        if let Some(direction) = finding.direction {
            detection_signals.push(format!("direction:{}", direction.label()));
        }
        if let Some(delta) = finding.min_delta {
            detection_signals.push(format!(
                "aligned_control_fast:{PAIRED_ROUNDS}/{PAIRED_ROUNDS}"
            ));
            detection_signals.push(format!("delay_vs_control:{}ms", delta.as_millis()));
        }
        let attack_status = info.status;
        let attack_duration_ms = info.duration.as_millis() as u64;
        let result = CheckResult {
            check_type: check_name.to_string(),
            vulnerable: true,
            payload_index: Some(idx),
            normal_status,
            attack_status: Some(attack_status),
            normal_duration_ms: normal_duration.as_millis() as u64,
            attack_duration_ms: Some(attack_duration_ms),
            timestamp: Utc::now().to_rfc3339(),
            // The reported `payload` is a textual echo (a JSON string must be
            // valid UTF-8), so a non-UTF-8 obfuscation byte renders lossily here.
            // The byte-accurate request is preserved via `Some((idx, payload))`
            // below and written verbatim by payload export.
            payload: Some(String::from_utf8_lossy(&payload).into_owned()),
            confidence: Some(confidence),
            detection_signals,
            diagnostics,
        };
        (result, Some((idx, payload)))
    } else {
        let result = CheckResult {
            check_type: check_name.to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status,
            attack_status: None,
            normal_duration_ms: normal_duration.as_millis() as u64,
            attack_duration_ms: None,
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics,
        };
        (result, None)
    }
}

/// Baseline timing measurement together with the derived anomaly threshold.
#[derive(Debug, Clone)]
struct TimingContext {
    /// The GET the baseline was measured with.
    baseline_request: String,
    baseline: BaselineMeasurement,
    /// Status observations matching the attack method when those probes
    /// produced parseable responses; otherwise the ordinary GET baseline.
    attack_status_observations: Vec<Option<u16>>,
    /// Milliseconds at or above which an attack response is timing-anomalous.
    timing_threshold: u128,
    /// Milliseconds above which a probe with an aligned control is worth
    /// confirming (see [`PAIRED_DELTA_MS`]).
    paired_threshold: u128,
    /// Whether per-request baseline variance is large enough to demote
    /// timing-only findings (see [`baseline_is_noisy`]).
    baseline_noisy: bool,
}

impl TimingContext {
    /// Whether two measurements saw the target answer its baseline GET the same way.
    fn answers_like(&self, other: &TimingContext) -> bool {
        self.baseline.has_seen(&other.baseline.status)
    }
}

/// Measure the timing baseline and compute the noise-aware anomaly threshold.
///
/// A slow attack must beat BOTH the relative multiplier over the median AND the
/// worst observed baseline plus a buffer, so a single slow baseline sample can't
/// inflate noise into a false anomaly. When attacks use a non-GET method the GET
/// baseline is augmented with method-matched probes — backends where POST is
/// naturally slower than GET are a common false-positive source, and the plain
/// GET baseline would otherwise understate the per-request floor for the real
/// attack shape.
async fn establish_timing_context(
    params: &CheckParams<'_>,
    attack_method: &str,
    authority: &str,
    headers: &str,
) -> Result<TimingContext> {
    let get_request = baseline_request("GET", params.path, authority, headers);
    let baseline = aggregate_baseline(send_baseline_requests(params, &get_request).await)?;
    let mut attack_status_observations = baseline.status_observations.clone();

    let mut max_baseline = baseline.max_duration;
    let mut median_baseline = baseline.duration;
    if attack_method != "GET" && !attack_method.is_empty() {
        let method_request = baseline_request(attack_method, params.path, authority, headers);
        let method_samples = method_matched_baseline_samples(params, &method_request).await;
        let method_status_observations: Vec<Option<u16>> = method_samples
            .iter()
            .map(|sample| sample.as_ref().and_then(|sample| sample.status_code))
            .collect();
        let method_status_code = modal_status_code(&method_status_observations);
        let extra: Vec<Duration> = method_samples
            .iter()
            .filter_map(|sample| {
                let sample = sample.as_ref()?;
                (method_status_code.is_none() || sample.status_code == method_status_code)
                    .then_some(sample.duration)
            })
            .collect();
        if method_status_observations.iter().any(Option::is_some) {
            attack_status_observations = method_status_observations;
        }
        if !extra.is_empty() {
            if let Some(extra_max) = extra.iter().copied().max()
                && extra_max > max_baseline
            {
                max_baseline = extra_max;
            }
            let mut combined: Vec<Duration> = extra;
            combined.push(baseline.duration);
            median_baseline = median_duration(&mut combined);
        }
    }

    let timing_threshold = std::cmp::max(
        median_baseline.as_millis() * TIMING_MULTIPLIER,
        max_baseline.as_millis() + BASELINE_NOISE_BUFFER_MS,
    );
    let paired_threshold = max_baseline.as_millis() + PAIRED_DELTA_MS;
    let baseline_noisy = baseline_is_noisy(median_baseline, max_baseline);

    Ok(TimingContext {
        baseline_request: get_request,
        baseline,
        attack_status_observations,
        timing_threshold,
        paired_threshold,
        baseline_noisy,
    })
}

/// The second-request probe belongs to the CL.TE check alone: it plants CL.TE
/// residue, so running it once per check only repeats the same requests.
fn is_cl_te_check(check_name: &str) -> bool {
    check_name.eq_ignore_ascii_case("cl-te") || check_name.eq_ignore_ascii_case("cl.te")
}

fn is_te_cl_check(check_name: &str) -> bool {
    check_name.eq_ignore_ascii_case("te-cl") || check_name.eq_ignore_ascii_case("te.cl")
}

/// What a plant leaves on the back-end connection: the start of a request line.
/// The next request turns it into `GET / HGET /path HTTP/1.1`, which has no valid
/// protocol version. Servers refuse that themselves, whereas the unknown method
/// `GGET` that a single letter makes is up to the application, and many do not look
/// at it. Without the `H`, nginx before 1.21.1 takes the rest for a path with
/// spaces. Anything that is wrong by itself would be refused at once, with nothing
/// left for the next request.
const PLANT_RESIDUE: &[u8] = b"GET / H";

/// Residue for a route that answers `400` anyway.
const PLANT_RESIDUE_METHOD: &[u8] = b"G";

/// Plant for the second-request probe and its benign twin.
struct Plant {
    /// The timing probe it is derived from.
    payload_index: usize,
    request: Vec<u8>,
    benign: Vec<u8>,
}

/// Plants with the Transfer-Encoding header spelled as in `techniques`, derived
/// from the check's timing probes. Those cannot serve as plants themselves because
/// they leave nothing behind. The body of a plant is an empty chunked message and
/// `residue`, and its Content-Length covers both: a CL.TE back-end answers
/// normally and keeps the residue for the next request.
fn second_request_plants(
    attack_requests: &[Vec<u8>],
    techniques: &[Vec<u8>],
    residue: &[u8],
) -> Vec<Plant> {
    const CHUNKED_END: &[u8] = b"0\r\n\r\n";
    let (content_length, _) = ProbeDirection::ClTe.probe_framing();
    let before_technique = format!("\r\nContent-Length: {content_length}\r\n");
    let plant = |technique: &Vec<u8>| {
        let end_of_head = [before_technique.as_bytes(), technique, b"\r\n\r\n"].concat();
        let (payload_index, head) =
            attack_requests
                .iter()
                .enumerate()
                .find_map(|(index, request)| {
                    let start = find_bytes(request, &end_of_head)?;
                    Some((index, &request[..start + end_of_head.len()]))
                })?;
        let fields = content_length_fields(head);
        declared_content_length(&fields)?;
        let with_body = |body: &[u8]| {
            replace_content_length(head, &fields, body.len().to_string().as_bytes(), body)
        };
        Some(Plant {
            payload_index,
            request: with_body(&[CHUNKED_END, residue].concat()),
            benign: with_body(CHUNKED_END),
        })
    };
    techniques.iter().filter_map(plant).collect()
}

/// Fallback probe, run only when the main loop found no direct anomaly and did
/// not early-terminate. Catches CL.TE desyncs whose attack response is itself
/// benign and only the FOLLOWING request on the shared upstream connection is
/// corrupted. Returns a synthesized (benign-info) finding when the follow-up
/// probes diverge from baseline, or a diagnostic when they diverge only once or
/// because the target changed its answers for every request.
///
/// A default scan plants the plain header only. Every further spelling costs a
/// server that accepts it four requests, so a thorough scan adds the core
/// techniques and not the whole corpus.
async fn attempt_second_request_desync(
    params: &CheckParams<'_>,
    timing: &TimingContext,
    session: &mut ScanSession,
) -> (Option<VulnerabilityFinding>, Option<String>) {
    let baseline = &timing.baseline;
    let mut techniques = get_te_header_variations_for(PayloadTier::Core);
    if !(session.is_shared() && session.is_thorough()) {
        techniques.truncate(1);
    }
    let residue = if baseline.status_code == Some(400) {
        PLANT_RESIDUE_METHOD
    } else {
        PLANT_RESIDUE
    };
    let mut plants = second_request_plants(&params.attack_requests, &techniques, residue);
    plants.retain(|plant| !session.is_header_reactive(&plant.request));

    let total = plants.len();
    // Answers to ordinary requests with a body as long as the plant's and without
    // one. A back-end that reads chunks sees an empty body in the plant.
    let mut ordinary: Option<[Option<u16>; 2]> = None;
    let mut unconfirmed = false;
    let mut found = None;
    for (position, plant) in plants.into_iter().enumerate() {
        if params.delay > 0 && position > 0 {
            tokio::time::sleep(Duration::from_millis(params.delay)).await;
        }
        if !params.verbose && total > 1 {
            params.pb.set_message(format!(
                "[{}/{}] checking {} (follow-up requests {}/{total})",
                params.current_check,
                params.total_checks,
                params.check_name,
                position + 1,
            ));
        }
        let payload_params = PayloadCheckParams {
            baseline_status_codes: &baseline.status_observations,
            ..PayloadCheckParams::new(params, &plant.request, timing)
        };
        let send = async || match send_plant(&payload_params, &plant.request).await {
            Err(SmugglexError::Timeout(_)) => None,
            answer => Some(answer.ok().flatten()),
        };
        // `None` if the plant ran into the timeout.
        let mut answer = send().await;
        if answer.is_some_and(looks_refused) {
            let ordinary = match ordinary {
                Some(known) => known,
                None => {
                    let head_end = find_bytes(&plant.request, b"\r\n\r\n").unwrap_or_default();
                    let mut statuses = [None; 2];
                    for (request, status) in [&plant.request[..], &plant.request[..head_end]]
                        .iter()
                        .zip(&mut statuses)
                    {
                        let request = build_control_request(request);
                        let answer = send_plant(&payload_params, request.as_bytes()).await;
                        *status = answer.ok().flatten();
                    }
                    // Those two may have run into what the plant left behind. The
                    // plant itself may have been taken for the rest of a timing
                    // probe, by a back-end that answered before it had the whole
                    // body. Either way it takes another one.
                    answer = send().await;
                    *ordinary.insert(statuses)
                }
            };
            if let Some(status) = answer
                && looks_refused(status)
                && !ordinary.contains(&status)
            {
                if session.record_probe(session::status_refusal(status, timing))
                    && session.confirm_block(params, timing).await
                {
                    return (None, None);
                }
                continue;
            }
        }
        let stalled = answer.is_none();
        match probe_second_request_desync(&payload_params, &plant.benign, timing).await {
            // A back-end that waits for the rest of a plant frames it by
            // Content-Length. That is for `te-cl` to find, and every other
            // spelling would take the full timeout as well.
            outcome @ (SecondRequestOutcome::Clean | SecondRequestOutcome::NotReproduced) => {
                unconfirmed |= matches!(outcome, SecondRequestOutcome::NotReproduced);
                if stalled {
                    break;
                }
            }
            // Every request takes the full timeout now. After a stalled plant that
            // may be its doing, so the target must not be called blocked.
            SecondRequestOutcome::Unanswered => {
                if !stalled {
                    session.confirm_block(params, timing).await;
                }
                break;
            }
            SecondRequestOutcome::TargetStateChanged => {
                session.confirm_block(params, timing).await;
                return (None, Some(TARGET_STATE_CHANGED.to_string()));
            }
            SecondRequestOutcome::Desync(followup) => {
                found = Some((plant, followup));
                break;
            }
        }
    }
    let Some((plant, followup)) = found else {
        return (
            None,
            unconfirmed.then(|| SECOND_REQUEST_UNCONFIRMED.to_string()),
        );
    };

    if params.verbose {
        println!(
            "  {} {} second-request desync detected: {}/{} follow-up probes diverged from baseline",
            "[+]".green(),
            params.check_name,
            followup.diverging,
            followup.total,
        );
    }
    // The attack request itself carried no anomaly — synthesize a benign
    // VulnerabilityInfo so the finding is reported as a medium-confidence
    // second-request desync.
    let info = VulnerabilityInfo {
        status: baseline.status.clone(),
        status_code: baseline.status_code,
        duration: baseline.duration,
        body_length: baseline.body_length,
        header_fingerprint: ResponseHeaderFingerprint::default(),
        is_connection_timeout: false,
    };
    let finding = VulnerabilityFinding {
        payload_index: plant.payload_index,
        payload: plant.request,
        info,
        control: None,
        followup: Some(followup),
        direction: Some(ProbeDirection::ClTe),
        min_delta: None,
    };
    (Some(finding), None)
}

fn log_payload_error(params: &CheckParams<'_>, payload_index: usize, error: &SmugglexError) {
    if params.verbose {
        println!(
            "\n{} Error during {} attack request (payload {}): {}",
            "[!]".yellow(),
            params.check_name,
            payload_index,
            error
        );
    }
}

/// Runs a set of attack requests for a given check type, on its own. A scan that
/// runs several checks against one target should use
/// [`run_checks_for_type_in_session`].
pub async fn run_checks_for_type(params: CheckParams<'_>) -> Result<CheckResult> {
    run_checks_for_type_in_session(params, &mut ScanSession::standalone(None)).await
}

/// Runs a set of attack requests for a given check type, using and extending what
/// earlier checks of the same target have learned (see [`ScanSession`]).
pub async fn run_checks_for_type_in_session(
    params: CheckParams<'_>,
    session: &mut ScanSession,
) -> Result<CheckResult> {
    if session.is_blocked() {
        return Ok(CheckResult::skipped(params.check_name, BLOCKED));
    }
    let total_requests = params.attack_requests.len();
    let probes: Vec<(usize, &Vec<u8>)> = params
        .attack_requests
        .iter()
        .enumerate()
        .filter(|(_, payload)| !session.is_header_reactive(payload))
        .collect();
    let known_reactive = total_requests - probes.len();
    if probes.is_empty() && known_reactive > 0 {
        return Ok(CheckResult::skipped(params.check_name, HEADER_REACTIVE));
    }

    if !params.verbose {
        params.pb.set_message(format!(
            "[{}/{}] checking {} (0/{})",
            params.current_check, params.total_checks, params.check_name, total_requests
        ));
    }

    let (mut timing, mut inherited) = session.timing_context(&params).await?;
    let mut paired_threshold = timing.paired_threshold;

    let mut vulnerability_info: Option<VulnerabilityFinding> = None;

    // Track consecutive control-FP rejections so we can abandon the check if
    // the backend produces the same shape-dependent anomaly for every
    // variant — that's a strong signal the responses are not smuggling.
    let mut consecutive_fp_rejections: usize = 0;
    let mut header_reactive_rejections: usize = 0;
    let header_reactive_limit = session.header_reactive_limit();
    let mut te_abandoned = false;
    let mut early_termination: Option<String> = None;

    for (position, &(i, attack_request)) in probes.iter().enumerate() {
        let aligned = build_aligned_control(attack_request);
        if te_abandoned && (aligned.is_some() || transfer_encoding_lines(attack_request).is_some())
        {
            continue;
        }

        if params.delay > 0 && position > 0 {
            tokio::time::sleep(Duration::from_millis(params.delay)).await;
        }

        if !params.verbose {
            let current = i + 1;
            let percentage = (current as u32 * 100) / total_requests as u32;
            params.pb.set_message(format!(
                "[{}/{}] checking {} ({}/{} - {}%)",
                params.current_check,
                params.total_checks,
                params.check_name,
                current,
                total_requests,
                percentage
            ));
        }

        let payload_params = PayloadCheckParams::new(&params, attack_request, &timing);
        let answer = observe_request(&payload_params, attack_request).await;
        if session.record_probe(session::refusal(&answer, &timing))
            && session.confirm_block(&params, &timing).await
        {
            break;
        }

        // Payloads with an aligned control are decided by paired rounds alone.
        // The body/header/follow-up escapes below compare against a control
        // without the Transfer-Encoding header, so they would keep a target that
        // merely reacts to that header.
        if let Some(aligned) = aligned {
            consecutive_fp_rejections = 0;
            let outcome = match answer {
                Ok(info) => {
                    check_paired_payload(&payload_params, &aligned, info, &mut paired_threshold)
                        .await
                }
                Err(e) => Err(e),
            };
            match outcome {
                Ok(PairedOutcome::Clean) => {}
                Ok(PairedOutcome::HeaderReactive) => {
                    // A target that has stopped answering altogether stalls on
                    // every control as well, which says nothing about the header.
                    if session.recheck_allowed() && session.confirm_block(&params, &timing).await {
                        break;
                    }
                    session.record_header_reactive(attack_request);
                    header_reactive_rejections += 1;
                    if params.verbose {
                        println!(
                            "  {} {} payload #{} rejected as false positive (the aligned control stalled too)",
                            "[*]".cyan(),
                            params.check_name,
                            i,
                        );
                    }
                    if header_reactive_rejections >= header_reactive_limit {
                        early_termination = Some(HEADER_REACTIVE_STALL.to_string());
                        if !session.is_shared() {
                            break;
                        }
                        session.abandon_transfer_encoding();
                        te_abandoned = true;
                    }
                }
                Ok(PairedOutcome::Confirmed(info, evidence)) => {
                    let followup = observe_followup_divergence(&payload_params, &timing).await;
                    vulnerability_info = Some(VulnerabilityFinding {
                        payload_index: i,
                        payload: attack_request.clone(),
                        info,
                        control: None,
                        followup: Some(followup),
                        direction: Some(evidence.direction),
                        min_delta: Some(evidence.min_delta),
                    });
                    break;
                }
                Err(e) => log_payload_error(&params, i, &e),
            }
            continue;
        }

        // These payloads are judged against the baseline alone or a control that is
        // sent only after confirmation. An inherited baseline may be out of date by
        // now (load, throttling), so it can clear a payload but not convict one.
        if inherited && matches!(&answer, Ok(info) if is_suspicious(&payload_params, info)) {
            match session.measure(&params).await {
                Ok(current) if timing.answers_like(&current) => {
                    session.share(&params, &current);
                    paired_threshold = paired_threshold.max(current.paired_threshold);
                    timing = current;
                    inherited = false;
                }
                _ => {
                    if session.confirm_block(&params, &timing).await {
                        break;
                    }
                    continue;
                }
            }
        }
        let payload_params = PayloadCheckParams::new(&params, attack_request, &timing);
        let timing_threshold = timing.timing_threshold;

        match answer {
            Ok(mut info) if is_suspicious(&payload_params, &info) => {
                let confirmation = confirm_vulnerability(&payload_params, &info).await;
                if confirmation.confirmed {
                    // Use the median of (initial + retry) durations to dampen
                    // the influence of a single transient spike on confidence.
                    let mut all_durations = Vec::with_capacity(confirmation.durations.len() + 1);
                    all_durations.push(info.duration);
                    all_durations.extend(confirmation.durations);
                    info.duration = median_duration(&mut all_durations);

                    // Differential control check: send a smuggling-stripped
                    // sibling of the payload. Skipped for payloads where
                    // stripping isn't meaningful (H2C/H2 or non-TE payloads).
                    let mut control_observation: Option<ControlObservation> = None;
                    if payload_eligible_for_control(attack_request) {
                        let control_request = build_control_request(attack_request);
                        if let Some(control) =
                            observe_control(&payload_params, &control_request).await
                        {
                            control_observation = Some(control);
                        }
                    }

                    // Post-attack follow-up probes: detect proxy↔backend
                    // desync that persists past the attack. Strong escape
                    // signal — overrides the control FP rule.
                    let followup_observation =
                        Some(observe_followup_divergence(&payload_params, &timing).await);

                    // FP rejection considers both control similarity AND the
                    // absence of follow-up divergence. If the follow-up
                    // diverged, the finding survives FP rejection.
                    if let Some(control) = control_observation.as_ref()
                        && control_indicates_false_positive(
                            &info,
                            control,
                            followup_observation.as_ref(),
                            timing_threshold,
                        )
                    {
                        if params.verbose {
                            println!(
                                "  {} {} payload #{} rejected as false positive (control matched attack: status={:?}, attack={}ms, control={}ms)",
                                "[*]".cyan(),
                                params.check_name,
                                i,
                                control.status_code,
                                info.duration.as_millis(),
                                control.duration.as_millis(),
                            );
                        }
                        consecutive_fp_rejections += 1;
                        if consecutive_fp_rejections >= CONSECUTIVE_FP_REJECTIONS_LIMIT {
                            early_termination = Some(format!(
                                "early_termination:consecutive_fp_rejections={}",
                                consecutive_fp_rejections
                            ));
                            if params.verbose {
                                println!(
                                    "  {} {} abandoning check after {} consecutive control-FP rejections",
                                    "[*]".cyan(),
                                    params.check_name,
                                    consecutive_fp_rejections,
                                );
                            }
                            break;
                        }
                        continue;
                    }

                    vulnerability_info = Some(VulnerabilityFinding {
                        payload_index: i,
                        payload: attack_request.clone(),
                        info,
                        control: control_observation,
                        followup: followup_observation,
                        direction: None,
                        min_delta: None,
                    });
                    break;
                } else {
                    // Initial detection didn't confirm — payload was not a
                    // shape-dependent FP, so this run does not contribute to
                    // the consecutive-rejection streak.
                    consecutive_fp_rejections = 0;
                }
            }
            Ok(_) => {
                // No detection signal at all → reset the streak.
                consecutive_fp_rejections = 0;
            }
            Err(e) => {
                // A transient network error is neither a detection nor a
                // control-FP rejection, so it breaks the "consecutive" chain the
                // FP-streak limit counts — reset it, as the Ok(None) arm does.
                // Otherwise FP, FP, Err, FP would abandon the check on flaky
                // networks (false negative).
                consecutive_fp_rejections = 0;
                log_payload_error(&params, i, &e);
            }
        }
    }

    // The last probes were all refused and nothing has explained it yet: without
    // this request, a check that ends right after a block would look clean.
    if vulnerability_info.is_none() && !session.is_blocked() && session.refused_streak() {
        session.confirm_block(&params, &timing).await;
    }

    let mut diagnostics: Vec<String> = early_termination.into_iter().collect();

    // Second-request desync probe: only when the main loop found no direct
    // anomaly and did not early-terminate.
    if is_cl_te_check(params.check_name)
        && vulnerability_info.is_none()
        && diagnostics.is_empty()
        && !session.is_blocked()
    {
        let (finding, diagnostic) = attempt_second_request_desync(&params, &timing, session).await;
        vulnerability_info = finding;
        diagnostics.extend(diagnostic);
    }

    if known_reactive > 0 {
        diagnostics.push(format!(
            "skipped_payloads:{HEADER_REACTIVE}={known_reactive}"
        ));
    }
    if session.is_blocked() {
        diagnostics.push(BLOCKED.to_string());
    }
    if vulnerability_info.is_some() {
        session.record_finding(params.check_name);
    }

    let (result, exported) =
        build_check_result(params.check_name, &timing, vulnerability_info, diagnostics);

    if let (Some((payload_index, payload)), Some(export_dir)) = (exported, params.export_dir)
        && let Err(e) = export_payload(
            export_dir,
            params.host,
            params.check_name,
            payload_index,
            &payload,
            params.use_tls,
        )
        && params.verbose
    {
        println!("  {} Failed to export payload: {}", "[!]".yellow(), e);
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_authority_reads_host_header_case_insensitively() {
        let payload = b"GET / HTTP/1.1\r\nhOsT: vhost.example:8443\r\nConnection: close\r\n\r\n";
        assert_eq!(payload_authority(payload), Some("vhost.example:8443"));
        assert_eq!(payload_authority(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    /// Request with `te_lines` spliced in raw, in the layout of the TE families.
    fn te_request(content_length: &str, te_lines: &[u8], body: &[u8]) -> Vec<u8> {
        [
            b"POST /a HTTP/1.1\r\nHost: x\r\nCookie: s=1\r\nContent-Length: ".as_slice(),
            content_length.as_bytes(),
            b"\r\n",
            te_lines,
            b"\r\n\r\n",
            body,
        ]
        .concat()
    }

    #[test]
    fn aligned_control_changes_only_content_length_and_body() {
        let techniques: [&[u8]; 4] = [
            b"Transfer-Encoding: chunked",
            // obfuscated: folded behind another header
            b"Foo: bar\r\n Transfer-Encoding: chunked",
            // raw non-UTF-8 bytes, in the name and in place of a letter
            b"Transfer-Encoding\xA0: chunked",
            b"Transf\x82r-Encoding: chunked",
        ];
        for te_lines in techniques {
            for (direction, probe, control) in [
                (
                    ProbeDirection::ClTe,
                    te_request("4", te_lines, b"1\r\nZ\r\nQ\r\n\r\n"),
                    te_request("11", te_lines, b"1\r\nZ\r\n0\r\n\r\n"),
                ),
                (
                    ProbeDirection::TeCl,
                    te_request("6", te_lines, b"0\r\n\r\nX"),
                    te_request("5", te_lines, b"0\r\n\r\n"),
                ),
            ] {
                let aligned = build_aligned_control(&probe).expect("control can be derived");
                assert_eq!(aligned.direction, direction);
                assert_eq!(aligned.request, control, "{te_lines:?}");
            }
        }
    }

    #[test]
    fn aligned_control_covers_the_whole_te_corpus() {
        use crate::payloads::{get_cl_te_payloads, get_te_cl_payloads, get_te_te_payloads};
        for generate in [get_cl_te_payloads, get_te_cl_payloads, get_te_te_payloads] {
            for probe in generate("/", "h.test", "POST", &[], &[]) {
                let aligned = build_aligned_control(&probe);
                assert!(aligned.is_some(), "{:?}", String::from_utf8_lossy(&probe));
            }
        }
    }

    #[test]
    fn aligned_control_keeps_cl_edge_spellings() {
        const TE: &[u8] = b"Transfer-Encoding: chunked";
        let aligned = build_aligned_control(&te_request("006", TE, b"0\r\n\r\nG")).unwrap();
        assert_eq!(aligned.request, te_request("005", TE, b"0\r\n\r\n"));

        // Every duplicate is aligned, and a chunk extension is part of the probe.
        let probe = te_request("6\r\nContent-Length: 6", TE, b"1;a=b\r\nA\r\n0\r\n\r\n");
        let aligned = build_aligned_control(&probe).unwrap();
        assert_eq!(aligned.direction, ProbeDirection::ClTe);
        assert_eq!(
            aligned.request,
            te_request("15\r\nContent-Length: 15", TE, b"1;a=b\r\nA\r\n0\r\n\r\n")
        );
    }

    #[test]
    fn aligned_control_needs_one_decimal_length_within_the_body() {
        const TE: &[u8] = b"Transfer-Encoding: chunked";
        for odd in [
            "+6",
            "-1",
            "0x06",
            "6.0",
            "6e0",
            "6\0",
            "0\r\nContent-Length: 6",
        ] {
            let probe = te_request(odd, TE, b"0\r\n\r\nG");
            assert!(build_aligned_control(&probe).is_none(), "{odd:?}");
            assert!(leaves_chunked_residue(&probe), "{odd:?}");
        }
        // Over-declared, already aligned, and not a TE request.
        for probe in [
            te_request("100", TE, b"0\r\n\r\n"),
            te_request("5", TE, b"0\r\n\r\n"),
            te_request("5", b"X-A: b", b"1\r\nA\r\n0\r\n\r\n"),
        ] {
            assert!(build_aligned_control(&probe).is_none());
            assert!(!leaves_chunked_residue(&probe));
        }
    }

    #[test]
    fn length_residue_is_what_a_te_cl_target_strands() {
        const TE: &[u8] = b"Transfer-Encoding: chunked";
        const LONG: &[u8] = b"1\r\nA\r\n0\r\n\r\n";
        for probe in [
            te_request("4", TE, LONG),
            te_request("0", TE, LONG),
            te_request("6", TE, b"1;ext=val\r\nA\r\n0\r\n\r\n"),
            // A back-end may read an odd spelling as anything, including zero.
            te_request("0x06", TE, b"0\r\n\r\nG"),
        ] {
            assert!(strands_bytes(&probe, ProbeDirection::TeCl));
        }
        for probe in [
            // The timing probes of both directions, and their controls.
            te_request("4", TE, b"1\r\nZ\r\nQ\r\n\r\n"),
            te_request("6", TE, b"0\r\n\r\nX"),
            te_request("11", TE, LONG),
            te_request("5", TE, b"0\r\n\r\n"),
            // Both hops frame this one by Content-Length.
            te_request("4", b"X-A: b", LONG),
        ] {
            assert!(!strands_bytes(&probe, ProbeDirection::TeCl));
        }
    }

    #[test]
    fn a_lower_bound_is_not_a_smaller_body() {
        let page = BodyLength::exact(500_000);
        let cut = BodyLength {
            bytes: DEFAULT_BODY_CAP,
            exact: false,
        };
        // The same page, once with a declared length and once chunked.
        assert!(!bodies_diverge(page, cut));
        assert!(!bodies_diverge(cut, page));
        // A small error page is smaller than whatever the cut body was.
        assert!(bodies_diverge(BodyLength::exact(20), cut));
        assert!(bodies_diverge(cut, BodyLength::exact(20)));
    }

    #[test]
    fn second_request_plants_differ_by_the_residue_only() {
        let payloads = vec![
            te_request("4", b"Transfer-Encoding : chunked", b"1\r\nZ\r\nQ\r\n\r\n"),
            te_request("4", b"Transfer-Encoding: chunked", b"1\r\nZ\r\nQ\r\n\r\n"),
        ];
        let plain = b"Transfer-Encoding: chunked".to_vec();
        let spaced = b"Transfer-Encoding : chunked".to_vec();
        let techniques = [plain.clone(), b"Transfer-Encoding: x".to_vec(), spaced];
        let plants = second_request_plants(&payloads, &techniques, PLANT_RESIDUE);
        let indices: Vec<usize> = plants.iter().map(|plant| plant.payload_index).collect();
        assert_eq!(indices, [1, 0], "in the order of the techniques");
        assert_eq!(
            plants[0].request,
            te_request("12", &plain, b"0\r\n\r\nGET / H")
        );
        assert_eq!(plants[0].benign, te_request("5", &plain, b"0\r\n\r\n"));
        assert!(second_request_plants(&payloads[..1], &techniques[..1], b"G").is_empty());
    }

    /// The core corpus has spellings that end in one another, such as a folded
    /// line with and without a header in front of it.
    #[test]
    fn every_core_technique_has_a_plant_of_its_own() {
        let mut payloads = crate::payloads::get_cl_te_payloads("/", "h", "POST", &[], &[]);
        payloads.reverse();
        let techniques = get_te_header_variations_for(PayloadTier::Core);
        let plants = second_request_plants(&payloads, &techniques, PLANT_RESIDUE);
        assert_eq!(plants.len(), techniques.len());
        let distinct: std::collections::HashSet<_> = plants.iter().map(|p| &p.request).collect();
        assert_eq!(distinct.len(), techniques.len());
        for plant in &plants {
            assert!(leaves_chunked_residue(&plant.request));
            assert!(!leaves_chunked_residue(&plant.benign));
        }
    }

    #[test]
    fn refused_plants_are_told_by_their_status() {
        for status in [None, Some(400), Some(403), Some(501)] {
            assert!(looks_refused(status), "{status:?}");
        }
        for status in [200, 302, 500, 502, 504] {
            assert!(!looks_refused(Some(status)), "{status}");
        }
    }

    #[test]
    fn sub_second_timing_never_reaches_high_confidence() {
        // Fast target: 5ms baseline, so the strict threshold is 505ms.
        for status_code in [Some(200), Some(400), Some(408), Some(504)] {
            let info = info(900, status_code, false);
            assert_eq!(
                compute_confidence(&info, 505, false, false),
                Confidence::Medium
            );
        }
    }

    #[test]
    fn timed_out_attack_has_no_body_to_diverge() {
        // The control stalled just short of the timeout: the attack's missing
        // response must not count as a structural difference.
        let attack = info(3000, None, true);
        let control = ControlObservation {
            duration: Duration::from_millis(2900),
            status_code: Some(200),
            body_length: BodyLength::exact(1000),
            header_fingerprint: ResponseHeaderFingerprint::from_response(
                "HTTP/1.1 200 OK\r\nServer: x\r\nContent-Type: text/html\r\n\r\n",
            ),
            is_connection_timeout: false,
        };
        assert!(control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn baseline_majority_timeout_empty_is_false() {
        assert!(!baseline_majority_timeout(&[]));
    }

    #[test]
    fn baseline_majority_timeout_single_504_is_majority() {
        assert!(baseline_majority_timeout(&[Some(504)]));
    }

    #[test]
    fn baseline_majority_timeout_minority_not_flagged() {
        // 1 of 3 is NOT majority (used to be "any" → now requires majority)
        assert!(!baseline_majority_timeout(&[
            Some(504),
            Some(200),
            Some(200)
        ]));
    }

    #[test]
    fn baseline_majority_timeout_majority_flagged() {
        assert!(baseline_majority_timeout(&[
            Some(504),
            Some(504),
            Some(200)
        ]));
    }

    #[test]
    fn payload_eligible_skips_plain_request() {
        let p = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!payload_eligible_for_control(p.as_bytes()));
    }

    #[test]
    fn payload_eligible_for_te_payload() {
        let p = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG";
        assert!(payload_eligible_for_control(p.as_bytes()));
    }

    #[test]
    fn payload_eligible_skips_h2c_upgrade() {
        // H2C payload has TE-related body but the Upgrade header makes control
        // comparison meaningless (TE stripping doesn't disable H2C smuggling).
        let p = "POST / HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(!payload_eligible_for_control(p.as_bytes()));
    }

    #[test]
    fn payload_eligibility_ignores_upgrade_text_in_request_target() {
        let p = "POST /upgrade:marker/http/2 HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nG";
        assert!(payload_eligible_for_control(p.as_bytes()));
    }

    #[test]
    fn build_control_strips_transfer_encoding() {
        // Original attack body "0\r\n\r\nG" is 6 bytes — control should match
        // that size with benign ASCII padding.
        let p = "POST /a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG";
        let control = build_control_request(p.as_bytes());
        let lower = control.to_ascii_lowercase();
        assert!(!lower.contains("transfer-encoding"));
        assert!(lower.contains("content-length: 6\r\n"));
        // Headers preserved
        assert!(control.starts_with("POST /a HTTP/1.1\r\n"));
        assert!(control.contains("Host: x"));
        // Body present, of declared length, benign padding only.
        let (_, body) = control.rsplit_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), 6);
        assert!(body.chars().all(|c| c == 'x'));
    }

    #[test]
    fn build_control_zero_body_when_attack_has_none() {
        let p = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
        let control = build_control_request(p.as_bytes());
        assert!(control.contains("Content-Length: 0\r\n"));
        let (_, body) = control.rsplit_once("\r\n\r\n").unwrap();
        assert!(body.is_empty());
    }

    #[test]
    fn build_control_caps_body_at_max_bytes() {
        // Construct an attack payload with a body bigger than the cap.
        let huge_body = "z".repeat(CONTROL_BODY_MAX_BYTES + 1000);
        let p = format!(
            "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 99999\r\n\r\n{}",
            huge_body
        );
        let control = build_control_request(p.as_bytes());
        assert!(control.contains(&format!("Content-Length: {}\r\n", CONTROL_BODY_MAX_BYTES)));
        let (_, body) = control.rsplit_once("\r\n\r\n").unwrap();
        assert_eq!(body.len(), CONTROL_BODY_MAX_BYTES);
    }

    #[test]
    fn build_control_preserves_custom_headers() {
        let p = "POST / HTTP/1.1\r\nHost: x\r\nCookie: s=1\r\nX-Custom: v\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG";
        let control = build_control_request(p.as_bytes());
        assert!(control.contains("Cookie: s=1"));
        assert!(control.contains("X-Custom: v"));
    }

    #[test]
    fn build_control_preserves_application_encoding_headers() {
        let p = "POST / HTTP/1.1\r\nHost: x\r\nContent-Encoding: gzip\r\nX-Content-Length-Policy: strict\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG";
        let control = build_control_request(p.as_bytes());
        assert!(control.contains("Content-Encoding: gzip\r\n"));
        assert!(control.contains("X-Content-Length-Policy: strict\r\n"));
        assert!(!control.contains("Transfer-Encoding:"));
    }

    #[test]
    fn build_control_removes_transfer_encoding_connection_token() {
        let p = "POST / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Transfer-Encoding\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG";
        let control = build_control_request(p.as_bytes());
        assert!(control.contains("Connection: keep-alive\r\n"));
        assert!(!control.contains("Connection: keep-alive, Transfer-Encoding"));
    }

    #[test]
    fn control_fp_when_both_504() {
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 504".into(),
            status_code: Some(504),
            duration: Duration::from_millis(500),
            body_length: BodyLength::exact(20),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(50),
            status_code: Some(504),
            body_length: BodyLength::exact(20),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        assert!(control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn control_fp_when_similar_timing() {
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1500), // 75% of attack
            status_code: Some(200),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        assert!(control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn control_structure_prefers_fast_known_non_5xx_sample() {
        let samples = vec![
            ControlObservation {
                duration: Duration::from_millis(20),
                status_code: Some(200),
                body_length: BodyLength::exact(13),
                header_fingerprint: ResponseHeaderFingerprint::default(),
                is_connection_timeout: false,
            },
            ControlObservation {
                duration: Duration::from_millis(100),
                status_code: Some(503),
                body_length: BodyLength::exact(1000),
                header_fingerprint: ResponseHeaderFingerprint::default(),
                is_connection_timeout: false,
            },
        ];
        let index = control_structure_index(&samples);
        assert_eq!(index, 0);
    }

    #[test]
    fn control_structure_retains_any_gateway_timeout_status() {
        let samples = vec![
            ControlObservation {
                duration: Duration::from_millis(20),
                status_code: Some(200),
                body_length: BodyLength::exact(13),
                header_fingerprint: ResponseHeaderFingerprint::default(),
                is_connection_timeout: false,
            },
            ControlObservation {
                duration: Duration::from_millis(100),
                status_code: Some(504),
                body_length: BodyLength::exact(0),
                header_fingerprint: ResponseHeaderFingerprint::default(),
                is_connection_timeout: false,
            },
        ];
        let status_code = control_status_code(&samples, control_structure_index(&samples));
        assert_eq!(status_code, Some(504));
    }

    #[test]
    fn control_kept_when_fast_and_different_status() {
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 504".into(),
            status_code: Some(504),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(0),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(50), // 2.5% of attack — different shape
            status_code: Some(200),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        assert!(!control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn body_divergence_ignores_when_both_tiny() {
        // Both sides below CONTROL_BODY_MIN_BYTES → not enough signal.
        assert!(!bodies_diverge(BodyLength::exact(5), BodyLength::exact(5)));
        assert!(!bodies_diverge(
            BodyLength::exact(20),
            BodyLength::exact(30)
        ));
    }

    #[test]
    fn body_divergence_detects_tiny_vs_large() {
        // One side tiny, the other substantial — that IS structural divergence.
        // (Real smuggling case: attack returns small error page, control returns
        // full normal response.)
        assert!(bodies_diverge(
            BodyLength::exact(10),
            BodyLength::exact(1000)
        ));
        assert!(bodies_diverge(
            BodyLength::exact(1000),
            BodyLength::exact(10)
        ));
    }

    #[test]
    fn body_divergence_detects_large_size_difference() {
        // 200 bytes vs 50 bytes: 50/200 = 25% < 75% threshold → diverge.
        assert!(bodies_diverge(
            BodyLength::exact(200),
            BodyLength::exact(50)
        ));
        assert!(bodies_diverge(
            BodyLength::exact(50),
            BodyLength::exact(200)
        ));
    }

    #[test]
    fn body_divergence_skips_close_sizes() {
        // 200 bytes vs 180 bytes: 180/200 = 90% > 75% → not divergent.
        assert!(!bodies_diverge(
            BodyLength::exact(200),
            BodyLength::exact(180)
        ));
    }

    #[test]
    fn control_kept_when_bodies_diverge_despite_similar_timing() {
        // Attack and control have similar timing (would normally trigger FP)
        // but bodies differ substantially → escape clause keeps the finding.
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(50), // small response (e.g., error page)
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1900), // 95% of attack — very similar timing
            status_code: Some(200),
            body_length: BodyLength::exact(5000), // large response (normal content)
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        assert!(!control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn consecutive_fp_rejections_limit_constant() {
        // Document the limit so future tuning is intentional. Value chosen
        // small enough to abandon noisy backends quickly but large enough
        // that a few real noisy retries don't trigger early termination.
        const _: () = assert!(
            CONSECUTIVE_FP_REJECTIONS_LIMIT >= 2,
            "limit should require at least 2 consecutive rejections"
        );
    }

    fn info(duration_ms: u64, status_code: Option<u16>, is_timeout: bool) -> VulnerabilityInfo {
        VulnerabilityInfo {
            status: String::new(),
            status_code,
            duration: Duration::from_millis(duration_ms),
            body_length: BodyLength::exact(0),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: is_timeout,
        }
    }

    #[test]
    fn timing_initial_not_reproduced_by_response_timeout() {
        // Regression: a timing-initial detection must NOT be confirmed by a
        // response-timeout retry. The timeout's duration (== full timeout)
        // trivially clears the threshold, but it is a different signal; counting
        // it would confirm a merely-overloaded backend as a timing finding.
        let threshold = 1000u128; // ms; MIN_DELAY_MS also applies
        let min = MIN_DELAY_MS as u64;
        let timing_retry = info(threshold as u64 + min + 500, Some(200), false);
        let timeout_retry = info(60_000, Some(0), true); // huge duration, transport timeout

        // timing-initial (not timeout, not status-only)
        assert!(retry_reproduces_initial(
            false,
            false,
            &timing_retry,
            threshold
        ));
        assert!(!retry_reproduces_initial(
            false,
            false,
            &timeout_retry,
            threshold
        ));

        // response-timeout-initial: only a timeout retry reproduces
        assert!(retry_reproduces_initial(
            true,
            false,
            &timeout_retry,
            threshold
        ));
        assert!(!retry_reproduces_initial(
            true,
            false,
            &timing_retry,
            threshold
        ));

        // status-only-initial reproduces only on another status-only (408/504
        // WITHOUT a timing anomaly) retry. A 504 slow enough to ALSO trip the
        // timing anomaly is a different signal and must NOT count — this keeps a
        // slow retry from inflating a status-only finding's reported latency into
        // a false High-confidence timing result.
        let slow_504 = info(threshold as u64 + min + 500, Some(504), false);
        let fast_504 = info(10, Some(504), false);
        assert!(!retry_reproduces_initial(false, true, &slow_504, threshold));
        assert!(retry_reproduces_initial(false, true, &fast_504, threshold));
        assert!(!retry_reproduces_initial(
            false,
            true,
            &timeout_retry,
            threshold
        ));
        assert!(!retry_reproduces_initial(
            false,
            true,
            &info(10, Some(200), false),
            threshold
        ));
    }

    #[test]
    fn status_only_classification() {
        let threshold = 1000u128;
        // 504 without timing anomaly -> status-only
        assert!(is_status_only(&info(10, Some(504), false), threshold));
        // 504 WITH timing anomaly -> not status-only (timing dominates)
        assert!(!is_status_only(
            &info(
                threshold as u64 + MIN_DELAY_MS as u64 + 500,
                Some(504),
                false
            ),
            threshold
        ));
        // response timeout is never status-only
        assert!(!is_status_only(&info(60_000, Some(504), true), threshold));
        // non-gateway status is never status-only
        assert!(!is_status_only(&info(10, Some(200), false), threshold));
    }

    #[test]
    fn payload_method_extracts_post() {
        let p = "POST /a HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(payload_method(p.as_bytes()), "POST");
    }

    #[test]
    fn payload_method_uppercases() {
        let p = "patch /a HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(payload_method(p.as_bytes()), "PATCH");
    }

    #[test]
    fn payload_method_defaults_to_get_on_empty() {
        assert_eq!(payload_method(b""), "GET");
    }

    #[test]
    fn followup_status_diverged_requires_known_baseline() {
        // A parseable non-5xx follow-up genuinely differing from a known
        // baseline diverges.
        assert!(followup_status_diverged(Some(200), Some(404)));
        // Same status → no divergence.
        assert!(!followup_status_diverged(Some(200), Some(200)));
        // 5xx follow-ups are never treated as divergence (flake-prone).
        assert!(!followup_status_diverged(Some(503), Some(200)));
        // Unparseable baseline (None): a clean follow-up must NOT be counted as
        // diverged, otherwise every follow-up trivially corroborates a false
        // positive when the baseline status line was unreadable.
        assert!(!followup_status_diverged(Some(200), None));
        // Unparseable follow-up is not a divergence either.
        assert!(!followup_status_diverged(None, Some(200)));
    }

    #[test]
    fn baseline_noisy_when_spread_exceeds_buffer() {
        assert!(baseline_is_noisy(
            Duration::from_millis(100),
            Duration::from_millis(700)
        ));
    }

    #[test]
    fn baseline_not_noisy_when_spread_within_buffer() {
        assert!(!baseline_is_noisy(
            Duration::from_millis(400),
            Duration::from_millis(400)
        ));
        assert!(!baseline_is_noisy(
            Duration::from_millis(100),
            Duration::from_millis(599)
        ));
    }

    #[test]
    fn own_timeout_needs_paired_controls_for_medium() {
        let info = VulnerabilityInfo {
            status: "Connection Timeout".into(),
            status_code: None,
            duration: Duration::from_millis(3000),
            body_length: BodyLength::exact(0),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: true,
        };
        for noisy in [false, true] {
            assert_eq!(
                compute_confidence(&info, 1200, noisy, true),
                Confidence::Medium
            );
            assert_eq!(
                compute_confidence(&info, 1200, noisy, false),
                Confidence::Low
            );
        }
    }

    #[test]
    fn timing_only_demoted_to_low_on_noisy_baseline() {
        let info = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        // Noisy baseline, timing-only signal → Low.
        assert_eq!(
            compute_confidence(&info, 1200, true, false),
            Confidence::Low
        );
    }

    #[test]
    fn status_signal_keeps_confidence_on_noisy_baseline() {
        let info = VulnerabilityInfo {
            status: "HTTP/1.1 504".into(),
            status_code: Some(504),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(0),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        // 504 + timing anomaly is High regardless of baseline noise.
        assert_eq!(
            compute_confidence(&info, 1200, true, false),
            Confidence::High
        );
    }

    #[test]
    fn extreme_timing_keeps_confidence_on_noisy_baseline() {
        let info = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(5000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        // 5000ms > 1200*2=2400 AND > MIN_DELAY_MS*2=2000 → extreme → High even
        // on noisy baseline.
        assert_eq!(
            compute_confidence(&info, 1200, true, false),
            Confidence::High
        );
    }

    #[test]
    fn header_fingerprint_extracts_known_fields() {
        let r = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\nContent-Length: 123\r\nX-Other: ignore\r\n\r\nbody";
        let fp = ResponseHeaderFingerprint::from_response(r);
        assert_eq!(fp.content_type.as_deref(), Some("text/html"));
        assert_eq!(fp.server.as_deref(), Some("nginx"));
        assert_eq!(fp.content_length.as_deref(), Some("123"));
    }

    #[test]
    fn header_fingerprint_divergence_count() {
        let a = ResponseHeaderFingerprint::from_response(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\nContent-Length: 100\r\n\r\nb",
        );
        let b = ResponseHeaderFingerprint::from_response(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nServer: nginx\r\nContent-Length: 99\r\n\r\nb",
        );
        // content-type differs, content-length differs, server same → 2.
        assert_eq!(a.divergence_count(&b), 2);
    }

    #[test]
    fn control_kept_when_headers_diverge_despite_similar_timing() {
        // Attack and control have similar timing AND similar body length, but
        // response headers differ in two fields → escape via header divergence.
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(200),
            header_fingerprint: ResponseHeaderFingerprint::from_response(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nServer: backend-v2\r\nContent-Length: 200\r\n\r\n",
            ),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1900),
            status_code: Some(200),
            body_length: BodyLength::exact(210),
            header_fingerprint: ResponseHeaderFingerprint::from_response(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: proxy-edge\r\nContent-Length: 210\r\n\r\n",
            ),
            is_connection_timeout: false,
        };
        // bodies are 200 vs 210 (95% similar — not divergent). Headers differ
        // in content-type, server, content-length (3 fields) → ≥2 → escape.
        assert!(!control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn control_fp_when_only_one_header_diverges() {
        // A single header divergence is not enough — could be reverse proxy
        // metadata noise. Need ≥2 to escape.
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::from_response(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\nContent-Length: 13\r\n\r\n",
            ),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1800),
            status_code: Some(200),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::from_response(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx-alt\r\nContent-Length: 13\r\n\r\n",
            ),
            is_connection_timeout: false,
        };
        assert!(control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn followup_divergence_signals_keep_finding() {
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1900), // very similar timing
            status_code: Some(200),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let followup = FollowupObservation {
            diverging: 2,
            total: 3,
            second_request: false,
        };
        // Without follow-up: timing similarity would reject as FP. With
        // follow-up divergence: escape clause keeps the finding.
        assert!(!control_indicates_false_positive(
            &attack,
            &control,
            Some(&followup),
            1000
        ));
    }

    #[test]
    fn followup_no_divergence_lets_fp_rule_fire() {
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1900),
            status_code: Some(200),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let followup = FollowupObservation {
            diverging: 0,
            total: 3,
            second_request: false,
        };
        // No follow-up divergence + similar timing → standard FP rule fires.
        assert!(control_indicates_false_positive(
            &attack,
            &control,
            Some(&followup),
            1000
        ));
    }

    #[test]
    fn followup_status_diverged_flags_non_5xx_change() {
        // A 4xx/3xx follow-up where the baseline was 200 is a structural divergence.
        assert!(followup_status_diverged(Some(405), Some(200)));
        assert!(followup_status_diverged(Some(400), Some(200)));
        assert!(followup_status_diverged(Some(301), Some(200)));
    }

    #[test]
    fn followup_status_diverged_ignores_5xx() {
        // 5xx responses are flake-prone and must NOT drive the second-request
        // probe, even when they differ from the baseline.
        assert!(!followup_status_diverged(Some(504), Some(200)));
        assert!(!followup_status_diverged(Some(502), Some(200)));
        assert!(!followup_status_diverged(Some(503), Some(200)));
        assert!(!followup_status_diverged(None, Some(200)));
        // A flaky 5xx *baseline* is equally unreliable: a recovered backend
        // answering 200 must not look like a desync.
        assert!(!followup_status_diverged(Some(200), Some(503)));
        assert!(!followup_status_diverged(Some(404), Some(502)));
    }

    #[test]
    fn status_only_finding_survives_fast_non_timeout_control() {
        let threshold = 1000u128;
        // Fast 504 reproduced on the attack; stripped control answers a fast
        // 200. The status flip is the evidence — timing similarity is
        // irrelevant because no timing anomaly was ever claimed.
        let attack = info(80, Some(504), false);
        let control = |status_code: u16, is_connection_timeout: bool| ControlObservation {
            duration: Duration::from_millis(60),
            status_code: Some(status_code),
            body_length: BodyLength::exact(0),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout,
        };
        assert!(!control_indicates_false_positive(
            &attack,
            &control(200, false),
            None,
            threshold
        ));
        // Ambiguous controls still fall through to the timing rule and reject:
        // 4xx parse rejection, flapping 5xx backend, a partly-timed-out control,
        // or a control that also 504s (shape-intrinsic gateway error).
        for ambiguous in [
            control(400, false),
            control(503, false),
            control(200, true),
            control(504, false),
        ] {
            assert!(control_indicates_false_positive(
                &attack, &ambiguous, None, threshold
            ));
        }
    }

    #[test]
    fn followup_status_diverged_false_when_matching() {
        assert!(!followup_status_diverged(Some(200), Some(200)));
        assert!(!followup_status_diverged(Some(404), Some(404)));
    }

    #[test]
    fn followup_body_divergence_requires_known_non_5xx_statuses() {
        assert!(followup_body_diverged(
            Some(200),
            Some(200),
            BodyLength::exact(100),
            BodyLength::exact(32)
        ));
        assert!(!followup_body_diverged(
            Some(503),
            Some(200),
            BodyLength::exact(1000),
            BodyLength::exact(32)
        ));
        assert!(!followup_body_diverged(
            None,
            Some(200),
            BodyLength::exact(1000),
            BodyLength::exact(32)
        ));
        assert!(!followup_body_diverged(
            Some(200),
            None,
            BodyLength::exact(1000),
            BodyLength::exact(32)
        ));
    }

    #[test]
    fn second_request_signal_emitted() {
        let info = VulnerabilityInfo {
            status: "HTTP/1.1 200 OK".into(),
            status_code: Some(200),
            duration: Duration::from_millis(5),
            body_length: BodyLength::exact(500),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let followup = FollowupObservation {
            diverging: 1,
            total: 3,
            second_request: true,
        };
        let signals = collect_detection_signals(
            &info,
            Duration::from_millis(5),
            100,
            false,
            None,
            Some(&followup),
        );
        assert!(signals.iter().any(|s| s == "second_request_desync"));
        assert!(
            signals
                .iter()
                .any(|s| s.starts_with("followup_divergence:"))
        );
    }

    #[test]
    fn followup_observation_reports_divergence() {
        let f = FollowupObservation {
            diverging: 1,
            total: 3,
            second_request: false,
        };
        assert!(f.has_divergence());
        let none = FollowupObservation {
            diverging: 0,
            total: 3,
            second_request: false,
        };
        assert!(!none.has_divergence());
    }

    #[test]
    fn control_kept_when_bodies_diverge_despite_both_504() {
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 504".into(),
            status_code: Some(504),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(100),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(50),
            status_code: Some(504),
            body_length: BodyLength::exact(1000),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        // Both 504 would normally be FP, but body divergence overrides.
        assert!(!control_indicates_false_positive(
            &attack, &control, None, 1000
        ));
    }

    #[test]
    fn followup_single_flake_does_not_override_control_fp() {
        // A uniformly-slow backend (control timing ~= attack) where exactly ONE
        // of the 3 follow-up probes flaked. The control-FP rule must still fire:
        // a single flaky follow-up is not corroboration.
        let attack = VulnerabilityInfo {
            status: "HTTP/1.1 200".into(),
            status_code: Some(200),
            duration: Duration::from_millis(2000),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let control = ControlObservation {
            duration: Duration::from_millis(1900), // very similar timing
            status_code: Some(200),
            body_length: BodyLength::exact(13),
            header_fingerprint: ResponseHeaderFingerprint::default(),
            is_connection_timeout: false,
        };
        let single_flake = FollowupObservation {
            diverging: 1,
            total: 3,
            second_request: false,
        };
        assert!(
            control_indicates_false_positive(&attack, &control, Some(&single_flake), 1000),
            "one flaky follow-up must not override the control rejection"
        );
    }

    #[test]
    fn has_corroborated_divergence_requires_majority_on_main_path() {
        let one = FollowupObservation {
            diverging: 1,
            total: 3,
            second_request: false,
        };
        let two = FollowupObservation {
            diverging: 2,
            total: 3,
            second_request: false,
        };
        assert!(!one.has_corroborated_divergence(), "1/3 is not a majority");
        assert!(two.has_corroborated_divergence(), "2/3 is a majority");
        // The second-request path already reproduced across sequences, so a
        // single divergence there is corroboration enough.
        let second_req = FollowupObservation {
            diverging: 1,
            total: 3,
            second_request: true,
        };
        assert!(second_req.has_corroborated_divergence());
    }

    #[test]
    fn one_surviving_followup_is_not_corroboration() {
        let one_response = FollowupObservation {
            diverging: 1,
            total: 1,
            second_request: false,
        };
        assert!(!one_response.has_corroborated_divergence());
    }

    fn answered(response: &str, millis: u64) -> Result<CappedResponse> {
        Ok(CappedResponse {
            response: response.to_string(),
            duration: Duration::from_millis(millis),
            body_length: response_body_length(response),
            truncated: false,
            body_length_exact: true,
        })
    }

    #[test]
    fn aggregate_baseline_tolerates_partial_probe_failure() {
        // A single failed probe among successes must not discard the baseline.
        let results = vec![
            answered("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 100),
            Err(SmugglexError::Io("connection reset".into())),
            answered("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 120),
        ];
        let baseline = aggregate_baseline(results).expect("survivors should yield a baseline");
        assert_eq!(
            baseline.status_observations.len(),
            3,
            "all baseline attempts contribute a status observation"
        );
        assert_eq!(baseline.status_code, Some(200));
    }

    #[test]
    fn a_failed_baseline_sample_does_not_make_silence_expected() {
        const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        for failed in [Err(SmugglexError::Io("reset".into())), answered("", 1)] {
            let baseline = aggregate_baseline(vec![answered(OK, 1), failed, answered(OK, 1)])
                .expect("survivors should yield a baseline");
            assert!(baseline.has_seen("HTTP/1.1 200 OK"));
            assert!(!baseline.has_seen("HTTP/1.1 403 Forbidden"));
            assert!(!baseline.has_seen(""));
        }
        // A target that never sent a status has not changed when it still does not.
        let baseline = aggregate_baseline(vec![answered("hello", 1), answered("hello", 1)])
            .expect("samples should yield a baseline");
        assert!(baseline.has_seen("hello"));
        assert!(!baseline.has_seen(""));
    }

    #[test]
    fn aggregate_baseline_errors_only_when_all_probes_fail() {
        let results = vec![
            Err(SmugglexError::Io("reset".into())),
            Err(SmugglexError::Timeout("timed out".into())),
        ];
        assert!(
            aggregate_baseline(results).is_err(),
            "no surviving samples → error"
        );
    }

    #[test]
    fn aggregate_baseline_ignores_a_last_sample_outlier() {
        let results = vec![
            answered("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhey", 100),
            answered("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhey", 120),
            answered(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 64\r\n\r\nerror body",
                130,
            ),
        ];
        let baseline = aggregate_baseline(results).expect("successful samples yield a baseline");
        assert_eq!(baseline.status_code, Some(200));
        assert_eq!(baseline.body_length, BodyLength::exact(3));
        assert_eq!(baseline.status, "HTTP/1.1 200 OK");
    }

    #[test]
    fn aggregate_baseline_prefers_known_status_on_a_tie() {
        let results = vec![
            answered("malformed response", 10),
            answered("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhey", 20),
        ];
        let baseline = aggregate_baseline(results).expect("successful samples yield a baseline");
        assert_eq!(baseline.status_code, Some(200));
        assert_eq!(baseline.status, "HTTP/1.1 200 OK");
        assert_eq!(baseline.body_length, BodyLength::exact(3));
    }

    #[test]
    fn response_body_length_excludes_chunk_framing() {
        let chunked =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let with_trailer = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trace: 1\r\n\r\n";
        assert_eq!(response_body_length(chunked), 5);
        assert_eq!(response_body_length(with_trailer), 5);
    }
}
