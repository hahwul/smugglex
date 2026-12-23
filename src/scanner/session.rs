//! What the checks of one target learn from each other.
//!
//! Checks run one after another against the same target, so whatever one of them
//! finds out holds for the next: how the target normally answers, which headers
//! make it stall, which desync is already proven, and whether it still talks to
//! the scanner at all.

use super::{
    CheckParams, HEADER_REACTIVE_LIMIT, TimingContext, VulnerabilityInfo, build_aligned_control,
    establish_timing_context, find_bytes, header_line_contains_transfer_encoding, is_cl_te_check,
    is_content_length_header_name, is_te_cl_check, is_transfer_encoding_header_name,
    normalized_header_name, payload_authority, payload_method, send_probe, strands_bytes,
};
use crate::error::Result;
use crate::payloads::{ProbeDirection, format_cookies, format_custom_headers};
use std::collections::HashSet;
use std::time::Duration;

/// Consecutive probes refused in the same way before the baseline request is
/// repeated to find out whether the target still answers it.
///
/// The probes never decide that the target is blocking, the baseline request does,
/// so a low number risks no more than a GET and a high one only delays the stop.
/// Five is the lowest number that costs a healthy target nothing: a strict server
/// hangs up on broken chunk data, and `te-te` sends it four such probes in a row.
pub const BLOCK_STREAK: usize = 5;
/// Probes that have to pass after a baseline request that was answered normally
/// before another refused streak repeats it. A WAF that refuses every probe but
/// nothing else adds one GET per this many probes.
pub const BLOCK_RECHECK_INTERVAL: usize = 20;
/// Pause before the baseline request is repeated a second time. Longer than the
/// common one-second rate-limit window and a quick upstream restart, so only a
/// lasting change stops the scan.
pub const BLOCK_RECHECK_PAUSE: Duration = Duration::from_secs(2);
/// Diagnostic of the check during which the target stopped answering normally,
/// and the reason given for every check skipped after it.
pub const BLOCKED: &str = "blocked_or_rate_limited";

/// How a target turned a probe down without evaluating it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// 403, 429 or 503 where the baseline gets something else.
    Status(u16),
    /// Connection refused, reset, or closed without an answer.
    Connection,
}

/// Decides when a run of refused probes is worth one baseline request.
#[derive(Debug, Default)]
struct BlockMonitor {
    last: Option<Refusal>,
    /// Consecutive probes that ended in `last` since the last baseline request.
    streak: usize,
    /// Probes left until the baseline request may be repeated again.
    cooldown: usize,
    /// How the baseline request was answered when the target was found to block.
    blocked: Option<String>,
}

impl BlockMonitor {
    fn record(&mut self, refusal: Option<Refusal>) {
        self.cooldown = self.cooldown.saturating_sub(1);
        self.streak = match refusal {
            None => 0,
            Some(_) if refusal == self.last => self.streak + 1,
            Some(_) => 1,
        };
        self.last = refusal;
    }

    /// The baseline request was answered as always.
    fn clear(&mut self) {
        self.streak = 0;
        self.cooldown = BLOCK_RECHECK_INTERVAL;
    }
}

/// What a baseline depends on besides the target itself.
#[derive(Debug, PartialEq, Eq)]
struct BaselineKey {
    path: String,
    method: String,
    authority: String,
    count: usize,
}

impl BaselineKey {
    fn of(params: &CheckParams<'_>) -> Self {
        let first = params.attack_requests.first();
        Self {
            path: params.path.to_string(),
            method: first.map_or_else(|| "GET".to_string(), |payload| payload_method(payload)),
            authority: first
                .and_then(|payload| payload_authority(payload))
                .unwrap_or(params.host)
                .to_string(),
            count: params.baseline_count.max(1),
        }
    }
}

/// State shared by all checks of one target. Create one per target and pass it to
/// every [`run_checks_for_type_in_session`](super::run_checks_for_type_in_session)
/// call; it must not be reused for another target.
#[derive(Debug)]
pub struct ScanSession {
    /// Header lines of the user that also belong in a well-formed request.
    request_headers: String,
    /// Keep testing a direction that is already confirmed.
    thorough: bool,
    /// False when there is only one check, which has nobody to share with.
    shared: bool,
    timing: Option<(BaselineKey, TimingContext)>,
    confirmed: Option<ProbeDirection>,
    /// Transfer-Encoding header lines, as sent, on which the target stalls
    /// whatever the body looks like.
    reactive_te_lines: HashSet<Vec<u8>>,
    /// A check gave up on Transfer-Encoding probes because of such stalls.
    te_abandoned: bool,
    monitor: BlockMonitor,
}

impl ScanSession {
    /// `custom_headers` and `cookies` are the ones the probes carry; the baseline
    /// and follow-up requests need them too, or an authenticated route is compared
    /// with its login page. `thorough` keeps payloads that only repeat a finding.
    pub fn new(custom_headers: &[String], cookies: &[String], thorough: bool) -> Self {
        Self {
            request_headers: ordinary_headers(custom_headers, cookies),
            thorough,
            shared: true,
            timing: None,
            confirmed: None,
            reactive_te_lines: HashSet::new(),
            te_abandoned: false,
            monitor: BlockMonitor::default(),
        }
    }

    /// Session of a check that runs on its own. Without later checks there is
    /// nothing to stop or to skip, so block detection stays off.
    pub(crate) fn standalone(confirmed: Option<ProbeDirection>) -> Self {
        Self {
            shared: false,
            confirmed,
            ..Self::new(&[], &[], true)
        }
    }

    pub(super) fn is_shared(&self) -> bool {
        self.shared
    }

    /// Whether the target stopped answering normally. Nothing more is sent then.
    pub fn is_blocked(&self) -> bool {
        self.monitor.blocked.is_some()
    }

    /// Remember that the target answers an ordinary request with `answer` now.
    pub(crate) fn record_block(&mut self, answer: String) {
        self.monitor.blocked = Some(answer);
    }

    /// Whether the scan is to repeat what other checks have covered.
    pub(crate) fn is_thorough(&self) -> bool {
        self.thorough
    }

    /// What a blocking target answers to the baseline request, for the user.
    pub fn block_reason(&self) -> Option<&str> {
        self.monitor.blocked.as_deref()
    }

    /// Desync direction `cl-te` or `te-cl` has confirmed.
    pub fn confirmed_direction(&self) -> Option<ProbeDirection> {
        self.confirmed
    }

    /// Remember that `check_name` found a vulnerability. Only `cl-te` and `te-cl`
    /// settle a direction: `te-te` needs its obfuscation to desync the target.
    pub fn record_finding(&mut self, check_name: &str) {
        if is_cl_te_check(check_name) {
            self.confirmed = Some(ProbeDirection::ClTe);
        } else if is_te_cl_check(check_name) {
            self.confirmed = Some(ProbeDirection::TeCl);
        }
    }

    /// True for a payload that must not or need not be sent to a target with a
    /// confirmed desync: it would strand bytes on the back-end connection, or it
    /// only proves the same desync again. The latter is still sent on a thorough
    /// scan, which lists every technique that works.
    pub fn withholds(&self, payload: &[u8]) -> bool {
        self.confirmed.is_some_and(|confirmed| {
            strands_bytes(payload, confirmed)
                || (!self.thorough
                    && build_aligned_control(payload)
                        .is_some_and(|aligned| aligned.direction == confirmed))
        })
    }

    /// Timing context for a check, and whether an earlier check measured it.
    ///
    /// The thresholds derived from a baseline depend on nothing but the baseline,
    /// so they are shared with it. The higher threshold `check_paired_payload`
    /// learns on a slow-body route is not: one hiccup during two consecutive
    /// requests is enough to raise it, and sharing it would hide a back-end that
    /// times out faster from the rest of the scan instead of the rest of one
    /// check. Learning it again costs two requests per check, on such routes only.
    pub(super) async fn timing_context(
        &mut self,
        params: &CheckParams<'_>,
    ) -> Result<(TimingContext, bool)> {
        let key = BaselineKey::of(params);
        if let Some((known, timing)) = &self.timing
            && *known == key
        {
            return Ok((timing.clone(), true));
        }
        let timing = self.measure(params).await?;
        self.share(params, &timing);
        Ok((timing, false))
    }

    /// Measure a baseline for `params` without looking at the shared one.
    pub(super) async fn measure(&self, params: &CheckParams<'_>) -> Result<TimingContext> {
        let key = BaselineKey::of(params);
        establish_timing_context(params, &key.method, &key.authority, &self.request_headers).await
    }

    /// Offer a baseline to later checks. A noisy one, or one without a
    /// representative status, says too little about the target to judge a whole
    /// scan by, so the next check measures its own.
    pub(super) fn share(&mut self, params: &CheckParams<'_>, timing: &TimingContext) {
        let representative = !timing.baseline_noisy && timing.baseline.status_code.is_some();
        self.timing = representative.then(|| (BaselineKey::of(params), timing.clone()));
    }

    /// Whether `payload` carries exactly the Transfer-Encoding line(s) of an
    /// earlier probe on which the target stalled together with its control.
    pub(crate) fn is_header_reactive(&self, payload: &[u8]) -> bool {
        !self.reactive_te_lines.is_empty()
            && transfer_encoding_lines(payload)
                .is_some_and(|lines| self.reactive_te_lines.contains(&lines))
    }

    pub(crate) fn record_header_reactive(&mut self, payload: &[u8]) {
        self.reactive_te_lines
            .extend(transfer_encoding_lines(payload));
    }

    /// Header-reactive stalls after which a check gives up on Transfer-Encoding
    /// probes. One is enough once an earlier check has seen the pattern.
    pub(crate) fn header_reactive_limit(&self) -> usize {
        if self.te_abandoned {
            1
        } else {
            HEADER_REACTIVE_LIMIT
        }
    }

    pub(crate) fn abandon_transfer_encoding(&mut self) {
        self.te_abandoned = true;
    }

    /// Take note of how a probe ended. Returns true when the target may have
    /// started to block the scan and [`Self::confirm_block`] should find out.
    pub(super) fn record_probe(&mut self, refusal: Option<Refusal>) -> bool {
        self.monitor.record(refusal);
        self.refused_streak() && self.recheck_allowed()
    }

    /// Whether the latest probes were all refused and no baseline request has
    /// explained it yet.
    pub(super) fn refused_streak(&self) -> bool {
        self.monitor.streak >= BLOCK_STREAK
    }

    /// Whether enough probes have passed since the last repeated baseline request.
    pub(super) fn recheck_allowed(&self) -> bool {
        self.monitor.cooldown == 0
    }

    /// Repeat the baseline GET, and once more after a pause if it is not answered
    /// as before. Returns true, and marks the target as blocked, when neither is.
    pub(super) async fn confirm_block(
        &mut self,
        params: &CheckParams<'_>,
        timing: &TimingContext,
    ) -> bool {
        if !self.shared {
            return false;
        }
        let delay = Duration::from_millis(params.delay);
        let mut changed = None;
        for pause in [delay, delay.max(BLOCK_RECHECK_PAUSE)] {
            tokio::time::sleep(pause).await;
            changed = changed_answer(params, timing).await;
            if changed.is_none() {
                self.monitor.clear();
                break;
            }
        }
        self.monitor.blocked = changed;
        self.is_blocked()
    }
}

/// Send the baseline GET again. Returns how it was answered if none of the
/// baseline samples was answered that way.
async fn changed_answer(params: &CheckParams<'_>, timing: &TimingContext) -> Option<String> {
    let answer = send_probe(
        params.host,
        params.port,
        timing.baseline_request.as_bytes(),
        params.timeout,
        params.verbose,
        params.use_tls,
    )
    .await;
    let status_line = match &answer {
        Ok(answer) => answer.response.lines().next().unwrap_or_default(),
        Err(error) => return Some(error.to_string()),
    };
    match status_line {
        _ if timing.baseline.has_seen(status_line) => None,
        "" => Some("connection closed without an answer".to_string()),
        status_line => Some(status_line.to_string()),
    }
}

/// How the target refused a probe, or `None` when it dealt with it. A stall is no
/// refusal: the aligned control explains it.
pub(super) fn refusal(
    outcome: &Result<VulnerabilityInfo>,
    timing: &TimingContext,
) -> Option<Refusal> {
    let Ok(info) = outcome else {
        return Some(Refusal::Connection);
    };
    if info.status.is_empty() {
        return Some(Refusal::Connection);
    }
    status_refusal(Some(info.status_code?), timing)
}

/// [`refusal`] for the status of an answer, `None` if there was no answer.
pub(super) fn status_refusal(status: Option<u16>, timing: &TimingContext) -> Option<Refusal> {
    let Some(code) = status else {
        return Some(Refusal::Connection);
    };
    if !matches!(code, 403 | 429 | 503) {
        return None;
    }
    let expected = [
        &timing.baseline.status_observations,
        &timing.attack_status_observations,
    ]
    .into_iter()
    .any(|observations| observations.contains(&Some(code)));
    (!expected).then_some(Refusal::Status(code))
}

/// The user's headers and cookies as header lines for a well-formed request. The
/// headers that frame a request or name its target are left out: the scanner sets
/// its own, and a second one would make the request ambiguous.
pub(crate) fn ordinary_headers(custom_headers: &[String], cookies: &[String]) -> String {
    let kept: Vec<String> = custom_headers
        .iter()
        .filter(|header| {
            let name = header.split(':').next().unwrap_or_default();
            !(is_transfer_encoding_header_name(name)
                || is_content_length_header_name(name)
                || matches!(normalized_header_name(name).as_str(), "connection" | "host"))
        })
        .cloned()
        .collect();
    format_custom_headers(&kept) + &format_cookies(cookies)
}

/// The raw Transfer-Encoding header line(s) of a request with their continuation
/// lines, or `None` when it has none. Lines end at CRLF only, so an obfuscation
/// built on a bare CR or LF keeps the bytes that set it apart.
pub(crate) fn transfer_encoding_lines(payload: &[u8]) -> Option<Vec<u8>> {
    let head = &payload[..find_bytes(payload, b"\r\n\r\n").unwrap_or(payload.len())];
    let mut lines = Vec::new();
    let mut rest = head;
    let mut is_request_line = true;
    let mut continues = false;
    while !rest.is_empty() {
        let end = find_bytes(rest, b"\r\n").unwrap_or(rest.len());
        let line = &rest[..end];
        rest = rest.get(end + 2..).unwrap_or_default();
        if std::mem::take(&mut is_request_line) {
            continue;
        }
        continues = line
            .split(|&byte| byte == b'\n')
            .any(|part| header_line_contains_transfer_encoding(&String::from_utf8_lossy(part)))
            || (continues && line.starts_with(b" "))
            || (continues && line.starts_with(b"\t"));
        if continues {
            lines.extend_from_slice(line);
            lines.extend_from_slice(b"\r\n");
        }
    }
    (!lines.is_empty()).then_some(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payloads::{
        PayloadTier, get_cl_edge_case_payloads, get_cl_te_payloads, get_te_cl_payloads,
        get_te_header_variations, get_te_te_payloads_for,
    };

    const HOST: &str = "h.test";

    #[test]
    fn te_lines_identify_a_technique_in_both_directions() {
        let cl_te = get_cl_te_payloads("/", HOST, "POST", &[], &[]);
        let te_cl = get_te_cl_payloads("/", HOST, "POST", &[], &[]);
        for (variation, (cl_te, te_cl)) in get_te_header_variations()
            .iter()
            .zip(cl_te.iter().zip(&te_cl))
        {
            let lines = transfer_encoding_lines(cl_te);
            assert_eq!(lines, transfer_encoding_lines(te_cl), "{variation:?}");
            if let Some(lines) = lines {
                // Header lines in front of the obfuscated one are not part of it.
                assert!(
                    variation.ends_with(&lines[..lines.len() - 2]),
                    "{variation:?} became {lines:?}"
                );
            }
        }
    }

    #[test]
    fn te_lines_keep_what_sets_an_obfuscation_apart() {
        let lines = |te: &str| {
            transfer_encoding_lines(
                format!("POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\n{te}\r\n\r\nbody")
                    .as_bytes(),
            )
        };
        let plain = lines("Transfer-Encoding: chunked").unwrap();
        assert_eq!(plain, b"Transfer-Encoding: chunked\r\n");
        for other in [
            "Foo: bar\nTransfer-Encoding: chunked",
            "Foo: bar\rTransfer-Encoding: chunked",
            "Transfer-Encoding:\r\n chunked",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity",
        ] {
            assert_ne!(lines(other).unwrap(), plain, "{other:?}");
        }
        assert_eq!(lines("X: y"), None);
        assert_eq!(lines("X-Transfer-Encoding: chunked"), None);
        // A path is no header.
        assert_eq!(
            transfer_encoding_lines(b"GET /Transfer-Encoding: HTTP/1.1\r\nHost: h\r\n\r\n"),
            None
        );
    }

    #[test]
    fn reactive_lines_cover_the_same_lines_only() {
        let mut session = ScanSession::new(&[], &[], false);
        let cl_te = get_cl_te_payloads("/", HOST, "POST", &[], &[]);
        let te_cl = get_te_cl_payloads("/", HOST, "POST", &[], &[]);
        session.record_header_reactive(&cl_te[0]);
        assert!(session.is_header_reactive(&te_cl[0]));
        assert!(!session.is_header_reactive(&te_cl[1]));
        // Two lines are another technique, even if one of them is known.
        let te_te = get_te_te_payloads_for(PayloadTier::Core, "/", HOST, "POST", &[], &[]);
        assert!(!te_te.iter().any(|p| session.is_header_reactive(p)));
        for payload in get_cl_edge_case_payloads("/", HOST, "POST", &[], &[]) {
            assert_eq!(
                session.is_header_reactive(payload.as_bytes()),
                payload.contains("Transfer-Encoding: chunked"),
                "{payload:?}"
            );
        }
        // A payload without the header leaves nothing to remember.
        session.record_header_reactive(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(session.reactive_te_lines.len(), 1);
    }

    #[test]
    fn confirmed_direction_withholds_repeats_unless_thorough() {
        let te_te = get_te_te_payloads_for(PayloadTier::Core, "/", HOST, "POST", &[], &[]);
        let (cl_te_pass, te_cl_pass) = te_te.split_at(te_te.len() / 2);
        for (check, thorough, cl_te_withheld, te_cl_withheld) in [
            ("cl-te", false, true, true),
            // The TE.CL pass would strand bytes on a CL.TE target.
            ("cl-te", true, false, true),
            // Neither pass strands anything on a TE.CL target.
            ("te-cl", false, false, true),
            ("te-cl", true, false, false),
            ("te-te", false, false, false),
        ] {
            let mut session = ScanSession::new(&[], &[], thorough);
            session.record_finding(check);
            for (pass, withheld) in [(cl_te_pass, cl_te_withheld), (te_cl_pass, te_cl_withheld)] {
                assert!(
                    pass.iter().all(|p| session.withholds(p) == withheld),
                    "{check}, thorough: {thorough}"
                );
            }
            assert!(!session.withholds(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"));
        }
    }

    #[test]
    fn ordinary_headers_drop_framing_and_target() {
        let headers: Vec<String> = [
            "Authorization: Bearer t",
            "content-length: 5",
            "Transfer-Encoding: chunked",
            "Connection: keep-alive",
            "HOST: other",
            "X-Forwarded-Host: kept",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            ordinary_headers(&headers, &["a=1".to_string(), "b=2".to_string()]),
            "Authorization: Bearer t\r\nX-Forwarded-Host: kept\r\nCookie: a=1; b=2\r\n"
        );
        assert_eq!(ordinary_headers(&[], &[]), "");
    }

    #[test]
    fn only_an_unbroken_streak_of_one_refusal_counts() {
        let forbidden = Some(Refusal::Status(403));
        let mut session = ScanSession::new(&[], &[], false);
        let mut due = |refusals: &[Option<Refusal>]| {
            refusals
                .iter()
                .map(|refusal| session.record_probe(*refusal))
                .collect::<Vec<_>>()
        };
        assert_eq!(due(&[forbidden; 5]), [false, false, false, false, true]);
        assert_eq!(due(&[None]), [false]);
        assert_eq!(due(&[forbidden; 4]), [false; 4]);
        assert_eq!(due(&[Some(Refusal::Status(429)); 4]), [false; 4]);
        assert_eq!(due(&[Some(Refusal::Connection); 4]), [false; 4]);
    }

    #[test]
    fn a_target_that_refuses_probes_only_is_rechecked_rarely() {
        let mut session = ScanSession::new(&[], &[], false);
        let mut rechecks = Vec::new();
        for probe in 1..=100 {
            if session.record_probe(Some(Refusal::Status(403))) {
                rechecks.push(probe);
                session.monitor.clear();
            }
        }
        assert_eq!(rechecks, [5, 25, 45, 65, 85]);
    }
}
