//! Finds header lines that one hop of the target reads and another one misses,
//! without waiting for anything to time out.
//!
//! A canary is a header line that changes the answer when a server reads it, like
//! a second, invalid `Host`. It is sent in four shapes:
//!
//! |              | plain line | masked line |
//! |--------------|------------|-------------|
//! | real name    | `P`        | `hP`        |
//! | misspelled   | `M`        | `hM`        |
//!
//! A single server either reads the masked canary, so that `hP` equals `P`, or
//! misses it, so that `hP` equals `hM`. An answer that equals neither comes from
//! two parsers that disagreed. `hM` has to equal `M`: the mask then changes
//! nothing by itself.
//!
//! No request has a body or declares one, so whichever hop is wrong, nothing is
//! left on a connection that other users share.
//!
//! Reference: <https://portswigger.net/research/http1-must-die>

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use chrono::Utc;

use super::ParserDiscrepancyParams;
use crate::error::SmugglexError;
use crate::http::{DEFAULT_BODY_CAP, send_request_capped};
use crate::model::{CheckResult, Confidence};
use crate::scanner::{
    BLOCK_RECHECK_PAUSE, BLOCKED, ScanSession, TARGET_STATE_CHANGED, ordinary_headers,
};
use crate::utils::parse_status_code;

/// Diagnostic of a target that does not even answer an ordinary request.
pub(super) const NO_RESPONSE: &str = "parser_baseline_no_response";

/// Diagnostic of a target that lets the requests of this check time out.
const TIMEOUTS: &str = "early_termination:timeouts";

/// Times all four shapes are repeated before a discrepancy is reported.
const CONFIRMATION_ROUNDS: usize = 3;
/// Candidates that may fail the confirmation before the target counts as too
/// unstable to compare answers at all.
const MAX_UNSTABLE: usize = 2;
/// Requests that may run into the timeout before the check gives up.
const MAX_TIMEOUTS: usize = 2;

/// Statuses with which a filter or an overloaded server turns a request down.
const REFUSAL_STATUSES: [u16; 7] = [403, 406, 408, 429, 503, 504, 999];
/// Statuses that depend on load or timing, so a control must not have them.
const TRANSIENT_STATUSES: [u16; 3] = [408, 429, 504];
/// Response headers only a WAF adds, and only when it steps in.
const WAF_MARKERS: [&str; 3] = ["cf-mitigated", "x-amzn-waf-action", "x-sucuri-block"];

/// A header line that a server answers differently when it reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Canary {
    /// A second, invalid `Host` behind the real one.
    ExtraHost,
    /// `Content-Length: Z` behind `Content-Length: 0`.
    ExtraLength,
    /// The only `Host` of the request, with its valid value.
    OnlyHost,
}

impl Canary {
    const ALL: [Self; 3] = [Self::ExtraHost, Self::ExtraLength, Self::OnlyHost];

    fn label(self) -> &'static str {
        match self {
            Self::ExtraHost => "extra-host",
            Self::ExtraLength => "extra-content-length",
            Self::OnlyHost => "only-host",
        }
    }

    /// The shape of this canary that is an ordinary request: a valid one, with at
    /// most an unknown header added.
    fn ordinary_shape(self) -> Shape {
        match self {
            Self::ExtraHost | Self::ExtraLength => Shape::Misspelled,
            Self::OnlyHost => Shape::Plain,
        }
    }
}

/// How a header line is masked. Each one is accepted by some parsers, rejected by
/// some, and read as a different or no header by others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Technique {
    SpaceBeforeColon,
    TabBeforeColon,
    /// The value follows on a continuation line (obs-fold).
    FoldedValue,
    /// Behind a header it may be read as a continuation of.
    LeadingSpace,
    /// `Connection` names the header, so a proxy removes it when it forwards.
    HopByHop,
}

impl Technique {
    const ALL: [Self; 5] = [
        Self::SpaceBeforeColon,
        Self::TabBeforeColon,
        Self::FoldedValue,
        Self::LeadingSpace,
        Self::HopByHop,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::SpaceBeforeColon => "space-before-colon",
            Self::TabBeforeColon => "tab-before-colon",
            Self::FoldedValue => "folded-value",
            Self::LeadingSpace => "leading-space",
            Self::HopByHop => "connection-listed",
        }
    }

    fn lines(self, name: &str, value: &str) -> String {
        match self {
            Self::SpaceBeforeColon => format!("{name} : {value}\r\n"),
            Self::TabBeforeColon => format!("{name}\t: {value}\r\n"),
            Self::FoldedValue => format!("{name}:\r\n {value}\r\n"),
            Self::LeadingSpace => format!("X-Filler: x\r\n {name}: {value}\r\n"),
            Self::HopByHop => format!("{name}: {value}\r\n"),
        }
    }
}

/// The four requests that are compared, see the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    Plain,
    Misspelled,
    Masked,
    MaskedMisspelled,
}

const SHAPES: [Shape; 4] = [
    Shape::Plain,
    Shape::Misspelled,
    Shape::Masked,
    Shape::MaskedMisspelled,
];

type Case = (Canary, Technique);

fn case_label((canary, technique): Case) -> String {
    format!("{}/{}", canary.label(), technique.label())
}

/// The cases a scan tests, limited by `--max-payloads`.
///
/// `Connection` is only tested with the one `Host`. A front-end that would remove
/// one of two headers has usually rejected the request already, and if it has not,
/// nothing tells the result from a single server that refuses the token.
fn select_cases(limit: Option<usize>) -> Vec<Case> {
    Canary::ALL
        .into_iter()
        .flat_map(|canary| {
            Technique::ALL
                .into_iter()
                .filter(move |technique| {
                    *technique != Technique::HopByHop || canary == Canary::OnlyHost
                })
                .map(move |technique| (canary, technique))
        })
        .take(limit.unwrap_or(usize::MAX))
        .collect()
}

/// Which hop probably missed the header. Only an inference: it assumes that the
/// front-end is the one that answers a request it objects to.
fn direction_hint(canary: Canary) -> &'static str {
    match canary {
        // A front-end that had seen the bad line would have answered as for `P`.
        Canary::ExtraHost | Canary::ExtraLength => "H-V",
        // A front-end that had missed its only Host would have answered as for `M`.
        Canary::OnlyHost => "V-H",
    }
}

// --------------------------------- answers ----------------------------------

/// What identifies an answer. Bodies and timing are left out: they vary between
/// two answers to the same request.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reply {
    status: u16,
    status_line: String,
    server: Option<String>,
    media_type: Option<String>,
    waf_marker: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Answer {
    Reply(Reply),
    /// The connection was refused, reset, or closed without a valid response.
    Closed,
    Timeout,
}

impl Answer {
    fn parse(response: &str) -> Self {
        let head = response
            .split_once("\r\n\r\n")
            .map_or(response, |(head, _)| head);
        let mut lines = head.lines();
        let status_line = lines.next().unwrap_or_default().trim_end();
        let Some(status) = parse_status_code(status_line) else {
            return Self::Closed;
        };
        let headers: Vec<(String, &str)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim()))
            .collect();
        let header = |wanted: &str| {
            headers
                .iter()
                .find(|(name, _)| name == wanted)
                .map(|(_, value)| value.to_string())
        };
        Self::Reply(Reply {
            status,
            status_line: status_line.to_string(),
            server: header("server"),
            media_type: header("content-type").map(|value| {
                let media_type = value.split(';').next().unwrap_or_default();
                media_type.trim().to_ascii_lowercase()
            }),
            waf_marker: WAF_MARKERS.iter().any(|marker| header(marker).is_some()),
        })
    }

    fn reply(&self) -> Option<&Reply> {
        match self {
            Self::Reply(reply) => Some(reply),
            Self::Closed | Self::Timeout => None,
        }
    }

    fn server(&self) -> Option<&str> {
        self.reply()?.server.as_deref()
    }

    /// Whether this looks like a filter, a rate limit or an overload rather than
    /// like a parser's opinion of the request.
    fn is_refusal(&self) -> bool {
        self.reply()
            .is_none_or(|reply| reply.waf_marker || REFUSAL_STATUSES.contains(&reply.status))
    }

    /// Whether masked requests can be compared with this answer to `M`.
    fn is_reference(&self) -> bool {
        self.reply()
            .is_some_and(|reply| !reply.waf_marker && !TRANSIENT_STATUSES.contains(&reply.status))
    }

    /// Same for `P`. A front-end that hangs up on, or filters, the plain canary
    /// shows as clearly as a 400 that it has seen it.
    fn is_plain_reference(&self) -> bool {
        match self {
            Self::Reply(reply) => !TRANSIENT_STATUSES.contains(&reply.status),
            Self::Closed => true,
            Self::Timeout => false,
        }
    }

    /// Equal as far as the status code and the `Server` header go.
    fn resembles(&self, other: &Self) -> bool {
        match (self.reply(), other.reply()) {
            (Some(a), Some(b)) => a.status == b.status && a.server == b.server,
            _ => self == other,
        }
    }

    fn status_line(&self) -> String {
        match self {
            Self::Reply(reply) => reply.status_line.clone(),
            other => other.to_string(),
        }
    }

    /// The status alone, for diagnostics.
    fn code(&self) -> String {
        self.reply()
            .map_or_else(|| self.to_string(), |reply| reply.status.to_string())
    }
}

impl fmt::Display for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reply = match self {
            Self::Reply(reply) => reply,
            Self::Closed => return f.write_str("no_answer"),
            Self::Timeout => return f.write_str("timeout"),
        };
        write!(f, "{}", reply.status)?;
        let details = [&reply.server, &reply.media_type];
        let details: Vec<&str> = details.into_iter().flatten().map(String::as_str).collect();
        if !details.is_empty() {
            write!(f, " ({})", details.join(", "))?;
        }
        Ok(())
    }
}

/// Whether the masked canary was treated neither as visible nor as absent,
/// although the mask is harmless.
fn is_discrepancy(plain: &Answer, misspelled: &Answer, masked: &Answer, control: &Answer) -> bool {
    control == misspelled && masked != control && masked != plain
}

/// Whether `masked` names another server than the answer to the shape that the
/// target objects to: the extra line in plain sight, or a missing `Host`. An
/// answer without a `Server` header proves nothing.
fn names_another_server(canary: Canary, [plain, misspelled, masked, _]: &[Answer; 4]) -> bool {
    let objection = match canary {
        Canary::ExtraHost | Canary::ExtraLength => plain,
        Canary::OnlyHost => misspelled,
    };
    match (objection.server(), masked.server()) {
        (Some(objecting), Some(answering)) => objecting != answering,
        _ => false,
    }
}

// --------------------------------- requests ---------------------------------

/// Builds the requests of one scan.
struct Builder<'a> {
    method: &'a str,
    path: &'a str,
    authority: &'a str,
    headers: String,
    /// Added to the query of cacheable requests, with a number per request. An
    /// answer from a cache says nothing about the back-end, and an error page the
    /// back-end returns must not be cached for other users.
    cache_buster: Option<String>,
}

impl<'a> Builder<'a> {
    fn new(params: &ParserDiscrepancyParams<'a>, authority: &'a str) -> Self {
        let cacheable = ["GET", "HEAD"]
            .iter()
            .any(|method| params.method.eq_ignore_ascii_case(method));
        Self {
            method: params.method,
            path: params.path,
            authority,
            headers: ordinary_headers(params.custom_headers, params.cookies),
            cache_buster: cacheable.then(|| format!("{:x}", Utc::now().timestamp_micros())),
        }
    }

    /// The request for `shape` of a canary. `technique` only matters to the masked
    /// shapes.
    fn shape(&self, (canary, technique): Case, shape: Shape, number: usize) -> String {
        let (name, misspelled, value) = match canary {
            Canary::ExtraHost => ("Host", "Xost", "foo/bar"),
            Canary::ExtraLength => ("Content-Length", "Xontent-Length", "Z"),
            Canary::OnlyHost => ("Host", "Xost", self.authority),
        };
        let (name, technique) = match shape {
            Shape::Plain => (name, None),
            Shape::Misspelled => (misspelled, None),
            Shape::Masked => (name, Some(technique)),
            Shape::MaskedMisspelled => (misspelled, Some(technique)),
        };
        let lines = match technique {
            Some(technique) => technique.lines(name, value),
            None => format!("{name}: {value}\r\n"),
        };
        let listed = (technique == Some(Technique::HopByHop)).then_some(name);
        self.request(canary, &lines, listed, number)
    }

    /// A request with `value` in the plain canary line.
    fn with_value(&self, canary: Canary, value: &str, number: usize) -> String {
        let name = match canary {
            Canary::ExtraHost | Canary::OnlyHost => "Host",
            Canary::ExtraLength => "Content-Length",
        };
        self.request(canary, &format!("{name}: {value}\r\n"), None, number)
    }

    fn request(&self, canary: Canary, lines: &str, listed: Option<&str>, number: usize) -> String {
        let mut request = format!("{} {}", self.method, self.path);
        if let Some(nonce) = &self.cache_buster {
            let separator = if self.path.contains('?') { '&' } else { '?' };
            request.push_str(&format!("{separator}smugglex={nonce}{number}"));
        }
        request.push_str(" HTTP/1.1\r\n");
        if canary != Canary::OnlyHost {
            request.push_str(&format!("Host: {}\r\n", self.authority));
        }
        request.push_str("Content-Length: 0\r\n");
        request.push_str(&self.headers);
        request.push_str("Connection: close");
        if let Some(name) = listed {
            request.push_str(&format!(", {name}"));
        }
        request.push_str("\r\n");
        request.push_str(lines);
        request.push_str("\r\n");
        request
    }
}

// ----------------------------------- check ----------------------------------

/// What the header phase found out.
pub(super) struct Outcome {
    /// Cases that count towards `--max-payloads`.
    pub cases: usize,
    /// Nothing more should be sent to this target.
    pub stopped: bool,
    pub result: CheckResult,
}

/// Compare how the target reads masked headers.
pub(super) async fn run(
    params: &ParserDiscrepancyParams<'_>,
    authority: &str,
    session: &mut ScanSession,
) -> Outcome {
    let cases = select_cases(params.max_payloads);
    let mut check = HeaderCheck {
        params,
        builder: Builder::new(params, authority),
        total: cases.len(),
        sent: 0,
        timeouts: 0,
        unstable: 0,
        last: (String::new(), Duration::ZERO),
        ordinary: Answer::Closed,
        rejected: HashSet::new(),
        result: CheckResult {
            check_type: "parser-discrepancy".to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status: "no parser control response".to_string(),
            attack_status: None,
            normal_duration_ms: 0,
            attack_duration_ms: None,
            timestamp: String::new(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        },
    };
    let mut stop = check.run(&cases, session).await.err();
    if matches!(&stop, Some(Stop(Some(reason))) if reason == TIMEOUTS) {
        stop = Some(check.explain_timeouts(session).await);
    }
    let mut result = check.result;
    let stopped = stop.is_some();
    if let Some(Stop(Some(reason))) = stop {
        result.diagnostics.push(reason);
    }
    result.timestamp = Utc::now().to_rfc3339();
    Outcome {
        cases: cases.len(),
        stopped,
        result,
    }
}

/// Ends the check early, with the diagnostic that says why unless a finding does.
struct Stop(Option<String>);

impl Stop {
    fn because(reason: impl Into<String>) -> Self {
        Self(Some(reason.into()))
    }
}

struct HeaderCheck<'a> {
    params: &'a ParserDiscrepancyParams<'a>,
    builder: Builder<'a>,
    total: usize,
    sent: usize,
    timeouts: usize,
    /// Candidates that did not survive the confirmation.
    unstable: usize,
    /// The latest request and how long its answer took.
    last: (String, Duration),
    /// How the target answers an ordinary request.
    ordinary: Answer,
    /// Techniques the target objects to even on an unknown header.
    rejected: HashSet<Technique>,
    result: CheckResult,
}

impl HeaderCheck<'_> {
    async fn run(&mut self, cases: &[Case], session: &mut ScanSession) -> Result<(), Stop> {
        self.ordinary = self.ask_ordinary().await?;
        for canary in Canary::ALL {
            let cases: Vec<(usize, Case)> = cases
                .iter()
                .copied()
                .enumerate()
                .filter(|(_, (of, technique))| *of == canary && !self.rejected.contains(technique))
                .collect();
            if let Some(&(_, first)) = cases.first() {
                self.test_canary(first, &cases, session).await?;
            }
        }
        Ok(())
    }

    /// Establish the ordinary answer: `M` of the first canary.
    async fn ask_ordinary(&mut self) -> Result<Answer, Stop> {
        let mut answer = self.ordinary_request().await?;
        if answer.reply().is_none() {
            answer = self.ordinary_request().await?;
        }
        self.result.normal_duration_ms = self.last.1.as_millis() as u64;
        let Some(reply) = answer.reply() else {
            return Err(Stop::because(NO_RESPONSE));
        };
        self.result.normal_status = reply.status_line.clone();
        if !answer.is_reference() || reply.status == 503 {
            return Err(Stop::because(format!(
                "ordinary_request_refused:{}",
                answer.code()
            )));
        }
        Ok(answer)
    }

    async fn ordinary_request(&mut self) -> Result<Answer, Stop> {
        let any = (Canary::ExtraHost, Technique::SpaceBeforeColon);
        self.ask(any, Shape::Misspelled).await
    }

    /// Test one canary. `first` stands for all its cases where the technique does
    /// not matter.
    async fn test_canary(
        &mut self,
        first: Case,
        cases: &[(usize, Case)],
        session: &mut ScanSession,
    ) -> Result<(), Stop> {
        let canary = first.0;
        let misspelled = match canary {
            Canary::ExtraHost => self.ordinary.clone(),
            _ => self.ask(first, Shape::Misspelled).await?,
        };
        let plain = self.ask(first, Shape::Plain).await?;

        let ordinary = match canary.ordinary_shape() {
            Shape::Plain => &plain,
            _ => &misspelled,
        };
        if *ordinary != self.ordinary {
            let found = ordinary.code();
            self.expect_ordinary(session).await?;
            self.note(format!("control_unusable:{}={found}", canary.label()));
            return Ok(());
        }
        for (answer, usable) in [
            (&misspelled, misspelled.is_reference()),
            (&plain, plain.is_plain_reference()),
        ] {
            if !usable {
                let found = answer.code();
                self.note(format!("control_unusable:{}={found}", canary.label()));
                return Ok(());
            }
        }

        // Whether the latest technique got an answer that a target which changed
        // its mind about every request would give, too.
        let mut suspicious = false;
        for &(index, case) in cases {
            // The first canary asks for the control first, to find out which masks
            // the target rejects. The others only use the rest, so there the
            // control matters only next to an answer that neither `P` nor `M` got.
            let mut masked = None;
            if canary != Canary::ExtraHost {
                let answer = self.ask(case, Shape::Masked).await?;
                if answer == plain || answer == misspelled {
                    suspicious = false;
                    continue;
                }
                masked = Some((answer, self.last.clone()));
            }
            let control = self.ask(case, Shape::MaskedMisspelled).await?;
            suspicious = control != misspelled;
            if suspicious {
                self.rejected.insert(case.1);
                self.note(format!(
                    "technique_rejected:{}={}",
                    case.1.label(),
                    control.code()
                ));
                continue;
            }
            let (masked, observed) = match masked {
                Some(masked) => masked,
                None => (self.ask(case, Shape::Masked).await?, self.last.clone()),
            };
            if !is_discrepancy(&plain, &misspelled, &masked, &control) {
                continue;
            }
            suspicious = masked.is_refusal();
            if suspicious {
                self.note(format!("refused:{}={}", case_label(case), masked.code()));
                continue;
            }
            let answers = [plain.clone(), misspelled.clone(), masked, control];
            if self.confirm(case, &answers).await? {
                self.report(index, case, &answers, observed);
                return Err(Stop(None));
            }
            suspicious = true;
        }
        if suspicious {
            self.expect_ordinary(session).await?;
        }
        Ok(())
    }

    /// Rule out the other explanations of a discrepancy.
    async fn confirm(&mut self, case: Case, answers: &[Answer; 4]) -> Result<bool, Stop> {
        let masked = &answers[2];
        let (canary, technique) = case;
        // A hardened server may refuse `Connection: Host` for the name in it, which
        // the misspelled control cannot show.
        if technique == Technique::HopByHop && !names_another_server(canary, answers) {
            self.note(format!("one_server_explains:{}", case_label(case)));
            return Ok(false);
        }
        if technique == Technique::FoldedValue {
            // One parser alone can get a folded value wrong: it drops the second
            // line, or keeps the line break in the value.
            let mangled: &[&str] = match canary {
                Canary::OnlyHost => &["", "foo/bar"],
                _ => &[""],
            };
            for value in mangled {
                let request = self.builder.with_value(canary, value, self.sent);
                if self.send(request).await?.resembles(masked) {
                    self.note(format!("one_server_explains:{}", case_label(case)));
                    return Ok(false);
                }
            }
        }
        for round in 0..CONFIRMATION_ROUNDS {
            // Each round starts one shape later. In a fixed order, a load balancer
            // that alternates between two servers would give every shape the same
            // server each time.
            for offset in 0..SHAPES.len() {
                let index = (round + offset) % SHAPES.len();
                if self.ask(case, SHAPES[index]).await? != answers[index] {
                    self.note(format!("not_reproduced:{}", case_label(case)));
                    self.unstable += 1;
                    if self.unstable >= MAX_UNSTABLE {
                        return Err(Stop::because("early_termination:unstable_answers"));
                    }
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn report(
        &mut self,
        index: usize,
        case: Case,
        answers: &[Answer; 4],
        (request, duration): (String, Duration),
    ) {
        let [plain, misspelled, masked, control] = answers;
        let mut signals = vec![
            "header_visibility_mismatch".to_string(),
            format!("canary:{}", case.0.label()),
            format!("technique:{}", case.1.label()),
            format!("plain:{plain}"),
            format!("misspelled:{misspelled}"),
            format!("masked:{masked}"),
            format!("masked_misspelled:{control}"),
            format!("direction_hint:{}", direction_hint(case.0)),
            format!("reproduced:{CONFIRMATION_ROUNDS}/{CONFIRMATION_ROUNDS}"),
        ];
        if names_another_server(case.0, answers) {
            signals.push("another_server_answered".to_string());
        }
        let result = &mut self.result;
        result.vulnerable = true;
        result.confidence = Some(Confidence::Medium);
        result.payload_index = Some(index);
        result.attack_status = Some(masked.status_line());
        result.attack_duration_ms = Some(duration.as_millis() as u64);
        result.payload = Some(request);
        result.detection_signals = signals;
    }

    /// Find out whether the target still answers an ordinary request as before.
    /// Ends the check if it does not, not even after a pause.
    async fn expect_ordinary(&mut self, session: &mut ScanSession) -> Result<(), Stop> {
        let mut answer = self.ordinary_request().await?;
        if answer != self.ordinary {
            tokio::time::sleep(BLOCK_RECHECK_PAUSE).await;
            answer = self.ordinary_request().await?;
        }
        if answer == self.ordinary {
            return Ok(());
        }
        if answer.is_refusal() {
            session.record_block(answer.status_line());
            return Err(Stop::because(BLOCKED));
        }
        Err(Stop::because(TARGET_STATE_CHANGED))
    }

    /// Too many requests timed out. Find out whether ordinary ones do as well by
    /// now, since a silent block looks the same as a mask the target stalls on.
    async fn explain_timeouts(&mut self, session: &mut ScanSession) -> Stop {
        self.timeouts = 0;
        match self.ordinary_request().await {
            Ok(answer) if answer != self.ordinary && answer.is_refusal() => {
                session.record_block(answer.status_line());
                Stop::because(BLOCKED)
            }
            Ok(_) => Stop::because(TIMEOUTS),
            Err(stop) => stop,
        }
    }

    async fn ask(&mut self, case: Case, shape: Shape) -> Result<Answer, Stop> {
        let request = self.builder.shape(case, shape, self.sent);
        self.send(request).await
    }

    async fn send(&mut self, request: String) -> Result<Answer, Stop> {
        let params = self.params;
        if params.delay > 0 && self.sent > 0 {
            tokio::time::sleep(Duration::from_millis(params.delay)).await;
        }
        self.sent += 1;
        if !params.verbose {
            params.pb.set_message(format!(
                "[{}/{}] checking parser-discrepancy ({} header cases, request {})",
                params.current_check, params.total_checks, self.total, self.sent
            ));
        }
        let response = send_request_capped(
            params.host,
            params.port,
            request.as_bytes(),
            params.timeout,
            params.verbose,
            params.use_tls,
            DEFAULT_BODY_CAP,
        )
        .await;
        let duration = response.as_ref().map_or(Duration::ZERO, |r| r.duration);
        self.last = (request, duration);
        match response {
            Ok(response) => Ok(Answer::parse(&response.response)),
            Err(SmugglexError::Timeout(_)) => {
                self.timeouts += 1;
                // The first request decides whether the target is reachable.
                if self.timeouts >= MAX_TIMEOUTS && self.ordinary.reply().is_some() {
                    return Err(Stop::because(TIMEOUTS));
                }
                Ok(Answer::Timeout)
            }
            Err(_) => Ok(Answer::Closed),
        }
    }

    fn note(&mut self, diagnostic: String) {
        self.result.diagnostics.push(diagnostic);
    }
}

#[cfg(test)]
mod tests;
