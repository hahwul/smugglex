//! Same-connection desynchronization probes.
//!
//! The payload-string checks in `scanner` are intentionally optimized for
//! timing anomalies on independent connections.  CL.0 is different: the
//! useful signal is what happens to the *next* request on a persistent
//! connection, so this module keeps that probe separate.
//!
//! The body of a CL.0 probe is a request head without its end. A back-end that
//! ignores `Content-Length` takes the head for the next request and completes it
//! with whatever arrives next, which is our own follow-up: one request too many
//! went in, but only one answer comes out. A complete request in the body would
//! leave a surplus answer in a shared upstream connection, and from then on
//! every user of it would get the answer meant for somebody else.

use crate::error::Result;
use crate::http::{
    ExpectContinueParams, ExpectContinueResult, KeepAliveConnection, Reply,
    expect_continue_sequence, send_request,
};
use crate::model::{CheckResult, Confidence};
use crate::payloads::{format_cookies, format_custom_headers};
use crate::scanner::{BLOCK_RECHECK_PAUSE, BLOCKED, ordinary_headers, response_body_length};
use crate::utils::parse_status_code;
use chrono::Utc;
use indicatif::ProgressBar;
use std::time::{Duration, Instant};

/// Number of repeated control/attack sequences required after the first
/// candidate.  A one-off shifted response is too easy to produce with a
/// flaky keep-alive connection or an ordinary pipelining implementation.
const CONFIRMATION_RUNS: usize = 2;

/// Sequences a CL.0 candidate has to pass after its first attack: that one's
/// control and [`CONFIRMATION_RUNS`] more pairs. The order is irregular on
/// purpose. Strict alternation runs in step with a load balancer that switches
/// between two servers, and each would then see only attacks or only controls.
/// It ends with a control, which notices a ban that started on the way.
const CONFIRMATION_STEPS: [Step; 5] = [
    Step::Control,
    Step::Control,
    Step::Attack,
    Step::Attack,
    Step::Control,
];

/// Ordinary requests a CL.0 candidate is compared with besides the baseline.
const EXTRA_BASELINES: usize = 2;

/// Shortest wait for a second answer that shows that the scanner's own
/// connection carried two requests. Slow routes get three times their baseline.
const SURPLUS_WAIT: Duration = Duration::from_secs(1);

/// Cases in a row whose follow-up got no answer on the connection of the setup
/// request after which the CL.0 check gives up.
const NOT_REUSED_LIMIT: usize = 2;

/// Body-size ratio below which two otherwise same-status responses are treated
/// as structurally different.  This mirrors the conservative threshold used
/// by the timing scanner without importing its private response helpers.
const BODY_DIVERGENCE_PCT: usize = 75;

/// Minimum body size before a size ratio is considered meaningful.
const BODY_DIVERGENCE_MIN_BYTES: usize = 32;

/// Wait for an early response after sending an Expect header, while leaving
/// enough of the caller's timeout for the body and follow-up exchange.
const ZERO_CL_EARLY_WAIT_MS: u64 = 500;

/// Parameters for the opt-in same-connection CL.0 check.
pub struct ConnectionDesyncParams<'a> {
    /// Progress bar for scan status.
    pub pb: &'a ProgressBar,
    /// Target hostname used for the TCP/TLS connection.
    pub host: &'a str,
    /// Target port.
    pub port: u16,
    /// Host/authority value placed in generated requests.
    pub authority: &'a str,
    /// Request path used by the normal follow-up request.
    pub path: &'a str,
    /// Method used by the setup request.
    pub method: &'a str,
    /// User-supplied headers copied into all requests.
    pub custom_headers: &'a [String],
    /// Cookies copied into all requests.
    pub cookies: &'a [String],
    /// Socket timeout in seconds.
    pub timeout: u64,
    /// Whether raw requests/responses should be printed.
    pub verbose: bool,
    /// Whether to use TLS.
    pub use_tls: bool,
    /// Limit the number of CL.0 cases.  The default corpus is intentionally
    /// small; this option is still honoured for consistent CLI behavior.
    pub max_payloads: Option<usize>,
    /// Delay between repeated connection sequences, in milliseconds.
    pub delay: u64,
    /// Current check number for progress output.
    pub current_check: usize,
    /// Total check count for progress output.
    pub total_checks: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Control,
    Attack,
}

/// How the setup request spells its `Content-Length`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LengthField {
    Plain,
    /// `Content-Length : N`, an unknown header name to a strict parser.
    SpaceBeforeColon,
    /// On a continuation line, thus a part of the header before it to a parser
    /// that supports line folding.
    Folded,
}

impl LengthField {
    fn line(self, length: usize) -> String {
        match self {
            Self::Plain => format!("Content-Length: {length}\r\n"),
            Self::SpaceBeforeColon => format!("Content-Length : {length}\r\n"),
            Self::Folded => format!("X-Smugglex-Fold: 1\r\n Content-Length: {length}\r\n"),
        }
    }
}

#[derive(Debug, Clone)]
struct Cl0Case {
    name: &'static str,
    length_field: LengthField,
    /// Setup request whose body is the unfinished head.
    attack: String,
    /// The same request with a blank line as its body. Any other text would
    /// corrupt the follow-up on a vulnerable target just like the attack does; a
    /// blank line in front of a request is skipped (RFC 9112 section 2.2).
    control: String,
}

/// A setup request and the follow-up sent right after its answer.
#[derive(Debug)]
struct Exchange {
    setup: Option<ResponseObservation>,
    followup: Option<ResponseObservation>,
    /// False when the follow-up had to go out on a connection of its own.
    reused: bool,
    duration: Duration,
}

/// Which server took the body for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parser {
    /// One behind the server that the scanner talks to.
    BackEnd,
    /// The one that the scanner talks to.
    FrontEnd,
    Unknown,
}

/// How an ordinary request is answered in the middle of the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetState {
    AsBefore,
    Refusing,
    Varying,
}

#[derive(Debug)]
enum Cl0Outcome {
    /// Nothing found, with a diagnostic if the case was not tested as intended.
    Clean(Option<String>),
    /// The follow-up was answered as usual, but only on a connection of its own.
    NotReused(String),
    /// Nothing the target answers from here on can be trusted.
    Stop(&'static str),
    Finding {
        shifted: ResponseObservation,
        first: Exchange,
        parser: Parser,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResponseObservation {
    status_line: String,
    status_code: Option<u16>,
    body_length: usize,
}

#[derive(Debug, Clone)]
struct ZeroClCase {
    name: &'static str,
    attack_headers: String,
    control_headers: String,
    attack_body: String,
    control_body: String,
    followup_request: String,
}

/// Run a conservative, opt-in CL.0 probe.
///
/// A clean target costs a baseline request and one setup/follow-up pair for each
/// case. Controls and repetitions are only sent for a candidate.
pub async fn run_cl0_check(params: ConnectionDesyncParams<'_>) -> Result<CheckResult> {
    params.pb.set_message(format!(
        "[{}/{}] checking cl-0",
        params.current_check, params.total_checks
    ));

    if params.max_payloads == Some(0) {
        return Ok(clean_result(
            "cl0_no_probe_cases",
            "cl-0",
            "",
            None,
            0,
            0,
            Vec::new(),
        ));
    }

    // Establish the expected response for the follow-up on a fresh
    // connection.  A missing baseline makes a shifted response impossible
    // to interpret, so it is surfaced distinctly to the caller.
    let (baseline_raw, baseline_duration) = send_request(
        params.host,
        params.port,
        &build_cl0_followup(&params, "close"),
        params.timeout,
        params.verbose,
        params.use_tls,
    )
    .await?;
    let baseline = observe_response(&baseline_raw);
    let cases = build_cases(&params, baseline.status_code);
    if baseline.status_line.is_empty() || baseline.status_code.is_none() {
        return Ok(clean_result(
            "cl0_baseline_no_response",
            "cl-0",
            &cases[0].attack,
            None,
            baseline_duration.as_millis() as u64,
            0,
            Vec::new(),
        ));
    }
    let probe = Cl0Probe {
        params: &params,
        followup: build_cl0_followup(&params, "close"),
        baseline,
        baseline_duration,
    };

    let mut diagnostics = Vec::new();
    let mut not_reused = 0;
    for (case_index, case) in cases.iter().enumerate() {
        match probe.test(case).await {
            Cl0Outcome::Clean(diagnostic) => {
                not_reused = 0;
                diagnostics.extend(diagnostic);
            }
            Cl0Outcome::NotReused(diagnostic) => {
                diagnostics.push(diagnostic);
                not_reused += 1;
                if not_reused == NOT_REUSED_LIMIT {
                    break;
                }
            }
            Cl0Outcome::Stop(reason) => {
                diagnostics.push(reason.to_string());
                break;
            }
            Cl0Outcome::Finding {
                shifted,
                first,
                parser,
            } => return Ok(probe.finding(case_index, case, &shifted, &first, parser)),
        }
    }

    let mut result = clean_result(
        "cl0_no_confirmed_response_queue_shift",
        "cl-0",
        &cases[0].attack,
        None,
        baseline_duration.as_millis() as u64,
        0,
        diagnostics,
    );
    result.normal_status = probe.baseline.status_line;
    Ok(result)
}

/// The CL.0 check of one target after its baseline is known.
struct Cl0Probe<'a> {
    params: &'a ConnectionDesyncParams<'a>,
    followup: String,
    baseline: ResponseObservation,
    baseline_duration: Duration,
}

impl Cl0Probe<'_> {
    async fn test(&self, case: &Cl0Case) -> Cl0Outcome {
        let note = |what: &str| format!("{what}:{}", case.name);
        if case.length_field != LengthField::Plain {
            // A front-end that does not know an odd spelling reads the body as a
            // second request of ours. Both hops then agree and nothing is
            // smuggled, but the plain attack below could not tell.
            match self.locate_parser(case, None).await {
                Some(Parser::BackEnd) => {}
                Some(Parser::FrontEnd) => {
                    return Cl0Outcome::Clean(Some(note("cl0_length_field_ignored")));
                }
                Some(Parser::Unknown) => {
                    return Cl0Outcome::NotReused(note("cl0_connection_not_reused"));
                }
                None => return Cl0Outcome::Clean(None),
            }
        }
        let first = match self.exchange(&case.attack).await {
            Ok(first) => first,
            Err(error) => {
                return self
                    .explained_by_target(format!("cl0_sequence_error:{}:{error}", case.name))
                    .await;
            }
        };
        let shifted = match &first.followup {
            Some(answer) if self.is_ordinary(answer) => {
                return match (&first.setup, first.reused) {
                    (Some(_), true) => Cl0Outcome::Clean(None),
                    (Some(_), false) => Cl0Outcome::NotReused(note("cl0_connection_not_reused")),
                    (None, _) => Cl0Outcome::NotReused(note("cl0_setup_unanswered")),
                };
            }
            Some(answer) if first.setup.is_some() && self.is_evidence(answer) => answer.clone(),
            _ => {
                return self.explained_by_target(note("cl0_followup_refused")).await;
            }
        };

        for _ in 0..EXTRA_BASELINES {
            self.pause().await;
            match self.target_state().await {
                TargetState::AsBefore => {}
                state => return stop(state),
            }
        }

        // A shift that reached a separate connection must have travelled through
        // one shared behind the front-end.
        let parser = if first.reused {
            self.locate_parser(case, Some(&shifted)).await
        } else {
            Some(Parser::BackEnd)
        };
        let not_reproduced = note("cl0_not_reproduced");
        let Some(parser) = parser else {
            return self.explained_by_target(not_reproduced).await;
        };
        if case.length_field != LengthField::Plain && parser != Parser::BackEnd {
            return Cl0Outcome::Clean(Some(note("cl0_length_field_ignored")));
        }

        for step in CONFIRMATION_STEPS {
            let (request, expected, diagnostic) = match step {
                Step::Control => (&case.control, &self.baseline, note("cl0_control_differs")),
                Step::Attack => (&case.attack, &shifted, not_reproduced.clone()),
            };
            let as_expected = self.exchange(request).await.is_ok_and(|exchange| {
                // A back-end that ignores the body answers the setup request the
                // same way whatever the body says. A filter that looks into it
                // does not.
                same_status(&exchange.setup, &first.setup)
                    && exchange
                        .followup
                        .is_some_and(|answer| responses_equivalent(&answer, expected))
            });
            if !as_expected {
                return self.explained_by_target(diagnostic).await;
            }
        }
        Cl0Outcome::Finding {
            shifted,
            first,
            parser,
        }
    }

    async fn pause(&self) {
        if self.params.delay > 0 {
            tokio::time::sleep(Duration::from_millis(self.params.delay)).await;
        }
    }

    async fn connect(&self) -> Result<KeepAliveConnection> {
        KeepAliveConnection::open(
            self.params.host,
            self.params.port,
            self.params.use_tls,
            Duration::from_secs(self.params.timeout),
            self.params.verbose,
        )
        .await
    }

    /// Send a setup request and, without any pause, the follow-up. If the
    /// connection does not survive the setup request, the follow-up goes out on
    /// another one: a back-end connection shared behind the front-end may hold an
    /// unfinished head by now, and the next request on it should be ours.
    async fn exchange(&self, setup: &str) -> Result<Exchange> {
        self.pause().await;
        let started = Instant::now();
        let mut connection = self.connect().await?;
        let setup = answer(connection.ask(setup).await);
        let mut followup = None;
        if setup.is_some() {
            followup = answer(connection.ask(&self.followup).await);
        }
        let reused = followup.is_some();
        if !reused {
            drop(connection);
            followup = self.followup_alone().await;
        }
        Ok(Exchange {
            setup,
            followup,
            reused,
            duration: started.elapsed(),
        })
    }

    async fn followup_alone(&self) -> Option<ResponseObservation> {
        answer(self.connect().await.ok()?.ask(&self.followup).await)
    }

    /// Find out who read the body as a request. The attack is repeated with a
    /// blank line between its body and the follow-up. To the server that holds
    /// the unfinished head, that line completes it. A front-end that consumed the
    /// body sees a blank line in front of a request and drops it (RFC 9112
    /// section 2.2), so the back-end still gets the follow-up as before.
    ///
    /// Two answers therefore mean that the scanner's own connection carried two
    /// requests, and a single one on a connection that stays open means that it
    /// did not. Both parts are sent at once: waiting in between would leave the
    /// unfinished head in a shared connection for others to run into.
    ///
    /// `shifted` is the answer that the plain attack got for its follow-up. When
    /// this runs first there is none yet, any unusual answer counts instead, and
    /// `Parser::BackEnd` only means that the case deserves the plain attack.
    ///
    /// `None` when the follow-up is answered as if nothing had happened.
    async fn locate_parser(
        &self,
        case: &Cl0Case,
        shifted: Option<&ResponseObservation>,
    ) -> Option<Parser> {
        let is_shift = |answer: &ResponseObservation| match shifted {
            Some(shifted) => responses_equivalent(answer, shifted),
            None => self.is_evidence(answer),
        };
        self.pause().await;
        if let Ok(mut connection) = self.connect().await
            && let Reply::Answer(_) = connection.ask(&case.attack).await
        {
            // Without `Connection: close`, or the end of the connection would
            // look the same in both cases.
            let followup = build_cl0_followup(self.params, "keep-alive");
            let reply = connection.ask(&format!("\r\n\r\n{followup}")).await;
            if let Reply::Answer(raw) = reply {
                let closing = announces_close(&raw);
                let first = observe_response(&raw);
                if shifted.is_none() && self.is_ordinary(&first) {
                    return None;
                }
                match connection.read_surplus(self.surplus_wait()).await {
                    Reply::Answer(second) => {
                        let second = observe_response(&second);
                        if self.is_ordinary(&second) {
                            return Some(Parser::FrontEnd);
                        }
                        // The front-end rejected the blank line on its own and
                        // went on with the follow-up.
                        if is_shift(&second) {
                            return Some(Parser::BackEnd);
                        }
                    }
                    Reply::Silent if self.is_ordinary(&first) => return None,
                    Reply::Silent if !closing && is_shift(&first) => {
                        return Some(Parser::BackEnd);
                    }
                    Reply::Silent | Reply::Closed => {}
                }
            }
        }
        // The front-end may have hung up over the blank line without forwarding
        // the follow-up, so make sure that the unfinished head is used up.
        Some(match self.followup_alone().await {
            Some(answer) if is_shift(&answer) => Parser::BackEnd,
            Some(answer) if self.is_ordinary(&answer) => Parser::Unknown,
            // The plain attack finds out what is wrong with the target.
            _ if shifted.is_none() => Parser::BackEnd,
            _ => Parser::Unknown,
        })
    }

    fn surplus_wait(&self) -> Duration {
        (self.baseline_duration * 3)
            .max(SURPLUS_WAIT)
            .min(Duration::from_secs(self.params.timeout))
    }

    fn is_ordinary(&self, answer: &ResponseObservation) -> bool {
        responses_equivalent(answer, &self.baseline)
    }

    /// Whether an answer shows that the follow-up was not read as it was sent.
    fn is_evidence(&self, answer: &ResponseObservation) -> bool {
        !is_refusal(answer) && !response_difference_signals(&self.baseline, answer).is_empty()
    }

    async fn target_state(&self) -> TargetState {
        match self.followup_alone().await {
            Some(answer) if self.is_ordinary(&answer) => TargetState::AsBefore,
            Some(answer) if !is_refusal(&answer) => TargetState::Varying,
            _ => TargetState::Refusing,
        }
    }

    /// An answer did not fit. If ordinary requests are not answered as before
    /// either, that is why, and the check cannot go on.
    async fn explained_by_target(&self, diagnostic: String) -> Cl0Outcome {
        let delay = Duration::from_millis(self.params.delay);
        let mut state = TargetState::AsBefore;
        for pause in [delay, delay.max(BLOCK_RECHECK_PAUSE)] {
            tokio::time::sleep(pause).await;
            state = self.target_state().await;
            if state != TargetState::Refusing {
                break;
            }
        }
        match state {
            TargetState::AsBefore => Cl0Outcome::Clean(Some(diagnostic)),
            state => stop(state),
        }
    }

    fn finding(
        &self,
        case_index: usize,
        case: &Cl0Case,
        shifted: &ResponseObservation,
        first: &Exchange,
        parser: Parser,
    ) -> CheckResult {
        let (confidence, parser_signal) = match parser {
            Parser::BackEnd => (Confidence::High, "cl0_parsed_by_back_end"),
            Parser::FrontEnd => (Confidence::Medium, "cl0_parsed_by_front_end"),
            Parser::Unknown => (Confidence::Medium, "cl0_parser_unknown"),
        };
        let connection_signal = if first.reused {
            "same_connection_followup"
        } else {
            "separate_connection_followup"
        };
        let mut detection_signals = vec![
            connection_signal.to_string(),
            "cl0_response_queue_shift".to_string(),
            "cl0_control_matches_baseline".to_string(),
            format!("cl0_confirmation_runs={CONFIRMATION_RUNS}"),
            parser_signal.to_string(),
        ];
        detection_signals.extend(response_difference_signals(&self.baseline, shifted));
        CheckResult {
            check_type: "cl-0".to_string(),
            vulnerable: true,
            payload_index: Some(case_index),
            normal_status: self.baseline.status_line.clone(),
            attack_status: Some(shifted.status_line.clone()),
            normal_duration_ms: self.baseline_duration.as_millis() as u64,
            attack_duration_ms: Some(first.duration.as_millis() as u64),
            timestamp: Utc::now().to_rfc3339(),
            payload: Some(format!(
                "{}\n\n-- follow-up request --\n{}",
                case.attack, self.followup
            )),
            confidence: Some(confidence),
            detection_signals,
            diagnostics: vec![format!(
                "cl0_case={}; baseline_status={}",
                case.name, self.baseline.status_line
            )],
        }
    }
}

fn stop(state: TargetState) -> Cl0Outcome {
    Cl0Outcome::Stop(match state {
        TargetState::Varying => "cl0_baseline_unstable",
        TargetState::Refusing | TargetState::AsBefore => BLOCKED,
    })
}

fn answer(reply: Reply) -> Option<ResponseObservation> {
    match reply {
        Reply::Answer(raw) => Some(observe_response(&raw)),
        Reply::Closed | Reply::Silent => None,
    }
}

/// 403, 429 and 503 come from filters and rate limits as well.
fn is_refusal(answer: &ResponseObservation) -> bool {
    matches!(answer.status_code, Some(403 | 429 | 503))
}

fn same_status(left: &Option<ResponseObservation>, right: &Option<ResponseObservation>) -> bool {
    matches!((left, right), (Some(left), Some(right)) if left.status_code == right.status_code)
}

fn announces_close(response: &str) -> bool {
    response
        .lines()
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .any(|(name, value)| {
            name.eq_ignore_ascii_case("connection") && value.trim().eq_ignore_ascii_case("close")
        })
}

/// Run a conservative, opt-in 0.CL probe.
///
/// A plain timeout is deliberately not considered a finding: 0.CL commonly
/// produces only a deadlock.  This check requires a non-100 response before
/// the body, a control sequence that behaves normally, and a reproducible
/// response change after the body and follow-up are sent.
pub async fn run_zero_cl_check(params: ConnectionDesyncParams<'_>) -> Result<CheckResult> {
    params.pb.set_message(format!(
        "[{}/{}] checking 0-cl",
        params.current_check, params.total_checks
    ));

    let cases = build_zero_cl_cases(&params);
    if cases.is_empty() {
        return Ok(clean_result(
            "zero_cl_no_probe_cases",
            "0-cl",
            "",
            None,
            0,
            0,
            Vec::new(),
        ));
    }

    let (baseline_raw, baseline_duration) = send_request(
        params.host,
        params.port,
        &cases[0].followup_request,
        params.timeout,
        params.verbose,
        params.use_tls,
    )
    .await?;
    let baseline = observe_response(&baseline_raw);
    if baseline.status_line.is_empty() || baseline.status_code.is_none() {
        return Ok(clean_result(
            "zero_cl_baseline_no_response",
            "0-cl",
            &cases[0].attack_headers,
            None,
            baseline_duration.as_millis() as u64,
            0,
            Vec::new(),
        ));
    }

    let mut diagnostics = Vec::new();
    for (case_index, case) in cases.iter().enumerate() {
        let mut reproduced = true;
        let mut last_attack: Option<ExpectContinueResult> = None;
        let mut last_signals = Vec::new();

        for run_index in 0..=CONFIRMATION_RUNS {
            if run_index > 0 && params.delay > 0 {
                tokio::time::sleep(Duration::from_millis(params.delay)).await;
            }

            let control = match expect_continue_sequence(ExpectContinueParams {
                host: params.host,
                port: params.port,
                headers: &case.control_headers,
                body: &case.control_body,
                followup: &case.followup_request,
                early_wait: Duration::from_millis(ZERO_CL_EARLY_WAIT_MS),
                timeout: params.timeout,
                verbose: params.verbose,
                use_tls: params.use_tls,
            })
            .await
            {
                Ok(observation) => observation,
                Err(error) => {
                    reproduced = false;
                    diagnostics.push(format!(
                        "zero_cl_control_sequence_error:{}:{}",
                        case.name, error
                    ));
                    break;
                }
            };
            let attack = match expect_continue_sequence(ExpectContinueParams {
                host: params.host,
                port: params.port,
                headers: &case.attack_headers,
                body: &case.attack_body,
                followup: &case.followup_request,
                early_wait: Duration::from_millis(ZERO_CL_EARLY_WAIT_MS),
                timeout: params.timeout,
                verbose: params.verbose,
                use_tls: params.use_tls,
            })
            .await
            {
                Ok(observation) => observation,
                Err(error) => {
                    reproduced = false;
                    diagnostics.push(format!(
                        "zero_cl_attack_sequence_error:{}:{}",
                        case.name, error
                    ));
                    break;
                }
            };

            let signals = zero_cl_signals(&baseline, &control, &attack);
            if signals.is_empty() {
                reproduced = false;
                diagnostics.push(format!(
                    "zero_cl_no_confirmed_queue_shift:{}:run={}",
                    case.name, run_index
                ));
                break;
            }
            last_signals = signals;
            last_attack = Some(attack);
        }

        if reproduced {
            let attack = last_attack.expect("a reproduced case has an attack observation");
            let early_response = attack
                .early_response
                .as_deref()
                .map(observe_response)
                .expect("a 0.CL finding has an early response");
            let early_status_line = early_response.status_line.clone();
            let mut detection_signals = vec![
                "expect_early_response_before_body".to_string(),
                "zero_cl_response_queue_shift".to_string(),
                "zero_cl_control_matches_baseline".to_string(),
                format!("zero_cl_confirmation_runs={}", CONFIRMATION_RUNS),
            ];
            detection_signals.extend(last_signals);
            return Ok(CheckResult {
                check_type: "0-cl".to_string(),
                vulnerable: true,
                payload_index: Some(case_index),
                normal_status: baseline.status_line.clone(),
                attack_status: Some(early_status_line.clone()),
                normal_duration_ms: baseline_duration.as_millis() as u64,
                attack_duration_ms: Some(attack.duration.as_millis() as u64),
                timestamp: Utc::now().to_rfc3339(),
                payload: Some(format!(
                    "{}{}\n\n-- follow-up request --\n{}",
                    case.attack_headers, case.attack_body, case.followup_request
                )),
                confidence: Some(Confidence::High),
                detection_signals,
                diagnostics: vec![format!(
                    "zero_cl_case={}; early_response_status={}; post_body_response_count={}",
                    case.name,
                    early_status_line,
                    attack.post_body_responses.len()
                )],
            });
        }
    }

    if diagnostics.is_empty() {
        diagnostics.push("zero_cl_no_confirmed_response_queue_shift".to_string());
    }
    let mut result = clean_result(
        "zero_cl_no_confirmed_response_queue_shift",
        "0-cl",
        &cases[0].attack_headers,
        None,
        baseline_duration.as_millis() as u64,
        0,
        diagnostics,
    );
    result.normal_status = baseline.status_line;
    Ok(result)
}

fn clean_result(
    diagnostic: &str,
    check_type: &str,
    payload: &str,
    attack_status: Option<String>,
    normal_duration_ms: u64,
    attack_duration_ms: u64,
    mut diagnostics: Vec<String>,
) -> CheckResult {
    if diagnostics.is_empty() {
        diagnostics.push(diagnostic.to_string());
    } else if !diagnostics.iter().any(|entry| entry == diagnostic) {
        diagnostics.insert(0, diagnostic.to_string());
    }
    CheckResult {
        check_type: check_type.to_string(),
        vulnerable: false,
        payload_index: None,
        normal_status: "NO_CONFIRMED_DESYNC".to_string(),
        attack_status,
        normal_duration_ms,
        attack_duration_ms: (attack_duration_ms > 0).then_some(attack_duration_ms),
        timestamp: Utc::now().to_rfc3339(),
        payload: (!payload.is_empty()).then(|| payload.to_string()),
        confidence: None,
        detection_signals: Vec::new(),
        diagnostics,
    }
}

/// The unfinished request head in the body of an attack.
///
/// It names a missing path, but a site may answer every path with the same page.
/// The head is therefore also one that hardly any server accepts, whatever the
/// application does: once the follow-up completed it, it has two `Host` headers
/// (400 from most servers), an unknown expectation (417 from Node.js, Go and
/// Apache) and a method that applications do not implement (405 or 501). All of
/// that is only judged when the head is complete; an invalid method name would be
/// rejected at once and leave the answer to a request of somebody else. PROPFIND
/// only reads, and there is nothing to read at the path.
///
/// A route that answers with 400 or 417 itself gets a plain `GET`, which stands
/// out there with its 404.
fn unfinished_head(authority: &str, baseline_status: Option<u16>) -> String {
    let path = "/smugglex-cl0-missing";
    if matches!(baseline_status, Some(400 | 417)) {
        format!("GET {path} HTTP/1.1\r\nX-Smugglex: ")
    } else {
        format!("PROPFIND {path} HTTP/1.1\r\nHost: {authority}\r\nExpect: smugglex\r\nX-Smugglex: ")
    }
}

fn build_cases(params: &ConnectionDesyncParams<'_>, baseline_status: Option<u16>) -> Vec<Cl0Case> {
    let head = unfinished_head(params.authority, baseline_status);
    // Whether a server reads the body often depends on the method, and `GET` is
    // the one that is most likely assumed to have none.
    [
        ("configured-method", params.method, LengthField::Plain),
        ("get", "GET", LengthField::Plain),
        (
            "space-before-colon",
            params.method,
            LengthField::SpaceBeforeColon,
        ),
        ("folded-line", params.method, LengthField::Folded),
    ]
    .into_iter()
    .filter(|(name, _, _)| *name != "get" || params.method != "GET")
    .take(params.max_payloads.unwrap_or(usize::MAX))
    .map(|(name, method, length_field)| Cl0Case {
        name,
        length_field,
        attack: build_setup_request(params, method, length_field, &head),
        control: build_setup_request(params, method, length_field, "\r\n"),
    })
    .collect()
}

fn build_zero_cl_cases(params: &ConnectionDesyncParams<'_>) -> Vec<ZeroClCase> {
    let inner_requests = [
        (
            "standard-expect",
            "Content-Length: {length}\r\nExpect: 100-continue",
        ),
        (
            "space-before-cl-colon",
            "Content-Length : {length}\r\nExpect: 100-continue",
        ),
        (
            "obfuscated-expect",
            "Content-Length: {length}\r\nExpect: y 100-continue",
        ),
        (
            "tab-after-cl-colon",
            "Content-Length:\t{length}\r\nExpect: 100-continue",
        ),
    ];
    let max_cases = params.max_payloads.unwrap_or(inner_requests.len());
    inner_requests
        .into_iter()
        .take(max_cases)
        .map(|(name, framing_headers)| {
            let inner = format!(
                "GET /__smugglex_0cl_probe?case={} HTTP/1.1\r\nHost: {}\r\nX-Smugglex-0CL: 1\r\n\r\n",
                name, params.authority
            );
            let control_body = "A".repeat(inner.len());
            let attack_headers = build_expect_headers(
                params,
                framing_headers.replace("{length}", &inner.len().to_string()),
            );
            let control_headers = build_expect_headers(
                params,
                framing_headers.replace("{length}", &control_body.len().to_string()),
            );
            ZeroClCase {
                name,
                attack_headers,
                control_headers,
                attack_body: inner,
                control_body,
                followup_request: build_followup_request(
                    params.path,
                    params.authority,
                    params.custom_headers,
                    params.cookies,
                ),
            }
        })
        .collect()
}

fn build_expect_headers(params: &ConnectionDesyncParams<'_>, framing_headers: String) -> String {
    let custom = format_custom_headers(params.custom_headers);
    let cookie = format_cookies(params.cookies);
    format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n{}{}Connection: keep-alive\r\nContent-Type: application/x-www-form-urlencoded\r\n{}\r\n\r\n",
        params.method, params.path, params.authority, custom, cookie, framing_headers
    )
}

fn build_setup_request(
    params: &ConnectionDesyncParams<'_>,
    method: &str,
    length_field: LengthField,
    body: &str,
) -> String {
    let headers = ordinary_headers(params.custom_headers, params.cookies);
    let content_type = if has_header(params.custom_headers, "content-type") {
        ""
    } else {
        "Content-Type: application/x-www-form-urlencoded\r\n"
    };
    format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\n{headers}{NO_CACHE}Connection: keep-alive\r\n{content_type}{}\r\n{body}",
        params.path,
        params.authority,
        length_field.line(body.len())
    )
}

fn has_header(headers: &[String], name: &str) -> bool {
    headers.iter().any(|header| {
        header
            .split_once(':')
            .is_some_and(|(candidate, _)| candidate.trim().eq_ignore_ascii_case(name))
    })
}

/// A cache must neither answer in place of the back-end nor keep an answer: on a
/// vulnerable target the one to the follow-up belongs to another request.
const NO_CACHE: &str = "Cache-Control: no-cache, no-store\r\n";

fn build_cl0_followup(params: &ConnectionDesyncParams<'_>, connection: &str) -> String {
    let headers = ordinary_headers(params.custom_headers, params.cookies);
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n{headers}{NO_CACHE}Connection: {connection}\r\nX-Smugglex-Followup: 1\r\n\r\n",
        params.path, params.authority
    )
}

fn build_followup_request(
    path: &str,
    authority: &str,
    custom_headers: &[String],
    cookies: &[String],
) -> String {
    let headers = ordinary_headers(custom_headers, cookies);
    format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\n{headers}Connection: close\r\nX-Smugglex-Followup: 1\r\n\r\n"
    )
}

fn observe_response(response: &str) -> ResponseObservation {
    let status_line = response.lines().next().unwrap_or_default().to_string();
    ResponseObservation {
        status_code: parse_status_code(&status_line),
        status_line,
        body_length: response_body_length(response),
    }
}

fn responses_equivalent(left: &ResponseObservation, right: &ResponseObservation) -> bool {
    matches!((left.status_code, right.status_code), (Some(left), Some(right)) if left == right)
        && !body_structurally_diverges(left.body_length, right.body_length)
}

fn response_difference_signals(
    control: &ResponseObservation,
    attack: &ResponseObservation,
) -> Vec<String> {
    let mut signals = Vec::new();
    if let (Some(control_status), Some(attack_status)) = (control.status_code, attack.status_code)
        && control_status != attack_status
    {
        signals.push(format!(
            "followup_status_shift:{}->{attack_status:?}",
            control.status_line
        ));
    }
    if control.status_code.is_some()
        && attack.status_code.is_some()
        && body_structurally_diverges(control.body_length, attack.body_length)
    {
        signals.push(format!(
            "followup_body_shift:{}->{}",
            control.body_length, attack.body_length
        ));
    }
    signals
}

fn body_structurally_diverges(left: usize, right: usize) -> bool {
    if left < BODY_DIVERGENCE_MIN_BYTES || right < BODY_DIVERGENCE_MIN_BYTES || left == right {
        return false;
    }
    let smaller = left.min(right);
    let larger = left.max(right);
    smaller.saturating_mul(100) < larger.saturating_mul(BODY_DIVERGENCE_PCT)
}

fn zero_cl_signals(
    baseline: &ResponseObservation,
    control: &ExpectContinueResult,
    attack: &ExpectContinueResult,
) -> Vec<String> {
    let Some(early_raw) = attack.early_response.as_deref() else {
        return Vec::new();
    };
    if !attack.body_sent || attack.transport_error.is_some() {
        return Vec::new();
    }
    let early = observe_response(early_raw);
    if early.status_code.is_none() || early.status_code.is_some_and(|code| code < 200) {
        return Vec::new();
    }

    // A normal endpoint that rejects both the control and attack before the
    // body is sent is not evidence of 0.CL. Compare the early responses when
    // both paths produced one.
    if let Some(control_early_raw) = control.early_response.as_deref()
        && responses_equivalent(&early, &observe_response(control_early_raw))
    {
        return Vec::new();
    }

    let Some(control_followup) = control
        .post_body_responses
        .get(1)
        .map(|s| observe_response(s))
    else {
        return Vec::new();
    };
    if !responses_equivalent(baseline, &control_followup) {
        return Vec::new();
    }

    // Once the body is released, the hidden request should occupy a response
    // slot that a normal control sequence does not have. A deadlock with no
    // post-body response is intentionally rejected as insufficient evidence.
    let shifted = attack
        .post_body_responses
        .iter()
        .map(|response| observe_response(response))
        .find(|response| {
            response.status_code.is_some() && !responses_equivalent(baseline, response)
        });
    let Some(shifted) = shifted else {
        return Vec::new();
    };

    let mut signals = vec![
        "early_response_before_body".to_string(),
        "control_followup_matches_baseline".to_string(),
    ];
    let difference_signals = response_difference_signals(baseline, &shifted);
    if difference_signals.is_empty() {
        return Vec::new();
    }
    signals.extend(difference_signals);
    signals
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params<'a>(
        pb: &'a ProgressBar,
        headers: &'a [String],
        cookies: &'a [String],
    ) -> ConnectionDesyncParams<'a> {
        ConnectionDesyncParams {
            pb,
            host: "127.0.0.1",
            port: 80,
            authority: "example.test",
            path: "/submit",
            method: "POST",
            custom_headers: headers,
            cookies,
            timeout: 1,
            verbose: false,
            use_tls: false,
            max_payloads: Some(1),
            delay: 0,
            current_check: 1,
            total_checks: 1,
        }
    }

    #[test]
    fn cl0_requests_are_framed_once_and_keep_the_user_context() {
        let headers = [
            "Authorization: Bearer test",
            "Content-Length: 999",
            "Transfer-Encoding: chunked",
            "Connection: close",
            "Host: other.test",
            "Content-Type: application/json",
        ]
        .map(String::from);
        let cookies = vec!["sid=abc".to_string()];
        let pb = ProgressBar::hidden();
        let mut p = params(&pb, &headers, &cookies);
        p.max_payloads = None;
        let cases = build_cases(&p, Some(200));
        assert_eq!(cases.len(), 4);
        for case in &cases {
            for request in [&case.attack, &case.control] {
                let (head, body) = request.split_once("\r\n\r\n").unwrap();
                let lines: Vec<&str> = head.lines().collect();
                let count = |name: &str| {
                    lines
                        .iter()
                        .filter(|line| {
                            line.split(':')
                                .next()
                                .unwrap()
                                .trim()
                                .eq_ignore_ascii_case(name)
                        })
                        .count()
                };
                for name in ["Host", "Connection", "Content-Length", "Content-Type"] {
                    assert_eq!(count(name), 1, "{name} in {request}");
                }
                assert_eq!(count("Transfer-Encoding"), 0);
                let length = lines
                    .iter()
                    .find(|line| line.contains("Content-Length"))
                    .unwrap();
                let length = length.rsplit(' ').next().unwrap();
                assert_eq!(length.parse::<usize>().unwrap(), body.len());
                assert!(head.contains("Host: example.test\r\n"));
                assert!(head.contains("Authorization: Bearer test\r\n"));
                assert!(head.contains("Cookie: sid=abc\r\n"));
            }
            // An unfinished head: no blank line, and no end of its last line.
            assert!(case.attack.ends_with("\r\nX-Smugglex: "));
            assert!(case.control.ends_with("\r\n\r\n\r\n"));
        }
        let followup = build_cl0_followup(&p, "close");
        assert_eq!(followup.matches("Connection: ").count(), 1);
        assert!(!followup.contains("999"));
    }

    #[test]
    fn cl0_corpus_follows_method_limit_and_baseline() {
        let pb = ProgressBar::hidden();
        let mut p = params(&pb, &[], &[]);
        p.max_payloads = Some(2);
        assert_eq!(build_cases(&p, Some(200)).len(), 2);
        p.max_payloads = None;
        p.method = "GET";
        let names: Vec<&str> = build_cases(&p, Some(200)).iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            ["configured-method", "space-before-colon", "folded-line"]
        );
        // The inner request must not be answered like the route itself.
        assert!(build_cases(&p, Some(200))[0].attack.contains("PROPFIND /"));
        assert!(!build_cases(&p, Some(400))[0].attack.contains("PROPFIND /"));
    }

    #[test]
    fn announced_close_is_read_from_the_head_only() {
        assert!(announces_close(
            "HTTP/1.1 400 x\r\nconnection: Close\r\n\r\n"
        ));
        assert!(!announces_close(
            "HTTP/1.1 200 x\r\nA: b\r\n\r\nConnection: close\r\n"
        ));
    }

    #[test]
    fn body_shift_is_only_used_for_meaningful_sizes() {
        assert!(!body_structurally_diverges(4, 100));
        assert!(body_structurally_diverges(32, 100));
        assert!(!body_structurally_diverges(75, 100));
    }

    #[test]
    fn response_equivalence_requires_parseable_status_codes() {
        let valid = observe_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        let malformed = observe_response("not an HTTP response\r\n\r\nlarge body");
        assert!(!responses_equivalent(&malformed, &malformed));
        assert!(!responses_equivalent(&valid, &malformed));
    }

    #[test]
    fn malformed_answers_are_no_difference() {
        let baseline = observe_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        let malformed = observe_response("not an HTTP response\r\n\r\nlarge body");
        assert!(response_difference_signals(&baseline, &malformed).is_empty());
    }

    #[test]
    fn zero_cl_cases_keep_control_and_attack_lengths_equal() {
        let headers = vec!["Authorization: Bearer test".to_string()];
        let cookies = Vec::new();
        let pb = ProgressBar::hidden();
        let mut p = params(&pb, &headers, &cookies);
        p.max_payloads = Some(4);
        let cases = build_zero_cl_cases(&p);
        assert_eq!(cases.len(), 4);
        for case in cases {
            let attack_len = case.attack_headers.lines().find_map(|line| {
                line.strip_prefix("Content-Length: ")
                    .or_else(|| line.strip_prefix("Content-Length : "))
                    .or_else(|| line.strip_prefix("Content-Length:\t"))
            });
            let control_len = case.control_headers.lines().find_map(|line| {
                line.strip_prefix("Content-Length: ")
                    .or_else(|| line.strip_prefix("Content-Length : "))
                    .or_else(|| line.strip_prefix("Content-Length:\t"))
            });
            assert_eq!(attack_len, control_len);
            assert_eq!(
                attack_len.unwrap().parse::<usize>().unwrap(),
                case.attack_body.len()
            );
            assert_eq!(case.control_body.len(), case.attack_body.len());
            assert!(case.attack_headers.contains("Expect:"));
        }
    }

    #[test]
    fn zero_cl_requires_early_response_and_post_body_shift() {
        let baseline = observe_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        let control = ExpectContinueResult {
            interim_responses: vec!["HTTP/1.1 100 Continue\r\n\r\n".to_string()],
            post_body_responses: vec![
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_string(),
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_string(),
            ],
            body_sent: true,
            ..Default::default()
        };
        let attack = ExpectContinueResult {
            early_response: Some("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()),
            post_body_responses: vec![
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
            ],
            body_sent: true,
            ..Default::default()
        };
        let signals = zero_cl_signals(&baseline, &control, &attack);
        assert!(signals.iter().any(|s| s == "early_response_before_body"));
        assert!(
            signals
                .iter()
                .any(|s| s.starts_with("followup_status_shift:"))
        );

        let ordinary_rejection = ExpectContinueResult {
            early_response: Some("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string()),
            post_body_responses: attack.post_body_responses.clone(),
            body_sent: true,
            ..Default::default()
        };
        let same_control = ExpectContinueResult {
            early_response: ordinary_rejection.early_response.clone(),
            ..control
        };
        assert!(zero_cl_signals(&baseline, &same_control, &ordinary_rejection).is_empty());
    }

    #[test]
    fn zero_cl_ignores_malformed_post_body_response() {
        let baseline = observe_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
        let control = ExpectContinueResult {
            post_body_responses: vec![
                "HTTP/1.1 200 OK\r\n\r\nsetup".to_string(),
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_string(),
            ],
            body_sent: true,
            ..Default::default()
        };
        let attack = ExpectContinueResult {
            early_response: Some("HTTP/1.1 404 Not Found\r\n\r\n".to_string()),
            post_body_responses: vec!["not an HTTP response\r\n\r\nlarge body".to_string()],
            body_sent: true,
            ..Default::default()
        };
        assert!(zero_cl_signals(&baseline, &control, &attack).is_empty());
    }
}
