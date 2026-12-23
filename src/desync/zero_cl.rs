//! The 0.CL check.
//!
//! In a 0.CL chain the front-end forwards a request without the body that its
//! `Content-Length` announces, and the back-end takes that body from whatever
//! arrives next. Usually both wait for each other. If the back-end answers
//! before it reads the body, though, the front-end puts the connection back into
//! use, and the next request on it loses its first bytes.
//!
//! The probe announces a body as long as [`BODY`] and holds it back. Once the
//! early answer is there, `BODY` and an ordinary request of our own follow in one
//! go. Servers that agree on the length read `BODY` as the body, or skip it as
//! blank lines in front of a request (RFC 9112 section 2.2) if they do not expect
//! one. The follow-up is answered as usual either way. In a 0.CL chain the
//! front-end drops the blank lines, and the back-end cuts `GET ` off our
//! follow-up. What is left is no valid request line.
//!
//! No probe contains a second request, so no surplus answer can end up in a
//! shared connection.

use super::{
    CONFIRMATION_RUNS, CONFIRMATION_STEPS, ConnectionDesyncParams, Exchange, LengthField, Outcome,
    Parser, Probe, ResponseObservation, Step, answer, build_setup_head, clean_result,
    observe_response, responses_equivalent, same_status, stop_reason,
};
use crate::error::Result;
use crate::http::Reply;
use crate::model::{CheckResult, Confidence};
use std::time::{Duration, Instant};

/// Body of every probe, as long as the `GET ` of the follow-up.
const BODY: &str = "\r\n\r\n";

/// Shortest wait for an answer to a request whose body is held back. Slow routes
/// get three times their baseline.
const EARLY_WAIT: Duration = Duration::from_millis(500);

#[derive(Debug)]
struct ZeroClCase {
    name: &'static str,
    /// Setup request that announces [`BODY`] but ends after its head.
    attack: String,
    /// The same request with a length of 0. Everything sent after it is the
    /// same, so a server that merely dislikes blank lines gives itself away.
    control: String,
}

/// What came back for a setup request whose body was held back.
#[derive(Debug)]
enum SetupReply {
    /// An answer, or the end of the connection.
    Early(Exchange),
    /// Nothing, until the body and the follow-up were sent. Either the server
    /// waited for the body, or its early answer came late.
    Late(Exchange),
    /// Nothing at all.
    Unanswered,
}

/// Run the opt-in 0.CL check.
///
/// A clean target costs a baseline request and one setup/follow-up pair for each
/// case. Controls and repetitions are only sent for a candidate.
pub async fn run_zero_cl_check(params: ConnectionDesyncParams<'_>) -> Result<CheckResult> {
    params.pb.set_message(format!(
        "[{}/{}] checking 0-cl",
        params.current_check, params.total_checks
    ));

    let cases = build_cases(&params);
    let clean = |diagnostic: &str, baseline: Duration, diagnostics: Vec<String>| {
        clean_result(
            diagnostic,
            "0-cl",
            cases.first().map_or("", |case| &case.attack),
            None,
            baseline.as_millis() as u64,
            0,
            diagnostics,
        )
    };
    if cases.is_empty() {
        return Ok(clean("zero_cl_no_probe_cases", Duration::ZERO, Vec::new()));
    }
    let probe = Probe::start(&params).await?;
    if probe.baseline.status_code.is_none() {
        let diagnostic = "zero_cl_baseline_no_response";
        return Ok(clean(diagnostic, probe.baseline_duration, Vec::new()));
    }

    let mut diagnostics = Vec::new();
    if probe.baseline.status_code == Some(400) {
        // The answer to a request that lost its start looks the same.
        diagnostics.push("zero_cl_baseline_is_400".to_string());
    }
    for (case_index, case) in cases.iter().enumerate() {
        match probe.test_zero_cl(case).await {
            // Whether a server closes the connection depends on what it knows
            // about the body, so other cases may still work.
            Outcome::Clean(diagnostic) => diagnostics.extend(diagnostic),
            Outcome::NotReused(diagnostic) => diagnostics.push(diagnostic),
            Outcome::Untestable(diagnostic) => {
                diagnostics.push(diagnostic);
                break;
            }
            Outcome::Stop(state) => {
                diagnostics.push(stop_reason(state, "zero_cl_baseline_unstable"));
                break;
            }
            Outcome::Finding { shifted, first, .. } => {
                let early_status = first.setup.as_ref().map_or("", |setup| &setup.status_line);
                let signals = vec![
                    "early_response_before_body".to_string(),
                    "zero_cl_response_queue_shift".to_string(),
                    "zero_cl_control_matches_baseline".to_string(),
                    format!("zero_cl_confirmation_runs={CONFIRMATION_RUNS}"),
                ];
                return Ok(CheckResult {
                    check_type: "0-cl".to_string(),
                    payload_index: Some(case_index),
                    payload: Some(format!(
                        "{}\n\n-- after the early response --\n{BODY}{}",
                        case.attack, probe.followup
                    )),
                    confidence: Some(Confidence::High),
                    diagnostics: vec![format!(
                        "zero_cl_case={}; baseline_status={}; early_response_status={early_status}",
                        case.name, probe.baseline.status_line
                    )],
                    ..probe.vulnerable(&shifted, &first, signals)
                });
            }
        }
    }

    let mut result = clean(
        "zero_cl_no_confirmed_response_queue_shift",
        probe.baseline_duration,
        diagnostics,
    );
    result.normal_status = probe.baseline.status_line;
    Ok(result)
}

impl Probe<'_> {
    async fn test_zero_cl(&self, case: &ZeroClCase) -> Outcome {
        let note = |what: &str| format!("{what}:{}", case.name);
        let early_wait = (self.baseline_duration * 3).max(EARLY_WAIT);
        let (first, early) = match self.withhold_body(&case.attack, early_wait).await {
            Ok(SetupReply::Early(first)) => (first, true),
            Ok(SetupReply::Late(first)) => (first, false),
            Ok(SetupReply::Unanswered) => {
                let diagnostic = note("zero_cl_setup_unanswered");
                return self.explained_by_target(diagnostic).await;
            }
            Err(error) => {
                let diagnostic = format!("zero_cl_sequence_error:{}:{error}", case.name);
                return self.explained_by_target(diagnostic).await;
            }
        };
        let shifted = match &first.followup {
            Some(answer) if self.is_ordinary(answer) => {
                return if !early {
                    Outcome::Clean(Some(note("zero_cl_no_early_response")))
                } else if first.reused {
                    Outcome::Clean(None)
                } else {
                    Outcome::NotReused(note("zero_cl_connection_not_reused"))
                };
            }
            Some(answer) if first.setup.is_some() && self.is_evidence(answer) => answer.clone(),
            _ => {
                let diagnostic = note("zero_cl_followup_refused");
                return self.explained_by_target(diagnostic).await;
            }
        };

        for step in CONFIRMATION_STEPS {
            let (setup, expected, diagnostic) = match step {
                Step::Control => (&case.control, &self.baseline, "zero_cl_control_differs"),
                Step::Attack => (&case.attack, &shifted, "zero_cl_not_reproduced"),
            };
            // Both have to be answered without a body. A slow route gets all the
            // time there is to show that it does not wait for one.
            let limit = Duration::from_secs(self.params.timeout);
            let exchange = match self.withhold_body(setup, limit).await {
                Ok(SetupReply::Early(exchange)) => Some(exchange),
                _ => None,
            };
            let got = |wanted: &ResponseObservation| {
                exchange.as_ref().is_some_and(|exchange| {
                    let followup = exchange.followup.as_ref();
                    same_status(&exchange.setup, &first.setup)
                        && exchange.reused == first.reused
                        && followup.is_some_and(|answer| responses_equivalent(answer, wanted))
                })
            };
            if got(expected) {
                continue;
            }
            // With no body to disagree on, the blank lines are all that is left to
            // object to, and every case has them.
            let rejects_blank_lines = step == Step::Control && got(&shifted);
            return match self.explained_by_target(note(diagnostic)).await {
                Outcome::Clean(_) if rejects_blank_lines => {
                    Outcome::Untestable("zero_cl_blank_lines_rejected".to_string())
                }
                outcome => outcome,
            };
        }
        // Last, because servers that dislike blank lines are far more common than
        // unsteady ones that get this far.
        if let Some(stop) = self.repeat_baseline().await {
            return stop;
        }
        Outcome::Finding {
            shifted,
            first,
            parser: Parser::BackEnd,
        }
    }

    /// Send a setup request without its body and wait up to `limit` for an
    /// answer, then send the body and the follow-up in one go. A shared connection
    /// to the back-end may be waiting for a body as soon as the setup request is
    /// answered, and the next request on it should be ours. That is why the
    /// follow-up is there before a late answer is, and why it goes out on another
    /// connection if this one ends.
    async fn withhold_body(&self, setup: &str, limit: Duration) -> Result<SetupReply> {
        self.pause().await;
        let started = Instant::now();
        let limit = limit.min(Duration::from_secs(self.params.timeout));
        let mut connection = self.connect().await?;
        let rest = format!("{BODY}{}", self.followup);
        let mut late = false;
        let mut followup = None;
        let setup = match connection.ask_within(setup, limit).await {
            Reply::Answer(raw) => {
                followup = answer(connection.ask(&rest).await);
                Some(observe_response(&raw))
            }
            Reply::Closed => None,
            Reply::Silent => {
                late = true;
                match connection.ask_within(&rest, self.surplus_wait()).await {
                    Reply::Answer(raw) => {
                        let limit = Duration::from_secs(self.params.timeout);
                        followup = answer(connection.read_surplus(limit).await);
                        Some(observe_response(&raw))
                    }
                    Reply::Closed | Reply::Silent => return Ok(SetupReply::Unanswered),
                }
            }
        };
        let reused = followup.is_some();
        if !reused {
            drop(connection);
            followup = self.followup_alone().await;
        }
        let exchange = Exchange {
            setup,
            followup,
            reused,
            duration: started.elapsed(),
        };
        Ok(if late {
            SetupReply::Late(exchange)
        } else {
            SetupReply::Early(exchange)
        })
    }
}

fn build_cases(params: &ConnectionDesyncParams<'_>) -> Vec<ZeroClCase> {
    // An early answer is most likely for `GET`: the application does not ask for
    // a body there. Front-ends lose a body because of the method, because of
    // `Expect`, or because they do not know the spelling of the length.
    let get = "GET";
    let method = params.method;
    let expect = "Expect: 100-continue\r\n";
    let obfuscated = "Expect: y 100-continue\r\n";
    [
        ("get", get, LengthField::Plain, ""),
        ("expect", method, LengthField::Plain, expect),
        ("space-before-colon", get, LengthField::SpaceBeforeColon, ""),
        ("obfuscated-expect", method, LengthField::Plain, obfuscated),
        ("folded-line", get, LengthField::Folded, ""),
    ]
    .into_iter()
    .take(params.max_payloads.unwrap_or(usize::MAX))
    .map(|(name, method, length_field, expect)| {
        let head = |length| {
            let framing = length_field.line(length) + expect;
            build_setup_head(params, method, &framing)
        };
        ZeroClCase {
            name,
            attack: head(BODY.len()),
            control: head(0),
        }
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desync::build_followup;
    use crate::desync::tests::params;
    use indicatif::ProgressBar;

    #[test]
    fn probes_announce_the_body_they_hold_back() {
        let headers = ["Content-Length: 999", "Authorization: Bearer test"].map(String::from);
        let pb = ProgressBar::hidden();
        let mut p = params(&pb, &headers, &[]);
        p.max_payloads = None;
        let cases = build_cases(&p);
        assert_eq!(cases.len(), 5);
        for case in &cases {
            for (request, length) in [(&case.attack, BODY.len()), (&case.control, 0)] {
                let (_, body) = request.split_once("\r\n\r\n").unwrap();
                assert_eq!(body, "");
                assert_eq!(request.matches("Content-Length").count(), 1, "{request}");
                let line = request.lines().find(|l| l.contains("Content-Length"));
                let value = line.unwrap().rsplit(' ').next().unwrap();
                assert_eq!(value, length.to_string());
                assert!(request.contains("Authorization: Bearer test\r\n"));
            }
        }
        p.max_payloads = Some(2);
        assert_eq!(build_cases(&p).len(), 2);
    }

    /// The part that a 0.CL back-end takes for the body has to end right after
    /// the method, or the rest could still be a valid request.
    #[test]
    fn body_covers_the_method_of_the_follow_up() {
        let pb = ProgressBar::hidden();
        let followup = build_followup(&params(&pb, &[], &[]), "close");
        assert_eq!(&followup[..BODY.len()], "GET ");
        assert!(followup[BODY.len()..].starts_with('/'));
    }
}
