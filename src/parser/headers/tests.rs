//! The mock targets parse real requests that arrive over TCP. A chain is a list of
//! hops: each one reads the raw head by its own rules, answers it if it objects,
//! and otherwise passes the bytes on.

use std::sync::{Arc, Mutex};

use futures::future::join_all;
use indicatif::ProgressBar;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::run_parser_discrepancy_check_in_session;
use super::*;

const AUTHORITY: &str = "site.test";

// ---------------------------------- hops ------------------------------------

/// What a hop makes of whitespace between a header name and its colon.
#[derive(Clone, Copy, Debug)]
enum Blank {
    /// Reads the header as if the whitespace were not there.
    Trim,
    /// Takes it for part of the name: an unknown header.
    Keep,
    Reject(u16),
}

/// What a hop makes of a line that starts with whitespace.
#[derive(Clone, Copy, Debug)]
enum Continuation {
    /// Appends it to the previous value, as RFC 7230 describes obs-fold.
    Join,
    /// Same, but keeps the line break in the value, like Python's parser.
    JoinRaw,
    /// Ignores the whitespace and reads a line of its own.
    OwnLine,
    /// Ignores the line.
    Drop,
    Reject(u16),
}

/// What a hop requires of the headers it has read.
#[derive(Clone, Copy, Debug)]
enum Policy {
    /// One valid Host, valid lengths.
    Strict,
    /// Takes the last Host whatever it looks like and answers 421 unless it is the
    /// known one. Ignores lengths it cannot read.
    VirtualHosts,
    /// Accepts everything, even no Host.
    Lenient,
}

#[derive(Clone, Copy, Debug)]
struct Hop {
    server: &'static str,
    space: Blank,
    tab: Blank,
    continuation: Continuation,
    policy: Policy,
    /// Removes headers that `Connection` names before it passes a request on.
    hop_by_hop: bool,
    /// Passes only the first Host it has read on, instead of objecting to two.
    dedupes_host: bool,
    /// Answer to `Connection: Host`, for a server that refuses such requests.
    refuses_listed_host: Option<u16>,
}

const HOP: Hop = Hop {
    server: "app",
    space: Blank::Reject(400),
    tab: Blank::Reject(400),
    continuation: Continuation::Reject(400),
    policy: Policy::Strict,
    hop_by_hop: false,
    dedupes_host: false,
    refuses_listed_host: None,
};
const EDGE: Hop = Hop {
    server: "edge",
    ..HOP
};

struct Header {
    name: String,
    value: String,
    /// Index of its line in the request.
    line: usize,
}

impl Hop {
    fn read(&self, lines: &[&str]) -> Result<Vec<Header>, u16> {
        let mut headers: Vec<Header> = Vec::new();
        for (index, line) in lines.iter().enumerate().skip(1) {
            let mut text = *line;
            if line.starts_with([' ', '\t']) {
                let previous = headers.last_mut();
                match (self.continuation, previous) {
                    (Continuation::Reject(status), _) => return Err(status),
                    (Continuation::Drop, _) => continue,
                    (Continuation::Join, Some(header)) => {
                        header.value = format!("{} {}", header.value, line.trim());
                        header.value = header.value.trim().to_string();
                        continue;
                    }
                    (Continuation::JoinRaw, Some(header)) => {
                        header.value.push_str("\r\n");
                        header.value.push_str(line);
                        continue;
                    }
                    _ => text = line.trim_start(),
                }
            }
            let Some((name, value)) = text.split_once(':') else {
                continue;
            };
            let blank = match name.chars().last() {
                Some(' ') => self.space,
                Some('\t') => self.tab,
                _ => Blank::Trim,
            };
            let name = match blank {
                Blank::Reject(status) => return Err(status),
                Blank::Trim => name.trim_end(),
                Blank::Keep => name,
            };
            headers.push(Header {
                name: name.to_ascii_lowercase(),
                value: value.trim().to_string(),
                line: index,
            });
        }
        Ok(headers)
    }

    /// The request as the next hop gets it, or the status this one answers with.
    fn pass(&self, head: &str) -> Result<String, u16> {
        let lines: Vec<&str> = head.trim_end().split("\r\n").collect();
        let headers = self.read(&lines)?;
        let all = |wanted: &str| -> Vec<&Header> {
            headers.iter().filter(|h| h.name == wanted).collect()
        };
        let listed: Vec<String> = all("connection")
            .iter()
            .flat_map(|h| h.value.split(','))
            .map(|name| name.trim().to_ascii_lowercase())
            .collect();
        if let Some(status) = self.refuses_listed_host
            && listed.iter().any(|name| name == "host")
        {
            return Err(status);
        }
        let mut hosts = all("host");
        let mut removed: Vec<usize> = Vec::new();
        if self.dedupes_host && hosts.len() > 1 {
            removed.extend(hosts.drain(1..).map(|h| h.line));
        }
        let hosts: Vec<&str> = hosts.iter().map(|h| h.value.as_str()).collect();
        match self.policy {
            Policy::Strict => {
                let [host] = hosts[..] else { return Err(400) };
                if host.is_empty() || host.contains(['/', ' ', '\r']) {
                    return Err(400);
                }
                let valid = |h: &&Header| h.value.bytes().all(|byte| byte.is_ascii_digit());
                if !all("content-length").iter().all(valid) {
                    return Err(400);
                }
            }
            Policy::VirtualHosts => match hosts.last() {
                None => return Err(400),
                Some(&host) if host != AUTHORITY => return Err(421),
                Some(_) => {}
            },
            Policy::Lenient => {}
        }
        if self.hop_by_hop {
            let named = headers.iter().filter(|h| listed.contains(&h.name));
            removed.extend(named.map(|h| h.line));
        }
        let kept = lines.iter().enumerate();
        let kept = kept.filter(|(index, _)| !removed.contains(index));
        let kept: Vec<&str> = kept.map(|(_, line)| *line).collect();
        Ok(kept.join("\r\n") + "\r\n\r\n")
    }
}

fn response(status: u16, server: &str) -> String {
    format!(
        "HTTP/1.1 {status} X\r\nServer: {server}\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok"
    )
}

/// Send a request through the hops, first one first.
fn through(hops: &[Hop], head: &str) -> String {
    let mut head = head.to_string();
    for hop in hops {
        match hop.pass(&head) {
            Ok(passed) => head = passed,
            Err(status) => return response(status, hop.server),
        }
    }
    response(200, hops.last().unwrap().server)
}

// --------------------------------- targets ----------------------------------

enum Act {
    Send(String),
    HangUp,
    Stall,
}

struct Target {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Target {
    /// Serve `respond`, which gets the number of the request and its head.
    async fn start(respond: impl Fn(usize, &str) -> Act + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.windows(4).any(|end| end == b"\r\n\r\n") {
                    let mut chunk = [0; 4096];
                    match socket.read(&mut chunk).await {
                        Ok(count) if count > 0 => head.extend_from_slice(&chunk[..count]),
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let number = {
                    let mut log = log.lock().unwrap();
                    log.push(head.clone());
                    log.len() - 1
                };
                match respond(number, &head) {
                    Act::Send(response) => {
                        let _ = socket.write_all(response.as_bytes()).await;
                    }
                    Act::HangUp => {}
                    Act::Stall => {
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            drop(socket);
                        });
                    }
                }
            }
        });
        Self { port, requests }
    }

    async fn chain(hops: impl Into<Vec<Hop>>) -> Self {
        let hops = hops.into();
        Self::start(move |_, head| Act::Send(through(&hops, head))).await
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

#[derive(Clone, Copy)]
struct Options<'a> {
    method: &'a str,
    path: &'a str,
    headers: &'a [String],
    cookies: &'a [String],
    max_payloads: Option<usize>,
    thorough: bool,
}

const OPTIONS: Options<'static> = Options {
    method: "POST",
    path: "/",
    headers: &[],
    cookies: &[],
    max_payloads: None,
    thorough: false,
};

async fn scan_with(target: &Target, options: Options<'_>) -> (CheckResult, ScanSession) {
    let mut session = ScanSession::new(options.headers, options.cookies, options.thorough);
    let result = run_parser_discrepancy_check_in_session(
        ParserDiscrepancyParams {
            pb: &ProgressBar::hidden(),
            host: "127.0.0.1",
            port: target.port,
            path: options.path,
            method: options.method,
            use_tls: false,
            custom_headers: options.headers,
            cookies: options.cookies,
            timeout: 1,
            verbose: false,
            max_payloads: options.max_payloads,
            confirmed_direction: None,
            baseline_count: 1,
            delay: 0,
            current_check: 1,
            total_checks: 1,
        },
        AUTHORITY,
        &mut session,
    )
    .await
    .unwrap();
    (result, session)
}

async fn scan(target: &Target) -> CheckResult {
    scan_with(target, OPTIONS).await.0
}

#[track_caller]
fn assert_found(result: &CheckResult, canary: &str, technique: &str, direction: &str) {
    assert!(result.vulnerable, "{result:?}");
    assert_eq!(result.confidence, Some(Confidence::Medium));
    for signal in [
        format!("canary:{canary}"),
        format!("technique:{technique}"),
        format!("direction_hint:{direction}"),
        "reproduced:3/3".to_string(),
    ] {
        assert!(
            result.detection_signals.contains(&signal),
            "{signal}: {:?}",
            result.detection_signals
        );
    }
}

#[track_caller]
fn assert_noted(result: &CheckResult, diagnostic: &str) {
    assert!(!result.vulnerable, "{result:?}");
    assert!(
        result.diagnostics.iter().any(|note| note == diagnostic),
        "{diagnostic}: {:?}",
        result.diagnostics
    );
}

// --------------------------------- findings ---------------------------------

#[tokio::test]
async fn header_hidden_from_the_front_end_is_found() {
    use Continuation::{Join, OwnLine};
    for (edge, app, technique) in [
        (
            Hop {
                space: Blank::Keep,
                ..EDGE
            },
            Hop {
                space: Blank::Trim,
                ..HOP
            },
            "space-before-colon",
        ),
        (
            Hop {
                tab: Blank::Keep,
                ..EDGE
            },
            Hop {
                tab: Blank::Trim,
                ..HOP
            },
            "tab-before-colon",
        ),
        (
            Hop {
                continuation: Join,
                ..EDGE
            },
            Hop {
                continuation: OwnLine,
                ..HOP
            },
            "leading-space",
        ),
    ] {
        let target = Target::chain([edge, app]).await;
        let result = scan(&target).await;
        assert_found(&result, "extra-host", technique, "H-V");
        for signal in [
            "plain:400 (edge, text/html)",
            "misspelled:200 (app, text/html)",
            "masked:400 (app, text/html)",
            "masked_misspelled:200 (app, text/html)",
            "another_server_answered",
        ] {
            let signals = &result.detection_signals;
            assert!(signals.iter().any(|s| s == signal), "{signal}: {signals:?}");
        }
        assert_eq!(result.normal_status, "HTTP/1.1 200 X");
        assert_eq!(result.attack_status.as_deref(), Some("HTTP/1.1 400 X"));
        // The reported payload is a request that was sent, byte for byte.
        assert!(target.requests().contains(&result.payload.unwrap()));
    }
}

/// The front-end ignores the continuation line, the back-end reads it.
#[tokio::test]
async fn folded_value_hidden_from_the_front_end_is_found() {
    let edge = Hop {
        continuation: Continuation::Drop,
        ..EDGE
    };
    let app = Hop {
        continuation: Continuation::Join,
        ..HOP
    };
    let result = scan(&Target::chain([edge, app]).await).await;
    assert_found(&result, "extra-content-length", "folded-value", "H-V");
}

#[tokio::test]
async fn header_hidden_from_the_back_end_is_found() {
    for (edge, app, technique) in [
        (
            Hop {
                space: Blank::Trim,
                ..EDGE
            },
            Hop {
                space: Blank::Keep,
                ..HOP
            },
            "space-before-colon",
        ),
        (
            Hop {
                continuation: Continuation::OwnLine,
                ..EDGE
            },
            Hop {
                continuation: Continuation::Drop,
                ..HOP
            },
            "leading-space",
        ),
        (
            Hop {
                hop_by_hop: true,
                ..EDGE
            },
            HOP,
            "connection-listed",
        ),
    ] {
        let result = scan(&Target::chain([edge, app]).await).await;
        assert_found(&result, "only-host", technique, "V-H");
    }
}

/// The front-end repairs the canary when it sees it, so that sending it plainly
/// changes nothing. Only the masked one gets through.
#[tokio::test]
async fn front_end_that_removes_the_visible_canary_is_found() {
    let edge = Hop {
        space: Blank::Keep,
        dedupes_host: true,
        ..EDGE
    };
    let app = Hop {
        space: Blank::Trim,
        ..HOP
    };
    let result = scan(&Target::chain([edge, app]).await).await;
    assert_found(&result, "extra-host", "space-before-colon", "H-V");
}

// ------------------------------ nothing to find ------------------------------

/// One parser cannot disagree with itself, however strict or sloppy it is.
#[tokio::test]
async fn single_servers_are_clean() {
    use Continuation::{Drop, Join, JoinRaw, OwnLine};
    let blanks = [Blank::Trim, Blank::Keep, Blank::Reject(418)];
    let continuations = [Join, JoinRaw, OwnLine, Drop, Continuation::Reject(431)];
    let policies = [Policy::Strict, Policy::VirtualHosts, Policy::Lenient];
    let mut hops = Vec::new();
    for space in blanks {
        for tab in blanks {
            for continuation in continuations {
                for policy in policies {
                    hops.push(Hop {
                        space,
                        tab,
                        continuation,
                        policy,
                        ..HOP
                    });
                }
            }
        }
    }
    // Two equal hops agree as well.
    let chains = hops.iter().map(|&hop| vec![hop]);
    let chains = chains.chain(hops.iter().map(|&hop| {
        vec![
            Hop {
                server: "edge",
                ..hop
            },
            hop,
        ]
    }));
    join_all(chains.map(|chain| async move {
        let target = Target::chain(chain.clone()).await;
        let result = scan(&target).await;
        assert!(!result.vulnerable, "{chain:?}: {result:?}");
        let sent = target.requests().len();
        // Six controls, two requests for each case of the first canary and one for
        // the other nine. The rest repeats an ordinary request or explains a
        // folded value.
        assert!(sent <= 6 + 2 * 4 + 9 + 7, "{chain:?}: {sent} requests");
    }))
    .await;
}

/// A server that rejects every mask settles the check with the first canary.
#[tokio::test]
async fn strict_server_costs_few_requests() {
    let target = Target::chain([HOP]).await;
    let result = scan(&target).await;
    for technique in ["space-before-colon", "tab-before-colon", "folded-value"] {
        assert_noted(&result, &format!("technique_rejected:{technique}=400"));
    }
    // Two controls, four masks and one repeated ordinary request. No mask is left
    // for the second canary, and only `Connection: Host` for the third.
    assert_eq!(target.requests().len(), 7 + 3);
}

#[tokio::test]
async fn server_that_refuses_to_drop_host_is_clean() {
    for status in [400, 421, 501] {
        let hardened = Hop {
            refuses_listed_host: Some(status),
            ..HOP
        };
        let result = scan(&Target::chain([hardened]).await).await;
        assert!(!result.vulnerable, "{result:?}");
    }
}

/// One parser that reads the header but garbles the folded value gives a third
/// answer, too.
#[tokio::test]
async fn mangled_folded_value_is_not_a_discrepancy() {
    let server = Hop {
        continuation: Continuation::JoinRaw,
        policy: Policy::VirtualHosts,
        ..HOP
    };
    let result = scan(&Target::chain([server]).await).await;
    assert_noted(&result, "one_server_explains:only-host/folded-value");
}

fn is_masked(head: &str) -> bool {
    [" : ", "\t: ", "\r\n "]
        .iter()
        .any(|mask| head.contains(mask))
}

#[tokio::test]
async fn waf_that_refuses_masked_headers_is_clean() {
    let server = Hop {
        space: Blank::Keep,
        tab: Blank::Keep,
        continuation: Continuation::Join,
        ..HOP
    };
    // Refuses every masked header.
    let target = Target::start(move |_, head| {
        Act::Send(match is_masked(head) {
            true => response(403, "waf"),
            false => through(&[server], head),
        })
    })
    .await;
    assert_noted(
        &scan(&target).await,
        "technique_rejected:space-before-colon=403",
    );

    // Refuses the ones with a name it knows, by status, by marker, or silently.
    let marked = response(400, "waf").replace("\r\n\r\n", "\r\ncf-mitigated: block\r\n\r\n");
    for (refusal, noted) in [
        (Some(response(403, "waf")), "403"),
        (Some(response(429, "waf")), "429"),
        (Some(marked), "400"),
        (None, "no_answer"),
    ] {
        let target = Target::start(move |_, head| {
            let known = head.contains("\nHost") || head.contains(" Host");
            let suspicious = is_masked(head) && (known && !head.contains("Xo"));
            match (&refusal, suspicious) {
                (Some(refusal), true) => Act::Send(refusal.clone()),
                (None, true) => Act::HangUp,
                _ => Act::Send(through(&[server], head)),
            }
        })
        .await;
        let result = scan(&target).await;
        assert_noted(
            &result,
            &format!("refused:extra-host/space-before-colon={noted}"),
        );
    }
}

/// Servers behind a load balancer that differ in strictness, visited in turn.
#[tokio::test]
async fn load_balancer_between_different_servers_is_clean() {
    let strict = Hop {
        space: Blank::Keep,
        tab: Blank::Keep,
        continuation: Continuation::Join,
        ..EDGE
    };
    let others = [Policy::Strict, Policy::VirtualHosts, Policy::Lenient].map(|policy| Hop {
        server: "app",
        policy,
        ..strict
    });
    let sloppy = Hop {
        space: Blank::Trim,
        ..others[2]
    };
    let mut scans = Vec::new();
    for other in others.into_iter().chain([sloppy]) {
        // Every phase of A-B, A-A-B, A-B-B, A-A-B-B and A-A-A-B.
        for pattern in ["ab", "aab", "abb", "aabb", "aaab"] {
            for phase in 0..pattern.len() {
                scans.push(async move {
                    let target = Target::start(move |number, head| {
                        let turn = pattern.as_bytes()[(number + phase) % pattern.len()];
                        let server = if turn == b'a' { strict } else { other };
                        Act::Send(through(&[server], head))
                    })
                    .await;
                    let result = scan(&target).await;
                    assert!(
                        !result.vulnerable,
                        "{pattern}+{phase} {other:?}: {result:?}"
                    );
                });
            }
        }
    }
    join_all(scans).await;
}

/// Every answer changes for good at some point, wherever the scan is by then.
#[tokio::test]
async fn target_that_changes_during_the_scan_is_clean() {
    let before = Hop {
        space: Blank::Keep,
        tab: Blank::Keep,
        continuation: Continuation::Join,
        ..HOP
    };
    // The masked and the misspelled controls keep their answers here, only the
    // plain canary gets another one.
    let relaxed = Hop {
        space: Blank::Trim,
        policy: Policy::VirtualHosts,
        ..before
    };
    type Change = fn(&str) -> Option<String>;
    let changes: [(Change, &str); 3] = [
        (|_| Some(response(302, "app")), TARGET_STATE_CHANGED),
        (|_| Some(response(403, "app")), BLOCKED),
        (|_| None, BLOCKED),
    ];
    let total = {
        let target = Target::chain([before]).await;
        scan(&target).await;
        target.requests().len()
    };
    let mut scans = Vec::new();
    for at in 1..total {
        for (change, diagnostic) in changes {
            scans.push(async move {
                let target = Target::start(move |number, head| {
                    if number < at {
                        return Act::Send(through(&[before], head));
                    }
                    change(head).map_or(Act::HangUp, Act::Send)
                })
                .await;
                let (result, session) = scan_with(&target, OPTIONS).await;
                assert_noted(&result, diagnostic);
                assert_eq!(session.is_blocked(), diagnostic == BLOCKED);
                let wasted = target.requests().len() - at;
                assert!(wasted <= 12, "{wasted} requests after the change at {at}");
            });
        }
    }
    let scans = async { join_all(scans).await };
    let relaxations = join_all((1..total).map(|at| async move {
        let target = Target::start(move |number, head| {
            let server = if number < at { before } else { relaxed };
            Act::Send(through(&[server], head))
        })
        .await;
        let result = scan(&target).await;
        assert!(!result.vulnerable, "change at {at}: {result:?}");
    }));
    tokio::join!(scans, relaxations);
}

#[tokio::test]
async fn unusable_targets_end_the_check() {
    let target = Target::start(|_, _| Act::HangUp).await;
    assert_noted(&scan(&target).await, NO_RESPONSE);
    assert_eq!(target.requests().len(), 2);

    let target = Target::start(|_, _| Act::Send(response(503, "app"))).await;
    assert_noted(&scan(&target).await, "ordinary_request_refused:503");
    assert_eq!(target.requests().len(), 1);

    // Leaves masked headers without an answer.
    let target = Target::start(|_, head| match is_masked(head) {
        true => Act::Stall,
        false => Act::Send(through(&[HOP], head)),
    })
    .await;
    let (result, session) = scan_with(&target, OPTIONS).await;
    assert_noted(&result, "early_termination:timeouts");
    assert!(!session.is_blocked());
    assert_eq!(target.requests().len(), 5);

    // Leaves everything without an answer after a while.
    let target = Target::start(|number, head| match number {
        0..6 => Act::Send(through(&[HOP], head)),
        _ => Act::Stall,
    })
    .await;
    let (result, session) = scan_with(&target, OPTIONS).await;
    assert_noted(&result, BLOCKED);
    assert!(session.is_blocked());
    assert_eq!(target.requests().len(), 6 + 3);
}

// --------------------------------- requests ---------------------------------

#[tokio::test]
async fn max_payloads_limits_the_cases() {
    let sloppy = Hop {
        space: Blank::Trim,
        tab: Blank::Trim,
        ..HOP
    };
    for thorough in [false, true] {
        let target = Target::chain([sloppy]).await;
        let options = Options {
            max_payloads: Some(2),
            thorough,
            ..OPTIONS
        };
        assert!(!scan_with(&target, options).await.0.vulnerable);
        // Two controls and two requests per case. The budget is used up, so not
        // even a thorough scan goes on.
        assert_eq!(target.requests().len(), 2 + 2 * 2);
    }
}

#[tokio::test]
async fn framing_audit_needs_a_thorough_scan() {
    for thorough in [false, true] {
        let target = Target::chain([HOP]).await;
        let options = Options {
            thorough,
            ..OPTIONS
        };
        scan_with(&target, options).await;
        let audited = target
            .requests()
            .iter()
            .any(|head| head.contains("Transfer-Encoding: chunked"));
        assert_eq!(audited, thorough);
    }
}

#[tokio::test]
async fn requests_are_harmless_and_carry_the_users_headers() {
    let headers = ["X-Token: t", "Host: other.test", "Content-Length: 9"].map(str::to_string);
    let cookies = ["a=1".to_string()];
    let server = Hop {
        space: Blank::Trim,
        tab: Blank::Trim,
        continuation: Continuation::Join,
        ..HOP
    };
    let target = Target::chain([server]).await;
    let options = Options {
        method: "GET",
        path: "/p?q=1",
        headers: &headers,
        cookies: &cookies,
        ..OPTIONS
    };
    assert!(!scan_with(&target, options).await.0.vulnerable);
    let requests = target.requests();
    let mut paths = HashSet::new();
    for head in &requests {
        assert!(head.contains("\r\nX-Token: t\r\n"), "{head}");
        assert!(head.contains("\r\nCookie: a=1\r\n"), "{head}");
        assert!(head.contains("\r\nContent-Length: 0\r\n"), "{head}");
        // No other length that a server could wait for.
        let lengths = head.matches("ontent-Length").count() - 1;
        let invalid = ["Length: Z", "Length : Z", "Length\t: Z", "Length:\r\n Z"];
        let invalid = invalid.iter().any(|line| head.contains(line));
        assert_eq!(lengths > 0, invalid, "{head}");
        assert!(!head.contains("other.test"), "{head}");
        let path = head.split(' ').nth(1).unwrap();
        assert!(path.starts_with("/p?q=1&smugglex="), "{path}");
        assert!(paths.insert(path.to_string()), "{path} would hit a cache");
    }
    for line in [
        "Host : foo/bar\r\n",
        "Host\t: foo/bar\r\n",
        "Host:\r\n foo/bar\r\n",
        "X-Filler: x\r\n Host: foo/bar\r\n",
        "Connection: close, Host\r\nHost: site.test\r\n",
        "Content-Length : Z\r\n",
    ] {
        assert!(requests.iter().any(|head| head.contains(line)), "{line:?}");
    }
}
