//! Tests of the `cl-0` and `0-cl` checks against servers on local sockets that frame every
//! request themselves. The chains share one connection to their back-end among
//! all clients, so a check that leaves something behind there harms the next one.

use futures::future::join_all;
use indicatif::ProgressBar;
use smugglex::desync::{ConnectionDesyncParams, run_cl0_check, run_zero_cl_check};
use smugglex::model::{CheckResult, Confidence};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Which bodies a server reads.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Bodies {
    /// Those announced by a well-formed `Content-Length`.
    Plain,
    /// `Content-Length : N` counts as well.
    SpaceBeforeColon,
    /// None at all.
    Ignored,
    /// None in a GET request.
    IgnoredInGet,
    /// None in a request with an `Expect` header.
    IgnoredWithExpect,
    /// None behind a header whose name overflows to `Content-Length`.
    IgnoredAfterLongName,
}

/// How the application behind all servers answers.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Site {
    /// 200, 404 and 405 where they belong.
    Ordinary,
    /// The same page for every path and method.
    OnePage,
    /// 400 on every path that exists.
    BadRequests,
}

/// What changes from one connection or request to the next.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unrest {
    None,
    /// Every n-th connection reaches a server without the page.
    OddConnection(usize),
    /// Every n-th request reaches one.
    OddRequest(usize),
    /// After this many requests the client gets this status only.
    BanAfter(usize, &'static str),
}

#[derive(Clone, Copy, Debug)]
struct Config {
    front: Bodies,
    /// `None` for a single server.
    back: Option<Bodies>,
    /// The server with the application answers a request as soon as it has the
    /// head, and reads the body afterwards.
    answers_early: bool,
    /// How long the back-end takes to answer a request that has a body.
    body_delay: Duration,
    /// How long the front waits for the back-end before it answers with 504.
    gateway_limit: Duration,
    site: Site,
    /// The server with the application answers a blank line in front of a request
    /// with 400.
    rejects_blank_lines: bool,
    /// The front answers a request that follows one with a body with 502, as if the
    /// back-end had hung up over that body. The n-th such answer has a longer page
    /// than the others, as if it came from another front.
    breaks_after_body: Option<usize>,
    /// The front answers a misspelled `Content-Length` with 400 and hangs up.
    refuses_misspelled: bool,
    /// The front ends the connection after every answer.
    closes: bool,
    /// The front ends the connection after every answer that is an error.
    closes_on_error: bool,
    /// The front refuses a body that looks like a request, and then the rest of
    /// the connection.
    filters_bodies: bool,
    unrest: Unrest,
}

const SINGLE: Config = Config {
    front: Bodies::Plain,
    back: None,
    answers_early: false,
    body_delay: Duration::ZERO,
    gateway_limit: Duration::from_secs(20),
    site: Site::Ordinary,
    rejects_blank_lines: false,
    breaks_after_body: None,
    refuses_misspelled: false,
    closes: false,
    closes_on_error: false,
    filters_bodies: false,
    unrest: Unrest::None,
};

const CHAIN: Config = Config {
    back: Some(Bodies::Ignored),
    ..SINGLE
};

/// Only the back-end knows `Content-Length : N`, and it does not wait for the body.
const ZERO_CL_CHAIN: Config = Config {
    back: Some(Bodies::SpaceBeforeColon),
    answers_early: true,
    ..SINGLE
};

struct Connection {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl Connection {
    fn new(stream: TcpStream) -> Self {
        let buffer = Vec::new();
        Self { stream, buffer }
    }

    async fn fill(&mut self) -> Option<()> {
        match self.stream.read_buf(&mut self.buffer).await {
            Ok(count) if count > 0 => Some(()),
            _ => None,
        }
    }

    async fn take(&mut self, count: usize) -> Option<String> {
        while self.buffer.len() < count {
            self.fill().await?;
        }
        let taken = self.buffer.drain(..count).collect();
        Some(String::from_utf8(taken).unwrap())
    }

    /// Next head, and whether blank lines came before it.
    async fn head(&mut self) -> Option<(String, bool)> {
        let mut blank = false;
        loop {
            while self.buffer.starts_with(b"\r\n") {
                self.buffer.drain(..2);
                blank = true;
            }
            let end = self.buffer.windows(4).position(|w| w == b"\r\n\r\n");
            if let Some(end) = end {
                return Some((self.take(end + 4).await?, blank));
            }
            self.fill().await?;
        }
    }

    async fn message(&mut self) -> Option<String> {
        let (head, _) = self.head().await?;
        let body = self.take(body_length(&head, Bodies::Plain)).await?;
        Some(head + &body)
    }
}

fn body_length(head: &str, rule: Bodies) -> usize {
    if rule == Bodies::Ignored
        || (rule == Bodies::IgnoredInGet && head.starts_with("GET "))
        || (rule == Bodies::IgnoredWithExpect && head.contains("\r\nExpect: "))
        || (rule == Bodies::IgnoredAfterLongName && head.contains("\r\nContent-Length0"))
    {
        return 0;
    }
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| {
            let lenient = rule == Bodies::SpaceBeforeColon;
            let name = if lenient { name.trim_end() } else { name };
            name.eq_ignore_ascii_case("content-length")
        })
        .map_or(0, |(_, value)| value.trim().parse().unwrap())
}

/// An answer that names the path it belongs to.
fn response(status: &str, path: &str, page: &str) -> String {
    let body = page.repeat(50);
    let length = body.len();
    format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nX-For: {path}\r\n\r\n{body}")
}

fn application(head: &str, site: Site) -> String {
    let mut words = head.lines().next().unwrap().split(' ');
    let (method, path) = (words.next().unwrap(), words.next().unwrap());
    if words.next().is_none() {
        return response("400 Bad Request", "?", "bad");
    }
    if head.matches("\r\nHost: ").count() != 1 {
        return response("400 Bad Request", path, "bad");
    }
    match site {
        Site::OnePage => response("200 OK", path, "page"),
        _ if path.contains("missing") => response("404 Not Found", path, "none"),
        Site::BadRequests => response("400 Bad Request", path, "what"),
        _ if !["GET", "POST"].contains(&method) => response("405 Not Allowed", path, "no"),
        Site::Ordinary => response("200 OK", path, "page"),
    }
}

struct Target {
    config: Config,
    port: u16,
    back_port: u16,
    connections: AtomicUsize,
    /// Answers given because of [`Config::breaks_after_body`].
    broken: AtomicUsize,
    /// Heads of all requests that the front recognized.
    requests: Mutex<Vec<String>>,
    /// The idle connection to the back-end, if there is one.
    upstream: Mutex<Option<Connection>>,
}

impl Target {
    async fn start(config: Config) -> Arc<Self> {
        let front = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let back = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Arc::new(Self {
            config,
            port: front.local_addr().unwrap().port(),
            back_port: back.local_addr().unwrap().port(),
            connections: AtomicUsize::new(0),
            broken: AtomicUsize::new(0),
            requests: Mutex::default(),
            upstream: Mutex::default(),
        });
        if let Some(bodies) = config.back {
            tokio::spawn(async move {
                while let Ok((stream, _)) = back.accept().await {
                    tokio::spawn(serve_back(Connection::new(stream), bodies, config));
                }
            });
        }
        let accepting = target.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = front.accept().await {
                let target = accepting.clone();
                tokio::spawn(async move { target.serve_front(Connection::new(stream)).await });
            }
        });
        target
    }

    async fn serve_front(&self, mut client: Connection) -> Option<()> {
        let connection = self.connections.fetch_add(1, Ordering::SeqCst);
        let config = self.config;
        let mut poisoned = false;
        let mut after_body = false;
        loop {
            let (head, blank) = client.head().await?;
            let request = {
                let mut requests = self.requests.lock().unwrap();
                requests.push(head.clone());
                requests.len() - 1
            };
            let length = body_length(&head, config.front);
            let early = config.answers_early && config.back.is_none();
            let body = client.take(if early { 0 } else { length }).await?;
            let misspelled = ["\r\nContent-Length :", "\r\n Content-Length:"];
            let refused =
                config.refuses_misspelled && misspelled.iter().any(|line| head.contains(line));
            let filtered = config.filters_bodies && body.contains("HTTP/1.1");
            let away = response("404 Not Found", "?", "elsewhere");
            let blank = blank && config.rejects_blank_lines && config.back.is_none();
            let broken = config
                .breaks_after_body
                .filter(|_| after_body)
                .map(|other| {
                    let other = self.broken.fetch_add(1, Ordering::SeqCst) == other;
                    "broken ".repeat(if other { 60 } else { 10 })
                });
            after_body = !body.is_empty();
            let answer = match config.unrest {
                _ if blank || poisoned || refused => response("400 Bad Request", "?", "refused"),
                _ if filtered => response("406 Not Acceptable", "?", "refused"),
                _ if broken.is_some() => response("502 Bad Gateway", "?", &broken.unwrap()),
                Unrest::BanAfter(limit, status) if request >= limit => {
                    response(status, "?", "banned")
                }
                Unrest::OddConnection(n) if connection % n == n - 1 => away,
                Unrest::OddRequest(n) if request % n == n - 1 => away,
                _ if config.back.is_some() => self.forward(head.clone() + &body).await,
                _ => application(&head, config.site),
            };
            poisoned |= filtered;
            client.stream.write_all(answer.as_bytes()).await.ok()?;
            if early {
                client.take(length).await?;
            }
            let error = !answer.starts_with("HTTP/1.1 2");
            if config.closes
                || blank
                || refused
                || (config.closes_on_error && error)
                || head.contains("Connection: close")
            {
                return client.stream.shutdown().await.ok();
            }
        }
    }

    async fn forward(&self, request: String) -> String {
        let request = request.replace("Connection: close\r\n", "");
        loop {
            let idle = self.upstream.lock().unwrap().take();
            let mut connection = match idle {
                Some(connection) => connection,
                None => {
                    let stream = TcpStream::connect(("127.0.0.1", self.back_port)).await;
                    Connection::new(stream.unwrap())
                }
            };
            let exchange = async {
                let sent = connection.stream.write_all(request.as_bytes()).await;
                sent.ok()?;
                connection.message().await
            };
            match tokio::time::timeout(self.config.gateway_limit, exchange).await {
                Ok(Some(answer)) => {
                    *self.upstream.lock().unwrap() = Some(connection);
                    return answer;
                }
                Ok(None) => {}
                Err(_) => return response("504 Gateway Timeout", "?", "late"),
            }
        }
    }

    async fn check(&self) -> CheckResult {
        self.check_with(|_| {}).await
    }

    async fn check_with(&self, adjust: impl FnOnce(&mut ConnectionDesyncParams)) -> CheckResult {
        let pb = ProgressBar::hidden();
        run_cl0_check(self.params(&pb, adjust)).await.unwrap()
    }

    async fn check_zero_cl(&self) -> CheckResult {
        self.check_zero_cl_with(|_| {}).await
    }

    async fn check_zero_cl_with(
        &self,
        adjust: impl FnOnce(&mut ConnectionDesyncParams),
    ) -> CheckResult {
        let pb = ProgressBar::hidden();
        run_zero_cl_check(self.params(&pb, adjust)).await.unwrap()
    }

    fn params<'a>(
        &self,
        pb: &'a ProgressBar,
        adjust: impl FnOnce(&mut ConnectionDesyncParams),
    ) -> ConnectionDesyncParams<'a> {
        let mut params = ConnectionDesyncParams {
            pb,
            host: "127.0.0.1",
            port: self.port,
            authority: "vhost.test",
            path: "/page",
            method: "POST",
            custom_headers: &[],
            cookies: &[],
            timeout: 5,
            verbose: false,
            use_tls: false,
            max_payloads: None,
            delay: 0,
            current_check: 1,
            total_checks: 1,
        };
        adjust(&mut params);
        params
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    /// Other clients of the same front get their own answers, not only once.
    async fn assert_others_unharmed(&self) {
        for path in ["/one", "/two", "/three"] {
            let stream = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
            let mut client = Connection::new(stream);
            let request = format!("GET {path} HTTP/1.1\r\nHost: other.test\r\n\r\n");
            client.stream.write_all(request.as_bytes()).await.unwrap();
            let answer = client.message().await.unwrap();
            assert!(
                answer.contains(&format!("\r\nX-For: {path}\r\n")),
                "{path} got {answer}"
            );
            assert!(!answer.starts_with("HTTP/1.1 404"), "{path} got {answer}");
        }
    }
}

async fn serve_back(mut front: Connection, bodies: Bodies, config: Config) -> Option<()> {
    loop {
        let (head, blank) = front.head().await?;
        if blank && config.rejects_blank_lines {
            let answer = response("400 Bad Request", "?", "refused");
            front.stream.write_all(answer.as_bytes()).await.ok()?;
            return None;
        }
        let length = body_length(&head, bodies);
        if !config.answers_early {
            front.take(length).await?;
        }
        if length > 0 {
            tokio::time::sleep(config.body_delay).await;
        }
        let answer = application(&head, config.site);
        front.stream.write_all(answer.as_bytes()).await.ok()?;
        if config.answers_early {
            front.take(length).await?;
        }
        if head.matches("\r\nHost: ").count() != 1 || head.starts_with('/') {
            return None; // as most servers do after a malformed request
        }
    }
}

#[track_caller]
fn assert_finding(result: &CheckResult, confidence: Confidence, signals: &[&str]) {
    assert!(result.vulnerable, "{result:?}");
    assert_eq!(result.confidence, Some(confidence), "{result:?}");
    for signal in signals {
        assert!(
            result.detection_signals.iter().any(|s| s == signal),
            "no {signal} in {result:?}"
        );
    }
}

#[track_caller]
fn assert_clean(result: &CheckResult, diagnostics: &[&str]) {
    assert!(!result.vulnerable, "{result:?}");
    assert_eq!(result.diagnostics[1..], *diagnostics, "{result:?}");
}

#[tokio::test]
async fn chain_is_a_high_confidence_finding() {
    let target = Target::start(CHAIN).await;
    let result = target.check().await;
    let signals = ["cl0_parsed_by_back_end", "same_connection_followup"];
    assert_finding(&result, Confidence::High, &signals);
    assert_eq!(result.payload_index, Some(0));
    target.assert_others_unharmed().await;
}

#[tokio::test]
async fn chain_with_one_page_for_every_path_is_found() {
    let site = Site::OnePage;
    let target = Target::start(Config { site, ..CHAIN }).await;
    let result = target.check().await;
    assert_finding(&result, Confidence::High, &["cl0_parsed_by_back_end"]);
    target.assert_others_unharmed().await;
}

#[tokio::test]
async fn chain_is_found_on_a_route_that_answers_400() {
    let site = Site::BadRequests;
    let target = Target::start(Config { site, ..CHAIN }).await;
    let result = target.check().await;
    assert_finding(&result, Confidence::High, &["cl0_parsed_by_back_end"]);
    assert_eq!(
        result.attack_status.as_deref(),
        Some("HTTP/1.1 404 Not Found")
    );
    target.assert_others_unharmed().await;
}

/// The unfinished head outlives the scanner's connection here, so the follow-up
/// has to arrive on another one.
#[tokio::test]
async fn chain_behind_a_front_that_hangs_up_is_found_and_cleaned_up() {
    let target = Target::start(Config {
        rejects_blank_lines: true,
        ..CHAIN
    })
    .await;
    let result = target.check().await;
    assert_finding(&result, Confidence::High, &["cl0_parsed_by_back_end"]);
    target.assert_others_unharmed().await;

    let closes = true;
    let target = Target::start(Config { closes, ..CHAIN }).await;
    let result = target.check().await;
    let signals = ["cl0_parsed_by_back_end", "separate_connection_followup"];
    assert_finding(&result, Confidence::High, &signals);
    target.assert_others_unharmed().await;
}

#[tokio::test]
async fn setup_variants_find_what_the_first_one_cannot() {
    for (front, back, index) in [
        (Bodies::Plain, Bodies::IgnoredInGet, 1),
        (Bodies::SpaceBeforeColon, Bodies::Plain, 2),
        (Bodies::Plain, Bodies::IgnoredAfterLongName, 4),
    ] {
        let back = Some(back);
        let target = Target::start(Config {
            front,
            back,
            ..CHAIN
        })
        .await;
        let result = target.check().await;
        assert_finding(&result, Confidence::High, &["cl0_parsed_by_back_end"]);
        assert_eq!(result.payload_index, Some(index));
        target.assert_others_unharmed().await;
    }
}

/// gunicorn is such a server. The control with a blank line fails there.
#[tokio::test]
async fn servers_that_reject_blank_lines_are_found() {
    let rejects_blank_lines = true;
    for (config, confidence, signal) in [
        (CHAIN, Confidence::High, "cl0_parsed_by_back_end"),
        (
            Config {
                back: Some(Bodies::IgnoredAfterLongName),
                ..CHAIN
            },
            Confidence::High,
            "cl0_parsed_by_back_end",
        ),
        (
            Config {
                front: Bodies::Ignored,
                ..SINGLE
            },
            Confidence::Medium,
            "cl0_parsed_by_front_end",
        ),
    ] {
        let target = Target::start(Config {
            rejects_blank_lines,
            ..config
        })
        .await;
        let result = target.check().await;
        assert_finding(&result, confidence, &[signal]);
        target.assert_others_unharmed().await;
    }
}

/// Every body breaks the next request here, whatever it says, and only a control
/// without one does not.
#[tokio::test]
async fn back_end_that_hangs_up_over_a_body_is_clean() {
    // The third answer is the one to the first control.
    for other_page in [usize::MAX, 2] {
        let target = Target::start(Config {
            breaks_after_body: Some(other_page),
            ..SINGLE
        })
        .await;
        let result = target.check().await;
        assert!(!result.vulnerable, "{result:?}");
        let differs = "cl0_control_differs:configured-method".to_string();
        assert!(result.diagnostics.contains(&differs), "{result:?}");
    }
}

/// The two misspelled cases end the connection, but the ones before them did not,
/// so the check must go on.
#[tokio::test]
async fn refused_spellings_do_not_end_the_check() {
    for (back, index) in [
        (Bodies::Plain, None),
        (Bodies::IgnoredAfterLongName, Some(4)),
    ] {
        let target = Target::start(Config {
            back: Some(back),
            refuses_misspelled: true,
            ..CHAIN
        })
        .await;
        let result = target.check().await;
        assert_eq!(result.payload_index, index, "{result:?}");
        if index.is_none() {
            let refused = ["space-before-colon", "folded-line"]
                .map(|c| format!("cl0_connection_not_reused:{c}"));
            assert_clean(&result, &refused.each_ref().map(String::as_str));
        }
        target.assert_others_unharmed().await;
    }
}

#[tokio::test]
async fn single_server_that_ignores_bodies_is_a_medium_confidence_finding() {
    let front = Bodies::Ignored;
    let target = Target::start(Config { front, ..SINGLE }).await;
    let result = target.check().await;
    assert_finding(&result, Confidence::Medium, &["cl0_parsed_by_front_end"]);

    // Hanging up after the answer to the inner request hides who gave it.
    let target = Target::start(Config {
        front,
        closes_on_error: true,
        ..SINGLE
    })
    .await;
    let result = target.check().await;
    assert_finding(&result, Confidence::Medium, &["cl0_parser_unknown"]);
}

#[tokio::test]
async fn clean_server_costs_two_requests_per_case() {
    let front = Bodies::SpaceBeforeColon;
    let target = Target::start(Config { front, ..SINGLE }).await;
    let result = target
        .check_with(|params| params.max_payloads = Some(3))
        .await;
    assert_clean(&result, &[]);
    let requests = target.requests();
    assert_eq!(requests.len(), 1 + 3 * 2, "{requests:#?}");
    assert_eq!(target.connections.load(Ordering::SeqCst), 1 + 3);
    for request in requests {
        let line = request.lines().next().unwrap();
        assert!(["GET /page HTTP/1.1", "POST /page HTTP/1.1"].contains(&line));
        assert!(request.contains("\r\nHost: vhost.test\r\n"));
    }
}

#[tokio::test]
async fn delay_applies_between_sequences() {
    let target = Target::start(SINGLE).await;
    let started = Instant::now();
    let result = target
        .check_with(|params| {
            params.delay = 200;
            params.max_payloads = Some(2);
        })
        .await;
    assert_clean(&result, &[]);
    assert!(started.elapsed() >= Duration::from_millis(400));
}

#[tokio::test]
async fn server_that_closes_after_each_answer_is_reported_as_untested() {
    let closes = true;
    let target = Target::start(Config { closes, ..SINGLE }).await;
    let result = target.check().await;
    let untested = ["configured-method", "get"].map(|c| format!("cl0_connection_not_reused:{c}"));
    assert_clean(&result, &untested.each_ref().map(String::as_str));
    assert_eq!(target.requests().len(), 1 + 2 * 2);
}

/// The body becomes a request of its own on the scanner's connection. That is
/// what a chain does as well if its front reads only the usual spelling.
#[tokio::test]
async fn spelling_that_the_front_ignores_is_clean() {
    let back = Some(Bodies::Plain);
    for config in [SINGLE, Config { back, ..CHAIN }] {
        let target = Target::start(config).await;
        let result = target.check().await;
        let ignored =
            ["space-before-colon", "folded-line"].map(|c| format!("cl0_length_field_ignored:{c}"));
        assert_clean(&result, &ignored.each_ref().map(String::as_str));
        target.assert_others_unharmed().await;

        let target = Target::start(Config {
            closes_on_error: true,
            ..config
        })
        .await;
        assert!(!target.check().await.vulnerable);
        target.assert_others_unharmed().await;
    }
}

#[tokio::test]
async fn servers_that_take_turns_are_clean() {
    let patterns = (2..=6).flat_map(|n| [Unrest::OddConnection(n), Unrest::OddRequest(n)]);
    join_all(patterns.map(|unrest| async move {
        let target = Target::start(Config { unrest, ..SINGLE }).await;
        let result = target.check().await;
        assert!(!result.vulnerable, "{unrest:?}: {result:?}");
    }))
    .await;
}

#[tokio::test]
async fn ban_during_the_check_is_clean_and_visible() {
    let limits = (1..=10).flat_map(|n| ["403 Forbidden", "404 Not Found"].map(|s| (n, s)));
    join_all(limits.map(|(limit, status)| async move {
        let unrest = Unrest::BanAfter(limit, status);
        let target = Target::start(Config { unrest, ..SINGLE }).await;
        let result = target.check().await;
        let reason = match status {
            "403 Forbidden" => "blocked_or_rate_limited",
            _ => "cl0_baseline_unstable",
        };
        assert!(!result.vulnerable, "{unrest:?}: {result:?}");
        assert_eq!(result.diagnostics.last().unwrap(), reason, "{unrest:?}");
        let after = target.requests().len() - limit;
        assert!(after <= 8, "{after} requests after {unrest:?}");
    }))
    .await;
}

/// A vulnerable target that bans the scanner before everything is confirmed.
#[tokio::test]
async fn ban_before_the_last_control_leaves_no_finding() {
    let target = Target::start(CHAIN).await;
    assert!(target.check().await.vulnerable);
    let needed = target.requests().len();
    join_all((1..=needed).map(|limit| async move {
        let unrest = Unrest::BanAfter(limit, "404 Not Found");
        let target = Target::start(Config { unrest, ..CHAIN }).await;
        let result = target.check().await;
        assert_eq!(result.vulnerable, limit == needed, "{limit}: {result:?}");
    }))
    .await;
}

#[tokio::test]
async fn filter_that_reacts_to_the_body_is_clean() {
    let target = Target::start(Config {
        filters_bodies: true,
        ..SINGLE
    })
    .await;
    let result = target.check().await;
    assert!(!result.vulnerable, "{result:?}");
    let differs = "cl0_control_differs:configured-method".to_string();
    assert!(result.diagnostics.contains(&differs), "{result:?}");
}

/// Neither check leaves a surplus answer behind, so they can follow each other.
#[tokio::test(flavor = "multi_thread")]
async fn zero_cl_can_follow_a_cl0_finding() {
    let target = Target::start(CHAIN).await;
    let url = format!("http://127.0.0.1:{}/page", target.port);
    let scan = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_smugglex"))
            .args(["--json", "-t", "2", "-c", "cl-0,0-cl", &url])
            .output()
            .unwrap()
    });
    let output = scan.await.unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = report["results"][0]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 2, "{checks:?}");
    assert_eq!(checks[0]["vulnerable"], true);
    assert_eq!(checks[1]["check_type"], "0-cl");
    assert_eq!(checks[1]["normal_status"], "HTTP/1.1 200 OK");
    assert_eq!(checks[1]["vulnerable"], false);
    target.assert_others_unharmed().await;
}

#[tokio::test]
async fn zero_cl_chain_is_a_high_confidence_finding() {
    let chains = [
        (Bodies::IgnoredInGet, Bodies::Plain, 0),
        (Bodies::IgnoredWithExpect, Bodies::Plain, 1),
        (Bodies::Plain, Bodies::SpaceBeforeColon, 2),
    ];
    let configs = chains.into_iter().flat_map(|(front, back, index)| {
        [Site::Ordinary, Site::OnePage].map(|site| {
            let back = Some(back);
            let config = Config {
                front,
                back,
                site,
                ..ZERO_CL_CHAIN
            };
            (config, index)
        })
    });
    join_all(configs.map(|(config, index)| async move {
        let target = Target::start(config).await;
        let result = target.check_zero_cl().await;
        let signals = ["early_response_before_body", "same_connection_followup"];
        assert_finding(&result, Confidence::High, &signals);
        assert_eq!(result.payload_index, Some(index), "{config:?}");
        let status = result.attack_status.as_deref();
        assert_eq!(status, Some("HTTP/1.1 400 Bad Request"));
        target.assert_others_unharmed().await;
    }))
    .await;
}

/// The back-end still waits for the body when the scanner's connection is gone,
/// so the follow-up has to arrive on another one.
#[tokio::test]
async fn zero_cl_chain_behind_a_front_that_hangs_up_is_found_and_cleaned_up() {
    let target = Target::start(Config {
        closes: true,
        ..ZERO_CL_CHAIN
    })
    .await;
    let result = target.check_zero_cl().await;
    assert_finding(&result, Confidence::High, &["separate_connection_followup"]);
    target.assert_others_unharmed().await;
}

/// The first answer comes when the scanner has stopped waiting for it.
#[tokio::test]
async fn zero_cl_chain_with_a_slow_route_is_found_and_cleaned_up() {
    for closes in [false, true] {
        let target = Target::start(Config {
            body_delay: Duration::from_millis(900),
            closes,
            ..ZERO_CL_CHAIN
        })
        .await;
        let result = target.check_zero_cl().await;
        assert_finding(&result, Confidence::High, &["early_response_before_body"]);
        assert_eq!(result.payload_index, Some(2));
        target.assert_others_unharmed().await;
    }
}

/// Both servers wait for each other. That alone is no proof.
#[tokio::test]
async fn zero_cl_deadlock_is_only_a_diagnostic() {
    let target = Target::start(Config {
        answers_early: false,
        ..ZERO_CL_CHAIN
    })
    .await;
    let result = target.check_zero_cl().await;
    assert_clean(
        &result,
        &[
            "zero_cl_no_early_response:get",
            "zero_cl_no_early_response:expect",
            "zero_cl_setup_unanswered:space-before-colon",
            "zero_cl_no_early_response:obfuscated-expect",
        ],
    );
    target.assert_others_unharmed().await;
}

#[tokio::test]
async fn zero_cl_costs_a_clean_server_few_requests() {
    // This server does not know the two odd spellings and sees no body to wait for.
    let target = Target::start(SINGLE).await;
    let result = target.check_zero_cl().await;
    let waited = ["get", "expect", "obfuscated-expect"];
    let waited = waited.map(|case| format!("zero_cl_no_early_response:{case}"));
    assert_clean(&result, &waited.each_ref().map(String::as_str));
    assert_eq!(target.requests().len(), 1 + 5 * 2);

    // Every case is answered early, whether the server knows the length or not.
    for front in [Bodies::Plain, Bodies::SpaceBeforeColon, Bodies::Ignored] {
        let target = Target::start(Config {
            front,
            answers_early: true,
            ..SINGLE
        })
        .await;
        let result = target.check_zero_cl().await;
        assert_clean(&result, &[]);
        let requests = target.requests();
        assert_eq!(requests.len(), 1 + 5 * 2, "{requests:#?}");
        for request in requests {
            let line = request.lines().next().unwrap();
            assert!(["GET /page HTTP/1.1", "POST /page HTTP/1.1"].contains(&line));
        }
    }
}

#[tokio::test]
async fn zero_cl_leaves_chains_that_agree_or_ignore_bodies_alone() {
    for (front, back) in [
        (Bodies::Plain, Bodies::Plain),
        (Bodies::Plain, Bodies::Ignored),
        (Bodies::SpaceBeforeColon, Bodies::SpaceBeforeColon),
        (Bodies::SpaceBeforeColon, Bodies::Plain),
    ] {
        for answers_early in [false, true] {
            let target = Target::start(Config {
                front,
                back: Some(back),
                answers_early,
                ..SINGLE
            })
            .await;
            let result = target.check_zero_cl().await;
            assert!(!result.vulnerable, "{front:?}, {back:?}: {result:?}");
            target.assert_others_unharmed().await;
        }
    }
}

/// These servers treat the follow-up of an attack and of a control alike.
#[tokio::test]
async fn zero_cl_is_not_fooled_by_servers_that_dislike_blank_lines_or_hang_up() {
    let early = Config {
        answers_early: true,
        ..SINGLE
    };
    let rejects = Config {
        front: Bodies::Ignored,
        rejects_blank_lines: true,
        ..early
    };
    let target = Target::start(rejects).await;
    let result = target.check_zero_cl().await;
    assert_clean(&result, &["zero_cl_blank_lines_rejected"]);
    // Once is enough to know, the other cases would fare the same.
    let requests = target.requests().len();
    assert!(requests <= 6, "{requests} requests");

    let closes = Config {
        front: Bodies::Ignored,
        closes: true,
        ..early
    };
    let target = Target::start(closes).await;
    let result = target.check_zero_cl().await;
    assert!(!result.vulnerable, "{result:?}");
    let untested = "zero_cl_connection_not_reused:get".to_string();
    assert!(result.diagnostics.contains(&untested), "{result:?}");
}

#[tokio::test]
async fn zero_cl_says_when_the_route_hides_a_finding() {
    let site = Site::BadRequests;
    let target = Target::start(Config {
        site,
        ..ZERO_CL_CHAIN
    })
    .await;
    let result = target.check_zero_cl().await;
    assert_clean(
        &result,
        &[
            "zero_cl_baseline_is_400",
            "zero_cl_no_early_response:get",
            "zero_cl_no_early_response:expect",
            "zero_cl_no_early_response:obfuscated-expect",
        ],
    );
}

#[tokio::test]
async fn zero_cl_on_servers_that_take_turns_or_ban_is_clean() {
    let turns = (2..=6).flat_map(|n| [Unrest::OddConnection(n), Unrest::OddRequest(n)]);
    let bans = (1..=10)
        .flat_map(|n| ["403 Forbidden", "404 Not Found"].map(|status| Unrest::BanAfter(n, status)));
    join_all(turns.chain(bans).map(|unrest| async move {
        let target = Target::start(Config {
            answers_early: true,
            unrest,
            ..SINGLE
        })
        .await;
        let result = target.check_zero_cl().await;
        assert!(!result.vulnerable, "{unrest:?}: {result:?}");
        if let Unrest::BanAfter(limit, status) = unrest {
            let reason = match status {
                "403 Forbidden" => "blocked_or_rate_limited",
                _ => "zero_cl_baseline_unstable",
            };
            assert_eq!(result.diagnostics.last().unwrap(), reason, "{unrest:?}");
            let after = target.requests().len() - limit;
            assert!(after <= 8, "{after} requests after {unrest:?}");
        }
    }))
    .await;
}

/// A vulnerable target that bans the scanner before everything is confirmed.
#[tokio::test]
async fn zero_cl_ban_before_the_last_control_leaves_no_finding() {
    let target = Target::start(ZERO_CL_CHAIN).await;
    assert!(target.check_zero_cl().await.vulnerable);
    let needed = target.requests().len();
    join_all((1..=needed).map(|limit| async move {
        let unrest = Unrest::BanAfter(limit, "404 Not Found");
        let target = Target::start(Config {
            unrest,
            ..ZERO_CL_CHAIN
        })
        .await;
        let result = target.check_zero_cl().await;
        assert_eq!(result.vulnerable, limit == needed, "{limit}: {result:?}");
    }))
    .await;
}
