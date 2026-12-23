//! Tests of the `cl-0` check against servers on local sockets that frame every
//! request themselves. The chains share one connection to their back-end among
//! all clients, so a check that leaves something behind there harms the next one.

use futures::future::join_all;
use indicatif::ProgressBar;
use smugglex::desync::{ConnectionDesyncParams, run_cl0_check};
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
    site: Site,
    /// The front answers a blank line in front of a request with 400.
    rejects_blank_lines: bool,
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
    site: Site::Ordinary,
    rejects_blank_lines: false,
    closes: false,
    closes_on_error: false,
    filters_bodies: false,
    unrest: Unrest::None,
};

const CHAIN: Config = Config {
    back: Some(Bodies::Ignored),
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
    if rule == Bodies::Ignored || (rule == Bodies::IgnoredInGet && head.starts_with("GET ")) {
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
    let mut words = head.split(' ');
    let (method, path) = (words.next().unwrap(), words.next().unwrap());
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
    /// Heads of all requests that the front recognized.
    requests: Mutex<Vec<String>>,
    /// The one connection to the back-end.
    upstream: futures::lock::Mutex<Option<Connection>>,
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
            requests: Mutex::default(),
            upstream: futures::lock::Mutex::default(),
        });
        if let Some(bodies) = config.back {
            tokio::spawn(async move {
                while let Ok((stream, _)) = back.accept().await {
                    tokio::spawn(serve_back(Connection::new(stream), bodies, config.site));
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
        loop {
            let (head, blank) = client.head().await?;
            let request = {
                let mut requests = self.requests.lock().unwrap();
                requests.push(head.clone());
                requests.len() - 1
            };
            let body = client.take(body_length(&head, config.front)).await?;
            let filtered = config.filters_bodies && body.contains("HTTP/1.1");
            let away = response("404 Not Found", "?", "elsewhere");
            let blank = blank && config.rejects_blank_lines;
            let answer = match config.unrest {
                _ if blank || poisoned => response("400 Bad Request", "?", "refused"),
                _ if filtered => response("406 Not Acceptable", "?", "refused"),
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
            let error = !answer.starts_with("HTTP/1.1 2");
            if config.closes
                || blank
                || (config.closes_on_error && error)
                || head.contains("Connection: close")
            {
                return client.stream.shutdown().await.ok();
            }
        }
    }

    async fn forward(&self, request: String) -> String {
        let request = request.replace("Connection: close\r\n", "");
        let mut upstream = self.upstream.lock().await;
        loop {
            let mut connection = match upstream.take() {
                Some(connection) => connection,
                None => {
                    let stream = TcpStream::connect(("127.0.0.1", self.back_port)).await;
                    Connection::new(stream.unwrap())
                }
            };
            if connection
                .stream
                .write_all(request.as_bytes())
                .await
                .is_ok()
                && let Some(answer) = connection.message().await
            {
                *upstream = Some(connection);
                return answer;
            }
        }
    }

    async fn check(&self) -> CheckResult {
        self.check_with(|_| {}).await
    }

    async fn check_with(&self, adjust: impl FnOnce(&mut ConnectionDesyncParams)) -> CheckResult {
        let pb = ProgressBar::hidden();
        let mut params = ConnectionDesyncParams {
            pb: &pb,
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
        run_cl0_check(params).await.unwrap()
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

async fn serve_back(mut front: Connection, bodies: Bodies, site: Site) -> Option<()> {
    loop {
        let (head, _) = front.head().await?;
        front.take(body_length(&head, bodies)).await?;
        let answer = application(&head, site);
        front.stream.write_all(answer.as_bytes()).await.ok()?;
        if head.matches("\r\nHost: ").count() != 1 {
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

/// The probes of 0-cl have a complete request in their body, which would leave a
/// surplus answer behind on a target like this.
#[tokio::test(flavor = "multi_thread")]
async fn finding_withholds_the_zero_cl_probes() {
    let target = Target::start(CHAIN).await;
    let url = format!("http://127.0.0.1:{}/page", target.port);
    let scan = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_smugglex"))
            .args(["--json", "-t", "2", "--thorough", "-c", "cl-0,0-cl", &url])
            .output()
            .unwrap()
    });
    let output = scan.await.unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let checks = report["results"][0]["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 2, "{checks:?}");
    assert_eq!(checks[0]["vulnerable"], true);
    assert_eq!(checks[1]["check_type"], "0-cl");
    assert_eq!(checks[1]["diagnostics"][0], "skipped:cl_0_confirmed");
    target.assert_others_unharmed().await;
}
