//! End-to-end tests of the h2c check and of the default check selection: the
//! real binary against two-tier targets on local sockets.
//!
//! The HTTP/2 side is written out by hand here, so a mistake in smugglex's own
//! frame code cannot cancel itself out. Verdicts over TLS and hostile servers are
//! covered by the unit tests in `src/h2c.rs`.

use smugglex::cli::DEFAULT_CHECKS;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const SWITCHING: &[u8] =
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

type Log = Arc<Mutex<Vec<Vec<u8>>>>;

/// What the server at the front does with `Upgrade: h2c`.
#[derive(Clone, Copy)]
enum Edge {
    /// Ignores it.
    Ignores,
    /// Forwards it and then relays bytes.
    Forwards,
    /// Speaks h2c itself.
    Native,
    /// Answers 101 and nothing after that.
    Stalls,
}

struct Target {
    port: u16,
    /// Heads of the HTTP/1.1 requests the front received.
    requests: Log,
    /// Header blocks of the HTTP/2 requests received behind a 101.
    tunneled: Log,
}

fn text(log: &Log) -> Vec<String> {
    let log = log.lock().unwrap();
    log.iter()
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .collect()
}

async fn listen() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Read up to and including the blank line. `None` when the peer left.
async fn read_head(socket: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.ok()?);
    }
    Some(head)
}

fn is_upgrade(head: &[u8]) -> bool {
    String::from_utf8_lossy(head)
        .to_lowercase()
        .contains("\r\nupgrade: h2c\r\n")
}

fn frame(ftype: u8, flags: u8, stream: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 0, payload.len() as u8, ftype, flags, 0, 0, 0, stream];
    frame.extend_from_slice(payload);
    frame
}

/// `:status 200` and `server: <name>`, the latter without indexing.
fn answer_block(server: &str) -> Vec<u8> {
    let mut block = b"\x88\x00\x06server".to_vec();
    block.push(server.len() as u8);
    block.extend_from_slice(server.as_bytes());
    block
}

/// An HTTP/2 server that took over the connection after its 101.
async fn serve_http2(mut socket: TcpStream, server: &str, tunneled: Log) -> Option<()> {
    let mut opening = frame(4, 0, 0, &[]);
    opening.extend(frame(1, 4, 1, &answer_block(server)));
    opening.extend(frame(0, 1, 1, b"page"));
    socket.write_all(&opening).await.ok()?;

    let mut preface = [0u8; 24];
    socket.read_exact(&mut preface).await.ok()?;
    assert_eq!(preface, PREFACE);
    loop {
        let mut header = [0u8; 9];
        socket.read_exact(&mut header).await.ok()?;
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let mut payload = vec![0u8; length];
        socket.read_exact(&mut payload).await.ok()?;
        if header[3] == 1 {
            tunneled.lock().unwrap().push(payload);
            let answer = frame(1, 5, header[8], &answer_block(server));
            socket.write_all(&answer).await.ok()?;
        }
    }
}

impl Target {
    async fn start(edge: Edge) -> Self {
        let requests = Log::default();
        let tunneled = Log::default();
        let (back, back_port) = listen().await;
        let log = tunneled.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = back.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let head = read_head(&mut socket).await?;
                    assert!(is_upgrade(&head));
                    socket.write_all(SWITCHING).await.ok()?;
                    serve_http2(socket, "app", log).await
                });
            }
        });

        let (front, port) = listen().await;
        let (request_log, tunnel_log) = (requests.clone(), tunneled.clone());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = front.accept().await {
                let (requests, tunneled) = (request_log.clone(), tunnel_log.clone());
                tokio::spawn(async move {
                    let head = read_head(&mut socket).await?;
                    requests.lock().unwrap().push(head.clone());
                    if is_upgrade(&head) {
                        match edge {
                            Edge::Ignores => {}
                            Edge::Forwards => {
                                let address = ("127.0.0.1", back_port);
                                let mut upstream = TcpStream::connect(address).await.ok()?;
                                upstream.write_all(&head).await.ok()?;
                                copy_bidirectional(&mut socket, &mut upstream).await.ok()?;
                                return None;
                            }
                            Edge::Native => {
                                socket.write_all(SWITCHING).await.ok()?;
                                return serve_http2(socket, "edge", tunneled).await;
                            }
                            Edge::Stalls => {
                                socket.write_all(SWITCHING).await.ok()?;
                                tokio::io::copy(&mut socket, &mut tokio::io::sink())
                                    .await
                                    .ok()?;
                                return None;
                            }
                        }
                    }
                    let page = b"HTTP/1.1 200 OK\r\nServer: edge\r\nContent-Length: 2\r\n\r\nok";
                    socket.write_all(page).await.ok()
                });
            }
        });
        Self {
            port,
            requests,
            tunneled,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/page", self.port)
    }
}

/// Run the real binary and return the checks of its report.
async fn scan(url: &str, args: &[&str]) -> Vec<serde_json::Value> {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_smugglex"));
    command.args(["--json", "-t", "2"]).args(args).arg(url);
    let output = tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .expect("failed to run smugglex");
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout must be one JSON document");
    let checks = report["results"][0]["checks"].as_array().unwrap().clone();
    let vulnerable = checks.iter().any(|check| check["vulnerable"] == true);
    if report["results"][0]["error"].is_null() {
        assert_eq!(output.status.code(), Some(i32::from(vulnerable)));
    }
    checks
}

async fn scan_h2c(target: &Target, args: &[&str]) -> serde_json::Value {
    let checks = scan(&target.url(), &[&["-c", "h2c"], args].concat()).await;
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0]["check_type"], "h2c");
    checks[0].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_upgrade_is_reported() {
    let target = Target::start(Edge::Forwards).await;
    let check = scan_h2c(&target, &[]).await;
    assert_eq!(check["vulnerable"], true, "{check}");
    assert_eq!(check["confidence"], "medium");
    assert_eq!(check["payload_index"], 0);
    assert_eq!(check["normal_status"], "HTTP/1.1 200 OK");
    assert_eq!(check["attack_status"], "HTTP/1.1 101 Switching Protocols");
    assert_eq!(
        check["detection_signals"],
        serde_json::json!([
            "h2c_upgrade_101",
            "h2c_tunnel_confirmed",
            "h2c_tunnel_status:200",
            "h2c_tunnel_differs:server"
        ])
    );
    // Once to find it and once to reproduce it.
    assert_eq!(text(&target.tunneled).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn native_h2c_support_is_clean() {
    let target = Target::start(Edge::Native).await;
    let check = scan_h2c(&target, &[]).await;
    assert_eq!(check["vulnerable"], false, "{check}");
    assert_eq!(
        check["diagnostics"],
        serde_json::json!(["h2c_upgrade_accepted"])
    );
    assert_eq!(text(&target.tunneled).len(), 1, "the tunnel was used");
}

#[tokio::test(flavor = "multi_thread")]
async fn upgrade_without_a_tunnel_is_clean() {
    let target = Target::start(Edge::Stalls).await;
    let started = std::time::Instant::now();
    let check = scan_h2c(&target, &[]).await;
    assert_eq!(check["vulnerable"], false, "{check}");
    assert_eq!(
        check["diagnostics"],
        serde_json::json!(["h2c_101_without_tunnel"])
    );
    // Two timeouts, not one per variant.
    assert!(started.elapsed().as_secs() < 8);
}

#[tokio::test(flavor = "multi_thread")]
async fn clean_target_costs_seven_requests() {
    for (args, requests) in [
        (&[][..], 7),
        (&["--max-payloads", "2"], 3),
        (&["--thorough"], 11),
    ] {
        let target = Target::start(Edge::Ignores).await;
        let check = scan_h2c(&target, args).await;
        assert_eq!(check["vulnerable"], false);
        assert_eq!(check["diagnostics"], serde_json::Value::Null);
        assert_eq!(text(&target.requests).len(), requests, "{args:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn request_options_apply_inside_and_outside_the_tunnel() {
    let target = Target::start(Edge::Forwards).await;
    let args = [
        "--vhost",
        "app.test",
        "-H",
        "X-Trace: t1",
        "-H",
        "Connection: x",
    ];
    let check = scan_h2c(&target, &args).await;
    assert_eq!(check["vulnerable"], true, "{check}");
    for request in text(&target.requests) {
        assert_eq!(request.split(' ').nth(1), Some("/page"), "{request}");
        assert!(request.contains("\r\nHost: app.test\r\n"), "{request}");
        assert!(request.contains("\r\nX-Trace: t1\r\n"), "{request}");
    }
    for block in text(&target.tunneled) {
        for part in ["/page", "app.test", "x-trace", "t1"] {
            assert!(block.contains(part), "{part} is missing: {block:?}");
        }
        assert!(!block.contains("connection"), "{block:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_carries_the_whole_check() {
    let target = Target::start(Edge::Forwards).await;
    let (proxy, proxy_port) = listen().await;
    let connects = Log::default();
    let log = connects.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = proxy.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let head = read_head(&mut socket).await?;
                let authority = String::from_utf8_lossy(&head)
                    .split(' ')
                    .nth(1)?
                    .to_string();
                log.lock().unwrap().push(head);
                let mut upstream = TcpStream::connect(authority).await.ok()?;
                let reply = b"HTTP/1.1 200 Connection established\r\n\r\n";
                socket.write_all(reply).await.ok()?;
                copy_bidirectional(&mut socket, &mut upstream).await.ok()
            });
        }
    });
    let check = scan_h2c(&target, &["-x", &format!("http://127.0.0.1:{proxy_port}")]).await;
    assert_eq!(check["vulnerable"], true, "{check}");
    let through_proxy = text(&connects).len();
    assert_eq!(through_proxy, 4);
    assert_eq!(text(&target.requests).len(), through_proxy);
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_target_is_an_error() {
    let (listener, port) = listen().await;
    drop(listener);
    let checks = scan(&format!("http://127.0.0.1:{port}/"), &["-c", "h2c"]).await;
    let diagnostic = checks[0]["diagnostics"][0].as_str().unwrap();
    assert!(diagnostic.starts_with("check_failed"), "{diagnostic}");
}

fn names(checks: &[serde_json::Value]) -> Vec<&str> {
    checks
        .iter()
        .map(|check| check["check_type"].as_str().unwrap())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn default_checks_leave_out_h2() {
    let target = Target::start(Edge::Ignores).await;
    let url = target.url();
    let quick = ["--max-payloads", "1", "--baseline-count", "1"];
    let run = async |args: &[&str]| {
        let checks = scan(&url, &[&quick, args].concat()).await;
        names(&checks).join(",")
    };

    assert_eq!(run(&[]).await, DEFAULT_CHECKS.join(","));
    assert_eq!(
        DEFAULT_CHECKS,
        ["cl-te", "te-cl", "te-te", "h2c", "cl-edge"]
    );
    let with_h2 = format!("{},h2", DEFAULT_CHECKS.join(","));
    assert_eq!(run(&["--thorough"]).await, with_h2);
    assert_eq!(run(&["--fingerprint"]).await, DEFAULT_CHECKS.join(","));
    assert_eq!(run(&["--fingerprint", "--thorough"]).await, with_h2);
    assert_eq!(run(&["-c", "h2"]).await, "h2");
    // A named selection is not extended.
    assert_eq!(run(&["-c", "te-cl", "--thorough"]).await, "te-cl");
}

#[tokio::test(flavor = "multi_thread")]
async fn h2_downgrade_stays_a_default_check_on_https() {
    let (listener, port) = listen().await;
    drop(listener);
    let checks = scan(&format!("https://127.0.0.1:{port}/"), &[]).await;
    let expected = [&DEFAULT_CHECKS[..], &["h2-downgrade"]].concat();
    assert_eq!(names(&checks), expected);
}
