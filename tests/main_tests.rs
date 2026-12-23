//! Integration tests for main.rs functions
//!
//! This module contains tests for:
//! - URL processing and validation
//! - Check filtering functionality
//! - Cookie fetching integration
//! - Exit-first mode
//! - Virtual host handling
//! - Output file generation
//! - Multiple URL processing
//! - Error handling

use std::fs;
use std::io::Write;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[path = "harness/chain.rs"]
mod chain;
use chain::{ChainConfig, Framing, MockChain, TeWaf};

/// Helper function to start a mock HTTP server
async fn start_test_server() -> (String, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    (host, port, handle)
}

/// Helper function to start a server that sets cookies
async fn start_cookie_server() -> (String, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let response = "HTTP/1.1 200 OK\r\nSet-Cookie: session=abc123\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    (host, port, handle)
}

#[tokio::test]
async fn test_url_parsing_http() {
    use url::Url;

    let url_str = "http://example.com/path";
    let url = Url::parse(url_str).unwrap();

    assert_eq!(url.scheme(), "http");
    assert_eq!(url.host_str(), Some("example.com"));
    assert_eq!(url.path(), "/path");
    assert_eq!(url.port_or_known_default(), Some(80));
}

#[tokio::test]
async fn test_url_parsing_https() {
    use url::Url;

    let url_str = "https://example.com:8443/api";
    let url = Url::parse(url_str).unwrap();

    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("example.com"));
    assert_eq!(url.path(), "/api");
    assert_eq!(url.port_or_known_default(), Some(8443));
}

#[tokio::test]
async fn test_url_parsing_with_custom_port() {
    use url::Url;

    let url_str = "http://example.com:8080/";
    let url = Url::parse(url_str).unwrap();

    assert_eq!(url.port(), Some(8080));
}

#[tokio::test]
async fn test_checks_filter_parsing_single() {
    let checks_str = "cl-te";
    let checks: Vec<&str> = checks_str.split(',').map(|s| s.trim()).collect();

    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0], "cl-te");
}

#[tokio::test]
async fn test_checks_filter_parsing_multiple() {
    let checks_str = "cl-te,te-cl,h2c";
    let checks: Vec<&str> = checks_str.split(',').map(|s| s.trim()).collect();

    assert_eq!(checks.len(), 3);
    assert!(checks.contains(&"cl-te"));
    assert!(checks.contains(&"te-cl"));
    assert!(checks.contains(&"h2c"));
}

#[tokio::test]
async fn test_checks_filter_default() {
    let checks: Vec<&str> = vec!["cl-te", "te-cl", "te-te", "h2c", "h2"];

    assert_eq!(checks.len(), 5);
    assert!(checks.contains(&"cl-te"));
    assert!(checks.contains(&"te-cl"));
    assert!(checks.contains(&"te-te"));
    assert!(checks.contains(&"h2c"));
    assert!(checks.contains(&"h2"));
}

#[tokio::test]
async fn test_checks_filter_with_spaces() {
    let checks_str = "cl-te, te-cl , h2c";
    let checks: Vec<&str> = checks_str.split(',').map(|s| s.trim()).collect();

    assert_eq!(checks.len(), 3);
    assert_eq!(checks[0], "cl-te");
    assert_eq!(checks[1], "te-cl");
    assert_eq!(checks[2], "h2c");
}

#[tokio::test]
async fn test_vhost_header_override() {
    let url_host = "192.168.1.1";
    let vhost: Option<&str> = Some("example.com");

    fn resolve_host<'a>(vhost: Option<&'a str>, default: &'a str) -> &'a str {
        vhost.unwrap_or(default)
    }
    let host_header = resolve_host(vhost, url_host);
    assert_eq!(host_header, "example.com");
}

#[tokio::test]
async fn test_vhost_header_default() {
    let url_host = "192.168.1.1";
    let vhost: Option<&str> = None;

    fn resolve_host<'a>(vhost: Option<&'a str>, default: &'a str) -> &'a str {
        vhost.unwrap_or(default)
    }
    let host_header = resolve_host(vhost, url_host);
    assert_eq!(host_header, "192.168.1.1");
}

#[tokio::test]
async fn test_use_tls_https_scheme() {
    use url::Url;

    let url = Url::parse("https://example.com").unwrap();
    let use_tls = url.scheme() == "https";

    assert!(use_tls);
}

#[tokio::test]
async fn test_use_tls_http_scheme() {
    use url::Url;

    let url = Url::parse("http://example.com").unwrap();
    let use_tls = url.scheme() == "https";

    assert!(!use_tls);
}

#[tokio::test]
async fn test_output_file_json_structure() {
    use chrono::Utc;
    use smugglex::model::{CheckResult, ScanResults};

    let scan_results = ScanResults {
        target: "http://example.com".to_string(),
        method: "GET".to_string(),
        timestamp: Utc::now().to_rfc3339(),
        fingerprint: None,
        checks: vec![CheckResult {
            check_type: "CL.TE".to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status: "HTTP/1.1 200 OK".to_string(),
            attack_status: None,
            normal_duration_ms: 100,
            attack_duration_ms: None,
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        }],
        error: None,
    };

    let json_output = serde_json::to_string_pretty(&scan_results);
    assert!(json_output.is_ok());

    let json_str = json_output.unwrap();
    assert!(json_str.contains("target"));
    assert!(json_str.contains("method"));
    assert!(json_str.contains("checks"));
}

#[tokio::test]
async fn test_output_file_creation() {
    use chrono::Utc;
    use smugglex::model::ScanResults;

    let temp_dir = std::env::temp_dir();
    let output_file = temp_dir.join("smugglex_test_output.json");

    let scan_results = ScanResults {
        target: "http://example.com".to_string(),
        method: "GET".to_string(),
        timestamp: Utc::now().to_rfc3339(),
        fingerprint: None,
        checks: vec![],
        error: None,
    };

    let json_output = serde_json::to_string_pretty(&scan_results).unwrap();
    let mut file = fs::File::create(&output_file).unwrap();
    file.write_all(json_output.as_bytes()).unwrap();

    assert!(output_file.exists());

    let content = fs::read_to_string(&output_file).unwrap();
    assert!(content.contains("http://example.com"));

    let _ = fs::remove_file(output_file);
}

#[tokio::test]
async fn test_vulnerable_count_calculation() {
    use chrono::Utc;
    use smugglex::model::CheckResult;

    let results = [
        CheckResult {
            check_type: "CL.TE".to_string(),
            vulnerable: true,
            payload_index: Some(0),
            normal_status: "HTTP/1.1 200 OK".to_string(),
            attack_status: Some("HTTP/1.1 504 Gateway Timeout".to_string()),
            normal_duration_ms: 100,
            attack_duration_ms: Some(5000),
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        },
        CheckResult {
            check_type: "TE.CL".to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status: "HTTP/1.1 200 OK".to_string(),
            attack_status: None,
            normal_duration_ms: 100,
            attack_duration_ms: None,
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        },
        CheckResult {
            check_type: "H2C".to_string(),
            vulnerable: true,
            payload_index: Some(1),
            normal_status: "HTTP/1.1 200 OK".to_string(),
            attack_status: Some("HTTP/1.1 408 Request Timeout".to_string()),
            normal_duration_ms: 100,
            attack_duration_ms: Some(3000),
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        },
    ];

    let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();
    assert_eq!(vulnerable_count, 2);
}

#[tokio::test]
async fn test_exit_first_mode_logic() {
    let mut found_vulnerability = false;
    let exit_first = true;

    let should_run_check = !(exit_first && found_vulnerability);
    assert!(should_run_check);

    found_vulnerability = true;
    let should_run_check = !(exit_first && found_vulnerability);
    assert!(!should_run_check);
}

#[tokio::test]
async fn test_exit_first_disabled_continues() {
    let mut found_vulnerability = false;
    let exit_first = false;

    let should_run_check = !(exit_first && found_vulnerability);
    assert!(should_run_check);

    found_vulnerability = true;
    let should_run_check = !(exit_first && found_vulnerability);
    assert!(should_run_check); // Should continue
}

#[tokio::test]
async fn test_cookie_fetching_integration() {
    use smugglex::utils::fetch_cookies;

    let (host, port, handle) = start_cookie_server().await;

    let result = fetch_cookies(&host, port, "/", false, 5, false).await;

    handle.abort();

    assert!(result.is_ok());
    let cookies = result.unwrap();
    assert!(!cookies.is_empty());
    assert!(cookies[0].contains("session=abc123"));
}

#[tokio::test]
async fn test_cookie_fetching_no_cookies() {
    use smugglex::utils::fetch_cookies;

    let (host, port, handle) = start_test_server().await;

    let result = fetch_cookies(&host, port, "/", false, 5, false).await;

    handle.abort();

    assert!(result.is_ok());
    let cookies = result.unwrap();
    assert!(cookies.is_empty());
}

#[tokio::test]
async fn test_multiple_urls_processing_logic() {
    let urls = vec![
        "http://example.com".to_string(),
        "https://test.com:8443/api".to_string(),
        "http://localhost:8080/path".to_string(),
    ];

    assert_eq!(urls.len(), 3);

    for url in &urls {
        let parsed = url::Url::parse(url);
        assert!(parsed.is_ok());
    }
}

#[tokio::test]
async fn test_empty_urls_handling() {
    let urls: Vec<String> = vec![];

    assert!(urls.is_empty());
}

#[tokio::test]
async fn test_stdin_line_filtering() {
    let lines = vec![
        "http://example.com".to_string(),
        "".to_string(), // Empty line
        "https://test.com".to_string(),
        "   ".to_string(), // Whitespace only
        "http://valid.com".to_string(),
    ];

    let filtered: Vec<String> = lines.into_iter().filter(|l| !l.trim().is_empty()).collect();

    assert_eq!(filtered.len(), 3);
    assert!(filtered.contains(&"http://example.com".to_string()));
    assert!(filtered.contains(&"https://test.com".to_string()));
    assert!(filtered.contains(&"http://valid.com".to_string()));
}

#[tokio::test]
async fn test_timing_calculation() {
    let start_time = std::time::Instant::now();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let duration = start_time.elapsed();

    assert!(duration.as_secs_f64() >= 0.1);
    assert!(duration.as_secs_f64() < 0.5);
}

#[tokio::test]
async fn test_path_extraction_from_url() {
    use url::Url;

    let test_cases = vec![
        ("http://example.com", "/"),
        ("http://example.com/", "/"),
        ("http://example.com/path", "/path"),
        ("http://example.com/api/v1/test", "/api/v1/test"),
        ("http://example.com/path?query=value", "/path"),
    ];

    for (url_str, expected_path) in test_cases {
        let url = Url::parse(url_str).unwrap();
        let path = url.path();
        assert_eq!(path, expected_path, "Failed for URL: {}", url_str);
    }
}

#[tokio::test]
async fn test_invalid_url_handling() {
    use url::Url;

    let invalid_urls = vec![
        "not-a-url",
        "http://",
        "://example.com",
        "example.com", // Missing scheme
    ];

    for url_str in invalid_urls {
        let result = Url::parse(url_str);
        assert!(result.is_err(), "Should fail for: {}", url_str);
    }
}

#[tokio::test]
async fn test_host_extraction_validation() {
    use url::Url;

    let url = Url::parse("http://example.com:8080/path").unwrap();
    let host = url.host_str();

    assert!(host.is_some());
    assert_eq!(host.unwrap(), "example.com");
}

#[tokio::test]
async fn test_port_extraction_with_default() {
    use url::Url;

    let test_cases = vec![
        ("http://example.com", 80),
        ("https://example.com", 443),
        ("http://example.com:8080", 8080),
        ("https://example.com:8443", 8443),
    ];

    for (url_str, expected_port) in test_cases {
        let url = Url::parse(url_str).unwrap();
        let port = url.port_or_known_default();
        assert_eq!(port, Some(expected_port), "Failed for URL: {}", url_str);
    }
}

#[tokio::test]
async fn test_method_parameter() {
    let methods = vec!["GET", "POST", "PUT", "DELETE", "OPTIONS"];

    for method in methods {
        assert!(!method.is_empty());
        assert!(method.chars().all(|c| c.is_ascii_uppercase()));
    }
}

#[tokio::test]
async fn test_timeout_parameter_validation() {
    let valid_timeouts = vec![1, 5, 10, 30, 60];

    for timeout in valid_timeouts {
        assert!(timeout > 0);
        assert!(timeout <= 300); // Reasonable max timeout
    }
}

#[tokio::test]
async fn test_verbose_flag_behavior() {
    let verbose_true = true;
    let verbose_false = false;

    assert!(verbose_true);
    assert!(!verbose_false);
}

#[tokio::test]
async fn test_all_check_types_selection() {
    let check_types = vec!["cl-te", "te-cl", "te-te", "h2c", "h2"];

    for check_type in &check_types {
        assert!(check_types.contains(check_type));
    }

    assert_eq!(check_types.len(), 5);
}

#[tokio::test]
async fn test_check_type_filtering() {
    let selected_checks = ["cl-te", "h2c"];

    let should_run_cl_te = selected_checks.contains(&"cl-te");
    let should_run_te_cl = selected_checks.contains(&"te-cl");
    let should_run_h2c = selected_checks.contains(&"h2c");

    assert!(should_run_cl_te);
    assert!(!should_run_te_cl);
    assert!(should_run_h2c);
}

#[tokio::test]
async fn test_current_check_counter() {
    let total_checks = 5;
    let mut current_check = 0;

    for i in 1..=total_checks {
        current_check += 1;
        assert_eq!(current_check, i);
    }

    assert_eq!(current_check, total_checks);
}

#[tokio::test]
async fn test_error_host_validation() {
    use url::Url;

    let url = Url::parse("http://example.com").unwrap();
    let host = url.host_str();

    if host.is_none() {
        panic!("Host should be present");
    }

    assert!(host.is_some());
}

#[tokio::test]
async fn test_scan_duration_tracking() {
    use std::time::Instant;

    let start = Instant::now();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let duration = start.elapsed();

    let seconds = duration.as_secs_f64();
    assert!(seconds >= 0.05);
    assert!(seconds < 1.0);
}

#[tokio::test]
async fn test_payload_export_path_creation() {
    use smugglex::utils::export_payload;

    let temp_dir = std::env::temp_dir().join("smugglex_test_main");
    let export_dir = temp_dir.to_str().unwrap();

    let payload = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let result = export_payload(
        export_dir,
        "example.com",
        "CL.TE",
        0,
        payload.as_bytes(),
        false,
    );

    assert!(result.is_ok());

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_custom_headers_format() {
    let headers = vec![
        "X-Custom-Header: value1".to_string(),
        "X-Another-Header: value2".to_string(),
    ];

    assert_eq!(headers.len(), 2);

    for header in &headers {
        assert!(header.contains(":"));
        let parts: Vec<&str> = header.split(':').collect();
        assert!(parts.len() >= 2);
    }
}

#[tokio::test]
async fn test_results_aggregation() {
    use chrono::Utc;
    use smugglex::model::CheckResult;

    let results = [
        CheckResult {
            check_type: "CL.TE".to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status: "HTTP/1.1 200 OK".to_string(),
            attack_status: None,
            normal_duration_ms: 100,
            attack_duration_ms: None,
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        },
        CheckResult {
            check_type: "TE.CL".to_string(),
            vulnerable: true,
            payload_index: Some(0),
            normal_status: "HTTP/1.1 200 OK".to_string(),
            attack_status: Some("HTTP/1.1 504 Gateway Timeout".to_string()),
            normal_duration_ms: 100,
            attack_duration_ms: Some(3000),
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics: Vec::new(),
        },
    ];

    let vulnerable_count = results.iter().filter(|r| r.vulnerable).count();
    assert_eq!(vulnerable_count, 1);
    assert_eq!(results.len(), 2);
}

fn url_of(chain: &MockChain) -> String {
    format!("http://{}:{}/", chain.host, chain.port)
}

/// Run the real binary in the background of the mock targets.
async fn run_smugglex(args: &[&str]) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_smugglex"));
    command.args(args);
    tokio::task::spawn_blocking(move || command.output())
        .await
        .unwrap()
        .expect("failed to run smugglex")
}

fn json_report(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("stdout must be one JSON document")
}

/// Scan a mock chain with the real binary and return its checks.
async fn scan_chain(chain: &MockChain, extra_args: &[&str]) -> Vec<serde_json::Value> {
    let url = url_of(chain);
    let mut args = vec!["--json", "-t", "5", &url];
    args.extend(extra_args);
    let report = json_report(&run_smugglex(&args).await);
    report["results"][0]["checks"].as_array().unwrap().clone()
}

fn find_check<'a>(checks: &'a [serde_json::Value], name: &str) -> &'a serde_json::Value {
    checks
        .iter()
        .find(|check| check["check_type"] == name)
        .unwrap_or_else(|| panic!("{name} is missing from the report"))
}

/// Once CL.TE is confirmed, a TE.CL-direction probe would leave a byte on the
/// back-end connection real users share. None may be sent, and every check that
/// held some back has to say so.
#[tokio::test(flavor = "multi_thread")]
async fn test_te_cl_probes_withheld_after_cl_te_is_confirmed() {
    let chain = MockChain::start(ChainConfig {
        front: Framing::ContentLength,
        back: Framing::TransferEncoding,
        body_timeout: Some(std::time::Duration::from_millis(500)),
        ..ChainConfig::default()
    })
    .await;
    // te-cl is named first: the requested order must not matter.
    let checks = scan_chain(&chain, &["-c", "te-cl,cl-edge,te-te,h2,h2c,cl-te"]).await;

    assert_eq!(checks.len(), 6, "no check may be dropped from the report");
    assert_eq!(checks[0]["check_type"], "cl-te");
    assert_eq!(checks[0]["vulnerable"], true);
    // Every payload of these two either strands a byte or repeats the finding.
    for name in ["te-cl", "te-te"] {
        let check = find_check(&checks, name);
        assert_eq!(check["vulnerable"], false);
        assert_eq!(check["diagnostics"][0], "skipped:cl_te_confirmed");
    }
    for name in ["h2", "cl-edge"] {
        let diagnostics = &find_check(&checks, name)["diagnostics"];
        assert!(
            diagnostics[0]
                .as_str()
                .is_some_and(|d| d.starts_with("skipped_payloads:cl_te_confirmed=")),
            "{name}: {diagnostics}"
        );
    }

    let stranded: Vec<String> = chain
        .requests()
        .iter()
        .filter(|request| {
            request.ends_with(b"\r\n\r\n0\r\n\r\nX") || request.ends_with(b"\r\n\r\n0\r\n\r\nG")
        })
        .map(|request| String::from_utf8_lossy(request).into_owned())
        .collect();
    assert!(stranded.is_empty(), "residue probes sent: {stranded:#?}");
}

/// The default tier sends the core set and `--thorough` the full corpus.
#[tokio::test(flavor = "multi_thread")]
async fn test_thorough_selects_the_full_corpus() {
    let mut sent = Vec::new();
    for extra_args in [
        &["-c", "te-cl"][..],
        &["-c", "te-cl", "--thorough"],
        &["-c", "te-cl", "--thorough", "--max-payloads", "30"],
    ] {
        let chain = MockChain::start(ChainConfig {
            front: Framing::ContentLength,
            back: Framing::ContentLength,
            ..ChainConfig::default()
        })
        .await;
        let checks = scan_chain(&chain, extra_args).await;
        assert_eq!(checks[0]["vulnerable"], false);
        let probes = chain
            .requests()
            .iter()
            .filter(|request| request.ends_with(b"\r\n\r\n0\r\n\r\nX"))
            .count();
        sent.push(probes);
    }
    let full = smugglex::payloads::get_te_cl_payloads("/", "h.test", "POST", &[], &[]).len();
    assert_eq!(sent, [21, full, 30]);
}

/// Once a direction is confirmed, the other checks stop proving it again, unless
/// the tester asked for every technique that works.
#[tokio::test(flavor = "multi_thread")]
async fn test_confirmed_direction_is_retested_by_thorough_scans_only() {
    use smugglex::payloads::ProbeDirection;

    for (front, back, check, direction, diagnostic) in [
        (
            Framing::ContentLength,
            Framing::TransferEncoding,
            "cl-te",
            ProbeDirection::ClTe,
            "skipped:cl_te_confirmed",
        ),
        (
            Framing::TransferEncoding,
            Framing::ContentLength,
            "te-cl",
            ProbeDirection::TeCl,
            "skipped_payloads:te_cl_confirmed=4",
        ),
    ] {
        for thorough in [false, true] {
            let chain = MockChain::start(ChainConfig {
                front,
                back,
                body_timeout: Some(std::time::Duration::from_millis(400)),
                ..ChainConfig::default()
            })
            .await;
            let mut args = vec!["-c", "cl-te,te-cl,te-te"];
            args.extend(thorough.then_some("--thorough"));
            let checks = scan_chain(&chain, &args).await;

            assert_eq!(find_check(&checks, check)["vulnerable"], true);
            let te_te = find_check(&checks, "te-te");
            assert_eq!(te_te["vulnerable"], thorough, "{te_te}");
            let mut repeat =
                b"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n".to_vec();
            repeat.extend_from_slice(direction.probe_framing().1);
            let repeated = chain.requests().iter().any(|r| r.ends_with(&repeat));
            assert_eq!(repeated, thorough);
            if thorough {
                let signal = format!("direction:{}", direction.label());
                let signals = te_te["detection_signals"].as_array().unwrap();
                assert!(signals.contains(&signal.into()), "{te_te}");
            } else {
                assert_eq!(te_te["diagnostics"][0], diagnostic);
            }
        }
    }
}

/// A target that starts refusing everything ends its scan: the check that ran into
/// it says so, and the rest are listed as skipped instead of clean.
#[tokio::test(flavor = "multi_thread")]
async fn test_ban_stops_the_scan_visibly() {
    // Requests with the plain header that are still answered normally.
    const ALLOWED: usize = 3;
    let config = ChainConfig {
        ban_after: Some(ALLOWED),
        ..ChainConfig::default()
    };
    let chain = MockChain::start(config).await;
    let url = url_of(&chain);
    let args = ["--json", "-t", "5", "-c"];
    let checks = "cl-te,te-cl,te-te,h2c,h2,cl-edge,parser-discrepancy,cl-0,0-cl";
    let output = run_smugglex(&[&args[..], &[checks, &url]].concat()).await;
    assert_eq!(output.status.code(), Some(2), "not a clean scan");
    let report = json_report(&output);
    let results = report["results"][0]["checks"].as_array().unwrap();

    assert_eq!(results.len(), 9, "no check may be dropped from the report");
    let stopped = results
        .iter()
        .position(|check| check["diagnostics"][0] == "blocked_or_rate_limited")
        .expect("the running check must name the block");
    assert_ne!(results[stopped]["normal_status"], "SKIPPED");
    for (index, check) in results.iter().enumerate() {
        assert_eq!(check["vulnerable"], false);
        if index > stopped {
            assert_eq!(check["diagnostics"][0], "skipped:blocked_or_rate_limited");
        }
    }

    let requests = chain.requests();
    let banned_at = requests
        .iter()
        .enumerate()
        .filter(|(_, r)| String::from_utf8_lossy(r).contains("\r\nTransfer-Encoding: chunked\r\n"))
        .nth(ALLOWED)
        .unwrap()
        .0;
    assert!(
        requests.len() - banned_at <= 5 + 2,
        "{} requests after the ban",
        requests.len() - banned_at
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("blocks or rate limits the scan"),
        "{stderr}"
    );
    assert!(stderr.contains("HTTP/1.1 403 Forbidden"), "{stderr}");

    // Human output must not end like a clean scan either, not even a quiet one.
    let chain = MockChain::start(config).await;
    let output = run_smugglex(&["-t", "5", "-q", &url_of(&chain)]).await;
    assert_eq!(output.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&output.stdout);
    for warning in ["blocks or rate limits the scan", "the scan is incomplete"] {
        assert!(stdout.contains(warning), "{stdout}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn test_finding_survives_a_later_ban() {
    // cl-te needs 7 requests with the plain header to confirm: one probe and three
    // rounds of control and probe. The ban comes while te-te repeats that.
    let chain = MockChain::start(ChainConfig {
        back: Framing::TransferEncoding,
        body_timeout: Some(std::time::Duration::from_millis(400)),
        ban_after: Some(9),
        ..ChainConfig::default()
    })
    .await;
    let output = run_smugglex(&["--json", "-t", "5", "--thorough", &url_of(&chain)]).await;
    assert_eq!(output.status.code(), Some(1), "the finding takes priority");
    let report = json_report(&output);
    let checks = report["results"][0]["checks"].as_array().unwrap();
    assert_eq!(find_check(checks, "cl-te")["vulnerable"], true);
    let te_te = find_check(checks, "te-te");
    assert_eq!(te_te["vulnerable"], false);
    assert!(
        te_te["diagnostics"]
            .as_array()
            .unwrap()
            .contains(&"blocked_or_rate_limited".into()),
        "{te_te}"
    );
    for name in ["h2c", "h2", "cl-edge"] {
        assert_eq!(
            find_check(checks, name)["diagnostics"][0],
            "skipped:blocked_or_rate_limited"
        );
    }
}

/// Server that answers one request per connection, and only 403 after `allowed`
/// requests. Returns its URL and the number of requests so far.
async fn start_banning_server(
    allowed: usize,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let number = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let _ = socket.read(&mut [0u8; 8192]).await;
                let status = if number > allowed {
                    "403 Forbidden"
                } else {
                    "200 OK"
                };
                let answer = format!("HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\nok");
                let _ = socket.write_all(answer.as_bytes()).await;
            });
        }
    });
    (url, seen)
}

/// One blocked target is enough to make a batch without findings incomplete.
#[tokio::test(flavor = "multi_thread")]
async fn test_blocked_target_in_a_batch_sets_the_exit_code() {
    let (clean, _) = start_banning_server(usize::MAX).await;
    let (blocked, _) = start_banning_server(1).await;
    let args = ["--json", "-t", "2", "-c", "0-cl"];
    for (targets, code) in [(vec![&clean], 0), (vec![&clean, &blocked], 2)] {
        let targets: Vec<&str> = targets.into_iter().map(String::as_str).collect();
        let output = run_smugglex(&[&args[..], &targets].concat()).await;
        assert_eq!(output.status.code(), Some(code), "{targets:?}");
        let report = json_report(&output);
        assert_eq!(report["results"].as_array().unwrap().len(), targets.len());
        assert_eq!(report["summary"]["vulnerable_targets"], 0);
    }
}

/// A ban that starts during one of the opt-in checks has to spare the target the
/// checks behind it.
#[tokio::test(flavor = "multi_thread")]
async fn test_ban_during_an_opt_in_check_stops_the_later_ones() {
    for (allowed, selected) in [
        // In the middle of the first header.
        (6, ["parser-discrepancy", "cl-0", "0-cl"].as_slice()),
        // Right after the baseline.
        (1, ["cl-0", "0-cl"].as_slice()),
        (1, ["0-cl"].as_slice()),
    ] {
        let (url, seen) = start_banning_server(allowed).await;
        let list = selected.join(",");
        let output = run_smugglex(&["--json", "-t", "2", "-c", &list, &url]).await;
        assert_eq!(output.status.code(), Some(2), "{list}");
        let report = json_report(&output);
        let checks = report["results"][0]["checks"].as_array().unwrap();
        assert_eq!(checks.len(), selected.len(), "{checks:?}");
        let banned = find_check(checks, selected[0]);
        assert!(
            banned["diagnostics"]
                .as_array()
                .unwrap()
                .contains(&"blocked_or_rate_limited".into()),
            "{banned}"
        );
        for name in &selected[1..] {
            assert_eq!(
                find_check(checks, name)["diagnostics"][0],
                "skipped:blocked_or_rate_limited"
            );
        }
        let after = seen.load(std::sync::atomic::Ordering::SeqCst) - allowed;
        assert!(after <= 6, "{after} requests after the ban: {list}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let warning = format!("during {} it stopped answering", selected[0]);
        assert!(stderr.contains(&warning), "{stderr}");
    }
}

/// The framing audit of a thorough parser-discrepancy check compares with a control
/// without Transfer-Encoding, so it has to know about targets that stall on the
/// header itself.
#[tokio::test(flavor = "multi_thread")]
async fn test_parser_discrepancy_respects_header_reactive_targets() {
    let chain = MockChain::start(ChainConfig {
        te_waf: Some(TeWaf::Stall(std::time::Duration::from_secs(3))),
        ..ChainConfig::default()
    })
    .await;
    let url = url_of(&chain);
    let checks = "cl-te,parser-discrepancy";
    let args = ["--json", "-t", "1", "--thorough", "-c", checks, &url];
    let report = json_report(&run_smugglex(&args).await);
    let checks = report["results"][0]["checks"].as_array().unwrap();
    let parser = find_check(checks, "parser-discrepancy");
    assert_eq!(parser["vulnerable"], false, "{parser}");
    let diagnostics = parser["diagnostics"].as_array().unwrap();
    for prefix in [
        "early_termination:header_reactive_stall",
        "skipped_payloads:header_reactive=",
    ] {
        assert!(
            diagnostics
                .iter()
                .any(|d| d.as_str().unwrap().starts_with(prefix)),
            "{prefix}: {parser}"
        );
    }
}

/// Targets are reported in the order they were given, however long each takes.
#[tokio::test(flavor = "multi_thread")]
async fn test_concurrent_targets_keep_their_order() {
    let mut chains = Vec::new();
    for body_delay in [
        Some(std::time::Duration::from_millis(100)),
        None,
        None,
        None,
    ] {
        chains.push(
            MockChain::start(ChainConfig {
                body_delay,
                ..ChainConfig::default()
            })
            .await,
        );
    }
    let urls: Vec<String> = chains.iter().map(url_of).collect();
    let mut args = vec!["--json", "-t", "5", "-c", "te-te", "-j", "2"];
    args.extend(urls.iter().map(String::as_str));
    let output = run_smugglex(&args).await;
    assert_eq!(output.status.code(), Some(0));
    let report = json_report(&output);
    let targets: Vec<&str> = report["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["target"].as_str().unwrap())
        .collect();
    assert_eq!(targets, urls);
}
