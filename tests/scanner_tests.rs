//! Tests for smuggling detection scanner logic
//!
//! This module contains tests for:
//! - Timing-based detection thresholds and constants
//! - Timing multiplier and minimum delay validation
//! - Vulnerability detection logic for different scenarios
//! - HTTP status code parsing (408, 504 timeout codes)
//! - Edge cases for timing thresholds
//! - CheckResult state validation
//! - Progress message formatting showing current check number vs total checks (e.g., [1/4])
//! - Integration tests for run_checks_for_type function
//! - False positive reduction: multi-baseline, confirmation retries, baseline status code context

use chrono::Utc;
use indicatif::ProgressBar;
use smugglex::model::CheckResult;
use smugglex::payloads::{
    PayloadTier, get_cl_te_payloads_for, get_te_cl_payloads_for, get_te_te_payloads_for,
};
use smugglex::scanner::{
    BLOCK_RECHECK_INTERVAL, BLOCKED, CONFIRMATION_RETRIES, CheckParams, DEFAULT_BASELINE_COUNT,
    MIN_DELAY_MS, ScanSession, TIMING_MULTIPLIER, run_checks_for_type,
    run_checks_for_type_in_session,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[path = "harness/chain.rs"]
mod chain;
use chain::{ChainConfig, Framing, MockChain, RejectedBodies, TeWaf};

// ========== Constants Tests ==========

#[test]
fn test_timing_multiplier_constant() {
    assert_eq!(TIMING_MULTIPLIER, 3, "Timing multiplier should be 3x");
}

#[test]
fn test_min_delay_constant() {
    assert_eq!(
        MIN_DELAY_MS, 1000,
        "Minimum delay should be 1000ms (1 second)"
    );
}

#[test]
fn test_baseline_count_constant() {
    assert_eq!(DEFAULT_BASELINE_COUNT, 3, "Baseline count should be 3");
}

#[test]
fn test_confirmation_retries_constant() {
    assert_eq!(
        CONFIRMATION_RETRIES, 3,
        "Confirmation retries should be 3 (strict-majority threshold)"
    );
}

// ========== Progress Message Format Tests ==========

#[test]
fn test_progress_message_format_initial() {
    let current_check = 1;
    let total_checks = 4;
    let check_name = "CL.TE";
    let total_requests = 10;

    let message = format!(
        "[{}/{}] checking {} (0/{})",
        current_check, total_checks, check_name, total_requests
    );

    assert_eq!(message, "[1/4] checking CL.TE (0/10)");
}

#[test]
fn test_progress_message_format_with_percentage() {
    let current_check = 2;
    let total_checks = 4;
    let check_name = "TE.CL";
    let current = 5;
    let total_requests = 10;
    let percentage = (current as f64 / total_requests as f64 * 100.0) as u32;

    let message = format!(
        "[{}/{}] checking {} ({}/{} - {}%)",
        current_check, total_checks, check_name, current, total_requests, percentage
    );

    assert_eq!(message, "[2/4] checking TE.CL (5/10 - 50%)");
}

#[test]
fn test_progress_message_all_check_types() {
    let check_types = vec![("CL.TE", 1), ("TE.CL", 2), ("TE.TE", 3), ("H2C", 4)];
    let total_checks = 4;

    for (check_name, current_check) in check_types {
        let message = format!(
            "[{}/{}] checking {} (0/10)",
            current_check, total_checks, check_name
        );

        assert!(message.starts_with(&format!("[{}/{}]", current_check, total_checks)));
        assert!(message.contains(check_name));
    }
}

// ========== Timing Calculation Tests ==========

#[test]
fn test_timing_threshold_calculation() {
    let normal_duration = Duration::from_millis(200);
    let threshold = normal_duration.as_millis() * TIMING_MULTIPLIER;
    assert_eq!(threshold, 600, "Threshold should be 3x the normal duration");
}

#[test]
fn test_timing_threshold_various_durations() {
    let test_cases = vec![
        (100, 300),   // 100ms -> 300ms threshold
        (200, 600),   // 200ms -> 600ms threshold
        (500, 1500),  // 500ms -> 1500ms threshold
        (1000, 3000), // 1000ms -> 3000ms threshold
    ];

    for (base_ms, expected_threshold) in test_cases {
        let duration = Duration::from_millis(base_ms);
        let threshold = duration.as_millis() * TIMING_MULTIPLIER;
        assert_eq!(
            threshold, expected_threshold,
            "For base duration {}ms, threshold should be {}ms",
            base_ms, expected_threshold
        );
    }
}

// ========== Timing Detection Logic Tests ==========

#[test]
fn test_timing_detection_logic_vulnerable() {
    let normal_duration_ms = 200_u128;
    let attack_duration_ms = 1500_u128; // 7.5x slower
    let threshold = normal_duration_ms * TIMING_MULTIPLIER; // 600ms

    // Should be detected as vulnerable (exceeds threshold AND min delay)
    assert!(
        attack_duration_ms > threshold,
        "Attack duration should exceed threshold"
    );
    assert!(
        attack_duration_ms > MIN_DELAY_MS,
        "Attack duration should exceed minimum delay"
    );
}

#[test]
fn test_timing_detection_logic_not_vulnerable_below_threshold() {
    let normal_duration_ms = 300_u128;
    let attack_duration_ms = 800_u128; // 2.67x slower
    let threshold = normal_duration_ms * TIMING_MULTIPLIER; // 900ms

    // Should NOT be detected (below threshold even though exceeds min delay)
    assert!(
        attack_duration_ms < threshold,
        "Attack duration should be below threshold"
    );
}

#[test]
fn test_timing_detection_logic_not_vulnerable_below_min_delay() {
    let normal_duration_ms = 100_u128;
    let attack_duration_ms = 500_u128; // 5x slower
    let threshold = normal_duration_ms * TIMING_MULTIPLIER; // 300ms

    // Should NOT be detected (below min delay even though exceeds threshold)
    assert!(
        attack_duration_ms > threshold,
        "Attack duration exceeds threshold but is too fast"
    );
    assert!(
        attack_duration_ms < MIN_DELAY_MS,
        "Attack duration should be below minimum delay"
    );
}

#[test]
fn test_timing_detection_scenarios() {
    struct TestCase {
        name: &'static str,
        normal_ms: u128,
        attack_ms: u128,
        should_detect: bool,
    }

    let test_cases = vec![
        TestCase {
            name: "Clearly vulnerable - 10x slower",
            normal_ms: 200,
            attack_ms: 2000,
            should_detect: true,
        },
        TestCase {
            name: "Just above threshold and min delay",
            normal_ms: 400,
            attack_ms: 1201, // > 1200 (3x) and > 1000
            should_detect: true,
        },
        TestCase {
            name: "Below threshold",
            normal_ms: 500,
            attack_ms: 1400, // < 1500 (3x)
            should_detect: false,
        },
        TestCase {
            name: "Above threshold but below min delay",
            normal_ms: 100,
            attack_ms: 400, // > 300 (3x) but < 1000
            should_detect: false,
        },
        TestCase {
            name: "Edge case - exactly at min delay",
            normal_ms: 200,
            attack_ms: 1000,      // = MIN_DELAY_MS
            should_detect: false, // Not greater than MIN_DELAY_MS
        },
    ];

    for tc in test_cases {
        let threshold = tc.normal_ms * TIMING_MULTIPLIER;
        let exceeds_threshold = tc.attack_ms > threshold;
        let exceeds_min_delay = tc.attack_ms > MIN_DELAY_MS;
        let detected = exceeds_threshold && exceeds_min_delay;

        assert_eq!(
            detected, tc.should_detect,
            "Test case '{}' failed: normal={}ms, attack={}ms, threshold={}ms, detected={}, expected={}",
            tc.name, tc.normal_ms, tc.attack_ms, threshold, detected, tc.should_detect
        );
    }
}

// ========== HTTP Status Code Parsing Tests ==========

#[test]
fn test_status_code_parsing_valid_http11() {
    let status_line = "HTTP/1.1 504 Gateway Timeout";
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    assert_eq!(parts.len(), 4, "Status line should have 4 parts");
    assert!(
        parts[0].starts_with("HTTP/1."),
        "Should be HTTP/1.x protocol"
    );
    let status_code = parts[1].parse::<u16>().ok();
    assert_eq!(status_code, Some(504), "Status code should be 504");
}

#[test]
fn test_status_code_parsing_valid_http2() {
    let status_line = "HTTP/2 408 Request Timeout";
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    assert!(parts[0].starts_with("HTTP/2"), "Should be HTTP/2 protocol");
    let status_code = parts[1].parse::<u16>().ok();
    assert_eq!(status_code, Some(408), "Status code should be 408");
}

#[test]
fn test_status_code_parsing_various_codes() {
    let test_cases = vec![
        ("HTTP/1.1 200 OK", Some(200)),
        ("HTTP/1.1 404 Not Found", Some(404)),
        ("HTTP/1.1 500 Internal Server Error", Some(500)),
        ("HTTP/1.1 502 Bad Gateway", Some(502)),
        ("HTTP/1.1 503 Service Unavailable", Some(503)),
        ("HTTP/2 200 OK", Some(200)),
        ("HTTP/2.0 404 Not Found", Some(404)),
    ];

    for (status_line, expected_code) in test_cases {
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        let status_code = if parts.len() >= 2
            && (parts[0].starts_with("HTTP/1.") || parts[0].starts_with("HTTP/2"))
        {
            parts[1].parse::<u16>().ok()
        } else {
            None
        };
        assert_eq!(
            status_code, expected_code,
            "Status code should match for '{}'",
            status_line
        );
    }
}

#[test]
fn test_status_code_parsing_invalid_format() {
    let status_line = "Invalid response";
    let parts: Vec<&str> = status_line.split_whitespace().collect();
    let status_code = if parts.len() >= 2
        && (parts[0].starts_with("HTTP/1.") || parts[0].starts_with("HTTP/2"))
    {
        parts[1].parse::<u16>().ok()
    } else {
        None
    };
    assert_eq!(status_code, None);
}

#[test]
fn test_timeout_status_codes() {
    let timeout_codes = [408_u16, 504_u16];
    for code in timeout_codes {
        assert!(matches!(Some(code), Some(408) | Some(504)));
    }
}

#[test]
fn test_non_timeout_status_codes() {
    let normal_codes = [200_u16, 404_u16, 500_u16, 502_u16, 503_u16];
    for code in normal_codes {
        assert!(!matches!(Some(code), Some(408) | Some(504)));
    }
}

#[test]
fn test_check_result_vulnerable_state() {
    let result = CheckResult {
        check_type: "CL.TE".to_string(),
        vulnerable: true,
        payload_index: Some(2),
        normal_status: "HTTP/1.1 200 OK".to_string(),
        attack_status: Some("HTTP/1.1 504 Gateway Timeout".to_string()),
        normal_duration_ms: 150,
        attack_duration_ms: Some(5000),
        timestamp: Utc::now().to_rfc3339(),
        payload: None,
        confidence: None,
        detection_signals: Vec::new(),
        diagnostics: Vec::new(),
    };

    assert!(result.vulnerable);
    assert_eq!(result.payload_index, Some(2));
    assert!(result.attack_status.is_some());
    assert!(result.attack_duration_ms.is_some());
}

#[test]
fn test_check_result_not_vulnerable_state() {
    let result = CheckResult {
        check_type: "TE.CL".to_string(),
        vulnerable: false,
        payload_index: None,
        normal_status: "HTTP/1.1 200 OK".to_string(),
        attack_status: None,
        normal_duration_ms: 150,
        attack_duration_ms: None,
        timestamp: Utc::now().to_rfc3339(),
        payload: None,
        confidence: None,
        detection_signals: Vec::new(),
        diagnostics: Vec::new(),
    };

    assert!(!result.vulnerable);
    assert_eq!(result.payload_index, None);
    assert!(result.attack_status.is_none());
}

#[test]
fn test_duration_conversion() {
    let duration = Duration::from_millis(1500);
    let millis = duration.as_millis() as u64;
    assert_eq!(millis, 1500);
}

#[test]
fn test_edge_case_exact_threshold() {
    let normal_duration_ms = 500_u128;
    let threshold = normal_duration_ms * TIMING_MULTIPLIER; // 1500ms
    let attack_duration_ms = 1500_u128; // Exactly at threshold

    // At exact threshold, should NOT be detected (needs to exceed, not equal)
    assert_eq!(attack_duration_ms, threshold);
    assert!(attack_duration_ms <= threshold);
}

#[test]
fn test_edge_case_just_above_threshold() {
    let normal_duration_ms = 500_u128;
    let threshold = normal_duration_ms * TIMING_MULTIPLIER; // 1500ms
    let attack_duration_ms = 1501_u128; // Just above threshold

    // Should be detected (exceeds threshold AND min delay)
    assert!(attack_duration_ms > threshold);
    assert!(attack_duration_ms > MIN_DELAY_MS);
}

// ========== Integration Tests for run_checks_for_type ==========

/// Helper function to start a mock HTTP server that responds normally
async fn start_normal_server() -> (String, u16, tokio::task::JoinHandle<()>) {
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

/// Helper function to start a mock HTTP server that responds with timeout status
/// after DEFAULT_BASELINE_COUNT normal requests. Also responds with 504 on confirmation retries.
async fn start_timeout_server() -> (String, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // First DEFAULT_BASELINE_COUNT requests (baseline) return 200 OK
                    // Subsequent requests (attack + confirmation) return 504
                    let response = if n <= DEFAULT_BASELINE_COUNT {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    } else {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    (host, port, handle)
}

/// Helper function to start a mock HTTP server that responds slowly
/// after DEFAULT_BASELINE_COUNT normal requests. Also delays on confirmation retries.
async fn start_slow_server() -> (String, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // First DEFAULT_BASELINE_COUNT requests (baseline) return immediately
                    // Subsequent requests (attack + confirmation) delay for 2 seconds
                    if n > DEFAULT_BASELINE_COUNT {
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                    }

                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    (host, port, handle)
}

#[tokio::test]
async fn test_run_checks_for_type_not_vulnerable() {
    let (host, port, handle) = start_normal_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TEST",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(!check_result.vulnerable);
    assert_eq!(check_result.check_type, "TEST");
    assert_eq!(check_result.payload_index, None);
    assert_eq!(check_result.confidence, None);
}

#[tokio::test]
async fn test_run_checks_for_type_vulnerable_timeout_status() {
    let (host, port, handle) = start_timeout_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable);
    assert_eq!(check_result.check_type, "CL.TE");
    assert_eq!(check_result.payload_index, Some(0));
    assert!(check_result.attack_status.is_some());
    assert!(check_result.confidence.is_some());
}

#[tokio::test]
async fn test_run_checks_for_type_vulnerable_timing() {
    let (host, port, handle) = start_slow_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TE.CL",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable);
    assert_eq!(check_result.check_type, "TE.CL");
    assert_eq!(check_result.payload_index, Some(0));
    assert!(check_result.confidence.is_some());
}

#[tokio::test]
async fn test_run_checks_for_type_multiple_payloads() {
    let (host, port, handle) = start_timeout_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    // Multiple attack requests - first one should trigger vulnerability
    let attack_requests = vec![
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
            host
        ),
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest2",
            host
        ),
    ];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "H2C",
        host: &host,
        port,
        path: "/test",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 2,
        total_checks: 5,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable);
    assert_eq!(check_result.payload_index, Some(0));
}

#[tokio::test]
async fn test_run_checks_for_type_with_export_dir() {
    let (host, port, handle) = start_timeout_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let temp_dir = std::env::temp_dir().join("smugglex_test_export");
    std::fs::create_dir_all(&temp_dir).unwrap();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TE.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: Some(temp_dir.to_str().unwrap()),
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn test_run_checks_for_type_verbose_mode() {
    let (host, port, handle) = start_normal_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "H2",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: true, // Test verbose mode
        use_tls: false,
        export_dir: None,
        current_check: 5,
        total_checks: 5,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(!check_result.vulnerable);
}

#[tokio::test]
async fn test_run_checks_for_type_with_custom_path() {
    let (host, port, handle) = start_normal_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET /api/v1/test HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/api/v1/test",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_run_checks_for_type_empty_payloads() {
    let (host, port, handle) = start_normal_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests: Vec<String> = vec![]; // Empty payload list

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TEST",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(!check_result.vulnerable);
}

#[tokio::test]
async fn test_run_checks_for_type_different_check_names() {
    let (host, port, handle) = start_normal_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let check_names = vec!["CL.TE", "TE.CL", "TE.TE", "H2C", "H2"];

    for check_name in check_names {
        let attack_requests = vec![format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host)];

        let result = run_checks_for_type(CheckParams {
            pb: &pb,
            check_name,
            host: &host,
            port,
            path: "/",
            attack_requests: attack_requests
                .into_iter()
                .map(String::into_bytes)
                .collect(),
            timeout: 5,
            verbose: false,
            use_tls: false,
            export_dir: None,
            current_check: 1,
            total_checks: 1,
            delay: 0,
            baseline_count: DEFAULT_BASELINE_COUNT,
        })
        .await;

        assert!(result.is_ok());
        let check_result = result.unwrap();
        assert_eq!(check_result.check_type, check_name);
    }

    handle.abort();
}

#[tokio::test]
async fn test_run_checks_for_type_408_status_code() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // First DEFAULT_BASELINE_COUNT requests return 200, rest return 408
                    let response = if n <= DEFAULT_BASELINE_COUNT {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    } else {
                        "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n"
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host)];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable);
}

#[tokio::test]
async fn test_progress_bar_integration() {
    use indicatif::ProgressStyle;

    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.cyan} {msg}")
            .unwrap()
            .tick_strings(&["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]),
    );

    pb.set_message("Testing progress");
    pb.inc(1);
    pb.finish_and_clear();
}

// ========== False Positive Reduction Tests ==========

/// Test: flaky 504 that only appears once but not on confirmation retries -> not vulnerable
#[tokio::test]
async fn test_flaky_504_not_confirmed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline (1-3): 200 OK
                    // First attack (4): 504 (triggers initial detection)
                    // Confirmation retries (5+): 200 OK (not reproduced)
                    let response = if n <= DEFAULT_BASELINE_COUNT {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    } else if n == DEFAULT_BASELINE_COUNT + 1 {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    // Should NOT be vulnerable because confirmation retries returned 200
    assert!(
        !check_result.vulnerable,
        "Flaky 504 should not be flagged as vulnerable"
    );
    assert_eq!(check_result.confidence, None);
}

/// Test: a one-off status-only 504 must not be "confirmed" by retries that
/// never reproduce 504 but happen to run slow enough to trip the UNRELATED
/// timing-anomaly signal instead. Confirmation for a status-only detection
/// requires the retries to reproduce the SAME signal (408/504), not merely
/// *some* signal — otherwise ordinary jitter pushing retries past
/// MIN_DELAY_MS would wrongly promote a flaky gateway-timeout to a confirmed,
/// high-confidence finding.
#[tokio::test]
async fn test_status_only_detection_not_confirmed_by_unrelated_timing_signal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline (1-3): fast 200 OK.
                    // First attack (4): fast 504 -> status-only detection (no
                    // timing anomaly, since the response is immediate).
                    // Confirmation retries (5-7): never reproduce 504, but are
                    // slow enough (> MIN_DELAY_MS) to fire the timing-anomaly
                    // signal instead.
                    if n <= DEFAULT_BASELINE_COUNT {
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!",
                            )
                            .await;
                    } else if n == DEFAULT_BASELINE_COUNT + 1 {
                        let _ = socket
                            .write_all(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(MIN_DELAY_MS as u64 + 200)).await;
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!",
                            )
                            .await;
                    }
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(
        !check_result.vulnerable,
        "a one-off 504 reproduced only via an unrelated timing signal must not be confirmed"
    );
    assert_eq!(check_result.confidence, None);
}

/// Test: baseline itself returns 504 -> should not flag 504 as smuggling signal
#[tokio::test]
async fn test_baseline_504_not_flagged() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        // All requests return 504 (server is just slow/overloaded)
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let response = "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    // Should NOT be vulnerable because baseline also had 504
    assert!(
        !check_result.vulnerable,
        "Baseline 504 should not be flagged as smuggling"
    );
}

/// Test: connection timeout on first attack but normal on retries -> not vulnerable (strict confirmation)
#[tokio::test]
async fn test_connection_timeout_strict_confirmation() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline (1-3): normal response
                    // First attack (4): delay 6 seconds (will cause timeout with 5s timeout)
                    // Confirmation retries (5+): normal response
                    if n == DEFAULT_BASELINE_COUNT + 1 {
                        tokio::time::sleep(Duration::from_secs(6)).await;
                    }

                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TE.CL",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    // Should NOT be vulnerable because connection timeout not reproduced on ALL retries
    assert!(
        !check_result.vulnerable,
        "Unreproduced connection timeout should not be flagged"
    );
}

/// Test: confirmed vulnerability with both status code + timing -> High confidence
#[tokio::test]
async fn test_confirmed_vulnerability_high_confidence() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    if n <= DEFAULT_BASELINE_COUNT {
                        // Baseline: fast 200 OK
                        let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                        let _ = socket.write_all(response.as_bytes()).await;
                    } else {
                        // Attack + confirmation: 504 with delay (both status code + timing anomaly)
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                        let response = "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n";
                        let _ = socket.write_all(response.as_bytes()).await;
                    }
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable, "Should be detected as vulnerable");
    assert_eq!(
        check_result.confidence,
        Some(smugglex::model::Confidence::High),
        "Status code + timing anomaly should yield High confidence"
    );
}

/// Test: confirmed vulnerability with timing only -> Medium confidence
/// Baseline has ~400ms latency so 2s attack delay is >3x but <6x threshold
#[tokio::test]
async fn test_confirmed_vulnerability_medium_confidence() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline: 400ms delay (threshold = 1200ms, 6x = 2400ms)
                    // Attack + confirmation: 2000ms delay (>1200ms but <2400ms -> Medium)
                    if n > DEFAULT_BASELINE_COUNT {
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }

                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TE.CL",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(check_result.vulnerable, "Should be detected as vulnerable");
    assert_eq!(
        check_result.confidence,
        Some(smugglex::model::Confidence::Medium),
        "Timing-only anomaly should yield Medium confidence"
    );
}

// ========== Additional FP/FN Reduction Tests ==========

/// Single transient 504 in baseline should NOT disable the status-code signal.
/// (Majority of baseline is still 200, so 504 attack remains a smuggling signal.)
#[tokio::test]
async fn test_single_baseline_504_does_not_disable_signal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline 1 = 504 (single spurious), baseline 2,3 = 200 OK.
                    // Attack + confirmations (n >= 4) = 504.
                    let response = if n == 1 || n > DEFAULT_BASELINE_COUNT {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();

    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(
        check_result.vulnerable,
        "A single transient 504 in baseline should not suppress detection"
    );
}

/// `baseline_count: 0` must not panic; it should be clamped to a single baseline probe.
#[tokio::test]
async fn test_baseline_count_zero_does_not_panic() {
    let (host, port, handle) = start_normal_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host)];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: 0,
    })
    .await;

    handle.abort();
    assert!(
        result.is_ok(),
        "baseline_count=0 must be clamped, not panic"
    );
}

/// Confirmation requires strict majority (>N/2) for status/timing signals.
/// With 3 retries: only 1 of 3 reproducing must NOT confirm.
#[tokio::test]
async fn test_minority_confirmation_not_flagged() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;

                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline 1..=3: 200 OK
                    // First attack (n=4): 504  -> initial detection
                    // Confirmations (n=5,6,7): only n=5 reproduces 504; n=6,7 return 200
                    // That's 1/3 reproduced -> minority -> NOT confirmed.
                    let response = if n <= DEFAULT_BASELINE_COUNT {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    } else if n == DEFAULT_BASELINE_COUNT + 1 || n == DEFAULT_BASELINE_COUNT + 2 {
                        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!"
                    };
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    assert!(result.is_ok());
    let check_result = result.unwrap();
    assert!(
        !check_result.vulnerable,
        "Minority reproduction (1/3) must not confirm vulnerability"
    );
}

// ========== Differential Control Comparison Tests ==========

/// Mock server that is uniformly slow on every request after baseline,
/// regardless of whether the request carries smuggling artifacts.
/// This simulates a backend with naturally slow POST handling — the canonical
/// "slow heavy POST" false-positive scenario.
async fn start_uniformly_slow_post_server() -> (String, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = socket.read(&mut buf).await;
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline GETs (1..=3) are fast.
                    // Every post-baseline request (attack, retries, control) is slow.
                    if n > DEFAULT_BASELINE_COUNT {
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                    }
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    (host, port, handle)
}

/// Mock server that is slow whenever the request carries a Transfer-Encoding
/// header, whatever the body looks like. No framing disagreement is involved:
/// this is a WAF tarpit or a slow TE+CL code path.
async fn start_te_reactive_server() -> (String, u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n_read = socket.read(&mut buf).await.unwrap_or(0);
                    let body_str = String::from_utf8_lossy(&buf[..n_read]).to_ascii_lowercase();
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    let has_te = body_str.contains("transfer-encoding");
                    if n > DEFAULT_BASELINE_COUNT && has_te {
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                    }
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    (host, port, handle)
}

/// FP rejection: a TE-carrying payload against a backend that is slow on EVERY
/// POST should be rejected via differential control comparison — the stripped
/// control also takes ~2s, proving the slowness is not caused by the smuggling
/// artifacts.
#[tokio::test]
async fn test_uniform_slow_backend_rejected_via_control() {
    let (host, port, handle) = start_uniformly_slow_post_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    // Realistic CL.TE-style payload with Transfer-Encoding header — triggers
    // the control-comparison codepath.
    let attack_requests = vec![format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n0\r\n\r\nG",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    let check_result = result.unwrap();
    assert!(
        !check_result.vulnerable,
        "Uniform slow backend should be rejected as FP via control comparison"
    );
}

/// FP rejection: a target that stalls on the Transfer-Encoding header itself
/// also stalls on the aligned control, so nothing may be reported and the check
/// must stop after two techniques instead of paying two timeouts for each.
#[tokio::test]
async fn test_header_reactive_stall_rejected_and_abandoned() {
    let (host, port, handle) = start_te_reactive_server().await;

    let payloads = get_cl_te_payloads_for(PayloadTier::Core, "/", &host, "POST", &[], &[]);
    let start = std::time::Instant::now();
    let check_result = run_check("cl-te", &host, port, payloads).await;
    let elapsed = start.elapsed();

    handle.abort();
    assert!(
        !check_result.vulnerable,
        "a stall on the header itself is not a desync: {:?}",
        check_result.detection_signals
    );
    assert_eq!(
        check_result.diagnostics,
        ["early_termination:header_reactive_stall"]
    );
    // Two techniques, one probe and one control each, 2s per stall.
    assert!(
        elapsed < Duration::from_secs(12),
        "the check must stop after two rejections, took {elapsed:?}"
    );
}

// ========== Mock Chain Tests ==========

/// Run one check with the defaults every chain test shares.
async fn run_check(
    check_name: &str,
    host: &str,
    port: u16,
    attack_requests: Vec<Vec<u8>>,
) -> CheckResult {
    run_check_with_timeout(check_name, host, port, attack_requests, 5).await
}

async fn run_check_with_timeout(
    check_name: &str,
    host: &str,
    port: u16,
    attack_requests: Vec<Vec<u8>>,
    timeout: u64,
) -> CheckResult {
    let pb = ProgressBar::hidden();
    run_checks_for_type(CheckParams {
        pb: &pb,
        check_name,
        host,
        port,
        path: "/",
        attack_requests,
        timeout,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await
    .unwrap()
}

fn has_signal(result: &CheckResult, signal: &str) -> bool {
    result.detection_signals.iter().any(|s| s == signal)
}

/// Every request with a body takes 500ms on this route, controls included. That
/// must neither end the check early nor hide a back-end that also waits for the
/// missing body bytes.
#[tokio::test]
async fn test_slow_body_route_does_not_hide_cl_te() {
    let start = |back| {
        MockChain::start(ChainConfig {
            front: Framing::ContentLength,
            back,
            body_timeout: Some(Duration::from_millis(800)),
            body_delay: Some(Duration::from_millis(500)),
            ..ChainConfig::default()
        })
    };
    // The mock ignores obfuscated headers, so the technique that works comes
    // after more slow controls than `HEADER_REACTIVE_LIMIT` allows.
    let payloads = |host: &str| {
        let mut payloads = get_cl_te_payloads_for(PayloadTier::Core, "/", host, "POST", &[], &[]);
        payloads[..5].rotate_left(1);
        payloads.truncate(5);
        payloads
    };

    let chain = start(Framing::TransferEncoding).await;
    let result = run_check("cl-te", &chain.host, chain.port, payloads(&chain.host)).await;
    assert!(result.vulnerable, "diagnostics: {:?}", result.diagnostics);
    assert_eq!(result.payload_index, Some(4));
    assert!(has_signal(&result, "aligned_control_fast:3/3"));

    let healthy = start(Framing::ContentLength).await;
    let result = run_check(
        "cl-te",
        &healthy.host,
        healthy.port,
        payloads(&healthy.host),
    )
    .await;
    assert!(!result.vulnerable, "{:?}", result.detection_signals);
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    // The cost of a body is learned once: 6 baseline requests, 5 probes, one
    // aligned and one plain control, one plant with 3 follow-ups.
    assert_eq!(healthy.requests().len(), 17);
}

/// A back-end that gives up on the body after 600ms answers well below the
/// `MIN_DELAY_MS` floor. The paired rounds still have to find it, at medium
/// confidence at most.
#[tokio::test]
async fn test_sub_second_cl_te_detected() {
    let chain = MockChain::start(ChainConfig {
        front: Framing::ContentLength,
        back: Framing::TransferEncoding,
        body_timeout: Some(Duration::from_millis(600)),
        ..ChainConfig::default()
    })
    .await;
    let payloads = get_cl_te_payloads_for(PayloadTier::Core, "/", &chain.host, "POST", &[], &[]);
    let result = run_check("cl-te", &chain.host, chain.port, payloads).await;

    assert!(result.vulnerable, "diagnostics: {:?}", result.diagnostics);
    assert!(u128::from(result.attack_duration_ms.unwrap()) < MIN_DELAY_MS);
    assert_eq!(result.confidence, Some(smugglex::model::Confidence::Medium));
    assert!(has_signal(&result, "direction:CL.TE"));
    assert!(has_signal(&result, "aligned_control_fast:3/3"));
}

/// Most real front-ends wait longer for the back-end than the scanner does, so
/// the probe ends in the scanner's own timeout. The controls between the probes
/// were answered, which makes that more than an unexplained silence.
#[tokio::test]
async fn test_cl_te_beyond_own_timeout_has_medium_confidence() {
    let chain = MockChain::start(ChainConfig {
        front: Framing::ContentLength,
        back: Framing::TransferEncoding,
        body_timeout: Some(Duration::from_secs(30)),
        ..ChainConfig::default()
    })
    .await;
    let payloads = get_cl_te_payloads_for(PayloadTier::Core, "/", &chain.host, "POST", &[], &[]);
    let result = run_check_with_timeout("cl-te", &chain.host, chain.port, payloads, 1).await;

    assert!(result.vulnerable, "diagnostics: {:?}", result.diagnostics);
    assert!(has_signal(&result, "connection_timeout"));
    assert!(has_signal(&result, "aligned_control_fast:3/3"));
    assert_eq!(result.confidence, Some(smugglex::model::Confidence::Medium));
}

/// Each direction's probes may only fire on a target with that desync. The two
/// used to be swapped, which labeled every finding with the opposite name.
#[tokio::test]
async fn test_directions_are_not_confused() {
    let body_timeout = Some(Duration::from_millis(600));
    for (front, back, vulnerable_check) in [
        (Framing::ContentLength, Framing::TransferEncoding, "cl-te"),
        (Framing::TransferEncoding, Framing::ContentLength, "te-cl"),
    ] {
        for (check, payloads) in [
            (
                "cl-te",
                get_cl_te_payloads_for(PayloadTier::Core, "/", "h.test", "POST", &[], &[]),
            ),
            (
                "te-cl",
                get_te_cl_payloads_for(PayloadTier::Core, "/", "h.test", "POST", &[], &[]),
            ),
        ] {
            // A fresh chain per check: te-cl leaves a byte on the CL.TE one,
            // which is why a scan never runs it there.
            let chain = MockChain::start(ChainConfig {
                front,
                back,
                body_timeout,
                ..ChainConfig::default()
            })
            .await;
            let result = run_check(check, &chain.host, chain.port, payloads).await;
            assert_eq!(
                result.vulnerable,
                check == vulnerable_check,
                "{check} on a {vulnerable_check} target: {:?}",
                result.detection_signals
            );
        }
    }
}

/// TE.TE does not know which server ignores the obfuscated header, so it has to
/// find both directions and name the one it found.
#[tokio::test]
async fn test_te_te_reports_the_direction() {
    for (front, back, signal) in [
        (
            Framing::ContentLength,
            Framing::TransferEncoding,
            "direction:CL.TE",
        ),
        (
            Framing::TransferEncoding,
            Framing::ContentLength,
            "direction:TE.CL",
        ),
    ] {
        let chain = MockChain::start(ChainConfig {
            front,
            back,
            body_timeout: Some(Duration::from_millis(600)),
            ..ChainConfig::default()
        })
        .await;
        let payloads =
            get_te_te_payloads_for(PayloadTier::Core, "/", &chain.host, "POST", &[], &[]);
        let result = run_check("te-te", &chain.host, chain.port, payloads).await;
        assert!(result.vulnerable, "{signal}");
        assert!(
            has_signal(&result, signal),
            "{:?}",
            result.detection_signals
        );
        if signal == "direction:CL.TE" {
            assert!(
                !chain
                    .requests()
                    .iter()
                    .any(|request| request.ends_with(b"\r\n\r\n0\r\n\r\nX")),
                "the TE.CL pass must not reach a target the CL.TE pass confirmed"
            );
        }
    }
}

/// A CL.TE target that answers an incomplete body at once shows no timing signal.
/// Only the bytes its back-end keeps give it away.
#[tokio::test]
async fn test_second_request_desync_detected_without_timing_signal() {
    let chain = MockChain::start(ChainConfig {
        front: Framing::ContentLength,
        back: Framing::TransferEncoding,
        ..ChainConfig::default()
    })
    .await;
    let payloads = get_cl_te_payloads_for(PayloadTier::Core, "/", &chain.host, "POST", &[], &[]);
    let result = run_check("cl-te", &chain.host, chain.port, payloads).await;

    assert!(result.vulnerable, "diagnostics: {:?}", result.diagnostics);
    assert!(has_signal(&result, "second_request_desync"));
    assert!(has_signal(&result, "direction:CL.TE"));
    let plant = b"Content-Length: 12\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET / H";
    let plants = chain
        .requests()
        .iter()
        .filter(|request| request.ends_with(plant))
        .count();
    assert_eq!(plants, 2, "the divergence must reproduce across two plants");
}

/// The second-request probe plants CL.TE residue, so only the CL.TE check runs it.
#[tokio::test]
async fn test_second_request_probe_runs_for_cl_te_only() {
    let chain = MockChain::start(ChainConfig {
        front: Framing::ContentLength,
        back: Framing::ContentLength,
        ..ChainConfig::default()
    })
    .await;
    for (check, plants) in [("te-te", 0), ("cl-te", 1)] {
        let payloads =
            get_cl_te_payloads_for(PayloadTier::Core, "/", &chain.host, "POST", &[], &[]);
        let result = run_check(check, &chain.host, chain.port, payloads).await;
        assert!(!result.vulnerable);
        let sent = chain
            .requests()
            .iter()
            .filter(|request| request.ends_with(b"\r\n\r\n0\r\n\r\nGET / H"))
            .count();
        assert_eq!(sent, plants, "plants sent once {check} has run");
    }
}

/// FP rejection: a WAF that blocks the scanner after a number of suspicious
/// requests makes every follow-up diverge from the baseline, with or without a
/// plant. The block may start during the payload loop or with the plant itself.
#[tokio::test]
async fn test_ban_after_n_requests_is_not_a_second_request_desync() {
    let payloads = get_cl_te_payloads_for(PayloadTier::Core, "/", "h.test", "POST", &[], &[]);
    // `ban_after` counts the requests with the plain header only.
    let plain_te = payloads
        .iter()
        .filter(|p| String::from_utf8_lossy(p).contains("\r\nTransfer-Encoding: chunked\r\n"))
        .count();
    for ban_after in [0, plain_te] {
        let chain = MockChain::start(ChainConfig {
            front: Framing::ContentLength,
            back: Framing::ContentLength,
            ban_after: Some(ban_after),
            ..ChainConfig::default()
        })
        .await;
        let result = run_check("cl-te", &chain.host, chain.port, payloads.clone()).await;
        assert!(
            !result.vulnerable,
            "ban after {ban_after}: {:?}",
            result.detection_signals
        );
        assert_eq!(result.diagnostics, ["target_state_changed"]);
    }
}

/// Noise-aware threshold: a noisy baseline whose max approaches the attack
/// timing should suppress detection — the attack must beat both the relative
/// multiplier and the worst-baseline-plus-buffer floor.
#[tokio::test]
async fn test_noisy_baseline_suppresses_borderline_attack() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let _ = socket.read(&mut buf).await;
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline: one slow (1500ms) + two fast probes. median is fast
                    // but max=1500ms, so the noise-aware threshold is at least
                    // 1500+500=2000ms. A 1200ms "attack" must NOT trigger.
                    if n == 1 {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                    } else if n > DEFAULT_BASELINE_COUNT {
                        tokio::time::sleep(Duration::from_millis(1200)).await;
                    }
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    let check_result = result.unwrap();
    assert!(
        !check_result.vulnerable,
        "Borderline attack within noisy baseline range must not flag"
    );
}

/// Body-divergence escape clause: a TE-carrying attack against a backend that
/// is uniformly slow (would normally be rejected as FP via control timing
/// similarity) MUST still be flagged when the attack response body differs
/// substantially from the control body — that body change is the canonical
/// smuggling desync signature and overrides the timing similarity rule.
#[tokio::test]
async fn test_body_divergence_overrides_control_timing_similarity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n_read = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n_read]).to_ascii_lowercase();

                    // Backend is slow whenever the request shape carries a
                    // non-empty body (Transfer-Encoding present, or
                    // Content-Length != 0). CL:0 method-matched baselines run
                    // fast, attack (TE) and control (CL=body_len padding) both
                    // run slow — this is the scenario the body-divergence
                    // escape clause exists for.
                    let has_te = req.contains("transfer-encoding");
                    let has_cl_nonzero = req.lines().any(|l| {
                        let lt = l.trim_start();
                        lt.starts_with("content-length:")
                            && !lt
                                .trim_start_matches("content-length:")
                                .trim()
                                .starts_with('0')
                    });
                    if has_te || has_cl_nonzero {
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                    }

                    // TE-carrying request: small error-shaped body (simulating
                    // backend desync where the smuggled chunk was misinterpreted).
                    // Non-TE request (baseline / control): full normal response.
                    let body = if has_te {
                        "ERR: bad chunk"
                    } else {
                        "Hello, World! This is a normal substantial response body that exceeds the body-divergence minimum size threshold so the heuristic kicks in."
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    // `+6` has no aligned control, so this exercises the framing-stripped one.
    let attack_requests = vec![format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nContent-Length: +6\r\n\r\n0\r\n\r\nG",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    let check_result = result.unwrap();
    assert!(
        check_result.vulnerable,
        "Body divergence between attack and control must escape the timing-similarity FP rule"
    );
    // Detection signals should record body divergence as the corroborating signal.
    assert!(
        check_result
            .detection_signals
            .iter()
            .any(|s| s == "body_divergence_vs_control"),
        "Expected body_divergence_vs_control in signals, got: {:?}",
        check_result.detection_signals
    );
}

/// Method-matched baseline: a backend where GET responses are fast but POST
/// responses are intrinsically slow (~1.4s) must NOT flag a 1.5s POST attack —
/// the method-matched baseline lifts the noise floor so borderline POSTs don't
/// look anomalous against the cheap GET baseline.
#[tokio::test]
async fn test_method_matched_baseline_suppresses_post_only_slowness() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n_read = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n_read]);
                    let method = req.split_whitespace().next().unwrap_or("");
                    // GET: fast. POST (and any non-GET): always ~1400ms.
                    if !method.eq_ignore_ascii_case("GET") {
                        tokio::time::sleep(Duration::from_millis(1400)).await;
                    }
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    // POST attack that takes ~1400ms — same as POST baseline.
    let attack_requests = vec![format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    let check_result = result.unwrap();
    assert!(
        !check_result.vulnerable,
        "POST-intrinsic slowness must be absorbed by method-matched baseline, not flagged"
    );
}

/// Consecutive FP-rejection early-termination: a backend where every
/// TE-carrying request slows uniformly (control comparison rejects each
/// one) must short-circuit the check after N consecutive control-FP
/// rejections. The check result records the reason in `diagnostics` and
/// the scan does not iterate through every payload variation.
#[tokio::test]
async fn test_consecutive_fp_rejections_short_circuit_check() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n_read = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n_read]).to_ascii_lowercase();

                    // Slow on any request that carries a body (TE or non-zero
                    // CL). CL:0 baselines and bare GETs are fast. Each TE
                    // payload variant therefore detects + is rejected via
                    // control timing similarity.
                    let has_body = req.contains("transfer-encoding")
                        || req.lines().any(|l| {
                            let lt = l.trim_start();
                            lt.starts_with("content-length:")
                                && !lt
                                    .trim_start_matches("content-length:")
                                    .trim()
                                    .starts_with('0')
                        });
                    if has_body {
                        tokio::time::sleep(Duration::from_millis(1500)).await;
                    }
                    let response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello, World!";
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    // Provide many payload variants so iteration would be very expensive
    // without early termination. Each is a CL.TE-shaped TE payload. `+6` has no
    // aligned control, so this exercises the framing-stripped one.
    let attack_requests: Vec<String> = (0..20)
        .map(|i| {
            format!(
                "POST /p{} HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nContent-Length: +6\r\n\r\n0\r\n\r\nG",
                i, host
            )
        })
        .collect();

    let start = std::time::Instant::now();
    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 6,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;
    let elapsed = start.elapsed();

    handle.abort();
    let check_result = result.unwrap();
    assert!(
        !check_result.vulnerable,
        "Uniform slow-on-body backend must be rejected as FP"
    );
    assert!(
        check_result
            .diagnostics
            .iter()
            .any(|d| d.starts_with("early_termination:consecutive_fp_rejections")),
        "Expected early_termination diagnostic, got: {:?}",
        check_result.diagnostics
    );
    // Sanity: the entire 20-payload sweep would take ~5 min without early
    // termination. Capping at 60s gives margin while catching regressions
    // where the limit stops being honored.
    assert!(
        elapsed.as_secs() < 60,
        "early termination should keep the check well under 60s, got {:?}",
        elapsed
    );
}

/// Post-attack follow-up GET divergence: the mock backend changes its baseline
/// GET response shape AFTER the attack (simulating a poisoned proxy↔backend
/// channel). The detection must record `followup_divergence` and survive even
/// when timing/body/header similarity would otherwise let the FP rule fire.
#[tokio::test]
async fn test_followup_divergence_signal_recorded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = addr.ip().to_string();
    let port = addr.port();

    let handle = tokio::spawn(async move {
        let request_count = Arc::new(AtomicUsize::new(0));
        loop {
            if let Ok((mut socket, _)) = listener.accept().await {
                let count = request_count.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n_read = socket.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n_read]).to_ascii_lowercase();
                    let has_te = req.contains("transfer-encoding");
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;

                    // Baseline GETs return normal substantial body.
                    // TE-carrying attack: slow + small body (desync signature).
                    // Follow-up GETs (after the attack window) return a
                    // significantly different body — simulating a backend
                    // whose connection state was poisoned by the smuggled
                    // prefix.
                    //
                    // Request order (POST attack triggers R8 method-matched
                    // POST baseline before the attack loop):
                    //   1..=3   GET baseline probes
                    //   4..=6   method-matched POST baselines (CL:0, no TE)
                    //   7       attack (with TE)
                    //   8..=10  3 confirmation retries (with TE)
                    //  11..=12  2 differential control samples (POST padded)
                    //  13..=15  3 follow-up GETs (post-desync window)
                    let is_followup = (13..=15).contains(&n);
                    if has_te {
                        tokio::time::sleep(Duration::from_millis(2000)).await;
                        let body = "ERR";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                    } else if is_followup {
                        // Post-desync: body diverges substantially from baseline.
                        let body = "DESYNC-MARKER-LONG-RESPONSE-PAYLOAD-SUFFICIENT-FOR-DIVERGENCE";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                    } else {
                        let body = "Hello, World!";
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = socket.write_all(response.as_bytes()).await;
                    }
                });
            }
        }
    });

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    // `+6` has no aligned control, so this exercises the framing-stripped one.
    let attack_requests = vec![format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nContent-Length: +6\r\n\r\n0\r\n\r\nG",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "CL.TE",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    let check_result = result.unwrap();
    assert!(
        check_result.vulnerable,
        "Vulnerability with follow-up desync must be reported"
    );
    assert!(
        check_result
            .detection_signals
            .iter()
            .any(|s| s.starts_with("followup_divergence")),
        "Expected followup_divergence signal, got: {:?}",
        check_result.detection_signals
    );
}

/// A confirmed timing-only detection must record its signals so users can audit.
#[tokio::test]
async fn test_detection_signals_populated_for_timing_only() {
    let (host, port, handle) = start_slow_server().await;

    let pb = ProgressBar::new_spinner();
    pb.finish_and_clear();

    let attack_requests = vec![format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\n\r\ntest1",
        host
    )];

    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "TE.CL",
        host: &host,
        port,
        path: "/",
        attack_requests: attack_requests
            .into_iter()
            .map(String::into_bytes)
            .collect(),
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    })
    .await;

    handle.abort();
    let check_result = result.unwrap();
    assert!(check_result.vulnerable);
    assert!(
        !check_result.detection_signals.is_empty(),
        "Detection signals must be populated for any vulnerability"
    );
    assert!(
        check_result
            .detection_signals
            .iter()
            .any(|s| s.starts_with("timing_anomaly")),
        "Timing-only detection must record timing_anomaly signal, got: {:?}",
        check_result.detection_signals
    );
}

/// A page this size does not fit into the socket buffers of a loopback
/// connection, so the server only gets it out if the client reads it.
const LARGE_PAGE_BYTES: usize = 16 * 1024 * 1024;

#[tokio::test]
async fn only_the_second_request_plant_reads_large_pages_to_the_end() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // (request, whether the whole page was written before the client hung up)
    let log = Arc::new(std::sync::Mutex::new(Vec::<(Vec<u8>, bool)>::new()));
    let server_log = log.clone();
    let page: Arc<Vec<u8>> = Arc::new(vec![b'y'; LARGE_PAGE_BYTES]);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (log, page) = (server_log.clone(), page.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                // Read-to-close framing: a capped body is only a lower bound.
                let head = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
                let mut sent = socket.write_all(head).await.is_ok();
                // In pieces: Windows takes a single write of any size into its
                // send buffer, whether or not the client reads it.
                for piece in page.chunks(64 * 1024) {
                    sent = sent && socket.write_all(piece).await.is_ok();
                }
                sent = sent && socket.shutdown().await.is_ok();
                log.lock().unwrap().push((buf[..n].to_vec(), sent));
            });
        }
    });

    let host = addr.ip().to_string();
    let pb = ProgressBar::hidden();
    let attack_requests =
        get_cl_te_payloads_for(PayloadTier::Core, "/", &host, "POST", &[], &[])[..2].to_vec();
    let result = run_checks_for_type(CheckParams {
        pb: &pb,
        check_name: "cl-te",
        host: &host,
        port: addr.port(),
        path: "/",
        attack_requests,
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: 3,
    })
    .await
    .unwrap();
    // The server notices the last hang-ups slightly after the scan returns.
    tokio::time::sleep(Duration::from_millis(200)).await;
    server.abort();

    assert!(!result.vulnerable, "{result:?}");
    let log = log.lock().unwrap();
    let plants = log
        .iter()
        .filter(|(request, _)| request.ends_with(b"0\r\n\r\nGET / H"))
        .count();
    assert_eq!(plants, 1, "a clean target gets a single plant");
    assert!(log.len() > plants);
    for (request, sent) in log.iter() {
        assert_eq!(
            *sent,
            request.ends_with(b"0\r\n\r\nGET / H"),
            "{:?}",
            String::from_utf8_lossy(request)
        );
    }
}

// ========== Scan Session Tests ==========

/// Run one check of a scan against `chain`.
async fn run_in_session(
    session: &mut ScanSession,
    chain: &MockChain,
    check_name: &str,
    attack_requests: Vec<Vec<u8>>,
) -> CheckResult {
    let pb = ProgressBar::hidden();
    let params = CheckParams {
        pb: &pb,
        check_name,
        host: &chain.host,
        port: chain.port,
        path: "/",
        attack_requests,
        timeout: 5,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    };
    run_checks_for_type_in_session(params, session)
        .await
        .unwrap()
}

/// The core payloads of the three checks that are about Transfer-Encoding.
fn te_checks(headers: &[String], cookies: &[String]) -> [(&'static str, Vec<Vec<u8>>); 3] {
    let tier = PayloadTier::Core;
    [
        (
            "cl-te",
            get_cl_te_payloads_for(tier, "/", "h.test", "POST", headers, cookies),
        ),
        (
            "te-cl",
            get_te_cl_payloads_for(tier, "/", "h.test", "POST", headers, cookies),
        ),
        (
            "te-te",
            get_te_te_payloads_for(tier, "/", "h.test", "POST", headers, cookies),
        ),
    ]
}

fn count_starting_with(chain: &MockChain, start: &[u8]) -> usize {
    chain
        .requests()
        .iter()
        .filter(|request| request.starts_with(start))
        .count()
}

fn is_plain_post(request: &[u8]) -> bool {
    request.starts_with(b"POST ") && request.ends_with(b"Content-Length: 0\r\n\r\n")
}

#[tokio::test]
async fn test_baseline_is_measured_once_per_scan() {
    let chain = MockChain::start(ChainConfig::default()).await;
    let mut session = ScanSession::new(&[], &[], false);
    let mut probes = 0;
    for (check, payloads) in te_checks(&[], &[]) {
        probes += payloads.len();
        let result = run_in_session(&mut session, &chain, check, payloads).await;
        assert_eq!(result.normal_status, "HTTP/1.1 200 OK");
        assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    }
    // 3 GET + 3 POST, and the plant of cl-te with its 3 follow-ups.
    assert_eq!(chain.requests().len(), probes + 6 + 4);

    // Another method or authority is another baseline.
    for (method, authority) in [("PUT", "h.test"), ("PUT", "other.test")] {
        let payloads = get_te_te_payloads_for(PayloadTier::Core, "/", authority, method, &[], &[]);
        let before = chain.requests().len();
        run_in_session(&mut session, &chain, "te-te", payloads.clone()).await;
        assert_eq!(chain.requests().len() - before, payloads.len() + 6);
    }
}

/// A back-end that answers before it reads the body never stalls, and an
/// application that ignores the method answers `GGET` like `GET`.
#[tokio::test]
async fn test_second_request_desync_does_not_depend_on_the_application() {
    let chain = MockChain::start(ChainConfig {
        back: Framing::TransferEncoding,
        any_method: true,
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let [(check, payloads), ..] = te_checks(&[], &[]);
    let result = run_in_session(&mut session, &chain, check, payloads).await;

    assert!(result.vulnerable, "{:?}", result.diagnostics);
    assert!(has_signal(&result, "second_request_desync"));
}

/// The follow-ups reach a planted connection by chance if the front-end has one
/// pool per thread. A hit that does not repeat is no finding, but no clean result
/// either.
#[tokio::test]
async fn test_unconfirmed_second_request_desync_is_a_diagnostic() {
    let chain = MockChain::start(ChainConfig {
        back: Framing::TransferEncoding,
        plants_in_reach: 1,
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let [(check, payloads), ..] = te_checks(&[], &[]);
    let result = run_in_session(&mut session, &chain, check, payloads).await;

    assert!(!result.vulnerable, "{:?}", result.detection_signals);
    assert_eq!(result.diagnostics, ["second_request_unconfirmed"]);
}

/// A back-end that answers early waits for the rest of the last timing probe and
/// takes the first plant for it. The `400` for that must not pass for a refusal.
#[tokio::test]
async fn test_first_plant_may_hit_an_unfinished_timing_probe() {
    let chain = MockChain::start(ChainConfig {
        back: Framing::TransferEncoding,
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let [(check, mut payloads), ..] = te_checks(&[], &[]);
    payloads.truncate(1);
    let result = run_in_session(&mut session, &chain, check, payloads).await;

    assert!(result.vulnerable, "{:?}", result.diagnostics);
    assert!(has_signal(&result, "second_request_desync"));
}

/// A route that objects to the body answers a plant like a server that refuses the
/// header does, but the bytes are left behind all the same. A back-end that reads
/// chunks sees an empty body in the plant.
#[tokio::test]
async fn test_route_that_rejects_bodies_does_not_hide_the_desync() {
    for rejects in [RejectedBodies::Empty, RejectedBodies::All] {
        let chain = MockChain::start(ChainConfig {
            back: Framing::TransferEncoding,
            rejects: Some(rejects),
            ..ChainConfig::default()
        })
        .await;
        let mut session = ScanSession::new(&[], &[], false);
        let [(check, payloads), ..] = te_checks(&[], &[]);
        let result = run_in_session(&mut session, &chain, check, payloads).await;

        assert!(result.vulnerable, "{:?}", result.diagnostics);
        assert!(has_signal(&result, "second_request_desync"));
    }
}

/// HAProxy 1.9 forwards `Transfer-Encoding:\x0bchunked` without understanding it.
/// A thorough scan looks for that in the next request as well.
#[tokio::test]
async fn test_thorough_scan_plants_obfuscated_headers() {
    let config = ChainConfig {
        back: Framing::TransferEncoding,
        te_line: "Transfer-Encoding:\x0bchunked",
        any_method: true,
        ..ChainConfig::default()
    };
    for (thorough, strict) in [(false, false), (true, false), (true, true)] {
        let chain = MockChain::start(ChainConfig { strict, ..config }).await;
        let mut session = ScanSession::new(&[], &[], thorough);
        let [(check, payloads), ..] = te_checks(&[], &[]);
        let result = run_in_session(&mut session, &chain, check, payloads).await;

        assert_eq!(result.vulnerable, thorough, "{:?}", result.diagnostics);
        if thorough {
            assert!(has_signal(&result, "second_request_desync"));
            assert!(has_signal(&result, "direction:CL.TE"));
            assert_eq!(result.confidence, Some(smugglex::model::Confidence::Medium));
            let payload = result.payload.unwrap();
            assert!(payload.contains("\x0bchunked\r\n\r\n0\r\n\r\nGET / H"));
        } else {
            assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
        }
    }
}

/// A spelling that the target refuses leaves nothing behind, so it costs one
/// request instead of four.
#[tokio::test]
async fn test_refused_plants_are_not_followed_up() {
    // The first refusal costs two ordinary requests and a second plant.
    for (strict, per_spelling, extra) in [(false, 4, 0), (true, 1, 3)] {
        let chain = MockChain::start(ChainConfig {
            strict,
            ..ChainConfig::default()
        })
        .await;
        let mut session = ScanSession::new(&[], &[], true);
        let [(check, payloads), ..] = te_checks(&[], &[]);
        let spellings = payloads.len();
        let result = run_in_session(&mut session, &chain, check, payloads).await;

        assert!(!result.vulnerable, "{:?}", result.detection_signals);
        assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
        // 6 baseline requests, the timing probes, and the plants. The plain one
        // is accepted by both targets.
        let plants = 4 + (spellings - 1) * per_spelling + extra;
        assert_eq!(chain.requests().len(), 6 + spellings + plants);
    }
}

/// On an authenticated route a baseline without the user's credentials is a 401,
/// and comparing anything with it is meaningless.
#[tokio::test]
async fn test_baseline_and_followups_carry_user_headers_and_cookies() {
    let headers = [
        "Authorization: Bearer t",
        "Content-Length: 99",
        "Connection: upgrade",
        "Host: other.test",
    ]
    .map(String::from);
    let cookies = ["sid=1".to_string(), "theme=dark".to_string()];
    // Answers an incomplete body at once, so that only the follow-ups reveal it.
    let chain = MockChain::start(ChainConfig {
        back: Framing::TransferEncoding,
        required_header: Some("Authorization: Bearer t"),
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&headers, &cookies, false);
    // The payload generators would copy the framing headers too.
    let [(check, payloads), ..] = te_checks(&headers[..1], &cookies);
    let result = run_in_session(&mut session, &chain, check, payloads).await;

    assert_eq!(result.normal_status, "HTTP/1.1 200 OK");
    assert!(
        has_signal(&result, "second_request_desync"),
        "{:?}",
        result.diagnostics
    );
    let ordinary: Vec<String> = chain
        .requests()
        .iter()
        .filter(|request| request.starts_with(b"GET ") || is_plain_post(request))
        .map(|request| String::from_utf8_lossy(request).into_owned())
        .collect();
    // 6 baseline requests and 3 follow-ups for each of 2 plants and 1 benign one.
    assert_eq!(ordinary.len(), 15);
    for request in ordinary {
        assert!(
            request.contains("\r\nAuthorization: Bearer t\r\n"),
            "{request}"
        );
        assert!(
            request.contains("\r\nCookie: sid=1; theme=dark\r\n"),
            "{request}"
        );
        for foreign in ["99", "upgrade", "other.test"] {
            assert!(!request.contains(foreign), "{foreign} in {request}");
        }
    }
}

/// A WAF that refuses every probe but answers everything else has not blocked the
/// scanner, and finding that out may only cost a few requests.
#[tokio::test]
async fn test_waf_that_refuses_te_requests_only_is_not_a_block() {
    let chain = MockChain::start(ChainConfig {
        te_waf: Some(TeWaf::Refuse),
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let mut probes = 0;
    for (check, payloads) in te_checks(&[], &[]) {
        probes += payloads.len();
        let result = run_in_session(&mut session, &chain, check, payloads).await;
        assert!(!result.vulnerable);
        assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    }
    assert!(!session.is_blocked());
    // Beyond the baseline and the follow-ups: one GET per interval, and one at the
    // end of each check.
    let rechecks = count_starting_with(&chain, b"GET ") - 3 - 3;
    assert!(
        (1..=probes / BLOCK_RECHECK_INTERVAL + 3).contains(&rechecks),
        "{rechecks} rechecks for {probes} probes"
    );
}

/// A ban that swallows requests looks like a header-reactive stall at first: the
/// probe and its control both time out.
#[tokio::test]
async fn test_silent_ban_is_not_a_header_reactive_stall() {
    let chain = MockChain::start(ChainConfig {
        ban_after: Some(0),
        silent_ban: true,
        ..ChainConfig::default()
    })
    .await;
    let pb = ProgressBar::hidden();
    let mut session = ScanSession::new(&[], &[], false);
    let [(check_name, attack_requests), ..] = te_checks(&[], &[]);
    let params = CheckParams {
        pb: &pb,
        check_name,
        host: &chain.host,
        port: chain.port,
        path: "/",
        attack_requests,
        timeout: 1,
        verbose: false,
        use_tls: false,
        export_dir: None,
        current_check: 1,
        total_checks: 1,
        delay: 0,
        baseline_count: DEFAULT_BASELINE_COUNT,
    };
    let result = run_checks_for_type_in_session(params, &mut session)
        .await
        .unwrap();
    assert_eq!(result.diagnostics, [BLOCKED]);
    assert!(!result.vulnerable);
    // 6 baseline requests, the probe, its control, and the baseline GET twice.
    assert_eq!(chain.requests().len(), 10);
}

/// A target that drops one baseline request has not thereby announced that it
/// drops requests: once it drops all of them, it is blocking the scan.
#[tokio::test]
async fn test_closing_ban_is_noticed_despite_a_failed_baseline_sample() {
    let chain = MockChain::start(ChainConfig {
        ban_after: Some(0),
        closing_ban: true,
        dropped_request: Some(1),
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let [(check_name, attack_requests), ..] = te_checks(&[], &[]);
    let result = run_in_session(&mut session, &chain, check_name, attack_requests).await;
    assert_eq!(result.diagnostics, [BLOCKED]);
    assert!(session.is_blocked());
}

/// Every probe is slow together with its control on a header-reactive target, so
/// each repetition costs two stalls. Later checks must profit from the first.
#[tokio::test]
async fn test_header_reactive_lines_are_shared() {
    let chain = MockChain::start(ChainConfig {
        te_waf: Some(TeWaf::Stall(Duration::from_millis(500))),
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let stall = "early_termination:header_reactive_stall";
    let [(_, cl_te), (_, te_cl), _] = te_checks(&[], &[]);

    let result = run_in_session(&mut session, &chain, "cl-te", cl_te.clone()).await;
    assert_eq!(result.diagnostics, [stall]);

    // The two lines known by now are left out, and the third ends the check.
    let before = chain.requests().len();
    let result = run_in_session(&mut session, &chain, "te-cl", te_cl.clone()).await;
    assert!(result.diagnostics.contains(&stall.to_string()));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|d| d.starts_with("skipped_payloads:header_reactive="))
    );
    let sent = chain.requests().split_off(before);
    let te_requests: Vec<_> = sent
        .iter()
        .filter(|r| String::from_utf8_lossy(r).contains("Transfer-Encoding"))
        .collect();
    assert_eq!(te_requests.len(), 2, "one probe and its control");
    assert_eq!(te_requests[0], &te_cl[2]);

    // Payloads without the header are not affected.
    let plain = b"POST / HTTP/1.1\r\nHost: h.test\r\nContent-Length: 2\r\n\r\nok".to_vec();
    let mixed = vec![te_cl[0].clone(), te_cl[5].clone(), plain.clone()];
    let before = chain.requests().len();
    let result = run_in_session(&mut session, &chain, "cl-edge", mixed).await;
    assert_eq!(
        result.diagnostics,
        [stall, "skipped_payloads:header_reactive=1"]
    );
    let sent = chain.requests().split_off(before);
    assert!(!sent.contains(&te_cl[0]));
    assert!(sent.contains(&plain), "abandoning must not drop it");

    // Nothing left to send is no clean result either.
    let before = chain.requests().len();
    let result = run_in_session(&mut session, &chain, "te-te", te_cl[..2].to_vec()).await;
    assert_eq!(result.diagnostics, ["skipped:header_reactive"]);
    assert_eq!(chain.requests().len(), before);
}

/// Payloads without a control (no Transfer-Encoding) are judged by the baseline
/// alone. When the target has become slow since an earlier check measured it, the
/// check has to notice instead of reporting the slowness.
#[tokio::test]
async fn test_inherited_baseline_does_not_convict_a_target_that_slowed_down() {
    let chain = MockChain::start(ChainConfig {
        slow_after: Some((7, Duration::from_millis(1200))),
        ..ChainConfig::default()
    })
    .await;
    let mut session = ScanSession::new(&[], &[], false);
    let upgrade = b"POST / HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: h2c\r\nContent-Length: 0\r\n\r\n".to_vec();
    let result = run_in_session(&mut session, &chain, "h2c", vec![upgrade.clone()]).await;
    assert!(!result.vulnerable);
    assert_eq!(chain.requests().len(), 7, "one baseline and one probe");

    let result = run_in_session(&mut session, &chain, "h2", vec![upgrade; 2]).await;
    assert!(!result.vulnerable, "{:?}", result.detection_signals);
    assert!(result.normal_duration_ms >= 1200);
    assert_eq!(chain.requests().len(), 7 + 6 + 2, "measured again, once");
}
