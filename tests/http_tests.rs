//! Tests for HTTP request module
//!
//! This module contains tests for:
//! - send_request function with mocked network calls
//! - TLS and non-TLS request handling
//! - Timeout behavior
//! - Error handling for connection failures
//! - send_request_capped parity, truncation and stall handling

use smugglex::error::SmugglexError;
use smugglex::http::{
    CappedResponse, DEFAULT_BODY_CAP, ExpectContinueParams, expect_continue_sequence, send_request,
    send_request_bytes, send_request_capped,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Duration, timeout};

async fn mock_server(port: u16, response: &str) {
    let response = response.to_string();
    let listener = TcpListener::bind(format!("127.0.0.1:{}", port))
        .await
        .unwrap();

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0; 1024];
            let _ = socket.read(&mut buf).await.unwrap();

            let http_response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                response.len(),
                response
            );
            socket.write_all(http_response.as_bytes()).await.unwrap();
        }
    });
}

#[tokio::test]
async fn test_send_request_http_success() {
    let port = 8080;
    let response_body = "Hello, World!";
    mock_server(port, response_body).await;

    // Give server time to start
    tokio::time::sleep(Duration::from_millis(100)).await;

    let result = send_request(
        "127.0.0.1",
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        5,
        false,
        false,
    )
    .await;

    assert!(result.is_ok());
    let (response, _duration) = result.unwrap();
    assert!(response.contains("HTTP/1.1 200 OK"));
    assert!(response.contains(response_body));
}

#[tokio::test]
async fn test_send_request_with_timeout() {
    let port = 8081;

    // Start a server that doesn't respond immediately
    tokio::spawn(async move {
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port))
            .await
            .unwrap();
        if let Ok((mut socket, _)) = listener.accept().await {
            // Delay response to trigger timeout
            tokio::time::sleep(Duration::from_secs(2)).await;
            let http_response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            socket.write_all(http_response.as_bytes()).await.unwrap();
        }
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let result = timeout(
        Duration::from_millis(500),
        send_request(
            "127.0.0.1",
            port,
            "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            1,
            false,
            false,
        ),
    )
    .await;

    assert!(result.is_err() || result.unwrap().is_err());
}

#[tokio::test]
async fn test_send_request_connection_refused() {
    // Try to connect to a port that should be closed
    let result = send_request(
        "127.0.0.1",
        9999,
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        5,
        false,
        false,
    )
    .await;

    assert!(result.is_err());
    let err = result.unwrap_err();
    match err {
        smugglex::error::SmugglexError::Io(_) => {}
        _ => panic!("Expected Io error"),
    }
}

#[tokio::test]
async fn test_send_request_invalid_host() {
    let result = send_request(
        "invalid.host.name.that.does.not.exist",
        80,
        "GET / HTTP/1.1\r\nHost: invalid\r\n\r\n",
        5,
        false,
        false,
    )
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn test_send_request_verbose_output() {
    let port = 8082;
    let response_body = "Verbose test";
    mock_server(port, response_body).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let result = send_request(
        "127.0.0.1",
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        5,
        true,
        false,
    )
    .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_send_request_with_custom_headers() {
    let port = 8083;
    let response_body = "Custom headers test";
    mock_server(port, response_body).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let request = "GET / HTTP/1.1\r\nHost: localhost\r\nX-Custom: test\r\n\r\n";
    let result = send_request("127.0.0.1", port, request, 5, false, false).await;

    assert!(result.is_ok());
    let (response, _) = result.unwrap();
    assert!(response.contains("HTTP/1.1 200 OK"));
}

#[tokio::test]
async fn test_send_request_large_response() {
    let port = 8084;
    let large_body = "x".repeat(10000); // 10KB response
    mock_server(port, &large_body).await;

    tokio::time::sleep(Duration::from_millis(100)).await;

    let result = send_request(
        "127.0.0.1",
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
        10,
        false,
        false,
    )
    .await;

    assert!(result.is_ok());
    let (response, _) = result.unwrap();
    assert!(response.contains("HTTP/1.1 200 OK"));
    assert!(response.contains(&large_body));
}

#[tokio::test]
async fn test_pipeline_requests_preserves_responses_on_timeout() {
    use smugglex::http::pipeline_requests;

    let port = 8085;
    // Server: answer the first request fully, then accept the second and never
    // reply, forcing the pipelined exchange to stall until its own timeout.
    tokio::spawn(async move {
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port))
            .await
            .unwrap();
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nAB")
                .await
                .unwrap();
            // Second request: consumed but never answered.
            let _ = socket.read(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let requests = vec![
        "GET /a HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
        "GET /b HTTP/1.1\r\nHost: localhost\r\n\r\n".to_string(),
    ];
    let responses = pipeline_requests("127.0.0.1", port, &requests, 1, false, false)
        .await
        .unwrap();

    // The first response must survive even though the second request stalls past
    // the timeout (previously the whole batch was discarded to an empty Vec).
    assert_eq!(
        responses.len(),
        1,
        "first response should survive the timeout"
    );
    assert!(responses[0].contains("HTTP/1.1 200 OK"));
    assert!(responses[0].contains("AB"));
}

#[tokio::test]
async fn test_expect_continue_sequence_handles_interim_and_queued_responses() {
    let port = 8086;
    tokio::spawn(async move {
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port))
            .await
            .unwrap();
        if let Ok((mut socket, _)) = listener.accept().await {
            // The client must stop after the header block and wait for 100
            // Continue before writing the body.
            let mut received = Vec::new();
            let mut chunk = [0u8; 1024];
            while !received.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    return;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            assert!(String::from_utf8_lossy(&received).contains("Expect: 100-continue"));
            socket
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .unwrap();

            // Body and follow-up are written back-to-back by the client. Wait
            // until the follow-up request line arrives before returning two
            // framed responses in one socket write.
            received.clear();
            while !received.windows(14).any(|w| w == b"GET /followup ") {
                let n = socket.read(&mut chunk).await.unwrap();
                if n == 0 {
                    return;
                }
                received.extend_from_slice(&chunk[..n]);
            }
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        }
    });

    tokio::time::sleep(Duration::from_millis(100)).await;
    let result = expect_continue_sequence(ExpectContinueParams {
        host: "127.0.0.1",
        port,
        headers: "POST /submit HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
        body: "ABC",
        followup: "GET /followup HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        early_wait: Duration::from_millis(250),
        timeout: 2,
        verbose: false,
        use_tls: false,
    })
    .await
    .unwrap();

    assert!(result.body_sent);
    assert!(!result.timed_out);
    assert_eq!(result.interim_responses.len(), 1);
    assert_eq!(result.post_body_responses.len(), 2);
    assert!(result.post_body_responses[0].contains("200 OK"));
    assert!(result.post_body_responses[1].contains("404 Not Found"));
}

const GET: &str = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

/// Answer every connection with `response`, then close it or, when `hold_open`,
/// wait for the client to close first.
async fn raw_server(response: Vec<u8>, hold_open: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let response = response.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                // Writing fails when the client stops at its cap; that is the point.
                if socket.write_all(&response).await.is_ok() && hold_open {
                    let _ = socket.read(&mut buf).await;
                }
            });
        }
    });
    port
}

async fn capped(port: u16, cap: usize) -> Result<CappedResponse, SmugglexError> {
    send_request_capped("127.0.0.1", port, GET.as_bytes(), 5, false, false, cap).await
}

/// `body` in chunks of `chunk_size` bytes, with the terminating chunk.
fn chunked(body: &str, chunk_size: usize) -> String {
    let mut encoded = String::new();
    for chunk in body.as_bytes().chunks(chunk_size) {
        encoded += &format!("{:x}\r\n", chunk.len());
        encoded += std::str::from_utf8(chunk).unwrap();
        encoded += "\r\n";
    }
    encoded + "0\r\n\r\n"
}

#[tokio::test]
async fn test_capped_matches_full_read_under_the_cap() {
    let body = "x".repeat(20_000);
    let latin1 = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ncaf\xe9".to_vec();
    let get = GET.to_string();
    let head = GET.replace("GET", "HEAD");
    let cases: Vec<(&str, &str, Vec<u8>, usize)> = vec![
        (
            "content-length",
            &get,
            format!("HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n{body}").into_bytes(),
            20_000,
        ),
        (
            "chunked",
            &get,
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{}",
                chunked(&body, 3000)
            )
            .into_bytes(),
            20_000,
        ),
        (
            "read to close",
            &get,
            format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{body}").into_bytes(),
            20_000,
        ),
        (
            "204",
            &get,
            b"HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\n".to_vec(),
            0,
        ),
        (
            "HEAD",
            &head,
            b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n".to_vec(),
            0,
        ),
        (
            "100 Continue first",
            &get,
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".to_vec(),
            2,
        ),
        // Invalid UTF-8 becomes a 3-byte replacement character, as it always has.
        ("not UTF-8", &get, latin1, 6),
        ("closed without an answer", &get, Vec::new(), 0),
    ];

    for (name, request, response, body_length) in cases {
        // Holding the connection open proves the end was found from the framing.
        let hold_open = !matches!(name, "read to close" | "closed without an answer");
        let port = raw_server(response, hold_open).await;
        let request = request.as_bytes();
        let (full, _) = send_request_bytes("127.0.0.1", port, request, 5, false, false)
            .await
            .unwrap();
        let capped = send_request_capped(
            "127.0.0.1",
            port,
            request,
            5,
            false,
            false,
            DEFAULT_BODY_CAP,
        )
        .await
        .unwrap();
        assert_eq!(capped.response, full, "{name}");
        assert_eq!(capped.body_length, body_length, "{name}");
        assert!(!capped.truncated, "{name}");
        assert!(capped.body_length_exact, "{name}");
    }
}

#[tokio::test]
async fn test_capped_truncates_every_framing() {
    let cap = DEFAULT_BODY_CAP;
    let body = "x".repeat(200_000);
    let cases = [
        ("Content-Length: 200000", body.clone(), 200_000, true),
        (
            "Transfer-Encoding: chunked",
            chunked(&body, 3000),
            cap,
            false,
        ),
        // A single chunk larger than the cap must not be waited for.
        (
            "Transfer-Encoding: chunked",
            chunked(&body, 200_000),
            cap,
            false,
        ),
        ("Connection: close", body.clone(), cap, false),
    ];
    for (header, wire_body, body_length, exact) in cases {
        let head = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n");
        let port = raw_server(format!("{head}{wire_body}").into_bytes(), false).await;
        let result = capped(port, cap).await.unwrap();
        assert!(result.truncated, "{header}");
        assert_eq!(result.body_length, body_length, "{header}");
        assert_eq!(result.body_length_exact, exact, "{header}");
        assert!(result.response.starts_with(&head), "{header}");
        let kept = &result.response[head.len()..];
        assert!(wire_body.starts_with(kept), "{header}");
        assert_eq!(kept.matches('x').count(), cap, "{header}");
    }
}

#[tokio::test]
async fn test_capped_keeps_a_body_of_exactly_the_cap() {
    for (length, truncated) in [(4096, false), (4097, true)] {
        let body = "x".repeat(length);
        let response = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{body}");
        let port = raw_server(response.into_bytes(), true).await;
        let result = capped(port, 4096).await.unwrap();
        assert_eq!(result.truncated, truncated);
        assert_eq!(result.body_length, length);
        assert!(result.body_length_exact);
    }
}

#[tokio::test]
async fn test_capped_returns_promptly_when_body_stalls_after_the_cap() {
    let body = "x".repeat(DEFAULT_BODY_CAP);
    for (header, wire_body) in [
        ("Content-Length: 200000", body.clone()),
        ("Transfer-Encoding: chunked", format!("30d40\r\n{body}")),
        ("Connection: close", body.clone()),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n{wire_body}");
        let port = raw_server(response.into_bytes(), true).await;
        let result = capped(port, DEFAULT_BODY_CAP).await.unwrap();
        assert!(result.truncated, "{header}");
        assert!(
            result.duration < Duration::from_secs(2),
            "{header}: waited {:?} for bytes past the cap",
            result.duration
        );
    }
}

#[tokio::test]
async fn test_capped_stall_before_the_cap_is_a_timeout() {
    let body = "x".repeat(DEFAULT_BODY_CAP - 1);
    for (header, wire_body) in [
        ("Content-Length: 200000", body.clone()),
        ("Transfer-Encoding: chunked", format!("30d40\r\n{body}")),
        ("Connection: close", body.clone()),
    ] {
        let response = format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n{wire_body}");
        let port = raw_server(response.into_bytes(), true).await;
        let result = send_request_capped(
            "127.0.0.1",
            port,
            GET.as_bytes(),
            1,
            false,
            false,
            DEFAULT_BODY_CAP,
        )
        .await;
        assert!(
            matches!(result, Err(SmugglexError::Timeout(_))),
            "{header}: {result:?}"
        );
    }
}

#[tokio::test]
async fn test_capped_rejects_a_response_that_ends_early() {
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Le",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc",
    ] {
        let port = raw_server(response.as_bytes().to_vec(), false).await;
        let result = capped(port, DEFAULT_BODY_CAP).await;
        assert!(
            matches!(result, Err(SmugglexError::HttpRequest(_))),
            "{response:?}: {result:?}"
        );
    }
}
