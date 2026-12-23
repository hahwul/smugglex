//! Mock front-end/back-end chain that frames request bodies the way real
//! servers do, so probes are judged by their bytes and not by request order.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// How a server decides where the body of a TE+CL request ends.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    ContentLength,
    TransferEncoding,
}

#[derive(Clone, Copy)]
pub struct ChainConfig {
    pub front: Framing,
    pub back: Framing,
    /// How long the back-end waits for missing body bytes before the client gets
    /// a 400. `None` answers 200 at once, so only left-over bytes give the
    /// desync away.
    pub body_timeout: Option<Duration>,
    /// Answer every request with 403 once this many requests carried a
    /// Transfer-Encoding header.
    pub ban_after: Option<usize>,
    /// Extra time the back-end spends on every request that has a body.
    pub body_delay: Option<Duration>,
}

pub struct MockChain {
    pub host: String,
    pub port: u16,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    handle: JoinHandle<()>,
}

impl MockChain {
    pub async fn start(config: ChainConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = requests.clone();
        // Bytes left on the shared back-end connection prefix the next request.
        let poisoned = Arc::new(AtomicBool::new(false));

        let handle = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (log, poisoned) = (log.clone(), poisoned.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = buf[..n].to_vec();
                    let te_seen = {
                        let mut log = log.lock().unwrap();
                        log.push(request.clone());
                        log.iter().filter(|r| has_te(r)).count()
                    };
                    let status = if config.ban_after.is_some_and(|limit| te_seen > limit) {
                        "403 Forbidden"
                    } else {
                        answer(&config, &request, &poisoned).await
                    };
                    let body = "x".repeat(200);
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(response.as_bytes()).await;
                });
            }
        });

        Self {
            host: addr.ip().to_string(),
            port: addr.port(),
            requests,
            handle,
        }
    }

    /// Every raw request received so far.
    pub fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for MockChain {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn answer(config: &ChainConfig, request: &[u8], poisoned: &AtomicBool) -> &'static str {
    if poisoned.swap(false, Ordering::SeqCst) {
        return "405 Method Not Allowed";
    }
    let Some(head_end) = request.windows(4).position(|w| w == b"\r\n\r\n") else {
        return "400 Bad Request";
    };
    let body = &request[head_end + 4..];
    let declared = content_length(request);
    if let Some(delay) = config.body_delay
        && declared > 0
    {
        tokio::time::sleep(delay).await;
    }
    if !has_te(request) {
        return "200 OK";
    }

    let forwarded = match config.front {
        Framing::ContentLength => &body[..declared.min(body.len())],
        Framing::TransferEncoding => match chunked_end(body) {
            Some(end) => &body[..end],
            None => return "400 Bad Request",
        },
    };
    let consumed = match config.back {
        Framing::ContentLength => (forwarded.len() >= declared).then_some(declared),
        Framing::TransferEncoding => chunked_end(forwarded),
    };
    match (consumed, config.body_timeout) {
        (Some(consumed), _) => {
            poisoned.store(consumed < forwarded.len(), Ordering::SeqCst);
            "200 OK"
        }
        (None, Some(timeout)) => {
            tokio::time::sleep(timeout).await;
            "400 Bad Request"
        }
        (None, None) => "200 OK",
    }
}

/// The mock understands the plain header only, like a server that ignores every
/// obfuscated spelling.
fn has_te(request: &[u8]) -> bool {
    String::from_utf8_lossy(request).contains("\r\nTransfer-Encoding: chunked\r\n")
}

fn content_length(request: &[u8]) -> usize {
    String::from_utf8_lossy(request)
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: ")?.trim().parse().ok())
        .unwrap_or(0)
}

/// End of the chunked message at the start of `body`, or `None` when it is
/// incomplete or malformed.
fn chunked_end(body: &[u8]) -> Option<usize> {
    let mut offset = 0;
    loop {
        let line_len = body[offset..].windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&body[offset..offset + line_len]).ok()?;
        let size = usize::from_str_radix(size, 16).ok()?;
        offset += line_len + 2 + size + 2;
        if offset > body.len() {
            return None;
        }
        if size == 0 {
            return Some(offset);
        }
    }
}
