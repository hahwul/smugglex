//! Mock front-end/back-end chain that frames request bodies the way real
//! servers do, so probes are judged by their bytes and not by request order.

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

/// A healthy single-framing target unless told otherwise.
#[derive(Clone, Copy)]
pub struct ChainConfig {
    pub front: Framing,
    pub back: Framing,
    /// How long the back-end waits for missing body bytes before the client gets
    /// a 400. `None` answers 200 at once, so only left-over bytes give the
    /// desync away. The connection then waits for the rest of the body, and the
    /// next request on it is taken for that.
    pub body_timeout: Option<Duration>,
    /// Answer every request with 403 once this many requests carried a
    /// Transfer-Encoding header.
    pub ban_after: Option<usize>,
    /// Leave banned requests without an answer instead.
    pub silent_ban: bool,
    /// Close the connection of banned requests without an answer instead.
    pub closing_ban: bool,
    /// Close the connection of this request (counted from 1) without an answer.
    pub dropped_request: Option<usize>,
    /// Extra time the back-end spends on every request that has a body.
    pub body_delay: Option<Duration>,
    /// Extra time every request takes once this many have been received.
    pub slow_after: Option<(usize, Duration)>,
    /// What a WAF in front of the chain does with every request that carries a
    /// Transfer-Encoding header, however it is spelled.
    pub te_waf: Option<TeWaf>,
    /// Answer 401 to requests without this header line.
    pub required_header: Option<&'static str>,
    /// The one Transfer-Encoding line that this chain disagrees on.
    pub te_line: &'static str,
    /// Answer 400 to every other request with a Transfer-Encoding header.
    pub strict: bool,
    /// The application answers every method alike, so only a malformed request
    /// line shows that a request was read out of step.
    pub any_method: bool,
    /// Number of plants whose left-over bytes the next request runs into. Those of
    /// later ones stay on a connection that no other request uses, as with a
    /// front-end whose threads have their own back-end connections.
    pub plants_in_reach: usize,
    /// Which bodies the application answers with 422.
    pub rejects: Option<RejectedBodies>,
}

// Not every test binary that includes this module needs both.
#[allow(dead_code)]
#[derive(Clone, Copy)]
pub enum TeWaf {
    Refuse,
    Stall(Duration),
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RejectedBodies {
    Empty,
    All,
}

impl Default for ChainConfig {
    fn default() -> Self {
        Self {
            front: Framing::ContentLength,
            back: Framing::ContentLength,
            body_timeout: None,
            ban_after: None,
            silent_ban: false,
            closing_ban: false,
            dropped_request: None,
            body_delay: None,
            slow_after: None,
            te_waf: None,
            required_header: None,
            te_line: PLAIN_TE_LINE,
            strict: false,
            any_method: false,
            plants_in_reach: usize::MAX,
            rejects: None,
        }
    }
}

const PLAIN_TE_LINE: &str = "Transfer-Encoding: chunked";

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
        let poisoned = Arc::new(Mutex::new(Vec::new()));

        let handle = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let (log, poisoned) = (log.clone(), poisoned.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    let request = buf[..n].to_vec();
                    let (seen, te_seen, plants) = {
                        let mut log = log.lock().unwrap();
                        log.push(request.clone());
                        let count = |test: &dyn Fn(&[u8]) -> bool| {
                            log.iter().filter(|request| test(request)).count()
                        };
                        let plants = count(&|request| request.ends_with(b"GET / H"));
                        (
                            log.len(),
                            count(&|request| has_te(&config, request)),
                            plants,
                        )
                    };
                    if let Some((_, delay)) = config.slow_after.filter(|(limit, _)| seen > *limit) {
                        tokio::time::sleep(delay).await;
                    }
                    let banned = config.ban_after.is_some_and(|limit| te_seen > limit);
                    if banned && config.silent_ban {
                        // Hold the connection until the client gives up.
                        let _ = socket.read(&mut buf).await;
                        return;
                    }
                    if (banned && config.closing_ban) || config.dropped_request == Some(seen) {
                        return;
                    }
                    let status = if banned {
                        "403 Forbidden"
                    } else {
                        answer(&config, &request, &poisoned).await
                    };
                    if plants > config.plants_in_reach {
                        poisoned.lock().unwrap().clear();
                    }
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

/// The application's answer to a request whose body it sees as empty or not.
fn application(config: &ChainConfig, request: &[u8], empty: bool) -> &'static str {
    match config.rejects {
        Some(rejects)
            if request.starts_with(b"POST ") && (empty || rejects == RejectedBodies::All) =>
        {
            "422 Unprocessable Content"
        }
        _ => "200 OK",
    }
}

async fn answer(config: &ChainConfig, request: &[u8], poisoned: &Mutex<Vec<u8>>) -> &'static str {
    let text = String::from_utf8_lossy(request);
    if text.to_ascii_lowercase().contains("transfer-encoding") {
        match config.te_waf {
            Some(TeWaf::Refuse) => return "403 Forbidden",
            Some(TeWaf::Stall(delay)) => {
                tokio::time::sleep(delay).await;
                return "200 OK";
            }
            None => {}
        }
    }
    if config
        .required_header
        .is_some_and(|line| !text.contains(&format!("\r\n{line}\r\n")))
    {
        return "401 Unauthorized";
    }
    let prefix = std::mem::take(&mut *poisoned.lock().unwrap());
    if !prefix.is_empty() {
        // `GGET / HTTP/1.1` is well-formed, `GET / HGET / HTTP/1.1` is not.
        return match (prefix.contains(&b' '), config.any_method) {
            (true, _) => "400 Bad Request",
            (false, false) => "405 Method Not Allowed",
            (false, true) => "200 OK",
        };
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
    if !has_te(config, request) {
        let refused = config.strict && text.to_ascii_lowercase().contains("transfer");
        return if refused {
            "400 Bad Request"
        } else {
            application(config, request, declared == 0)
        };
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
            *poisoned.lock().unwrap() = forwarded[consumed..].to_vec();
            application(config, request, forwarded.starts_with(b"0\r\n"))
        }
        (None, Some(timeout)) => {
            tokio::time::sleep(timeout).await;
            "400 Bad Request"
        }
        (None, None) => {
            *poisoned.lock().unwrap() = b"rest of a body".to_vec();
            "200 OK"
        }
    }
}

/// The mock understands one spelling only, like a server that ignores every other.
fn has_te(config: &ChainConfig, request: &[u8]) -> bool {
    String::from_utf8_lossy(request).contains(&format!("\r\n{}\r\n", config.te_line))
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
