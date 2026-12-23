//! h2c smuggling: a front-end that forwards `Upgrade: h2c` hands the client a
//! raw HTTP/2 connection to the back-end, past every rule it applies to
//! requests.
//!
//! A `101 Switching Protocols` alone proves little, so the check speaks HTTP/2
//! on the same connection: it exchanges prefaces, requests the same path once
//! more on a stream of its own and reads the answer. What a working tunnel means
//! depends on the transport:
//!
//! * Over TLS, `Upgrade: h2c` is not a way to negotiate HTTP/2 (ALPN is), so no
//!   server has a reason to accept it for itself. Someone forwarded it.
//! * Over cleartext, the server may support h2c itself, which looks the same and
//!   is harmless. The tunnel only counts when a different server answers in it
//!   than outside of it.
//!
//! Reference: <https://bishopfox.com/blog/h2c-smuggling-request>

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use colored::Colorize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::{Result, SmugglexError};
use crate::http::{get_tls_config, server_name, socket_address};
use crate::http2::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FRAME_CONTINUATION, FRAME_GOAWAY,
    FRAME_HEADER_BYTES, FRAME_HEADERS, FRAME_PUSH_PROMISE, FRAME_RST_STREAM, FRAME_SETTINGS, Frame,
    FrameParse, H2Request, HpackDecoder, PREFACE, headers_block, parse_extra_headers, parse_frame,
    put_frame, status_field,
};
use crate::model::{CheckResult, Confidence};
use crate::scanner::{CheckParams, ordinary_headers};
use crate::utils::{export_payload, parse_status_code};

/// The settings the upgrade requests carry in `HTTP2-Settings`.
const SETTINGS_PAYLOAD: &[u8] = &[
    0, 3, 0, 0, 0, 100, // MAX_CONCURRENT_STREAMS
    0, 4, 0x40, 0, 0, 0, // INITIAL_WINDOW_SIZE
    0, 2, 0, 0, 0, 0, // ENABLE_PUSH
];

/// The first stream a client may open: the upgraded request occupies stream 1
/// (RFC 7540 §3.2).
const TUNNEL_STREAM: u32 = 3;

/// Limit on a response header block, HTTP/1.1 or HTTP/2.
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Limit on everything read from one tunnel. Flow control holds a compliant
/// peer to 64 KiB of body data, as the check never extends its window.
const MAX_TUNNEL_BYTES: usize = 1 << 20;

/// Stop after this many upgrade requests that got a 101 without a tunnel behind
/// it, or ran into the timeout. A connection that is dropped at once does not
/// count: that is how a filter refuses, and the later variants may pass it.
const MAX_FRUITLESS_PROBES: usize = 2;

/// Headers that only make sense on one HTTP/1.1 connection. An HTTP/2 request
/// that carries them is malformed (RFC 9113 §8.2.2); `:authority` replaces Host.
const CONNECTION_HEADERS: [&str; 9] = [
    "connection",
    "content-length",
    "host",
    "http2-settings",
    "keep-alive",
    "proxy-connection",
    "te",
    "transfer-encoding",
    "upgrade",
];

/// Response headers that name the server or a hop in front of it.
const SERVER_HEADERS: [&str; 3] = ["server", "via", "x-powered-by"];

/// Response headers that proxies, caches and CDNs add. Their values change from
/// one request to the next, so only their presence is compared.
const PROXY_HEADERS: [&str; 18] = [
    "cf-cache-status",
    "cf-ray",
    "x-akamai-transformed",
    "x-amz-cf-id",
    "x-amz-cf-pop",
    "x-azure-ref",
    "x-cache",
    "x-cache-hits",
    "x-cache-status",
    "x-envoy-upstream-service-time",
    "x-fastly-request-id",
    "x-kong-proxy-latency",
    "x-kong-upstream-latency",
    "x-proxy-cache",
    "x-request-id",
    "x-served-by",
    "x-timer",
    "x-varnish",
];

/// What the check needs beyond the [`CheckParams`] every check gets.
pub struct H2cRequest<'a> {
    /// `Host` / `:authority` value, which `--vhost` can set apart from the host
    /// that is connected to.
    pub authority: &'a str,
    pub custom_headers: &'a [String],
    pub cookies: &'a [String],
    /// `--proxy` URL.
    pub proxy: Option<&'a str>,
}

/// Run the h2c smuggling check with the upgrade requests in
/// `params.attack_requests`. Fails only when the target does not answer an
/// ordinary request.
pub async fn run_h2c_check(
    params: CheckParams<'_>,
    request: H2cRequest<'_>,
) -> Result<CheckResult> {
    let dialer = NetworkDialer {
        host: params.host,
        port: params.port,
        use_tls: params.use_tls,
        proxy: request.proxy,
    };
    run_with_dialer(params, request, dialer).await
}

// ------------------------------- connecting --------------------------------

trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

type Connection = Box<dyn Transport>;

/// Opens connections to the target. The check only reaches it through this, so
/// its verdicts can be tested without a network or a certificate.
trait Dialer {
    fn dial(&self) -> impl Future<Output = Result<Connection>> + Send;
}

struct NetworkDialer<'a> {
    host: &'a str,
    port: u16,
    use_tls: bool,
    proxy: Option<&'a str>,
}

impl Dialer for NetworkDialer<'_> {
    async fn dial(&self) -> Result<Connection> {
        let target = socket_address(self.host, self.port);
        let tunnel = match self.proxy {
            Some(proxy) => connect_through_proxy(proxy, &target).await?,
            None => Box::new(TcpStream::connect(&target).await?),
        };
        if self.use_tls {
            tls_handshake(self.host, tunnel).await
        } else {
            Ok(tunnel)
        }
    }
}

/// Uses the HTTP/1.1 configuration: offering ALPN `h2` would negotiate HTTP/2
/// with the front-end instead of asking it for an upgrade.
async fn tls_handshake(host: &str, stream: Connection) -> Result<Connection> {
    let connector = TlsConnector::from(Arc::clone(get_tls_config()));
    Ok(Box::new(
        connector.connect(server_name(host)?, stream).await?,
    ))
}

/// Open a tunnel to `target` with an HTTP CONNECT request.
async fn connect_through_proxy(proxy: &str, target: &str) -> Result<Connection> {
    let url = Url::parse(proxy)
        .map_err(|e| SmugglexError::InvalidInput(format!("invalid proxy URL: {e}")))?;
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
        return Err(SmugglexError::InvalidInput(
            "proxy URL has no host".to_string(),
        ));
    };
    let mut stream: Connection = Box::new(TcpStream::connect(socket_address(host, port)).await?);
    if url.scheme() == "https" {
        stream = tls_handshake(host, stream).await?;
    }
    let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(connect.as_bytes()).await?;
    let mut received = Vec::new();
    let reply = read_answer(&mut stream, &mut received).await?;
    // Nobody speaks on the tunnel before the client does.
    if !(200..300).contains(&reply.status) || !received.is_empty() {
        return Err(SmugglexError::Io(format!(
            "proxy CONNECT failed: {}",
            reply.status_line
        )));
    }
    Ok(stream)
}

// -------------------------------- answers ----------------------------------

/// Status and headers of a response, whichever protocol it came in.
struct Answer {
    status_line: String,
    status: u16,
    headers: Vec<(String, String)>,
}

/// Read the head of the final HTTP/1.1 response. Whatever follows it stays in
/// `received`.
async fn read_answer(stream: &mut Connection, received: &mut Vec<u8>) -> Result<Answer> {
    loop {
        // No header terminator starts before this offset.
        let mut searched = 0;
        let end = loop {
            if let Some(found) = received[searched..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                break searched + found;
            }
            searched = received.len().saturating_sub(3);
            if received.len() > MAX_HEAD_BYTES {
                return Err(SmugglexError::HttpRequest(format!(
                    "response headers exceed the {MAX_HEAD_BYTES} byte limit"
                )));
            }
            read_more(stream, received).await?;
        };
        let head: Vec<u8> = received.drain(..end + 4).collect();
        let head = String::from_utf8_lossy(&head);
        let mut lines = head.trim_end().split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let status = parse_status_code(status_line).ok_or_else(|| {
            SmugglexError::HttpRequest("the answer is not an HTTP/1.x response".to_string())
        })?;
        // Informational responses precede the final one; 101 is final here.
        if matches!(status, 100 | 102..=199) {
            continue;
        }
        return Ok(Answer {
            status_line: status_line.to_string(),
            status,
            headers: lines
                .filter_map(|line| line.split_once(':'))
                .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_string()))
                .collect(),
        });
    }
}

/// Append what the peer sent next. A closed connection is an error, as every
/// caller still needs more.
async fn read_more(stream: &mut Connection, received: &mut Vec<u8>) -> Result<usize> {
    let mut chunk = [0u8; 8192];
    let count = stream.read(&mut chunk).await?;
    if count == 0 {
        return Err(SmugglexError::HttpRequest(
            "the connection closed before the answer was complete".to_string(),
        ));
    }
    received.extend_from_slice(&chunk[..count]);
    Ok(count)
}

/// One observable that tells servers apart: its name, and what an answer showed.
type Trait = (&'static str, Option<String>);

impl Answer {
    /// All values of a header, `None` when it is absent.
    fn header(&self, name: &str) -> Option<String> {
        let values: Vec<&str> = self
            .headers
            .iter()
            .filter(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
            .collect();
        (!values.is_empty()).then(|| values.join(", "))
    }

    /// Everything that identifies who answered. The same names in the same order
    /// for every answer.
    fn traits(&self) -> Vec<Trait> {
        let mut traits = vec![("status", Some(self.status.to_string()))];
        for name in SERVER_HEADERS {
            let value = self.header(name);
            let value = if name == "via" {
                value.map(|via| via_without_protocol(&via))
            } else {
                value
            };
            traits.push((name, value));
        }
        for name in PROXY_HEADERS {
            traits.push((name, self.header(name).map(|_| "present".to_string())));
        }
        traits
    }
}

/// `Via` without the protocol version of each hop: a proxy that serves both
/// HTTP/1.1 and HTTP/2 itself reports which one the request came in on.
fn via_without_protocol(via: &str) -> String {
    let hops: Vec<&str> = via
        .split(',')
        .map(|hop| match hop.trim().split_once(' ') {
            Some((_protocol, received_by)) => received_by.trim(),
            None => hop.trim(),
        })
        .collect();
    hops.join(", ")
}

/// Names of the traits on which every ordinary answer agrees and every tunnel
/// answer agrees, but not with each other. A trait that varies within one group,
/// as behind a load balancer, says nothing about the tunnel.
fn differing_traits(ordinary: &[&Answer], tunnel: &[&Answer]) -> Vec<&'static str> {
    let constant = |answers: &[&Answer]| -> Vec<Option<Trait>> {
        let mut answers = answers.iter().map(|answer| answer.traits());
        let mut common: Vec<Option<Trait>> = answers
            .next()
            .unwrap_or_default()
            .into_iter()
            .map(Some)
            .collect();
        for traits in answers {
            for (seen, value) in common.iter_mut().zip(traits) {
                seen.take_if(|seen| *seen != value);
            }
        }
        common
    };
    constant(ordinary)
        .into_iter()
        .zip(constant(tunnel))
        .filter_map(|(ordinary, tunnel)| {
            let (ordinary, tunnel) = (ordinary?, tunnel?);
            (ordinary != tunnel).then_some(ordinary.0)
        })
        .collect()
}

// ------------------------------ HTTP/2 tunnel -------------------------------

/// Client side of the HTTP/2 connection behind a 101.
struct Tunnel {
    stream: Connection,
    received: Vec<u8>,
    /// Bytes read so far, see [`MAX_TUNNEL_BYTES`].
    total: usize,
    decoder: HpackDecoder,
}

fn protocol_error(what: &str) -> SmugglexError {
    SmugglexError::HttpRequest(format!("not a usable HTTP/2 connection: {what}"))
}

impl Tunnel {
    /// `received` holds what arrived right behind the 101.
    fn new(stream: Connection, received: Vec<u8>) -> Self {
        Self {
            total: received.len(),
            stream,
            received,
            decoder: HpackDecoder::new(),
        }
    }

    /// Acknowledge the server's SETTINGS.
    async fn acknowledge_settings(&mut self) -> Result<()> {
        let mut ack = Vec::new();
        put_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
        // The peer may be closing already, with its answer still to be read.
        let _ = self.stream.write_all(&ack).await;
        Ok(())
    }

    /// Next frame as `(type, flags, stream, payload)`.
    async fn next_frame(&mut self) -> Result<(u8, u8, u32, Vec<u8>)> {
        loop {
            match parse_frame(&self.received) {
                FrameParse::Frame(Frame {
                    ftype,
                    flags,
                    stream_id,
                    payload,
                }) => {
                    let payload = payload.to_vec();
                    self.received.drain(..FRAME_HEADER_BYTES + payload.len());
                    return Ok((ftype, flags, stream_id, payload));
                }
                FrameParse::Oversized => return Err(protocol_error("oversized frame")),
                FrameParse::Incomplete => {}
            }
            if self.total > MAX_TUNNEL_BYTES {
                return Err(protocol_error("too much data"));
            }
            self.total += read_more(&mut self.stream, &mut self.received).await?;
        }
    }

    /// Read the final response on stream `wanted`.
    async fn answer(&mut self, wanted: u32) -> Result<Answer> {
        // The server's first frame has to be SETTINGS (RFC 9113 §3.4).
        let (ftype, flags, _, _) = self.next_frame().await?;
        if ftype != FRAME_SETTINGS || flags & FLAG_ACK != 0 {
            return Err(protocol_error("the server did not send SETTINGS first"));
        }
        self.acknowledge_settings().await?;
        loop {
            let (ftype, flags, stream_id, payload) = self.next_frame().await?;
            match ftype {
                FRAME_SETTINGS if flags & FLAG_ACK == 0 => self.acknowledge_settings().await?,
                FRAME_HEADERS => {
                    // Every block goes through the decoder: it changes the table
                    // that later blocks refer to.
                    let block = headers_block(&payload, flags)
                        .ok_or_else(|| protocol_error("malformed HEADERS frame"))?;
                    let block = self.whole_block(block, flags, stream_id).await?;
                    let headers = self
                        .decoder
                        .decode(&block)
                        .ok_or_else(|| protocol_error("undecodable header block"))?;
                    if stream_id != wanted {
                        continue;
                    }
                    let status = status_field(&headers)
                        .ok_or_else(|| protocol_error("a response without a status"))?;
                    if status >= 200 {
                        return Ok(Answer {
                            status_line: format!("HTTP/2 {status}"),
                            status,
                            headers,
                        });
                    }
                    if flags & FLAG_END_STREAM != 0 {
                        return Err(protocol_error("no final response"));
                    }
                }
                FRAME_RST_STREAM if stream_id == wanted => {
                    return Err(protocol_error("the request was reset"));
                }
                // A graceful shutdown still answers the streams it covers.
                FRAME_GOAWAY if last_stream(&payload) < wanted => {
                    return Err(protocol_error("the server went away"));
                }
                FRAME_PUSH_PROMISE | FRAME_CONTINUATION => {
                    return Err(protocol_error("unexpected frame"));
                }
                _ => {}
            }
        }
    }

    /// Append the CONTINUATION frames that complete a header block.
    async fn whole_block(&mut self, first: &[u8], flags: u8, stream_id: u32) -> Result<Vec<u8>> {
        let mut block = first.to_vec();
        let mut complete = flags & FLAG_END_HEADERS != 0;
        while !complete {
            let (ftype, flags, id, payload) = self.next_frame().await?;
            if ftype != FRAME_CONTINUATION || id != stream_id {
                return Err(protocol_error("interrupted header block"));
            }
            block.extend_from_slice(&payload);
            if block.len() > MAX_HEAD_BYTES {
                return Err(protocol_error("header block too large"));
            }
            complete = flags & FLAG_END_HEADERS != 0;
        }
        Ok(block)
    }
}

/// Last stream a GOAWAY frame covers; 0 for a truncated one.
fn last_stream(payload: &[u8]) -> u32 {
    payload
        .first_chunk::<4>()
        .map_or(0, |id| u32::from_be_bytes(*id) & 0x7fff_ffff)
}

// --------------------------------- check -----------------------------------

/// Outcome of one upgrade request.
struct Attempt {
    /// The HTTP/1.1 answer to the upgrade request.
    reply: Answer,
    duration: Duration,
    /// The answer to a second request inside the tunnel, if there is a tunnel.
    tunnel: Option<Answer>,
    /// The connection behind the 101 ended before that answer.
    ended: bool,
}

struct Prober<D> {
    dialer: D,
    timeout: Duration,
    /// Pause before every connection.
    delay: Duration,
    verbose: bool,
    /// `GET` for the scanned path as an HTTP/1.1 request.
    ordinary_request: String,
    /// Everything the check says inside a tunnel: the connection preface and the
    /// same `GET` on [`TUNNEL_STREAM`]. A client need not wait for the server's
    /// preface before it sends a request (RFC 9113 §3.4).
    tunnel_frames: Vec<u8>,
}

impl<D: Dialer> Prober<D> {
    fn new(params: &CheckParams<'_>, request: &H2cRequest<'_>, dialer: D) -> Result<Self> {
        let H2cRequest {
            authority,
            custom_headers,
            cookies,
            proxy: _,
        } = request;
        let path = params.path;
        let ordinary_request = format!(
            "GET {path} HTTP/1.1\r\nHost: {authority}\r\n{}Connection: close\r\n\r\n",
            ordinary_headers(custom_headers, cookies),
        );

        let mut headers = parse_extra_headers(custom_headers, cookies);
        headers.retain(|header| !CONNECTION_HEADERS.contains(&header.name.as_str()));
        let header_block = H2Request {
            method: "GET",
            // The connection behind the front-end is cleartext either way.
            scheme: "http",
            authority,
            path,
            extra: headers,
            content_length: None,
            body: b"",
        }
        .header_block();
        let mut tunnel_frames = PREFACE.to_vec();
        put_frame(&mut tunnel_frames, FRAME_SETTINGS, 0, 0, SETTINGS_PAYLOAD)?;
        put_frame(
            &mut tunnel_frames,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            TUNNEL_STREAM,
            &header_block,
        )?;

        Ok(Self {
            dialer,
            timeout: Duration::from_secs(params.timeout),
            delay: Duration::from_millis(params.delay),
            verbose: params.verbose,
            ordinary_request,
            tunnel_frames,
        })
    }

    /// Send an HTTP/1.1 request, directly followed by `frames`, on a fresh
    /// connection and read the head of the answer. Returns the connection and
    /// what already arrived after the head.
    async fn send(
        &self,
        request: &[u8],
        frames: &[u8],
    ) -> Result<(Answer, Duration, Connection, Vec<u8>)> {
        if self.verbose {
            println!("\n{}", "--- REQUEST ---".bold().blue());
            println!("{}", String::from_utf8_lossy(request).cyan());
        }
        let start = Instant::now();
        let (answer, stream, received) = tokio::time::timeout(self.timeout, async {
            let mut stream = self.dialer.dial().await?;
            stream.write_all(&[request, frames].concat()).await?;
            let mut received = Vec::new();
            let answer = read_answer(&mut stream, &mut received).await?;
            Ok::<_, SmugglexError>((answer, stream, received))
        })
        .await??;
        self.show("RESPONSE", &answer);
        Ok((answer, start.elapsed(), stream, received))
    }

    fn show(&self, title: &str, answer: &Answer) {
        if self.verbose {
            println!("\n{}", format!("--- {title} ---").bold().blue());
            println!("{}", answer.status_line.white());
            for (name, value) in &answer.headers {
                println!("{}", format!("{name}: {value}").white());
            }
        }
    }

    /// How the target answers a plain `GET` for the scanned path.
    async fn ordinary(&self) -> Result<(Answer, Duration)> {
        let (answer, duration, ..) = self.send(self.ordinary_request.as_bytes(), &[]).await?;
        Ok((answer, duration))
    }

    /// Send an upgrade request, and look behind the 101 if it gets one.
    async fn upgrade(&self, request: &[u8]) -> Result<Attempt> {
        let attempt = self.attempt(request, false).await?;
        if !attempt.ended {
            return Ok(attempt);
        }
        // Apache httpd ends the connection as soon as it has answered the
        // upgraded request and no other stream is open, which is before anything
        // sent after the 101 can arrive. So the frames have to travel with the
        // request. That is only safe now: the target accepts this very request,
        // so it will not take them for another HTTP/1.1 request.
        self.pause().await;
        self.attempt(request, true).await
    }

    /// One upgrade request with the frames for the tunnel `early`, right behind
    /// it, or after the 101.
    async fn attempt(&self, request: &[u8], early: bool) -> Result<Attempt> {
        let frames: &[u8] = &self.tunnel_frames;
        let (with_request, after_101) = if early {
            (frames, &[][..])
        } else {
            (&[][..], frames)
        };
        let (reply, duration, stream, received) = self.send(request, with_request).await?;
        let mut attempt = Attempt {
            reply,
            duration,
            tunnel: None,
            ended: false,
        };
        // A 101 that names another protocol, such as `websocket`, is no tunnel.
        let protocol = attempt.reply.header("upgrade");
        if attempt.reply.status != 101
            || protocol.is_some_and(|protocol| !protocol.to_lowercase().contains("h2c"))
        {
            return Ok(attempt);
        }

        let answer = tokio::time::timeout(self.timeout, async {
            let mut tunnel = Tunnel::new(stream, received);
            tunnel.stream.write_all(after_101).await?;
            tunnel.answer(TUNNEL_STREAM).await
        })
        .await
        .unwrap_or_else(|elapsed| Err(elapsed.into()));
        match answer {
            Ok(answer) => {
                self.show("RESPONSE IN THE TUNNEL", &answer);
                attempt.tunnel = Some(answer);
            }
            Err(error) => {
                if self.verbose {
                    println!("  {} no HTTP/2 answer after the 101: {error}", "[*]".cyan());
                }
                attempt.ended = !matches!(error, SmugglexError::Timeout(_));
            }
        }
        Ok(attempt)
    }

    /// Decide whether a working tunnel is a finding and reproduce it on a fresh
    /// connection. Returns the traits that differ inside the tunnel, or the
    /// diagnostic that explains why it does not count.
    async fn confirm(
        &self,
        upgrade: &[u8],
        baseline: &Answer,
        tunnel: &Answer,
        use_tls: bool,
    ) -> std::result::Result<Vec<&'static str>, &'static str> {
        if !use_tls && differing_traits(&[baseline], &[tunnel]).is_empty() {
            return Err("h2c_upgrade_accepted");
        }
        self.pause().await;
        let Ok(Attempt {
            tunnel: Some(tunnel_again),
            ..
        }) = self.upgrade(upgrade).await
        else {
            return Err("h2c_tunnel_not_reproduced");
        };
        // The second pair runs in reverse order. A load balancer that alternates
        // between two servers then shows both of them on either side.
        self.pause().await;
        let differences = match self.ordinary().await {
            Ok((baseline_again, _)) => {
                differing_traits(&[baseline, &baseline_again], &[tunnel, &tunnel_again])
            }
            Err(_) => Vec::new(),
        };
        if !use_tls && differences.is_empty() {
            return Err("h2c_upgrade_accepted");
        }
        Ok(differences)
    }

    async fn pause(&self) {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
    }
}

fn show_progress(params: &CheckParams<'_>, sent: usize) {
    if !params.verbose {
        params.pb.set_message(format!(
            "[{}/{}] checking {} ({sent}/{})",
            params.current_check,
            params.total_checks,
            params.check_name,
            params.attack_requests.len(),
        ));
    }
}

async fn run_with_dialer(
    params: CheckParams<'_>,
    request: H2cRequest<'_>,
    dialer: impl Dialer,
) -> Result<CheckResult> {
    let prober = Prober::new(&params, &request, dialer)?;
    show_progress(&params, 0);
    let (baseline, baseline_duration) = prober.ordinary().await?;
    let mut result = CheckResult {
        check_type: params.check_name.to_string(),
        vulnerable: false,
        payload_index: None,
        normal_status: baseline.status_line.clone(),
        attack_status: None,
        normal_duration_ms: baseline_duration.as_millis() as u64,
        attack_duration_ms: None,
        timestamp: Utc::now().to_rfc3339(),
        payload: None,
        confidence: None,
        detection_signals: Vec::new(),
        diagnostics: Vec::new(),
    };

    let mut unanswered = 0;
    let mut timed_out = 0;
    let mut without_tunnel = 0;
    let mut found = None;
    for (index, upgrade) in params.attack_requests.iter().enumerate() {
        prober.pause().await;
        show_progress(&params, index + 1);
        match prober.upgrade(upgrade).await {
            Ok(attempt) => {
                if let Some(tunnel) = attempt.tunnel {
                    found = Some((index, upgrade, attempt.reply, attempt.duration, tunnel));
                    break;
                }
                if attempt.reply.status == 101 {
                    without_tunnel += 1;
                }
            }
            Err(error) => {
                unanswered += 1;
                timed_out += usize::from(matches!(error, SmugglexError::Timeout(_)));
                if params.verbose {
                    println!(
                        "\n{} Error during {} upgrade request (payload {index}): {error}",
                        "[!]".yellow(),
                        params.check_name,
                    );
                }
            }
        }
        if timed_out.max(without_tunnel) >= MAX_FRUITLESS_PROBES {
            break;
        }
    }

    if let Some((index, upgrade, reply, duration, tunnel)) = found {
        let verdict = prober
            .confirm(upgrade, &baseline, &tunnel, params.use_tls)
            .await;
        match verdict {
            Ok(differences) => {
                result.vulnerable = true;
                result.payload_index = Some(index);
                result.attack_status = Some(reply.status_line);
                result.attack_duration_ms = Some(duration.as_millis() as u64);
                result.payload = Some(String::from_utf8_lossy(upgrade).into_owned());
                result.confidence = Some(if params.use_tls {
                    Confidence::High
                } else {
                    Confidence::Medium
                });
                result.detection_signals = vec![
                    "h2c_upgrade_101".to_string(),
                    "h2c_tunnel_confirmed".to_string(),
                    format!("h2c_tunnel_status:{}", tunnel.status),
                ];
                for name in differences {
                    let signal = format!("h2c_tunnel_differs:{name}");
                    result.detection_signals.push(signal);
                }
                export(&params, index, upgrade);
            }
            Err(reason) => result.diagnostics.push(reason.to_string()),
        }
    }

    if without_tunnel > 0 && !result.vulnerable {
        result
            .diagnostics
            .push("h2c_101_without_tunnel".to_string());
    }
    if unanswered > 0 {
        result
            .diagnostics
            .push(format!("h2c_probes_unanswered:{unanswered}"));
    }
    Ok(result)
}

fn export(params: &CheckParams<'_>, index: usize, upgrade: &[u8]) {
    if let Some(export_dir) = params.export_dir
        && let Err(e) = export_payload(
            export_dir,
            params.host,
            params.check_name,
            index,
            upgrade,
            params.use_tls,
        )
        && params.verbose
    {
        println!("  {} Failed to export payload: {}", "[!]".yellow(), e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payloads::PayloadTier;
    use crate::payloads::get_h2c_payloads_for;
    use indicatif::ProgressBar;
    use std::sync::Mutex;
    use tokio::io::DuplexStream;

    const EDGE: &str =
        "HTTP/1.1 200 OK\r\nServer: edge\r\nVia: 1.1 edge\r\nContent-Length: 0\r\n\r\n";
    const SWITCH: &str =
        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";

    /// What a mock target does with one connection.
    #[derive(Clone)]
    enum Reply {
        /// Send this and close.
        Http1(&'static str),
        /// 101, then an HTTP/2 server whose `server` header has this value.
        Tunnel(&'static str),
        /// Same, but it closes unless the client's frames came with the request.
        HastyTunnel(&'static str),
        /// 101, these bytes, then close.
        Bytes(Vec<u8>),
        /// 101, then nothing at all.
        Stall,
        /// Nothing at all, not even a 101.
        Silence,
    }

    /// Answers connection number `n` with `script(n, is_upgrade)`.
    struct MockTarget<F> {
        script: F,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl<F: Fn(usize, bool) -> Reply + Send + Sync + Clone + 'static> Dialer for MockTarget<F> {
        async fn dial(&self) -> Result<Connection> {
            let (client, server) = tokio::io::duplex(1 << 21);
            let (script, requests) = (self.script.clone(), Arc::clone(&self.requests));
            tokio::spawn(serve(server, script, requests));
            Ok(Box::new(client))
        }
    }

    fn header_block(server: &str) -> Vec<u8> {
        let mut block = vec![0x88];
        block.extend_from_slice(&[0x40, 6]);
        block.extend_from_slice(b"server");
        block.push(server.len() as u8);
        block.extend_from_slice(server.as_bytes());
        block
    }

    /// SETTINGS and the answers on both streams, as a server sends them. The
    /// second answer refers to the table entry the first one created.
    fn server_frames(server: &str) -> Vec<u8> {
        let mut out = Vec::new();
        put_frame(&mut out, FRAME_SETTINGS, 0, 0, &[0, 3, 0, 0, 0, 100]).unwrap();
        put_frame(
            &mut out,
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            1,
            &header_block(server),
        )
        .unwrap();
        put_frame(&mut out, 0, FLAG_END_STREAM, 1, b"page").unwrap();
        let flags = FLAG_END_HEADERS | FLAG_END_STREAM;
        put_frame(&mut out, FRAME_HEADERS, flags, TUNNEL_STREAM, &[0x88, 0xbe]).unwrap();
        out
    }

    async fn serve<F: Fn(usize, bool) -> Reply>(
        mut socket: DuplexStream,
        script: F,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
    ) {
        let mut buf = vec![0u8; 65_536];
        let count = socket.read(&mut buf).await.unwrap_or(0);
        let request = buf[..count].to_vec();
        let upgrade = String::from_utf8_lossy(&request)
            .to_lowercase()
            .contains("upgrade");
        let early = request.windows(PREFACE.len()).any(|w| w == PREFACE);
        let number = {
            let mut requests = requests.lock().unwrap();
            requests.push(request);
            requests.len() - 1
        };
        let reply = script(number, upgrade);
        if let Reply::Silence = reply {
            let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
            return;
        }
        let head = if let Reply::Http1(head) = reply {
            head
        } else {
            SWITCH
        };
        let _ = socket.write_all(head.as_bytes()).await;
        match reply {
            Reply::Http1(_) | Reply::Silence => {}
            Reply::Bytes(bytes) => {
                let _ = socket.write_all(&bytes).await;
                // Leave the data readable until the client is done with it.
                let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
            }
            Reply::Stall => {
                let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
            }
            Reply::HastyTunnel(_) if !early => {
                let mut frames = Vec::new();
                put_frame(&mut frames, FRAME_SETTINGS, 0, 0, &[]).unwrap();
                put_frame(&mut frames, FRAME_GOAWAY, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 0]).unwrap();
                let _ = socket.write_all(&frames).await;
            }
            Reply::Tunnel(server) | Reply::HastyTunnel(server) => {
                if !early {
                    let mut preface = [0u8; 24];
                    socket.read_exact(&mut preface).await.unwrap();
                    assert_eq!(preface, PREFACE);
                }
                let _ = socket.write_all(&server_frames(server)).await;
                let _ = tokio::io::copy(&mut socket, &mut tokio::io::sink()).await;
            }
        }
    }

    /// Run the check against a mock. Returns the result and all raw requests.
    async fn check<F>(use_tls: bool, script: F) -> (CheckResult, Vec<String>)
    where
        F: Fn(usize, bool) -> Reply + Send + Sync + Clone + 'static,
    {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let target = MockTarget {
            script,
            requests: Arc::clone(&requests),
        };
        let pb = ProgressBar::hidden();
        let params = CheckParams {
            pb: &pb,
            check_name: "h2c",
            host: "h.test",
            port: 80,
            path: "/page",
            attack_requests: get_h2c_payloads_for(
                PayloadTier::Core,
                "/page",
                "h.test",
                "POST",
                &[],
                &[],
            )
            .into_iter()
            .map(String::into_bytes)
            .collect(),
            timeout: 1,
            verbose: false,
            use_tls,
            export_dir: None,
            current_check: 1,
            total_checks: 1,
            delay: 0,
            baseline_count: 1,
        };
        let request = H2cRequest {
            authority: "h.test",
            custom_headers: &[],
            cookies: &[],
            proxy: None,
        };
        let result = run_with_dialer(params, request, target).await.unwrap();
        let requests = requests.lock().unwrap();
        let requests = requests
            .iter()
            .map(|request| String::from_utf8_lossy(request).into_owned())
            .collect();
        (result, requests)
    }

    /// `reply` to upgrade requests, the edge's own page to everything else.
    fn upgrades(reply: Reply) -> impl Fn(usize, bool) -> Reply + Send + Sync + Clone + 'static {
        move |_, upgrade| {
            if upgrade {
                reply.clone()
            } else {
                Reply::Http1(EDGE)
            }
        }
    }

    fn assert_clean(result: &CheckResult, diagnostics: &[&str]) {
        assert!(!result.vulnerable, "{result:?}");
        assert!(result.detection_signals.is_empty());
        assert_eq!(result.confidence, None);
        assert_eq!(result.payload, None);
        assert_eq!(result.diagnostics, diagnostics);
    }

    // ------------------------------ verdicts -------------------------------

    #[tokio::test]
    async fn tunnel_over_tls_is_a_high_confidence_finding() {
        // The same server name inside and outside: TLS alone settles it.
        let edge = |_, upgrade| match upgrade {
            true => Reply::Tunnel("app"),
            false => Reply::Http1("HTTP/1.1 200 OK\r\nServer: app\r\n\r\n"),
        };
        let (result, requests) = check(true, edge).await;
        assert!(result.vulnerable);
        assert_eq!(result.confidence, Some(Confidence::High));
        assert_eq!(
            result.detection_signals,
            [
                "h2c_upgrade_101",
                "h2c_tunnel_confirmed",
                "h2c_tunnel_status:200"
            ]
        );
        assert_eq!(result.payload_index, Some(0));
        assert_eq!(
            result.attack_status.as_deref(),
            Some("HTTP/1.1 101 Switching Protocols")
        );
        // Ordinary, tunnel, and both again to reproduce the finding.
        assert_eq!(requests.len(), 4);
    }

    #[tokio::test]
    async fn cleartext_tunnel_to_another_server_is_a_medium_confidence_finding() {
        let (result, _) = check(false, upgrades(Reply::Tunnel("app"))).await;
        assert!(result.vulnerable);
        assert_eq!(result.confidence, Some(Confidence::Medium));
        assert_eq!(
            result.detection_signals[3..],
            ["h2c_tunnel_differs:server", "h2c_tunnel_differs:via"]
        );
    }

    #[tokio::test]
    async fn cleartext_server_with_its_own_h2c_support_is_clean() {
        let native = |_, upgrade| match upgrade {
            true => Reply::Tunnel("app"),
            false => Reply::Http1("HTTP/1.1 200 OK\r\nServer: app\r\nUpgrade: h2c\r\n\r\n"),
        };
        let (result, requests) = check(false, native).await;
        assert_clean(&result, &["h2c_upgrade_accepted"]);
        assert_eq!(requests.len(), 2);
    }

    #[tokio::test]
    async fn switching_protocols_and_then_silence_is_clean() {
        for use_tls in [false, true] {
            let start = Instant::now();
            let (result, requests) = check(use_tls, upgrades(Reply::Stall)).await;
            assert_clean(&result, &["h2c_101_without_tunnel"]);
            assert_eq!(requests.len(), 1 + MAX_FRUITLESS_PROBES);
            assert!(start.elapsed() < Duration::from_secs(4));
        }
    }

    #[tokio::test]
    async fn a_filter_that_drops_connections_does_not_hide_the_later_variants() {
        // Requests 1 and 2 carry the usual HTTP2-Settings header, 3 does not.
        let filter = |number, upgrade| match (upgrade, number) {
            (true, 1 | 2) => Reply::Http1(""),
            (true, _) => Reply::Tunnel("app"),
            (false, _) => Reply::Http1(EDGE),
        };
        let (result, _) = check(true, filter).await;
        assert!(result.vulnerable, "{result:?}");
        assert_eq!(result.payload_index, Some(2));
        assert_eq!(result.diagnostics, ["h2c_probes_unanswered:2"]);
    }

    #[tokio::test]
    async fn upgrades_that_time_out_end_the_check_early() {
        let (result, requests) = check(true, upgrades(Reply::Silence)).await;
        assert_clean(&result, &["h2c_probes_unanswered:2"]);
        assert_eq!(requests.len(), 1 + MAX_FRUITLESS_PROBES);
    }

    #[tokio::test]
    async fn declined_upgrades_cost_one_request_each() {
        let (result, requests) = check(false, upgrades(Reply::Http1(EDGE))).await;
        assert_clean(&result, &[]);
        assert_eq!(result.normal_status, "HTTP/1.1 200 OK");
        assert_eq!(requests.len(), 7);
    }

    #[tokio::test]
    async fn switching_to_another_protocol_is_not_followed() {
        let websocket = Reply::Http1(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
        let (result, requests) = check(true, upgrades(websocket)).await;
        assert_clean(&result, &["h2c_101_without_tunnel"]);
        assert_eq!(requests.len(), 3);
        assert!(!requests.iter().any(|request| request.contains("PRI *")));
    }

    #[tokio::test]
    async fn frames_travel_with_the_request_when_the_server_closes_early() {
        let (result, requests) = check(true, upgrades(Reply::HastyTunnel("app"))).await;
        assert!(result.vulnerable, "{result:?}");
        // Only after the target accepted the same request without them.
        let early: Vec<bool> = requests.iter().map(|r| r.contains("PRI *")).collect();
        assert_eq!(early, [false, false, true, false, true, false]);
        assert!(!result.payload.unwrap().contains("PRI *"));
    }

    #[tokio::test]
    async fn a_tunnel_that_does_not_come_back_is_clean() {
        let once = |number, _| match number {
            1 => Reply::Tunnel("app"),
            _ => Reply::Http1(EDGE),
        };
        for use_tls in [false, true] {
            let (result, _) = check(use_tls, once).await;
            assert_clean(&result, &["h2c_tunnel_not_reproduced"]);
        }
    }

    #[tokio::test]
    async fn alternating_servers_do_not_look_like_a_tunnel() {
        // Two servers with their own h2c support behind a round robin balancer.
        let balanced = |number, upgrade| match (upgrade, number % 2) {
            (true, 0) => Reply::Tunnel("a"),
            (true, _) => Reply::Tunnel("b"),
            (false, 0) => Reply::Http1("HTTP/1.1 200 OK\r\nServer: a\r\n\r\n"),
            (false, _) => Reply::Http1("HTTP/1.1 200 OK\r\nServer: b\r\n\r\n"),
        };
        let (result, requests) = check(false, balanced).await;
        assert_clean(&result, &["h2c_upgrade_accepted"]);
        assert_eq!(requests.len(), 4);
    }

    #[tokio::test]
    async fn only_the_scanned_path_is_requested() {
        let (_, requests) = check(false, upgrades(Reply::Tunnel("app"))).await;
        for request in &requests {
            assert_eq!(request.split(' ').nth(1), Some("/page"), "{request:?}");
        }
    }

    // --------------------------- hostile servers ---------------------------

    #[tokio::test]
    async fn garbage_behind_the_101_is_clean() {
        let mut oversized_block = vec![0, 0, 0, FRAME_SETTINGS, 0, 0, 0, 0, 0];
        put_frame(&mut oversized_block, FRAME_HEADERS, 0, 3, &[0x88]).unwrap();
        for _ in 0..5 {
            let part = vec![0x20; 16_384];
            put_frame(&mut oversized_block, FRAME_CONTINUATION, 0, 3, &part).unwrap();
        }
        let mut endless = vec![0, 0, 0, FRAME_SETTINGS, 0, 0, 0, 0, 0];
        for _ in 0..70 {
            put_frame(&mut endless, 0, 0, 1, &[0; 16_384]).unwrap();
        }
        let after_settings = |frame: &[u8]| [&[0, 0, 0, 4, 0, 0, 0, 0, 0], frame].concat();
        for bytes in [
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            vec![0xff; 4096],
            vec![0, 0, 0, FRAME_SETTINGS, FLAG_ACK, 0, 0, 0, 0],
            // HEADERS on stream 3: bad padding, unknown index, no `:status`.
            after_settings(&[0, 0, 2, 1, 0x0d, 0, 0, 0, 3, 9, 0x88]),
            after_settings(&[0, 0, 1, 1, 0x05, 0, 0, 0, 3, 0xff]),
            after_settings(&[0, 0, 1, 1, 0x05, 0, 0, 0, 3, 0xbe]),
            after_settings(&[0, 0, 0, 1, 0x05, 0, 0, 0, 3]),
            // An interim response that ends the stream.
            after_settings(&[0, 0, 5, 1, 0x05, 0, 0, 0, 3, 0x48, 3, b'1', b'0', b'3']),
            // RST_STREAM, a truncated GOAWAY, a stray CONTINUATION, PUSH_PROMISE.
            after_settings(&[0, 0, 4, 3, 0, 0, 0, 0, 3, 0, 0, 0, 7]),
            after_settings(&[0, 0, 1, 7, 0, 0, 0, 0, 0, 0]),
            after_settings(&[0, 0, 1, 9, 4, 0, 0, 0, 3, 0x88]),
            after_settings(&[0, 0, 1, 5, 4, 0, 0, 0, 1, 0x88]),
            oversized_block,
            endless,
        ] {
            let shown = bytes[..bytes.len().min(24)].to_vec();
            let start = Instant::now();
            let (result, _) = check(true, upgrades(Reply::Bytes(bytes))).await;
            assert!(!result.vulnerable, "{shown:02x?}");
            assert_eq!(
                result.diagnostics,
                ["h2c_101_without_tunnel"],
                "{shown:02x?}"
            );
            // Rejected for what it is, not by waiting for more.
            assert!(start.elapsed() < Duration::from_millis(900), "{shown:02x?}");
        }
    }

    /// Feed raw bytes to the HTTP/2 client and close.
    async fn read_tunnel(bytes: &[u8]) -> Result<Answer> {
        let (client, mut server) = tokio::io::duplex(1 << 21);
        server.write_all(bytes).await.unwrap();
        server.shutdown().await.unwrap();
        // Half of it arrives glued to the 101.
        Tunnel::new(Box::new(client), Vec::new())
            .answer(TUNNEL_STREAM)
            .await
    }

    #[tokio::test]
    async fn truncated_answers_are_never_accepted() {
        let frames = server_frames("app");
        for end in 0..frames.len() {
            assert!(read_tunnel(&frames[..end]).await.is_err(), "cut at {end}");
        }
        let answer = read_tunnel(&frames).await.unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(answer.header("server").as_deref(), Some("app"));
    }

    #[tokio::test]
    async fn random_bytes_never_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let valid = server_frames("app");
        for round in 0..20_000 {
            // Valid frames with a few bytes flipped reach deeper than noise.
            let mut bytes = valid.clone();
            for _ in 0..=round % 4 {
                let index = random() as usize % bytes.len();
                bytes[index] = random() as u8;
            }
            let _ = read_tunnel(&bytes).await;
        }
    }

    #[tokio::test]
    async fn header_blocks_may_be_padded_and_split() {
        let block = header_block("app");
        let mut frames = Vec::new();
        put_frame(&mut frames, FRAME_SETTINGS, 0, 0, &[]).unwrap();
        // An interim response precedes the final one.
        put_frame(
            &mut frames,
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            3,
            b"\x48\x03103",
        )
        .unwrap();
        let first = [&[2], &block[..4], &[0, 0]].concat();
        put_frame(&mut frames, FRAME_HEADERS, 0x8, 3, &first).unwrap();
        put_frame(&mut frames, FRAME_CONTINUATION, 0, 3, &block[4..7]).unwrap();
        put_frame(
            &mut frames,
            FRAME_CONTINUATION,
            FLAG_END_HEADERS,
            3,
            &block[7..],
        )
        .unwrap();
        let answer = read_tunnel(&frames).await.unwrap();
        assert_eq!(answer.status, 200);
        assert_eq!(answer.header("server").as_deref(), Some("app"));
    }

    #[tokio::test]
    async fn graceful_goaway_does_not_hide_the_answer() {
        let mut frames = Vec::new();
        put_frame(&mut frames, FRAME_SETTINGS, 0, 0, &[]).unwrap();
        put_frame(&mut frames, FRAME_GOAWAY, 0, 0, &[0, 0, 0, 3, 0, 0, 0, 0]).unwrap();
        put_frame(&mut frames, FRAME_HEADERS, FLAG_END_HEADERS, 3, &[0x8d]).unwrap();
        assert_eq!(read_tunnel(&frames).await.unwrap().status, 404);
    }

    #[tokio::test]
    async fn http1_answers_are_bounded_and_skip_interim_responses() {
        let read = |bytes: Vec<u8>| async move {
            let (client, mut server) = tokio::io::duplex(1 << 21);
            server.write_all(&bytes).await.unwrap();
            drop(server);
            let mut stream: Connection = Box::new(client);
            let mut received = Vec::new();
            let answer = read_answer(&mut stream, &mut received).await;
            (answer, received)
        };
        let (answer, rest) = read(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching\r\nUPGRADE:  h2c \r\n\r\nrest"
                .to_vec(),
        )
        .await;
        let answer = answer.unwrap();
        assert_eq!((answer.status, &rest[..]), (101, &b"rest"[..]));
        assert_eq!(answer.header("upgrade").as_deref(), Some("h2c"));

        for bad in [
            Vec::new(),
            b"HTTP/1.1 200 OK\r\nServer: x\r\n".to_vec(),
            b"SSH-2.0-OpenSSH_9\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\n"
                .iter()
                .copied()
                .chain(vec![b'a'; 200_000])
                .collect(),
        ] {
            assert!(read(bad).await.0.is_err());
        }
    }

    // ----------------------------- comparison ------------------------------

    fn answer(status: u16, headers: &[(&str, &str)]) -> Answer {
        Answer {
            status_line: String::new(),
            status,
            headers: headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
        }
    }

    #[test]
    fn protocol_details_do_not_tell_servers_apart() {
        // What one server may legitimately answer over either protocol.
        let http1 = answer(
            200,
            &[
                ("server", "app"),
                ("via", "1.1 a (x), 1.0 b"),
                ("x-cache", "MISS"),
                ("connection", "Upgrade, close"),
                ("upgrade", "h2c"),
                ("transfer-encoding", "chunked"),
            ],
        );
        let http2 = answer(
            200,
            &[
                ("server", "app"),
                ("via", "2.0 a (x)"),
                ("via", "1.0 b"),
                ("x-cache", "HIT"),
            ],
        );
        assert!(differing_traits(&[&http1], &[&http2]).is_empty());
    }

    #[test]
    fn differences_name_what_the_front_end_adds_or_changes() {
        let edge = answer(403, &[("server", "edge"), ("cf-ray", "1")]);
        let app = answer(200, &[("server", "app"), ("x-powered-by", "PHP")]);
        assert_eq!(
            differing_traits(&[&edge], &[&app]),
            ["status", "server", "x-powered-by", "cf-ray"]
        );
        // A trait that is not stable within one side does not count.
        let other = answer(200, &[("server", "edge"), ("cf-ray", "2")]);
        assert_eq!(
            differing_traits(&[&edge, &other], &[&app, &app]),
            ["server", "x-powered-by", "cf-ray"]
        );
    }

    // ------------------------------ requests -------------------------------

    #[test]
    fn settings_frame_repeats_the_upgrade_header() {
        let payloads = get_h2c_payloads_for(PayloadTier::Core, "/", "h", "GET", &[], &[]);
        let (_, value) = payloads[0].split_once("HTTP2-Settings: ").unwrap();
        let encoded = value.lines().next().unwrap();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let decoded: Vec<u8> = encoded
            .as_bytes()
            .chunks(4)
            .flat_map(|group| {
                let bits = group.iter().fold(0u32, |acc, byte| {
                    acc << 6 | alphabet.iter().position(|a| a == byte).unwrap() as u32
                });
                bits.to_be_bytes()[1..].to_vec()
            })
            .collect();
        assert_eq!(decoded, SETTINGS_PAYLOAD);
    }

    #[test]
    fn own_requests_drop_connection_headers_only() {
        let pb = ProgressBar::hidden();
        let params = CheckParams {
            pb: &pb,
            check_name: "h2c",
            host: "127.0.0.1",
            port: 80,
            path: "/page?x=1",
            attack_requests: Vec::new(),
            timeout: 1,
            verbose: false,
            use_tls: false,
            export_dir: None,
            current_check: 1,
            total_checks: 1,
            delay: 0,
            baseline_count: 1,
        };
        let custom_headers = [
            "Connection: keep-alive".to_string(),
            "TE: trailers".to_string(),
            "Content-Length: 5".to_string(),
            "Transfer-Encoding: chunked".to_string(),
            "Authorization: Bearer token".to_string(),
        ];
        let request = H2cRequest {
            authority: "vhost.test",
            custom_headers: &custom_headers,
            cookies: &["sid=1".to_string()],
            proxy: None,
        };
        let dialer = NetworkDialer {
            host: "",
            port: 0,
            use_tls: false,
            proxy: None,
        };
        let prober = Prober::new(&params, &request, dialer).unwrap();
        // A declared body that is not sent would leave the target waiting.
        assert_eq!(
            prober.ordinary_request,
            "GET /page?x=1 HTTP/1.1\r\nHost: vhost.test\r\nTE: trailers\r\n\
             Authorization: Bearer token\r\nCookie: sid=1\r\nConnection: close\r\n\r\n"
        );
        let frames = prober.tunnel_frames.strip_prefix(PREFACE).unwrap();
        let FrameParse::Frame(settings) = parse_frame(frames) else {
            panic!("no SETTINGS frame");
        };
        assert_eq!(settings.payload, SETTINGS_PAYLOAD);
        let rest = &frames[FRAME_HEADER_BYTES + settings.payload.len()..];
        let FrameParse::Frame(headers) = parse_frame(rest) else {
            panic!("no HEADERS frame");
        };
        assert_eq!((headers.ftype, headers.stream_id), (FRAME_HEADERS, 3));
        let fields = HpackDecoder::new().decode(headers.payload).unwrap();
        let fields: Vec<(&str, &str)> = fields
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        assert_eq!(
            fields,
            [
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/page?x=1"),
                (":authority", "vhost.test"),
                ("authorization", "Bearer token"),
                ("cookie", "sid=1"),
            ]
        );
    }
}
