use colored::*;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::{Result, SmugglexError};

// Cached TLS client configs, built once by `init_tls_config`. HTTP/1.1 and
// HTTP/2 need separate configs because they advertise different ALPN protocols,
// but they share the same trust policy. Caching the h2 config here (rather than
// rebuilding it per probe) keeps `--cacert` from re-reading and re-parsing the
// CA file from disk on every h2 connection.
static TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
static H2_TLS_CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();

/// A certificate verifier that accepts any certificate (for --insecure mode).
#[derive(Debug)]
struct PermitAnyCert;

impl rustls::client::danger::ServerCertVerifier for PermitAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // Delegate to the active crypto provider instead of hardcoding a list.
        // rustls uses this both to build the `signature_algorithms` extension
        // and to filter the server's `CertificateVerify` *before*
        // `verify_tls1x_signature` runs. Any scheme missing here (e.g. ECDSA
        // P-521 or Ed448) makes the handshake abort before this accept-anything
        // verifier is ever consulted — leaving `--insecure` *less* compatible
        // than normal mode. The provider is guaranteed to be installed by the
        // time a handshake runs (building a `ClientConfig` installs the crate's
        // default provider), so the empty fallback is unreachable in practice.
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

/// A fresh root store seeded with the bundled webpki trust anchors.
fn webpki_root_store() -> rustls::RootCertStore {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    root_store
}

/// Load CA certificates from a PEM file into a root store seeded with the
/// webpki roots. PEM parsing goes through `rustls-pki-types`' own `pem`
/// support, so no separate (archived) PEM crate is needed.
fn load_ca_roots(ca_path: &Path) -> Result<rustls::RootCertStore> {
    let mut root_store = webpki_root_store();

    let pem_data = std::fs::read(ca_path).map_err(|e| {
        SmugglexError::Io(format!(
            "failed to read CA cert file '{}': {}",
            ca_path.display(),
            e
        ))
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&pem_data)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| SmugglexError::Tls(format!("failed to parse CA cert: {}", e)))?;

    if certs.is_empty() {
        return Err(SmugglexError::Tls(format!(
            "no certificates found in CA file '{}'",
            ca_path.display()
        )));
    }

    for cert in certs {
        root_store
            .add(cert)
            .map_err(|e| SmugglexError::Tls(format!("failed to add CA cert: {}", e)))?;
    }

    Ok(root_store)
}

/// A resolved certificate-trust policy, computed once and shared by both the
/// HTTP/1.1 and HTTP/2 configs. Resolving it here (rather than inside the
/// per-protocol builder) means the `--cacert` file is read and PEM-parsed
/// exactly once, not once per protocol.
enum Trust {
    /// Accept any certificate (`--insecure`).
    AcceptAny,
    /// Verify against these roots (webpki, optionally plus a custom CA).
    Roots(rustls::RootCertStore),
}

/// Resolve the trust policy from the CLI flags. This is the only fallible,
/// disk-touching step; it runs once per process.
fn resolve_trust(insecure: bool, ca_cert: Option<&Path>) -> Result<Trust> {
    if insecure {
        return Ok(Trust::AcceptAny);
    }
    let roots = match ca_cert {
        Some(ca_path) => load_ca_roots(ca_path)?,
        None => webpki_root_store(),
    };
    Ok(Trust::Roots(roots))
}

/// Build a TLS client config from already-resolved trust material. `alpn_h2`
/// advertises HTTP/2 (`h2`) via ALPN; the trust policy is otherwise identical
/// between the HTTP/1.1 and HTTP/2 configs. Infallible — all fallible work
/// happened in `resolve_trust`. This is the one builder that the six former
/// per-protocol/per-mode builders collapse into.
fn build_config(trust: &Trust, alpn_h2: bool) -> Arc<rustls::ClientConfig> {
    let mut config = match trust {
        Trust::AcceptAny => rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PermitAnyCert))
            .with_no_client_auth(),
        Trust::Roots(roots) => rustls::ClientConfig::builder()
            .with_root_certificates(roots.clone())
            .with_no_client_auth(),
    };
    if alpn_h2 {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    Arc::new(config)
}

/// Initialize the global TLS configuration. Must be called once before any
/// network requests. `insecure` disables certificate verification; `ca_cert`
/// adds a custom CA certificate file (PEM) alongside webpki roots. Both the
/// HTTP/1.1 and HTTP/2 configs are built and cached here, so h2 probes never
/// re-read the CA file from disk.
pub fn init_tls_config(insecure: bool, ca_cert: Option<&Path>) -> Result<()> {
    if insecure && ca_cert.is_some() {
        eprintln!(
            "{} --insecure overrides --cacert; TLS certificate verification is disabled",
            "[!]".yellow().bold()
        );
    }

    let trust = resolve_trust(insecure, ca_cert)?;
    let http1 = build_config(&trust, false);
    let http2 = build_config(&trust, true);

    // Initialize before either getter caches its default trust policy.
    TLS_CONFIG
        .set(http1)
        .map_err(|_| SmugglexError::Tls("TLS config already initialized".to_string()))?;
    H2_TLS_CONFIG
        .set(http2)
        .map_err(|_| SmugglexError::Tls("TLS config already initialized".to_string()))?;

    Ok(())
}

/// Return the cached HTTP/1.1 TLS config. If `init_tls_config` was never called
/// (library consumers, tests), fall back to a default webpki-roots config
/// instead of panicking; the binary always inits first.
pub fn get_tls_config() -> &'static Arc<rustls::ClientConfig> {
    TLS_CONFIG.get_or_init(|| build_config(&Trust::Roots(webpki_root_store()), false))
}

/// Return the cached HTTP/2 TLS config (ALPN `h2`), mirroring `get_tls_config`.
/// Built once at init time, so h2 probes reuse it rather than rebuilding (and,
/// with `--cacert`, re-reading the CA file) on every connection.
pub fn get_h2_tls_config() -> &'static Arc<rustls::ClientConfig> {
    H2_TLS_CONFIG.get_or_init(|| build_config(&Trust::Roots(webpki_root_store()), true))
}

static PROXY: OnceLock<String> = OnceLock::new();

/// Set global proxy URL
pub fn set_proxy(proxy_url: String) {
    let _ = PROXY.set(proxy_url);
}

/// Get configured proxy URL
fn get_proxy() -> Option<&'static str> {
    PROXY.get().map(|s| s.as_str())
}

/// Validate a `--proxy` URL up front: it must parse, carry a host, and use a
/// scheme smugglex can actually tunnel through. Only HTTP and HTTPS CONNECT
/// proxies are implemented; a `socks5://` URL would
/// otherwise be silently accepted and then have an HTTP CONNECT sent to a SOCKS
/// port, hanging or failing per target. Rejecting it here fails fast with a
/// clear message instead.
pub fn validate_proxy_url(proxy_url: &str) -> Result<()> {
    let url = Url::parse(proxy_url)
        .map_err(|e| SmugglexError::InvalidInput(format!("invalid proxy URL: {e}")))?;
    match url.scheme() {
        "http" | "https" => {
            if url.host_str().is_none_or(str::is_empty) {
                return Err(SmugglexError::InvalidInput(
                    "proxy URL has no host".to_string(),
                ));
            }
            Ok(())
        }
        other => Err(SmugglexError::InvalidInput(format!(
            "unsupported proxy scheme '{other}'; only HTTP CONNECT proxies using http:// or https:// are supported — SOCKS is not implemented"
        ))),
    }
}

/// Build the TLS [`ServerName`] for `host`, tolerating a bracketed IPv6 literal
/// (`[::1]`). rustls parses a *bare* IPv6/IPv4 string into an IP `ServerName`
/// but rejects the bracketed form, and DNS names never carry brackets — so a
/// single surrounding `[...]` is stripped first. Hostnames pass through
/// unchanged. Without this, an IPv6-literal HTTPS target failed the handshake
/// (`ServerName::try_from("[::1]")` errors) even though the TCP connect — which
/// *does* want the bracketed `[::1]:port` form — succeeded.
pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Ok(ServerName::try_from(bare.to_string())?)
}

/// Format a host and port for TCP connection APIs. URL hosts normally retain
/// IPv6 brackets, but the public networking helpers also accept a bare IPv6
/// literal; `::1:443` is not a socket address, while `[::1]:443` is.
pub(crate) fn socket_address(host: &str, port: u16) -> String {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if bare.parse::<Ipv6Addr>().is_ok() {
        format!("[{bare}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// A trait that combines AsyncRead and AsyncWrite.
trait ReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> ReadWrite for T {}

/// Creates a TCP or TLS stream, optionally through a proxy.
async fn get_stream(
    host: &str,
    port: u16,
    use_tls: bool,
) -> Result<Box<dyn ReadWrite + Unpin + Send>> {
    if let Some(proxy_url) = get_proxy() {
        get_stream_via_proxy(host, port, use_tls, proxy_url).await
    } else {
        get_stream_direct(host, port, use_tls).await
    }
}

/// Creates a direct TCP or TLS stream.
async fn get_stream_direct(
    host: &str,
    port: u16,
    use_tls: bool,
) -> Result<Box<dyn ReadWrite + Unpin + Send>> {
    let addr = socket_address(host, port);
    if use_tls {
        let connector = TlsConnector::from(Arc::clone(get_tls_config()));
        let stream = TcpStream::connect(&addr).await?;
        let domain = server_name(host)?;
        let tls_stream = connector.connect(domain, stream).await?;
        Ok(Box::new(tls_stream))
    } else {
        let stream = TcpStream::connect(&addr).await?;
        Ok(Box::new(stream))
    }
}

/// Whether a proxy's CONNECT reply establishes the tunnel: its status line must
/// parse to a 2xx code. The previous `contains("200")` substring test both
/// accepted failures whose reason phrase happened to contain "200" (e.g.
/// `HTTP/1.1 502 upstream 20000ms`) and rejected valid non-200 2xx replies.
fn connect_reply_ok(status_line: &str) -> bool {
    matches!(
        crate::utils::parse_status_code(status_line),
        Some(200..=299)
    )
}

/// Upper bound on the bytes read while consuming an HTTP proxy's CONNECT
/// response. A well-formed reply is a status line plus a handful of short
/// headers; anything past this ceiling is a broken or hostile proxy, so the
/// read stops rather than letting `read_line` grow its buffer without limit.
const MAX_CONNECT_RESPONSE_BYTES: usize = 64 * 1024;

/// Read a proxy CONNECT response through its terminating empty line without
/// buffering past that boundary. A `BufReader` can prefetch the first bytes of
/// the tunneled stream and discard them when it is dropped before the caller
/// receives the transport.
async fn read_connect_response<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> Result<String> {
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() >= MAX_CONNECT_RESPONSE_BYTES {
            return Err(SmugglexError::Io(
                "proxy CONNECT response headers exceed the 64 KiB limit".to_string(),
            ));
        }
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(SmugglexError::Io(
                "proxy CONNECT response ended before its headers were complete".to_string(),
            ));
        }
        response.push(byte[0]);
    }

    Ok(String::from_utf8_lossy(&response).into_owned())
}

/// Creates a stream through an HTTP proxy using CONNECT tunnel.
async fn get_stream_via_proxy(
    host: &str,
    port: u16,
    use_tls: bool,
    proxy_url: &str,
) -> Result<Box<dyn ReadWrite + Unpin + Send>> {
    let proxy = Url::parse(proxy_url)
        .map_err(|e| SmugglexError::Io(format!("invalid proxy URL: {}", e)))?;
    // Validate again here for library callers that bypass CLI validation.
    if !matches!(proxy.scheme(), "http" | "https") {
        return Err(SmugglexError::InvalidInput(format!(
            "unsupported proxy scheme '{}'; only HTTP and HTTPS proxies are supported (SOCKS is not implemented)",
            proxy.scheme()
        )));
    }
    let proxy_host = proxy
        .host_str()
        .ok_or_else(|| SmugglexError::Io("proxy URL has no host".to_string()))?;
    let proxy_port = proxy.port_or_known_default().unwrap_or(8080);
    let proxy_addr = socket_address(proxy_host, proxy_port);

    let tcp = TcpStream::connect(&proxy_addr).await.map_err(|e| {
        SmugglexError::Io(format!("failed to connect to proxy {}: {}", proxy_addr, e))
    })?;

    // An `https://` proxy has its own TLS layer before the CONNECT tunnel. The
    // target TLS session, when requested, is then layered over that tunnel.
    let mut transport: Box<dyn ReadWrite + Unpin + Send> = if proxy.scheme() == "https" {
        let connector = TlsConnector::from(Arc::clone(get_tls_config()));
        let domain = server_name(proxy_host)?;
        Box::new(connector.connect(domain, tcp).await?)
    } else {
        Box::new(tcp)
    };

    let target_authority = socket_address(host, port);
    let connect_req =
        format!("CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\n\r\n");
    transport.write_all(connect_req.as_bytes()).await?;

    // Stop at the CONNECT header terminator to leave tunneled bytes unread.
    let response = read_connect_response(&mut *transport).await?;
    let status_line = response.lines().next().unwrap_or_default();
    if !connect_reply_ok(status_line) {
        return Err(SmugglexError::Io(format!(
            "proxy CONNECT failed: {}",
            status_line.trim()
        )));
    }

    if use_tls {
        let connector = TlsConnector::from(Arc::clone(get_tls_config()));
        let domain = server_name(host)?;
        let tls_stream = connector.connect(domain, transport).await?;
        Ok(Box::new(tls_stream))
    } else {
        Ok(transport)
    }
}

/// How the body of an HTTP/1.x response is framed on the wire, used to decide
/// when one complete response has been received.
enum BodyFraming {
    /// Body length is known from `Content-Length`.
    ContentLength(usize),
    /// `Transfer-Encoding: chunked`; body ends at the zero-size chunk terminator.
    Chunked,
    /// No length signalled (or unparseable); read until the peer closes the socket.
    ReadToClose,
}

/// Inspect a response header block (the bytes before the CRLF-CRLF terminator)
/// and decide how the body is framed. Per RFC 7230, `Transfer-Encoding` takes
/// precedence over `Content-Length`.
fn detect_framing(header_block: &[u8]) -> BodyFraming {
    let head = String::from_utf8_lossy(header_block);
    let mut content_length: Option<usize> = None;
    let mut invalid_content_length = false;
    let mut last_transfer_coding_is_chunked = None;
    for line in head.lines().skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let mut values = value.split(',').map(str::trim).map(str::parse::<usize>);
                match values.next() {
                    Some(Ok(first))
                        if values.all(|item| item.ok() == Some(first))
                            && content_length.is_none_or(|existing| existing == first) =>
                    {
                        content_length = Some(first);
                    }
                    _ => invalid_content_length = true,
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                for coding in value.split(',') {
                    last_transfer_coding_is_chunked = Some(
                        coding
                            .trim()
                            .split(';')
                            .next()
                            .is_some_and(|token| token.trim().eq_ignore_ascii_case("chunked")),
                    );
                }
            }
        }
    }
    let chunked = last_transfer_coding_is_chunked == Some(true);
    if chunked {
        BodyFraming::Chunked
    } else if invalid_content_length {
        BodyFraming::ReadToClose
    } else if let Some(n) = content_length {
        BodyFraming::ContentLength(n)
    } else {
        BodyFraming::ReadToClose
    }
}

/// Find the first occurrence of `needle` within `haystack`.
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// What the chunked decoder expects at its current position.
enum ChunkedState {
    /// The CRLF ending the size line that starts at `line_start`.
    SizeLine { line_start: usize },
    /// Chunk data occupying `start..end`, then its CRLF.
    Data { start: usize, end: usize },
    /// The CRLF-CRLF ending the trailer section. The search starts at the CRLF
    /// of the zero-size line, so an empty trailer section matches too.
    Trailers,
    /// Framing that can never complete. The read ends at EOF, on the timeout or
    /// at `MAX_RESPONSE_BYTES`.
    Malformed,
}

/// Incremental reader of an HTTP/1.1 chunked body. A run of size-prefixed
/// chunks ends in a zero-size chunk whose (possibly empty) trailer section is
/// terminated by CRLF. Tolerates chunk extensions (`;ext`) and trailer headers.
struct ChunkedProgress {
    state: ChunkedState,
    /// Every terminator starting before this offset has already been ruled out.
    searched: usize,
    /// Data bytes in the chunks received so far, excluding the current one.
    decoded: usize,
    /// Offset at which the decoded data reaches the body cap, once the chunk
    /// holding that byte has been announced.
    cap_offset: Option<usize>,
}

impl ChunkedProgress {
    fn new() -> Self {
        Self {
            state: ChunkedState::SizeLine { line_start: 0 },
            searched: 0,
            decoded: 0,
            cap_offset: None,
        }
    }

    /// Like [`find_subsequence`], resuming where the previous search stopped.
    fn find_next(&mut self, body: &[u8], needle: &[u8]) -> Option<usize> {
        let found = find_subsequence(&body[self.searched..], needle).map(|i| self.searched + i);
        if found.is_none() {
            // The needle may be split across this read and the next one.
            self.searched = self
                .searched
                .max((body.len() + 1).saturating_sub(needle.len()));
        }
        found
    }

    /// Consume what `body` holds beyond the previous call. Returns the length of
    /// the complete chunked message (the index just past the terminating
    /// CRLF-CRLF), or `None` while it is incomplete or if it is malformed.
    fn advance(&mut self, body: &[u8], body_cap: Option<usize>) -> Option<usize> {
        loop {
            match self.state {
                ChunkedState::SizeLine { line_start } => {
                    let line_end = self.find_next(body, b"\r\n")?;
                    // Chunk size is hex, optionally followed by ';'-delimited extensions.
                    let size = body[line_start..line_end]
                        .split(|&b| b == b';')
                        .next()
                        .and_then(|token| std::str::from_utf8(token.trim_ascii()).ok())
                        .and_then(|token| usize::from_str_radix(token, 16).ok());
                    let start = line_end + 2;
                    self.state = match size {
                        Some(0) => {
                            self.searched = line_end;
                            ChunkedState::Trailers
                        }
                        // An overflowing chunk end can never be received.
                        Some(size) => match start.checked_add(size) {
                            Some(end) if end.checked_add(2).is_some() => {
                                if let Some(missing) =
                                    body_cap.and_then(|cap| cap.checked_sub(self.decoded))
                                    && missing <= size
                                    && self.cap_offset.is_none()
                                {
                                    self.cap_offset = Some(start + missing);
                                }
                                ChunkedState::Data { start, end }
                            }
                            _ => ChunkedState::Malformed,
                        },
                        None => ChunkedState::Malformed,
                    };
                }
                ChunkedState::Data { start, end } => {
                    let terminator = body.get(end..end + 2)?;
                    self.decoded += end - start;
                    self.searched = end + 2;
                    self.state = if terminator == b"\r\n" {
                        ChunkedState::SizeLine {
                            line_start: end + 2,
                        }
                    } else {
                        ChunkedState::Malformed
                    };
                }
                ChunkedState::Trailers => {
                    return self.find_next(body, b"\r\n\r\n").map(|i| i + 4);
                }
                ChunkedState::Malformed => return None,
            }
        }
    }
}

/// Body of a response whose header block has been received.
enum BodyProgress {
    /// The response ends at its header block, whatever its headers claim.
    None,
    ContentLength(usize),
    Chunked(ChunkedProgress),
    ReadToClose,
}

/// How much of a response a buffer holds.
#[derive(Debug, PartialEq, Eq)]
enum ResponseStatus {
    /// More bytes are needed. A [`BodyFraming::ReadToClose`] response stays here
    /// until EOF.
    Incomplete,
    /// The response occupies this many bytes at the front of the buffer.
    Complete(usize),
    /// The body is longer than the cap; this prefix holds the headers and
    /// exactly the capped amount of body data.
    Capped(usize),
}

/// Tracks one response at the front of a buffer that only grows at its end, so
/// each read costs only the bytes it added. Rescanning from the start of the
/// buffer on every read made large responses quadratic.
struct ResponseProgress {
    head_request: bool,
    /// Stop once this many bytes of body data have arrived; `None` reads it all.
    body_cap: Option<usize>,
    /// No header terminator starts before this offset.
    searched: usize,
    /// Offset just past the header block, once received, and the body after it.
    head: Option<(usize, BodyProgress)>,
}

impl ResponseProgress {
    fn new(head_request: bool, body_cap: Option<usize>) -> Self {
        Self {
            head_request,
            body_cap,
            searched: 0,
            head: None,
        }
    }

    /// Re-evaluate the response after `buf` grew.
    fn advance(&mut self, buf: &[u8]) -> ResponseStatus {
        if self.head.is_none() {
            let Some(found) = find_subsequence(&buf[self.searched..], b"\r\n\r\n") else {
                // The terminator may be split across this read and the next one.
                self.searched = buf.len().saturating_sub(3);
                return ResponseStatus::Incomplete;
            };
            let pos = self.searched + found;
            self.head = Some((pos + 4, body_progress(&buf[..pos], self.head_request)));
        }
        let Some((header_end, body_progress)) = &mut self.head else {
            return ResponseStatus::Incomplete;
        };
        let header_end = *header_end;
        let body = &buf[header_end..];

        // `end` is where the message ends if it is complete, `cap_offset` where
        // the cap falls if the body reaches past it; both relative to `body`.
        let (end, cap_offset) = match body_progress {
            BodyProgress::None => (Some(0), None),
            BodyProgress::ContentLength(length) => {
                let length = *length;
                (
                    (body.len() >= length).then_some(length),
                    self.body_cap.filter(|&cap| length > cap),
                )
            }
            BodyProgress::Chunked(chunked) => {
                let end = chunked.advance(body, self.body_cap);
                // A complete body of exactly the capped size is not cut.
                let fits = end.is_some() && self.body_cap.is_none_or(|cap| chunked.decoded <= cap);
                (end, chunked.cap_offset.filter(|_| !fits))
            }
            BodyProgress::ReadToClose => (None, self.body_cap),
        };
        // The cap comes first so that a body longer than the cap is always cut at
        // the same place, no matter how the network happened to segment it.
        if let Some(cap_offset) = cap_offset
            && body.len() >= cap_offset
        {
            return ResponseStatus::Capped(header_end + cap_offset);
        }
        end.map_or(ResponseStatus::Incomplete, |end| {
            ResponseStatus::Complete(header_end + end)
        })
    }
}

/// Decide what follows a response header block (the bytes before its CRLF-CRLF).
fn body_progress(header_block: &[u8], head_request: bool) -> BodyProgress {
    let header = String::from_utf8_lossy(header_block);
    let status_code = crate::utils::parse_status_code(header.lines().next().unwrap_or_default());
    // Informational responses, especially `100 Continue`, terminate at the
    // header block and do not carry the final response body.  Treating them as
    // read-to-close would make an Expect-based probe wait until the socket
    // timeout and lose the opportunity to send the request body.
    if is_interim_response(header_block)
        || head_request
        || matches!(status_code, Some(101 | 204 | 205 | 304))
    {
        return BodyProgress::None;
    }
    match detect_framing(header_block) {
        BodyFraming::ContentLength(length) => BodyProgress::ContentLength(length),
        BodyFraming::Chunked => BodyProgress::Chunked(ChunkedProgress::new()),
        BodyFraming::ReadToClose => BodyProgress::ReadToClose,
    }
}

/// True once `body` holds a complete chunked message.
#[cfg(test)]
fn chunked_body_complete(body: &[u8]) -> bool {
    ChunkedProgress::new().advance(body, None).is_some()
}

/// If `buf` starts with a complete HTTP/1.x response, return its total byte
/// length; otherwise `None`. `None` for `Connection: close`-style responses with
/// no length signal — those are only complete at EOF.
#[cfg(test)]
fn response_complete_len(buf: &[u8]) -> Option<usize> {
    response_complete_len_for(buf, false)
}

#[cfg(test)]
fn response_complete_len_for(buf: &[u8], head_request: bool) -> Option<usize> {
    match ResponseProgress::new(head_request, None).advance(buf) {
        ResponseStatus::Complete(end) => Some(end),
        ResponseStatus::Incomplete | ResponseStatus::Capped(_) => None,
    }
}

fn is_interim_response(header_block: &[u8]) -> bool {
    let header = String::from_utf8_lossy(header_block);
    let status_line = header.lines().next().unwrap_or_default();
    // 1xx except 101 (Switching Protocols, which is a final response here).
    matches!(
        crate::utils::parse_status_code(status_line),
        Some(100 | 102..=199)
    )
}

/// Upper bound on how large a single HTTP/1.x response buffer is allowed to
/// grow while being read. Without a signalled length (`Connection: close`
/// responses, or bytes that arrive before the header terminator) the read
/// loops accumulate until the peer closes or the outer timeout fires; a fast
/// hostile target on a low-latency link could push gigabytes inside that
/// window and exhaust memory. Capping the buffer bounds that regardless of
/// timing — the HTTP/2 path already does the equivalent via `MAX_FRAME_BYTES`.
/// 32 MiB is far beyond any response this scanner needs to inspect.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// One response as read from the wire.
struct FramedResponse {
    /// Status line, headers and the body as framed on the wire.
    bytes: Vec<u8>,
    /// Set when reading stopped at the body cap.
    cut: Option<BodyCut>,
}

/// What is known about a body that was not read to its end.
struct BodyCut {
    /// The length the response declared, or the data bytes kept if it did not.
    body_length: usize,
    /// Whether `body_length` was declared rather than counted up to the cap.
    declared: bool,
}

fn response_too_large() -> SmugglexError {
    SmugglexError::HttpRequest(format!(
        "HTTP response exceeds the {} byte limit",
        MAX_RESPONSE_BYTES
    ))
}

/// Read one complete HTTP/1.x response, carrying any bytes that belong to the
/// *next* response in `carry` so the connection can be read again. This is what
/// makes response-queue capture work: when a smuggled request's response arrives
/// glued to the previous one, the surplus is preserved for the next read instead
/// of being discarded. Returns `None` at EOF with nothing buffered.
async fn read_one_framed_for<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    head_request: bool,
) -> Result<Option<Vec<u8>>> {
    let response = read_one_capped_for(stream, carry, head_request, None).await?;
    Ok(response.map(|response| response.bytes))
}

/// [`read_one_framed_for`] with an optional limit on the body. After a response
/// that was cut, the stream is in the middle of a message and cannot be read
/// again.
async fn read_one_capped_for<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    carry: &mut Vec<u8>,
    head_request: bool,
    body_cap: Option<usize>,
) -> Result<Option<FramedResponse>> {
    let mut progress = ResponseProgress::new(head_request, body_cap);
    let mut tmp = [0u8; 8192];
    loop {
        // Check the response boundary before applying the limit so later bytes stay in `carry`.
        match progress.advance(carry) {
            ResponseStatus::Complete(end) => {
                if end > MAX_RESPONSE_BYTES {
                    return Err(response_too_large());
                }
                return Ok(Some(FramedResponse {
                    bytes: carry.drain(..end).collect(),
                    cut: None,
                }));
            }
            ResponseStatus::Capped(end) => {
                let declared = match progress.head {
                    Some((_, BodyProgress::ContentLength(length))) => Some(length),
                    _ => None,
                };
                return Ok(Some(FramedResponse {
                    bytes: carry.drain(..end).collect(),
                    cut: Some(BodyCut {
                        body_length: declared.or(body_cap).unwrap_or_default(),
                        declared: declared.is_some(),
                    }),
                }));
            }
            ResponseStatus::Incomplete => {}
        }
        // A truncated response would leave the next read in the middle of the same message.
        if carry.len() > MAX_RESPONSE_BYTES {
            return Err(response_too_large());
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            // EOF: a length-less (Connection: close) response ends here.
            if carry.is_empty() {
                return Ok(None);
            }
            return match progress.head {
                None => Err(SmugglexError::HttpRequest(
                    "HTTP response ended before its headers were complete".to_string(),
                )),
                Some((_, BodyProgress::ContentLength(_) | BodyProgress::Chunked(_))) => {
                    Err(SmugglexError::HttpRequest(
                        "HTTP response ended before its body was complete".to_string(),
                    ))
                }
                Some((_, BodyProgress::ReadToClose | BodyProgress::None)) => {
                    Ok(Some(FramedResponse {
                        bytes: std::mem::take(carry),
                        cut: None,
                    }))
                }
            };
        }
        carry.extend_from_slice(&tmp[..n]);
    }
}

/// Read one final response, discarding any informational responses that
/// precede it (for example `100 Continue`). This is used by the ordinary
/// request path when a caller supplied an Expect header; the dedicated
/// two-phase probe keeps those interim responses instead. A peer that closes
/// without answering yields an empty response.
async fn read_one_final_response_for<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    head_request: bool,
    body_cap: Option<usize>,
) -> Result<FramedResponse> {
    let mut carry = Vec::new();
    loop {
        let Some(response) =
            read_one_capped_for(stream, &mut carry, head_request, body_cap).await?
        else {
            return Ok(FramedResponse {
                bytes: Vec::new(),
                cut: None,
            });
        };
        if !is_interim_response(&response.bytes) {
            return Ok(response);
        }
    }
}

/// Send several requests over a *single* persistent connection, reading one
/// complete response after each. Used to exploit response-queue desync: a
/// smuggled request's response is delivered to a *later* request on the same
/// connection, so capturing that offset response reveals the smuggled
/// request's result (e.g. an admin panel reached past a front-end control).
///
/// The whole exchange is bounded by `timeout`; on timeout the responses
/// collected so far are returned.
pub async fn pipeline_requests(
    host: &str,
    port: u16,
    requests: &[String],
    timeout: u64,
    verbose: bool,
    use_tls: bool,
) -> Result<Vec<String>> {
    let timeout_dur = Duration::from_secs(timeout);
    // `responses` is owned *outside* the timeout scope so that an elapsed
    // timeout preserves whatever was collected so far — the documented
    // contract, and what response-queue capture relies on: a smuggled
    // request's response is delivered to a *later* request, and the exchange
    // routinely stalls on a hanging follow-up precisely when an interesting
    // response is already buffered. Dropping it would be a false negative.
    let mut responses: Vec<Vec<u8>> = Vec::with_capacity(requests.len());
    let outcome = tokio::time::timeout(timeout_dur, async {
        let mut stream = get_stream(host, port, use_tls).await?;
        // Bytes already read that belong to a later response (the response-queue
        // offset that capture relies on) are carried between reads.
        let mut carry: Vec<u8> = Vec::new();
        for request in requests {
            let head_request = is_head_request(request.as_bytes());
            if verbose {
                println!("\n{}", "--- PIPELINED REQUEST ---".bold().blue());
                println!("{}", request.cyan());
            }
            stream.write_all(request.as_bytes()).await?;
            match read_one_framed_for(&mut *stream, &mut carry, head_request).await? {
                Some(resp) => responses.push(resp),
                None => break, // peer closed with nothing left to read
            }
        }
        Ok::<(), crate::error::SmugglexError>(())
    })
    .await;

    match outcome {
        // Completed within the timeout, or timed out: either way return what we
        // collected. A mid-exchange connection error only surfaces when nothing
        // was captured — once we hold at least one response it is more useful
        // (and matches the timeout contract) to return it than to discard it.
        Ok(Ok(())) | Err(_) => {}
        Ok(Err(e)) => {
            if responses.is_empty() {
                return Err(e);
            }
        }
    }

    Ok(responses.into_iter().map(bytes_to_string).collect())
}

/// What came back when a [`KeepAliveConnection`] was read.
#[derive(Debug)]
pub(crate) enum Reply {
    /// One complete final response.
    Answer(String),
    /// The peer ended the connection, or broke off in the middle of a response.
    Closed,
    /// Nothing complete arrived in time; the connection is still open.
    Silent,
}

/// One HTTP/1.1 connection on which the caller decides, answer by answer, what
/// to send next. [`pipeline_requests`] fits when the requests are known upfront.
pub(crate) struct KeepAliveConnection {
    stream: Box<dyn ReadWrite + Unpin + Send>,
    /// Bytes already read that belong to a later response.
    carry: Vec<u8>,
    /// Limit for each single wait.
    timeout: Duration,
    verbose: bool,
}

impl KeepAliveConnection {
    pub(crate) async fn open(
        host: &str,
        port: u16,
        use_tls: bool,
        timeout: Duration,
        verbose: bool,
    ) -> Result<Self> {
        let stream = tokio::time::timeout(timeout, get_stream(host, port, use_tls))
            .await
            .map_err(|_| SmugglexError::Timeout("request timed out".to_string()))??;
        Ok(Self {
            stream,
            carry: Vec::new(),
            timeout,
            verbose,
        })
    }

    /// Write `request` in one go and read the next response.
    pub(crate) async fn ask(&mut self, request: &str) -> Reply {
        if self.verbose {
            println!("\n{}", "--- KEEP-ALIVE REQUEST ---".bold().blue());
            println!("{}", request.cyan());
        }
        let write = async {
            self.stream.write_all(request.as_bytes()).await?;
            self.stream.flush().await
        };
        // A failed write is no reason to stop: the peer may have answered before
        // it closed, and the read reports the end of the connection otherwise.
        if tokio::time::timeout(self.timeout, write).await.is_err() {
            return Reply::Silent;
        }
        self.read(
            is_head_request(request.trim_start().as_bytes()),
            self.timeout,
        )
        .await
    }

    /// Wait up to `limit` for a response nobody asked for.
    pub(crate) async fn read_surplus(&mut self, limit: Duration) -> Reply {
        self.read(false, limit).await
    }

    async fn read(&mut self, head_request: bool, limit: Duration) -> Reply {
        let next = async {
            loop {
                match read_one_framed_for(&mut *self.stream, &mut self.carry, head_request).await {
                    Ok(Some(response)) if is_interim_response(&response) => {}
                    Ok(Some(response)) => return Reply::Answer(bytes_to_string(response)),
                    Ok(None) | Err(_) => return Reply::Closed,
                }
            }
        };
        tokio::time::timeout(limit, next)
            .await
            .unwrap_or(Reply::Silent)
    }
}

/// Result of an Expect-based, two-phase HTTP/1.1 exchange.
///
/// `early_response` is a final (non-1xx) response received after the headers
/// but before the body was written. `post_body_responses` contains up to two
/// final responses observed after the body and follow-up request were sent.
/// This shape is sufficient to distinguish a normal 100-continue exchange from
/// a 0.CL response-queue shift without exposing the stream implementation.
#[derive(Debug, Default)]
pub struct ExpectContinueResult {
    /// Final response received before the request body was sent.
    pub early_response: Option<String>,
    /// Informational responses such as `100 Continue`.
    pub interim_responses: Vec<String>,
    /// Final responses received after the body and follow-up were written.
    pub post_body_responses: Vec<String>,
    /// Whether the body write completed successfully.
    pub body_sent: bool,
    /// Whether the exchange hit its overall timeout while waiting for data.
    pub timed_out: bool,
    /// Non-fatal transport error after the connection was established.
    pub transport_error: Option<String>,
    /// Total duration of the exchange.
    pub duration: Duration,
}

/// Parameters for [`expect_continue_sequence`].
pub struct ExpectContinueParams<'a> {
    /// Target hostname.
    pub host: &'a str,
    /// Target port.
    pub port: u16,
    /// Request headers including the terminating blank line.
    pub headers: &'a str,
    /// Request body sent after the early-response wait.
    pub body: &'a str,
    /// Follow-up request written immediately after the body.
    pub followup: &'a str,
    /// Maximum wait for a preliminary response.
    pub early_wait: Duration,
    /// Overall exchange timeout in seconds.
    pub timeout: u64,
    /// Whether to print raw exchange data.
    pub verbose: bool,
    /// Whether to use TLS.
    pub use_tls: bool,
}

/// Send an HTTP/1.1 request in two phases: headers first, then body plus a
/// follow-up request. The short wait between phases lets a scanner observe an
/// early non-100 response produced by a broken `Expect`/Content-Length path.
///
/// The function intentionally returns partial observations for post-connect
/// timeouts and resets. That is useful for desync diagnostics and avoids
/// discarding an early response merely because the follow-up connection later
/// stalled. Connection-establishment failures remain ordinary `Err` results.
pub async fn expect_continue_sequence(
    params: ExpectContinueParams<'_>,
) -> Result<ExpectContinueResult> {
    let started = Instant::now();
    let timeout_duration = Duration::from_secs(params.timeout);
    let mut stream = match tokio::time::timeout(
        timeout_duration,
        get_stream(params.host, params.port, params.use_tls),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Err(SmugglexError::Timeout("request timed out".to_string())),
    };

    let mut result = ExpectContinueResult::default();
    let mut carry = Vec::new();
    let head_request = is_head_request(params.headers.as_bytes());
    let followup_is_head = is_head_request(params.followup.as_bytes());

    if params.verbose {
        println!("\n{}", "--- EXPECT HEADERS ---".bold().blue());
        println!("{}", params.headers.cyan());
    }
    let Some(remaining) = remaining_budget(started, timeout_duration) else {
        result.timed_out = true;
        result.duration = started.elapsed();
        return Ok(result);
    };
    match tokio::time::timeout(remaining, stream.write_all(params.headers.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            result.transport_error = Some(error.to_string());
            result.duration = started.elapsed();
            return Ok(result);
        }
        Err(_) => {
            result.timed_out = true;
            result.duration = started.elapsed();
            return Ok(result);
        }
    }

    // Wait only for an early response. If a valid 100 Continue arrives, the
    // body is sent immediately; if nothing arrives, the client-side wait
    // expires and the body is sent as well.
    let early_started = Instant::now();
    while let (Some(total_remaining), Some(early_remaining)) = (
        remaining_budget(started, timeout_duration),
        remaining_budget(early_started, params.early_wait),
    ) {
        let remaining = total_remaining.min(early_remaining);
        match tokio::time::timeout(
            remaining,
            read_one_framed_for(&mut *stream, &mut carry, head_request),
        )
        .await
        {
            Ok(Ok(Some(response))) => {
                if is_interim_response(&response) {
                    result.interim_responses.push(bytes_to_string(response));
                    // 100 Continue is the protocol's explicit permission to
                    // send the body. Other 1xx responses remain interim, but
                    // we continue waiting within the early-response window.
                    if result
                        .interim_responses
                        .last()
                        .and_then(|r| r.lines().next())
                        .and_then(crate::utils::parse_status_code)
                        == Some(100)
                    {
                        break;
                    }
                } else {
                    result.early_response = Some(bytes_to_string(response));
                    break;
                }
            }
            Ok(Ok(None)) => {
                result.transport_error = Some("connection closed before body".to_string());
                result.duration = started.elapsed();
                return Ok(result);
            }
            Ok(Err(error)) => {
                result.transport_error = Some(error.to_string());
                result.duration = started.elapsed();
                return Ok(result);
            }
            Err(_) => break,
        }
    }

    if params.verbose {
        println!("\n{}", "--- EXPECT BODY ---".bold().blue());
        println!("{}", params.body.cyan());
        println!("\n{}", "--- EXPECT FOLLOW-UP ---".bold().blue());
        println!("{}", params.followup.cyan());
    }
    let Some(remaining) = remaining_budget(started, timeout_duration) else {
        result.timed_out = true;
        result.duration = started.elapsed();
        return Ok(result);
    };
    match tokio::time::timeout(remaining, stream.write_all(params.body.as_bytes())).await {
        Ok(Ok(())) => result.body_sent = true,
        Ok(Err(error)) => {
            result.transport_error = Some(error.to_string());
            result.duration = started.elapsed();
            return Ok(result);
        }
        Err(_) => {
            result.timed_out = true;
            result.duration = started.elapsed();
            return Ok(result);
        }
    }
    let Some(remaining) = remaining_budget(started, timeout_duration) else {
        result.timed_out = true;
        result.duration = started.elapsed();
        return Ok(result);
    };
    match tokio::time::timeout(remaining, stream.write_all(params.followup.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            result.transport_error = Some(error.to_string());
            result.duration = started.elapsed();
            return Ok(result);
        }
        Err(_) => {
            result.timed_out = true;
            result.duration = started.elapsed();
            return Ok(result);
        }
    }

    // At most two final responses are relevant here: the setup/body response
    // and the explicit follow-up. Stop after those so a healthy keep-alive
    // server is not held open until the global timeout.
    while result.post_body_responses.len() < 2 {
        let Some(remaining) = remaining_budget(started, timeout_duration) else {
            result.timed_out = true;
            break;
        };
        let expected_head_response = if result.post_body_responses.is_empty() {
            head_request
        } else {
            followup_is_head
        };
        match tokio::time::timeout(
            remaining,
            read_one_framed_for(&mut *stream, &mut carry, expected_head_response),
        )
        .await
        {
            Ok(Ok(Some(response))) => {
                if is_interim_response(&response) {
                    result.interim_responses.push(bytes_to_string(response));
                } else {
                    result.post_body_responses.push(bytes_to_string(response));
                }
            }
            Ok(Ok(None)) => break,
            Ok(Err(error)) => {
                result.transport_error = Some(error.to_string());
                break;
            }
            Err(_) => {
                result.timed_out = true;
                break;
            }
        }
    }

    result.duration = started.elapsed();
    Ok(result)
}

fn remaining_budget(started: Instant, budget: Duration) -> Option<Duration> {
    let remaining = budget.saturating_sub(started.elapsed());
    (remaining > Duration::ZERO).then_some(remaining)
}

fn is_head_request(request: &[u8]) -> bool {
    request
        .split(|&byte| byte == b'\n')
        .next()
        .unwrap_or_default()
        .split(|&byte| byte == b' ' || byte == b'\t')
        .next()
        .is_some_and(|method| method.eq_ignore_ascii_case(b"HEAD"))
}

fn bytes_to_string(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(value) => value,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// Sends a raw HTTP request and returns the response and duration.
///
/// Thin wrapper over [`send_request_bytes`] for the common case where the request
/// is valid UTF-8. Requests carrying raw bytes > 0x7F (e.g. TE-obfuscation
/// payloads that splice a NEL/NBSP byte into a header) must use
/// [`send_request_bytes`] directly — a `String`/`&str` cannot hold those bytes.
pub async fn send_request(
    host: &str,
    port: u16,
    request: &str,
    timeout: u64,
    verbose: bool,
    use_tls: bool,
) -> Result<(String, Duration)> {
    send_request_bytes(host, port, request.as_bytes(), timeout, verbose, use_tls).await
}

/// Sends a raw HTTP request supplied as exact bytes and returns the response and
/// duration. This is the byte-accurate path: the payload is written to the socket
/// verbatim, so obfuscation bytes that are not valid UTF-8 survive to the wire.
///
/// The whole body is read. Use [`send_request_capped`] when only the status,
/// headers, timing and body length matter.
pub async fn send_request_bytes(
    host: &str,
    port: u16,
    request: &[u8],
    timeout: u64,
    verbose: bool,
    use_tls: bool,
) -> Result<(String, Duration)> {
    let exchange = run_exchange(host, port, request, timeout, verbose, use_tls, None).await?;
    Ok((exchange.response, exchange.duration))
}

/// Default body cap for [`send_request_capped`]. Large enough that ordinary
/// error pages, API answers and most HTML documents are still read whole, so
/// their lengths stay exact under every framing.
pub const DEFAULT_BODY_CAP: usize = 64 * 1024;

/// Response returned by [`send_request_capped`].
#[derive(Debug, Clone)]
pub struct CappedResponse {
    /// Status line, headers and up to the cap of body data, as framed on the
    /// wire. Empty if the peer closed the connection without answering.
    pub response: String,
    /// Time from before the connection was opened until the response was complete
    /// or the cap was reached.
    pub duration: Duration,
    /// Body length for comparisons. Do not measure `response` instead: that is
    /// wrong for a truncated body.
    pub body_length: usize,
    /// Whether the body was cut short at the cap.
    pub truncated: bool,
    /// Whether `body_length` describes the whole body. False only for a truncated
    /// body without a `Content-Length`, where `body_length` equals the cap and is
    /// a lower bound: the real body may be any size from there up.
    pub body_length_exact: bool,
}

/// Sends a raw HTTP request like [`send_request_bytes`] but stops reading once
/// `body_cap` bytes of body data have arrived, then closes the connection.
///
/// # Do not use this to plant state on a back-end connection
///
/// Closing the connection before the body is read can make a reverse proxy drop
/// its upstream connection. A request that is meant to leave bytes behind on
/// that connection (the "plant" of a second-request probe) would then destroy
/// the very state it created, so it must go through [`send_request_bytes`]. The
/// capped read is fine for baselines, timing probes, controls and follow-up
/// observations.
///
/// # Body length
///
/// * Complete body: the length the scanner computes from the full response, with
///   chunk framing removed.
/// * Truncated, `Content-Length`: the declared length.
/// * Truncated, chunked or read-to-close: the cap, a lower bound flagged by
///   [`CappedResponse::body_length_exact`]. If the smaller side of a comparison
///   is a lower bound, the comparison says nothing about a difference.
///
/// A body longer than `body_cap` is always truncated, however the network
/// segmented it, so repeated probes of one page report the same length. (For a
/// body of exactly `body_cap` bytes without a declared length only the flags can
/// vary.)
///
/// The full-response computation counts a byte that is not valid UTF-8 as the
/// three bytes of its replacement character, while a truncated body is counted
/// in real bytes. Pages in a legacy encoding therefore look larger just below
/// the cap than just above it.
///
/// The cap limits what is read here. The peer may already have sent more, up to
/// what the socket buffers hold, before it notices the close.
///
/// # Duration
///
/// For a response within the cap this is the same measurement as
/// [`send_request_bytes`]. For a truncated one it is the time to reach the cap.
/// Everything a desync can delay (connection, request delivery and the wait for
/// the response to start) is still included; only the transfer of the remaining
/// body is left out, which depends on bandwidth and page size. Both sides of a
/// timing comparison must use this function with the same cap, because a
/// full-body duration on one side would skew the threshold.
///
/// # Errors
///
/// The same as [`send_request_bytes`], except that nothing past the cap is
/// observed: a body that stalls, breaks off or exceeds the full-body size limit
/// after the cap was reached is a successful, truncated response.
pub async fn send_request_capped(
    host: &str,
    port: u16,
    request: &[u8],
    timeout: u64,
    verbose: bool,
    use_tls: bool,
    body_cap: usize,
) -> Result<CappedResponse> {
    let exchange = run_exchange(
        host,
        port,
        request,
        timeout,
        verbose,
        use_tls,
        Some(body_cap),
    )
    .await?;
    let (body_length, body_length_exact) = match &exchange.cut {
        Some(cut) => (cut.body_length, cut.declared),
        None => (
            crate::scanner::response_body_length(&exchange.response),
            true,
        ),
    };
    Ok(CappedResponse {
        body_length,
        body_length_exact,
        truncated: exchange.cut.is_some(),
        response: exchange.response,
        duration: exchange.duration,
    })
}

/// Outcome of one request/response exchange on a fresh connection.
struct Exchange {
    response: String,
    duration: Duration,
    cut: Option<BodyCut>,
}

/// Shared implementation of [`send_request_bytes`] and [`send_request_capped`].
async fn run_exchange(
    host: &str,
    port: u16,
    request: &[u8],
    timeout: u64,
    verbose: bool,
    use_tls: bool,
    body_cap: Option<usize>,
) -> Result<Exchange> {
    if verbose {
        println!("\n{}", "--- REQUEST ---".bold().blue());
        // The request may contain non-UTF-8 obfuscation bytes; render lossily for
        // display only. The exact bytes are still written to the socket below.
        println!("{}", String::from_utf8_lossy(request).cyan());
    }

    let start = Instant::now();
    let timeout_dur = Duration::from_secs(timeout);

    // A timeout is a desync signal only after the full request reached the
    // response-reading phase. Connection setup or partial request writes can
    // stall for unrelated reasons and must not be promoted to findings.
    let mut request_fully_sent = false;
    let outcome = tokio::time::timeout(timeout_dur, async {
        let mut stream = get_stream(host, port, use_tls).await?;
        stream.write_all(request).await?;
        request_fully_sent = true;
        // Read exactly one final HTTP/1.x response, skipping informational
        // responses such as 100 Continue.
        read_one_final_response_for(&mut *stream, is_head_request(request), body_cap).await
    })
    .await;
    let result = match outcome {
        Ok(Ok(result)) => result,
        Ok(Err(SmugglexError::Timeout(message))) if !request_fully_sent => {
            return Err(SmugglexError::RequestDeliveryTimeout(message));
        }
        Ok(Err(error)) => return Err(error),
        Err(_) if request_fully_sent => {
            return Err(SmugglexError::Timeout(
                "request timed out waiting for a response".to_string(),
            ));
        }
        Err(_) => {
            return Err(SmugglexError::RequestDeliveryTimeout(
                "request timed out before all bytes were sent".to_string(),
            ));
        }
    };

    let response = bytes_to_string(result.bytes);

    let duration = start.elapsed();

    if verbose {
        println!("\n{}", "--- RESPONSE ---".bold().blue());
        println!("{}", response.white());
        if result.cut.is_some() {
            println!("{}", "--- BODY TRUNCATED ---".bold().blue());
        }
    }

    Ok(Exchange {
        response,
        duration,
        cut: result.cut,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // A throwaway self-signed ECDSA P-256 certificate used only to exercise CA
    // PEM parsing. It is not trusted for anything beyond these tests.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBizCCATGgAwIBAgIUI+T8ON5AaiTHXj9NCrnmcjbX5w0wCgYIKoZIzj0EAwIw\n\
GzEZMBcGA1UEAwwQc211Z2dsZXgtdGVzdC1jYTAeFw0yNjA3MDIwMjE3MTRaFw0z\n\
NjA2MjkwMjE3MTRaMBsxGTAXBgNVBAMMEHNtdWdnbGV4LXRlc3QtY2EwWTATBgcq\n\
hkjOPQIBBggqhkjOPQMBBwNCAAS3odwa9jb2EDMyxaSJK0x3K8ClDOaqVOhl/WSD\n\
49cSDOAY/6YtsAfemTspMIlIF72/WKXC0OOaBA91F40D5lGko1MwUTAdBgNVHQ4E\n\
FgQUkHsScQHXJRom6fCCYxOHzDg6nnEwHwYDVR0jBBgwFoAUkHsScQHXJRom6fCC\n\
YxOHzDg6nnEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBxLwD7\n\
b7gsdI1uCJNQ7DVc6fBAO6R+RC2GY54m3FBDTgIhAN4e51Gx9T9E3Z6zytX8bLCr\n\
kJ8CRz+khnaPy0Io4PLR\n\
-----END CERTIFICATE-----\n";

    // Issue #114: rustls filters signature schemes before invoking the verifier.
    #[test]
    fn permit_any_cert_advertises_provider_schemes_including_p521() {
        use rustls::SignatureScheme;
        use rustls::client::danger::ServerCertVerifier;
        // Building any config installs the crate's default crypto provider, which
        // `supported_verify_schemes` delegates to.
        let _ = build_config(&Trust::AcceptAny, false);
        let schemes = PermitAnyCert.supported_verify_schemes();
        assert!(
            !schemes.is_empty(),
            "verifier must advertise the provider's schemes, not an empty list"
        );
        // P-521 was missing from the hardcoded scheme list.
        assert!(
            schemes.contains(&SignatureScheme::ECDSA_NISTP521_SHA512),
            "P-521 must be advertised so --insecure can reach P-521 servers"
        );
        assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
        assert!(schemes.contains(&SignatureScheme::ED25519));
    }

    // Issue #115: one builder for both protocols; only the h2 variant advertises
    // ALPN `h2`, and the insecure variant needs no trust roots to build.
    #[test]
    fn build_config_sets_alpn_only_for_h2() {
        let http1 = build_config(&Trust::Roots(webpki_root_store()), false);
        assert!(
            http1.alpn_protocols.is_empty(),
            "HTTP/1.1 config must not advertise h2"
        );
        let http2 = build_config(&Trust::Roots(webpki_root_store()), true);
        assert_eq!(
            http2.alpn_protocols,
            vec![b"h2".to_vec()],
            "h2 config must advertise ALPN h2"
        );
        let insecure_h2 = build_config(&Trust::AcceptAny, true);
        assert_eq!(insecure_h2.alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn resolve_trust_resolves_once_and_feeds_both_configs() {
        use std::io::Write;

        assert!(matches!(
            resolve_trust(true, None).unwrap(),
            Trust::AcceptAny
        ));

        let dir = std::env::temp_dir();
        let good = dir.join(format!("smugglex_trust_ca_{}.pem", std::process::id()));
        std::fs::File::create(&good)
            .unwrap()
            .write_all(TEST_CA_PEM.as_bytes())
            .unwrap();
        let baseline = webpki_root_store().len();
        let trust = resolve_trust(false, Some(&good)).unwrap();
        let _ = std::fs::remove_file(&good);
        match &trust {
            Trust::Roots(roots) => assert_eq!(roots.len(), baseline + 1),
            Trust::AcceptAny => panic!("expected Roots for --cacert"),
        }
        assert!(build_config(&trust, false).alpn_protocols.is_empty());
        assert_eq!(
            build_config(&trust, true).alpn_protocols,
            vec![b"h2".to_vec()]
        );
    }

    #[test]
    fn load_ca_roots_parses_pem_and_reports_errors() {
        use std::io::Write;

        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let baseline = webpki_root_store().len();
        let good = dir.join(format!("smugglex_ca_good_{pid}.pem"));
        std::fs::File::create(&good)
            .unwrap()
            .write_all(TEST_CA_PEM.as_bytes())
            .unwrap();
        let roots = load_ca_roots(&good).expect("valid PEM cert should parse");
        assert_eq!(
            roots.len(),
            baseline + 1,
            "the custom CA must be added on top of the webpki roots"
        );
        let _ = std::fs::remove_file(&good);

        let empty = dir.join(format!("smugglex_ca_empty_{pid}.pem"));
        std::fs::File::create(&empty).unwrap();
        assert!(matches!(load_ca_roots(&empty), Err(SmugglexError::Tls(_))));
        let _ = std::fs::remove_file(&empty);

        let missing = dir.join(format!("smugglex_ca_missing_{pid}.pem"));
        let _ = std::fs::remove_file(&missing);
        assert!(matches!(load_ca_roots(&missing), Err(SmugglexError::Io(_))));
    }

    #[test]
    fn tls_config_getters_fall_back_without_init() {
        assert!(
            get_tls_config().alpn_protocols.is_empty(),
            "default HTTP/1.1 config advertises no ALPN"
        );
        assert_eq!(
            get_h2_tls_config().alpn_protocols,
            vec![b"h2".to_vec()],
            "default h2 config advertises ALPN h2"
        );
    }

    #[test]
    fn server_name_handles_bracketed_ipv6_and_hostnames() {
        // rustls requires an unbracketed IP literal for `ServerName`.
        assert!(
            ServerName::try_from("[::1]".to_string()).is_err(),
            "bracketed IPv6 must be invalid as a raw ServerName — the bug this fixes"
        );
        assert!(server_name("[::1]").is_ok());
        assert!(server_name("[fe80::1]").is_ok());
        assert!(server_name("::1").is_ok());
        assert!(server_name("127.0.0.1").is_ok());
        assert!(server_name("example.com").is_ok());
    }

    #[test]
    fn socket_address_brackets_ipv6_literals() {
        assert_eq!(socket_address("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(socket_address("::1", 443), "[::1]:443");
        assert_eq!(socket_address("[::1]", 443), "[::1]:443");
    }

    #[test]
    fn validate_proxy_url_accepts_http_rejects_socks() {
        assert!(validate_proxy_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_proxy_url("https://proxy.example:3128").is_ok());
        // SOCKS is not implemented — must be rejected, not silently misused.
        assert!(matches!(
            validate_proxy_url("socks5://127.0.0.1:1080"),
            Err(SmugglexError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_proxy_url("socks4://127.0.0.1:1080"),
            Err(SmugglexError::InvalidInput(_))
        ));
        let credential_error = validate_proxy_url("socks5://alice:secret@127.0.0.1:1080")
            .unwrap_err()
            .to_string();
        assert!(
            !credential_error.contains("alice") && !credential_error.contains("secret"),
            "proxy validation errors must not expose URL credentials"
        );
        assert!(matches!(
            validate_proxy_url("not a url"),
            Err(SmugglexError::InvalidInput(_))
        ));
        assert!(matches!(
            validate_proxy_url("http://"),
            Err(SmugglexError::InvalidInput(_))
        ));
    }

    #[test]
    fn connect_reply_ok_requires_2xx_status() {
        assert!(connect_reply_ok("HTTP/1.1 200 Connection established\r\n"));
        assert!(connect_reply_ok("HTTP/1.0 200 OK\r\n"));
        // A 2xx other than 200 still establishes the tunnel.
        assert!(connect_reply_ok("HTTP/1.1 204 No Content\r\n"));
        // Failures must be rejected even when the reason phrase contains "200".
        assert!(!connect_reply_ok(
            "HTTP/1.1 502 upstream 20000ms timeout\r\n"
        ));
        assert!(!connect_reply_ok(
            "HTTP/1.1 407 Proxy Authentication Required\r\n"
        ));
        assert!(!connect_reply_ok("garbage\r\n"));
    }

    #[test]
    fn remaining_budget_handles_large_durations_without_instant_overflow() {
        let started = Instant::now();
        assert!(remaining_budget(started, Duration::from_secs(u64::MAX)).is_some());
        assert!(remaining_budget(started, Duration::ZERO).is_none());
    }

    #[tokio::test]
    async fn proxy_connect_preserves_bytes_buffered_after_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            // A proxy and its target can put the CONNECT response and the first
            // tunneled bytes in the same TCP read. Those bytes must survive the
            // CONNECT header parser.
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\nTUNNEL")
                .await
                .unwrap();
        });

        let mut stream = get_stream_via_proxy(
            "target.example",
            443,
            false,
            &format!("http://{proxy_addr}"),
        )
        .await
        .unwrap();
        let mut tunneled = [0u8; 6];
        stream.read_exact(&mut tunneled).await.unwrap();
        assert_eq!(&tunneled, b"TUNNEL");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn proxy_connect_rejects_incomplete_success_headers() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await.unwrap();
            socket
                .write_all(b"HTTP/1.1 200 Connection established\r\n")
                .await
                .unwrap();
        });

        let result = get_stream_via_proxy(
            "target.example",
            443,
            false,
            &format!("http://{proxy_addr}"),
        )
        .await;
        assert!(
            result.is_err(),
            "a 2xx line is not enough to establish a tunnel"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn timeout_during_tls_setup_is_not_a_response_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let result = send_request_bytes(
            "127.0.0.1",
            port,
            b"GET / HTTP/1.1\r\nHost: example\r\n\r\n",
            1,
            false,
            true,
        )
        .await;
        assert!(
            matches!(result, Err(SmugglexError::RequestDeliveryTimeout(_))),
            "a stalled TLS handshake must not look like a response timeout"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn timeout_waiting_for_response_remains_a_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let result = send_request_bytes(
            "127.0.0.1",
            port,
            b"GET / HTTP/1.1\r\nHost: example\r\n\r\n",
            1,
            false,
            false,
        )
        .await;
        assert!(
            matches!(result, Err(SmugglexError::Timeout(_))),
            "a timeout after request delivery must remain a scan signal"
        );
        server.await.unwrap();
    }

    #[test]
    fn find_subsequence_locates_header_terminator() {
        let buf = b"HTTP/1.1 200 OK\r\nX: y\r\n\r\nbody";
        assert_eq!(find_subsequence(buf, b"\r\n\r\n"), Some(21));
        assert_eq!(find_subsequence(b"abc", b"\r\n\r\n"), None);
        assert_eq!(find_subsequence(b"", b"x"), None);
        assert_eq!(find_subsequence(b"abc", b""), None);
    }

    #[test]
    fn detect_framing_reads_content_length() {
        let head = b"HTTP/1.1 200 OK\r\nServer: x\r\nContent-Length: 42";
        assert!(matches!(
            detect_framing(head),
            BodyFraming::ContentLength(42)
        ));
    }

    #[test]
    fn detect_framing_content_length_is_case_insensitive() {
        let head = b"HTTP/1.1 200 OK\r\ncontent-length: 7";
        assert!(matches!(
            detect_framing(head),
            BodyFraming::ContentLength(7)
        ));
    }

    #[test]
    fn detect_framing_prefers_chunked_over_content_length() {
        // RFC 7230: Transfer-Encoding takes precedence over Content-Length.
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked";
        assert!(matches!(detect_framing(head), BodyFraming::Chunked));
    }

    #[test]
    fn detect_framing_requires_chunked_transfer_coding_token() {
        // `unchunked` contains the word "chunked" but is not the chunked
        // transfer coding. Treating substring matches as framing is unsafe.
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: unchunked";
        assert!(matches!(detect_framing(head), BodyFraming::ReadToClose));

        // RFC 7230 requires chunked to be the final transfer coding.
        let non_final = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip";
        assert!(matches!(
            detect_framing(non_final),
            BodyFraming::ReadToClose
        ));
        let final_coding = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked";
        assert!(matches!(detect_framing(final_coding), BodyFraming::Chunked));
    }

    #[test]
    fn detect_framing_accepts_identical_repeated_content_lengths() {
        // HTTP permits repeated Content-Length values when every value agrees.
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5";
        assert!(matches!(
            detect_framing(head),
            BodyFraming::ContentLength(5)
        ));

        let comma_separated = b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5";
        assert!(matches!(
            detect_framing(comma_separated),
            BodyFraming::ContentLength(5)
        ));
    }

    #[test]
    fn detect_framing_defaults_to_read_to_close() {
        let head = b"HTTP/1.1 200 OK\r\nServer: x";
        assert!(matches!(detect_framing(head), BodyFraming::ReadToClose));
        // A non-numeric Content-Length is unparseable and must not be trusted.
        let bad = b"HTTP/1.1 200 OK\r\nContent-Length: abc";
        assert!(matches!(detect_framing(bad), BodyFraming::ReadToClose));
    }

    #[test]
    fn chunked_complete_simple_cases() {
        assert!(chunked_body_complete(b"0\r\n\r\n"));
        assert!(chunked_body_complete(b"5\r\nhello\r\n0\r\n\r\n"));
        // Hex chunk size ('a' = 10 bytes of data).
        assert!(chunked_body_complete(b"a\r\n0123456789\r\n0\r\n\r\n"));
        // Chunk extensions on the size line are tolerated.
        assert!(chunked_body_complete(b"5;ext=1\r\nhello\r\n0\r\n\r\n"));
    }

    #[test]
    fn chunked_complete_handles_trailer_headers() {
        // RFC 7230 trailers after the zero-size chunk must still be recognized
        // as a complete message (the regression that `ends_with("0\r\n\r\n")` missed).
        assert!(chunked_body_complete(
            b"5\r\nhello\r\n0\r\nServer: nginx\r\nX-T: 1\r\n\r\n"
        ));
    }

    #[test]
    fn chunked_incomplete_cases() {
        assert!(!chunked_body_complete(b"5\r\nhello\r\n0\r\n")); // final CRLF missing
        assert!(!chunked_body_complete(b"5\r\nhello\r\n")); // last chunk not seen
        assert!(!chunked_body_complete(b"5\r\nhel")); // chunk data incomplete
        assert!(!chunked_body_complete(
            b"5\r\nhello\r\n0\r\nServer: nginx\r\n"
        )); // trailers unterminated
        assert!(!chunked_body_complete(b"")); // nothing yet
    }

    #[test]
    fn chunked_complete_requires_data_terminating_crlf() {
        // Without the CRLF after "hello", the following zero-size chunk is
        // not aligned to a valid chunk boundary and must not complete the body.
        assert!(!chunked_body_complete(b"5\r\nhelloXX0\r\n\r\n"));
    }

    #[test]
    fn chunked_huge_size_does_not_panic() {
        // A hostile server advertising a near-usize::MAX chunk size must not
        // overflow/panic; it just reads as incomplete.
        let huge = format!("{:x}\r\nAB", usize::MAX);
        assert!(!chunked_body_complete(huge.as_bytes()));
    }

    #[test]
    fn response_complete_len_content_length() {
        let buf = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nAB";
        assert_eq!(response_complete_len(buf), Some(buf.len()));
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nA";
        assert_eq!(response_complete_len(short), None);
    }

    #[test]
    fn response_complete_len_handles_head_and_bodyless_statuses() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n";
        assert_eq!(response_complete_len_for(head, true), Some(head.len()));

        let responses: &[&[u8]] = &[
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\nContent-Length: 12\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\n",
            b"HTTP/1.1 205 Reset Content\r\nContent-Length: 12\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n",
        ];
        for response in responses {
            assert_eq!(
                response_complete_len_for(response, false),
                Some(response.len()),
                "{} should finish at the header block",
                String::from_utf8_lossy(response).lines().next().unwrap()
            );
        }
    }

    #[test]
    fn response_complete_len_interim_100_stops_at_headers() {
        let buf = b"HTTP/1.1 100 Continue\r\n\r\n";
        assert_eq!(response_complete_len(buf), Some(buf.len()));
        assert!(is_interim_response(buf));
    }

    #[test]
    fn response_complete_len_chunked_with_trailers() {
        let buf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: 1\r\n\r\n";
        assert_eq!(response_complete_len(buf), Some(buf.len()));
    }

    #[test]
    fn response_complete_len_oversized_content_length_does_not_panic() {
        // A hostile/garbled `Content-Length: <usize::MAX>` must not overflow the
        // `header_end + n` computation; the response simply reads as incomplete.
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nAB",
            usize::MAX
        );
        assert_eq!(response_complete_len(raw.as_bytes()), None);
    }

    #[tokio::test]
    async fn read_one_framed_rejects_oversized_content_length_without_panic() {
        let raw = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nAB",
            usize::MAX
        );
        let data = raw.into_bytes();
        let mut slice: &[u8] = &data;
        let mut carry = Vec::new();
        assert!(
            read_one_framed_for(&mut slice, &mut carry, false)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn read_one_final_response_skips_informational_response() {
        let data = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
        let mut slice: &[u8] = data;
        let out = read_one_final_response_for(&mut slice, false, None)
            .await
            .unwrap();
        assert_eq!(out.bytes, &data[b"HTTP/1.1 100 Continue\r\n\r\n".len()..]);
    }

    #[tokio::test]
    async fn read_one_framed_rejects_truncated_length_framed_response() {
        for data in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc"[..],
        ] {
            let mut slice: &[u8] = data;
            let mut carry = Vec::new();
            assert!(
                read_one_framed_for(&mut slice, &mut carry, false)
                    .await
                    .is_err(),
                "EOF before a declared response body is not a complete response"
            );
        }
    }

    #[tokio::test]
    async fn read_one_framed_rejects_unbounded_buffer() {
        // A `ReadToClose` response is never "complete" until EOF, so without a
        // ceiling `carry` would accumulate the whole stream. It must instead
        // return an error rather than surface a truncated response as complete.
        let mut data = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        data.extend(std::iter::repeat_n(b'A', MAX_RESPONSE_BYTES + 4096));
        let mut slice: &[u8] = &data;
        let mut carry = Vec::new();
        let result = read_one_framed_for(&mut slice, &mut carry, false).await;
        assert!(
            result.is_err(),
            "a truncated response must not be reported as complete"
        );
    }

    #[tokio::test]
    async fn read_one_framed_splits_two_glued_responses_and_carries_surplus() {
        // Two complete Content-Length responses arrive glued in one buffer. The
        // first call must return response A and carry B for the next read; the
        // second call returns B from the carry; the third hits EOF.
        let a = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nAB";
        let b = b"HTTP/1.1 404 NF\r\nContent-Length: 2\r\n\r\nCD";
        let mut data = Vec::new();
        data.extend_from_slice(a);
        data.extend_from_slice(b);
        let mut slice: &[u8] = &data;
        let mut carry: Vec<u8> = Vec::new();

        let first = read_one_framed_for(&mut slice, &mut carry, false)
            .await
            .unwrap();
        assert_eq!(first.as_deref(), Some(&a[..]));
        assert_eq!(carry, b.to_vec(), "surplus bytes for B must be carried");

        let second = read_one_framed_for(&mut slice, &mut carry, false)
            .await
            .unwrap();
        assert_eq!(second.as_deref(), Some(&b[..]));

        let third = read_one_framed_for(&mut slice, &mut carry, false)
            .await
            .unwrap();
        assert_eq!(third, None, "EOF with empty carry yields None");
    }

    /// Responses covering every framing, used to check the incremental scan.
    fn sample_responses() -> Vec<Vec<u8>> {
        [
            "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nHello, World",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;a=b\r\nhe\r\nl\r\nA\r\n0123456789\r\n0\r\nX-T: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nHello, World",
            "HTTP/1.1 204 No Content\r\nContent-Length: 12\r\n\r\nHello, World",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        ]
        .iter()
        .map(|response| response.as_bytes().to_vec())
        .collect()
    }

    /// First conclusive status when `data` arrives in reads of `step` bytes.
    fn scan_in_steps(
        data: &[u8],
        step: usize,
        head_request: bool,
        body_cap: Option<usize>,
    ) -> ResponseStatus {
        let mut progress = ResponseProgress::new(head_request, body_cap);
        let mut received = 0;
        loop {
            received = (received + step).min(data.len());
            let status = progress.advance(&data[..received]);
            if status != ResponseStatus::Incomplete || received == data.len() {
                return status;
            }
        }
    }

    #[test]
    fn response_scan_does_not_depend_on_segmentation() {
        for data in sample_responses() {
            for head_request in [false, true] {
                for body_cap in [None, Some(0), Some(1), Some(4), Some(7), Some(100)] {
                    let whole = scan_in_steps(&data, data.len(), head_request, body_cap);
                    for step in 1..data.len() {
                        assert_eq!(
                            scan_in_steps(&data, step, head_request, body_cap),
                            whole,
                            "step {step}, cap {body_cap:?}, HEAD {head_request}: {}",
                            String::from_utf8_lossy(&data)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn response_scan_cuts_chunked_body_at_decoded_cap() {
        let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        let data = format!("{head}5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n");
        // The cap counts data bytes, not the framing around them.
        let kept = format!("{head}5\r\nhello\r\n5\r\nwo");
        assert_eq!(
            scan_in_steps(data.as_bytes(), data.len(), false, Some(7)),
            ResponseStatus::Capped(kept.len())
        );
        // A body of exactly the capped size is complete.
        assert_eq!(
            scan_in_steps(data.as_bytes(), data.len(), false, Some(10)),
            ResponseStatus::Complete(data.len())
        );
    }

    #[tokio::test]
    async fn capped_read_consumes_at_most_one_buffer_past_the_cap() {
        const CAP: usize = 64 * 1024;
        const BODY: usize = 4 * 1024 * 1024;
        let body = "A".repeat(BODY);
        for (head, body, body_length) in [
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\n\r\n"),
                body.clone(),
                BODY,
            ),
            (
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_string(),
                format!("{BODY:x}\r\n{body}\r\n0\r\n\r\n"),
                CAP,
            ),
            ("HTTP/1.1 200 OK\r\n\r\n".to_string(), body.clone(), CAP),
        ] {
            let data = format!("{head}{body}").into_bytes();
            let mut slice: &[u8] = &data;
            let response = read_one_final_response_for(&mut slice, false, Some(CAP))
                .await
                .unwrap();
            let consumed = data.len() - slice.len();
            assert!(
                consumed <= head.len() + CAP + 8192,
                "read {consumed} bytes for {head:?}"
            );
            assert_eq!(response.cut.unwrap().body_length, body_length);
        }
    }

    #[tokio::test]
    async fn capped_request_stalled_in_tls_setup_is_not_a_response_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let result = send_request_capped(
            "127.0.0.1",
            port,
            b"GET / HTTP/1.1\r\nHost: example\r\n\r\n",
            1,
            false,
            true,
            DEFAULT_BODY_CAP,
        )
        .await;
        assert!(
            matches!(result, Err(SmugglexError::RequestDeliveryTimeout(_))),
            "a stalled TLS handshake must not look like a response timeout"
        );
        server.await.unwrap();
    }
}
