//! Minimal offensive HTTP/2 client for detecting HTTP/2 -> HTTP/1.1 downgrade
//! request smuggling (H2.CL / H2.TE).
//!
//! The HTTP/1.1 scanner in [`crate::http`] cannot reach these vulnerabilities:
//! they live in how an HTTP/2 front-end rewrites a request for an HTTP/1.1
//! back-end. Detecting them requires *speaking real HTTP/2* — ALPN `h2`, the
//! connection preface, SETTINGS, and an HPACK-encoded HEADERS frame — while
//! being free to send a deliberately malformed message (a `content-length` /
//! `transfer-encoding` that disagrees with the actual DATA) that a compliant
//! HTTP/2 library would refuse to emit.
//!
//! Detection is differential and timing-based, mirroring the HTTP/1.1 scanner:
//! a well-formed baseline request answers promptly; the malformed attack makes
//! the downgraded back-end wait for body bytes that never arrive. That shows up
//! either as a stream that stays silent until our timeout, or as a front-end
//! that gives up on the back-end first and answers 504/408 after a real delay.
//! A control carrying the same framing header, but with the body it promises,
//! rules out a target that is simply slow for this shape.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{Result, SmugglexError};
use crate::model::{CheckResult, Confidence};
use crate::scanner::{MIN_DELAY_MS, TIMING_MULTIPLIER};

/// HTTP/2 client connection preface (RFC 9113 §3.4).
pub(crate) const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// Frame type codes.
const FRAME_DATA: u8 = 0x0;
pub(crate) const FRAME_HEADERS: u8 = 0x1;
pub(crate) const FRAME_RST_STREAM: u8 = 0x3;
pub(crate) const FRAME_SETTINGS: u8 = 0x4;
pub(crate) const FRAME_PUSH_PROMISE: u8 = 0x5;
pub(crate) const FRAME_GOAWAY: u8 = 0x7;
pub(crate) const FRAME_CONTINUATION: u8 = 0x9;

// Frame flags.
pub(crate) const FLAG_ACK: u8 = 0x1;
pub(crate) const FLAG_END_STREAM: u8 = 0x1;
pub(crate) const FLAG_END_HEADERS: u8 = 0x4;
// HEADERS-frame layout flags (RFC 9113 §6.2). When set, they prepend fields to
// the frame payload *before* the HPACK header block, so the `:status` byte is
// not at offset 0.
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

/// Number of attack confirmation retries that must reproduce the stall signal.
const H2_CONFIRMATION_RETRIES: usize = 2;

// ----------------------------- HPACK encoding ------------------------------

/// Encode an HPACK integer (RFC 7541 §5.1) into `out`. `prefix` carries the
/// pattern bits above the `n`-bit prefix; the low `n` bits hold the value.
fn hpack_int(out: &mut Vec<u8>, prefix: u8, n: u32, value: usize) {
    let max = (1usize << n) - 1;
    if value < max {
        out.push(prefix | value as u8);
    } else {
        out.push(prefix | max as u8);
        let mut rest = value - max;
        while rest >= 128 {
            out.push(((rest & 0x7f) | 0x80) as u8);
            rest >>= 7;
        }
        out.push(rest as u8);
    }
}

/// Encode an HPACK string literal (no Huffman) into `out`.
fn hpack_string(out: &mut Vec<u8>, s: &[u8]) {
    hpack_int(out, 0x00, 7, s.len()); // H=0
    out.extend_from_slice(s);
}

/// A single header to encode, expressed in whichever HPACK form fits.
enum HField<'a> {
    /// Fully indexed static-table entry (e.g. `:method GET`).
    Indexed(usize),
    /// Literal value with a static-table *name* index (e.g. `content-length`).
    NamedValue(usize, &'a [u8]),
    /// Literal with a brand-new name (arbitrary header).
    NewName(&'a [u8], &'a [u8]),
}

fn encode_field(out: &mut Vec<u8>, field: &HField) {
    match field {
        HField::Indexed(i) => hpack_int(out, 0x80, 7, *i),
        HField::NamedValue(i, v) => {
            // Literal Header Field with Incremental Indexing — Indexed Name.
            hpack_int(out, 0x40, 6, *i);
            hpack_string(out, v);
        }
        HField::NewName(name, v) => {
            out.push(0x40); // incremental indexing, new name (index 0)
            hpack_string(out, name);
            hpack_string(out, v);
        }
    }
}

// ----------------------------- HPACK decoding ------------------------------

/// The static table (RFC 7541 Appendix A); index 1 is the first entry.
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Code length in bits of every byte in the HPACK Huffman code (RFC 7541
/// Appendix B). The code is canonical, so the lengths determine the codes.
#[rustfmt::skip]
const HUFFMAN_CODE_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
    6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
    21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
    19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

/// The longest Huffman code. Only EOS and three control bytes are longer than
/// 28 bits.
const HUFFMAN_MAX_LENGTH: usize = 30;

/// Canonical decoding table: the bytes ordered by code, and for each code
/// length how many codes there are.
struct HuffmanTable {
    counts: [u16; HUFFMAN_MAX_LENGTH + 1],
    symbols: [u8; 256],
}

/// Built at compile time by a counting sort over the code lengths.
static HUFFMAN: HuffmanTable = {
    let mut counts = [0u16; HUFFMAN_MAX_LENGTH + 1];
    let mut symbols = [0u8; 256];
    let mut filled = 0;
    let mut length = 1;
    while length <= HUFFMAN_MAX_LENGTH {
        let mut byte = 0;
        while byte < 256 {
            if HUFFMAN_CODE_LENGTHS[byte] as usize == length {
                symbols[filled] = byte as u8;
                filled += 1;
                counts[length] += 1;
            }
            byte += 1;
        }
        length += 1;
    }
    HuffmanTable { counts, symbols }
};

/// Decode an HPACK Huffman string (RFC 7541 §5.2). `None` when it holds an
/// unknown code (EOS included) or does not end in valid padding.
fn decode_huffman(encoded: &[u8]) -> Option<Vec<u8>> {
    // The shortest code has five bits.
    let mut out = Vec::with_capacity(encoded.len() * 8 / 5);
    // The bits of the current code, the first code of that length, and the
    // number of shorter codes.
    let (mut code, mut length, mut first, mut index) = (0u32, 0usize, 0u32, 0usize);
    for bit in encoded
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |shift| u32::from(byte >> shift) & 1))
    {
        code = code << 1 | bit;
        length += 1;
        if length > HUFFMAN_MAX_LENGTH {
            return None;
        }
        first <<= 1;
        let count = u32::from(HUFFMAN.counts[length]);
        if code - first < count {
            out.push(HUFFMAN.symbols[index + (code - first) as usize]);
            (code, length, first, index) = (0, 0, 0, 0);
        } else {
            first += count;
            index += count as usize;
        }
    }
    // What remains must be padding: under one byte, all ones.
    (length < 8 && code == (1 << length) - 1).then_some(out)
}

/// Decode an HPACK integer (RFC 7541 §5.1) with an `n`-bit prefix, returning
/// the value and the number of bytes consumed.
fn decode_hpack_int(buf: &[u8], n: u32) -> Option<(usize, usize)> {
    let max = (1usize << n) - 1;
    let mut value = usize::from(*buf.first()?) & max;
    if value < max {
        return Some((value, 1));
    }
    // Four continuation bytes already reach 2^28, far past any index or length
    // that fits an accepted frame, so a longer run is garbage.
    for (i, byte) in buf[1..].iter().take(4).enumerate() {
        value += usize::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 2));
        }
    }
    None
}

/// Split an HPACK string literal off the front of `buf`, returning whether it
/// is Huffman coded, its still-encoded bytes, and the bytes consumed.
fn decode_hpack_string(buf: &[u8]) -> Option<(bool, &[u8], usize)> {
    let (len, used) = decode_hpack_int(buf, 7)?;
    let end = used.checked_add(len)?;
    Some((buf[0] & 0x80 != 0, buf.get(used..end)?, end))
}

/// [`decode_hpack_string`] with the Huffman coding removed.
fn decode_hpack_text(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (huffman, encoded, used) = decode_hpack_string(buf)?;
    let text = if huffman {
        decode_huffman(encoded)?
    } else {
        encoded.to_vec()
    };
    Some((text, used))
}

/// Parse a three-digit status code.
fn parse_status(value: &[u8]) -> Option<u16> {
    let [b'1'..=b'9', b'0'..=b'9', b'0'..=b'9'] = value else {
        return None;
    };
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// Decode `:status` from the start of a response header block. Pseudo-headers
/// precede regular fields (RFC 9113 §8.3) and `:status` is the only response
/// pseudo-header, so it has to be the first field. Anything else, including
/// truncated input, yields `None`.
fn decode_status(mut block: &[u8]) -> Option<u16> {
    // Dynamic table size updates (001xxxxx) may precede the first field.
    while block.first()? & 0xe0 == 0x20 {
        let (_, used) = decode_hpack_int(block, 5)?;
        block = &block[used..];
    }
    let first = *block.first()?;
    if first & 0x80 != 0 {
        return status_from_indexed(first);
    }
    // Literal field: incremental indexing (01xxxxxx) has a 6-bit name index,
    // without indexing (0000xxxx) and never indexed (0001xxxx) a 4-bit one.
    let (name_index, used) = decode_hpack_int(block, if first & 0x40 != 0 { 6 } else { 4 })?;
    let mut rest = &block[used..];
    match name_index {
        0 => {
            let (name, used) = decode_hpack_text(rest)?;
            if name != b":status" {
                return None;
            }
            rest = &rest[used..];
        }
        8..=14 => {} // the static table's `:status` entries
        _ => return None,
    }
    parse_status(&decode_hpack_text(rest)?.0)
}

/// Dynamic table size a decoder starts with (SETTINGS_HEADER_TABLE_SIZE default).
const HPACK_TABLE_SIZE: usize = 4096;

/// Bookkeeping size HPACK adds to every table entry (RFC 7541 §4.1).
const HPACK_ENTRY_OVERHEAD: usize = 32;

/// Upper bound on one decoded header list. A single byte can reference a table
/// entry of 4 KiB, so a small block could otherwise expand without limit.
const MAX_HEADER_LIST_BYTES: usize = 256 * 1024;

/// Full HPACK decoder. It keeps the dynamic table, so every header block of a
/// connection has to pass through it, in order. [`decode_status`] is enough when
/// only the first response of a connection matters.
pub(crate) struct HpackDecoder {
    /// Newest entry first, as the index space counts them.
    dynamic: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    capacity: usize,
}

impl HpackDecoder {
    pub(crate) fn new() -> Self {
        Self {
            dynamic: VecDeque::new(),
            size: 0,
            capacity: HPACK_TABLE_SIZE,
        }
    }

    /// Decode one complete header block into `(name, value)` pairs. `None` on
    /// malformed input, after which the connection state is lost.
    pub(crate) fn decode(&mut self, mut block: &[u8]) -> Option<Vec<(String, String)>> {
        let mut fields = Vec::new();
        let mut list_bytes = 0;
        while let Some(&first) = block.first() {
            // Dynamic table size update.
            if first & 0xe0 == 0x20 {
                let (capacity, used) = decode_hpack_int(block, 5)?;
                if capacity > HPACK_TABLE_SIZE {
                    return None;
                }
                self.capacity = capacity;
                self.evict(0);
                block = &block[used..];
                continue;
            }
            let (name, value) = if first & 0x80 != 0 {
                let (index, used) = decode_hpack_int(block, 7)?;
                block = &block[used..];
                self.entry(index)?
            } else {
                let indexed = first & 0x40 != 0;
                let (index, used) = decode_hpack_int(block, if indexed { 6 } else { 4 })?;
                block = &block[used..];
                let name = if index == 0 {
                    let (name, used) = decode_hpack_text(block)?;
                    block = &block[used..];
                    name
                } else {
                    self.entry(index)?.0
                };
                let (value, used) = decode_hpack_text(block)?;
                block = &block[used..];
                if indexed {
                    self.insert(name.clone(), value.clone());
                }
                (name, value)
            };
            list_bytes += name.len() + value.len() + HPACK_ENTRY_OVERHEAD;
            if list_bytes > MAX_HEADER_LIST_BYTES {
                return None;
            }
            fields.push((
                String::from_utf8_lossy(&name).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            ));
        }
        Some(fields)
    }

    /// Entry of the combined index space: the static table, then the dynamic one.
    fn entry(&self, index: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        let index = index.checked_sub(1)?;
        match STATIC_TABLE.get(index) {
            Some((name, value)) => Some((name.as_bytes().to_vec(), value.as_bytes().to_vec())),
            None => self.dynamic.get(index - STATIC_TABLE.len()).cloned(),
        }
    }

    /// Add an entry. One that is larger than the whole table empties it and is
    /// not stored, which is not an error (RFC 7541 §4.4).
    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let size = name.len() + value.len() + HPACK_ENTRY_OVERHEAD;
        self.evict(size);
        if size <= self.capacity {
            self.size += size;
            self.dynamic.push_front((name, value));
        }
    }

    /// Drop the oldest entries until `incoming` more bytes fit.
    fn evict(&mut self, incoming: usize) {
        while self.size + incoming > self.capacity {
            let Some((name, value)) = self.dynamic.pop_back() else {
                break;
            };
            self.size -= name.len() + value.len() + HPACK_ENTRY_OVERHEAD;
        }
    }
}

/// `:status` of a decoded response header list.
pub(crate) fn status_field(fields: &[(String, String)]) -> Option<u16> {
    let (_, value) = fields.iter().find(|(name, _)| name == ":status")?;
    parse_status(value.as_bytes())
}

/// A regular HTTP/2 header supplied by the caller or generated by a probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct H2Header {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// Describes the request smugglex sends over HTTP/2, including malformed shapes.
pub(crate) struct H2Request<'a> {
    /// `:method` value.
    pub(crate) method: &'a str,
    /// `:scheme` value, `http` or `https`.
    pub(crate) scheme: &'a str,
    /// `:authority` value (the Host).
    pub(crate) authority: &'a str,
    /// `:path` value.
    pub(crate) path: &'a str,
    /// Extra regular headers (name, value). Values may contain bytes a
    /// compliant H2 stack would reject — that is the point.
    pub(crate) extra: Vec<H2Header>,
    /// Optional `content-length` header value, sent verbatim even when it lies
    /// about the body.
    pub(crate) content_length: Option<&'a str>,
    /// Body bytes sent in a DATA frame (empty = no DATA frame).
    pub(crate) body: &'a [u8],
}

pub(crate) fn parse_extra_headers(custom_headers: &[String], cookies: &[String]) -> Vec<H2Header> {
    let mut headers = custom_headers
        .iter()
        .filter_map(|header| {
            let (name, value) = header.split_once(':')?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some(H2Header {
                name: name.to_ascii_lowercase(),
                value: value.trim().to_string(),
            })
        })
        .collect::<Vec<_>>();

    if !cookies.is_empty() {
        headers.push(H2Header {
            name: "cookie".to_string(),
            value: cookies.join("; "),
        });
    }
    headers
}

impl H2Request<'_> {
    pub(crate) fn header_block(&self) -> Vec<u8> {
        let mut b = Vec::new();
        // Pseudo-headers first.
        match self.method {
            "GET" => encode_field(&mut b, &HField::Indexed(2)),
            "POST" => encode_field(&mut b, &HField::Indexed(3)),
            m => encode_field(&mut b, &HField::NamedValue(2, m.as_bytes())),
        }
        let scheme = if self.scheme == "http" { 6 } else { 7 };
        encode_field(&mut b, &HField::Indexed(scheme));
        if self.path == "/" {
            encode_field(&mut b, &HField::Indexed(4));
        } else {
            encode_field(&mut b, &HField::NamedValue(4, self.path.as_bytes()));
        }
        encode_field(&mut b, &HField::NamedValue(1, self.authority.as_bytes())); // :authority
        if let Some(cl) = self.content_length {
            encode_field(&mut b, &HField::NamedValue(28, cl.as_bytes())); // content-length
        }
        for header in &self.extra {
            encode_field(
                &mut b,
                &HField::NewName(header.name.as_bytes(), header.value.as_bytes()),
            );
        }
        b
    }
}

// ----------------------------- frame I/O -----------------------------------

const MAX_FRAME_PAYLOAD: usize = 0xFF_FFFF;

fn validate_frame_payload_len(len: usize) -> Result<()> {
    if len > MAX_FRAME_PAYLOAD {
        return Err(SmugglexError::InvalidInput(format!(
            "HTTP/2 frame payload ({len} bytes) exceeds the 24-bit length limit"
        )));
    }
    Ok(())
}

pub(crate) fn put_frame(
    out: &mut Vec<u8>,
    ftype: u8,
    flags: u8,
    stream: u32,
    payload: &[u8],
) -> Result<()> {
    let len = payload.len();
    // The frame length field is 24 bits. Reject an oversized caller-supplied
    // header or body instead of silently truncating into a corrupt frame in
    // release builds.
    validate_frame_payload_len(len)?;
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Outcome of one HTTP/2 probe.
#[derive(Clone, Copy)]
struct H2Outcome {
    /// A response HEADERS frame arrived for our stream.
    responded: bool,
    /// Decoded `:status`; `None` when the header block was malformed.
    status: Option<u16>,
    /// The peer reset our stream or closed the connection (a fast rejection,
    /// distinct from a stall).
    reset: bool,
    duration: Duration,
}

/// Byte offset of the HPACK header block within a HEADERS frame payload, given
/// its flags. A `PADDED` frame prepends a 1-byte Pad Length; a `PRIORITY` frame
/// prepends a 5-byte priority section (stream dependency + weight). Both can be
/// present, in which case Pad Length comes first (RFC 9113 §6.2).
fn headers_block_offset(flags: u8) -> usize {
    let mut offset = 0;
    if flags & FLAG_PADDED != 0 {
        offset += 1;
    }
    if flags & FLAG_PRIORITY != 0 {
        offset += 5;
    }
    offset
}

/// Return the HPACK block after the optional HEADERS-frame prefix and padding.
/// A malformed pad length must not make the padding bytes look like header
/// fields or cause a status byte beyond the payload to be read.
pub(crate) fn headers_block(payload: &[u8], flags: u8) -> Option<&[u8]> {
    let padding = if flags & FLAG_PADDED != 0 {
        usize::from(*payload.first()?)
    } else {
        0
    };
    let offset = headers_block_offset(flags);
    let end = payload.len().checked_sub(padding)?;
    payload.get(offset..end)
}

/// Decode the response `:status` from a HEADERS frame payload, honoring the
/// PADDED/PRIORITY prefix so the status is read from the actual start of the
/// HPACK block rather than blindly from offset 0.
fn headers_status(payload: &[u8], flags: u8) -> Option<u16> {
    decode_status(headers_block(payload, flags)?)
}

/// Map a fully-indexed `:status` HPACK byte to its code (static table 8..14).
fn status_from_indexed(byte: u8) -> Option<u16> {
    match byte {
        0x88 => Some(200),
        0x89 => Some(204),
        0x8a => Some(206),
        0x8b => Some(304),
        0x8c => Some(400),
        0x8d => Some(404),
        0x8e => Some(500),
        _ => None,
    }
}

async fn h2_connect(host: &str, port: u16) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let connector = TlsConnector::from(std::sync::Arc::clone(crate::http::get_h2_tls_config()));
    // Use the string address form (`host:port`) like the HTTP/1.1 path rather
    // than the `(host, port)` tuple: the tuple treats a bracketed IPv6 literal
    // `[::1]` as a hostname and fails to resolve, whereas `[::1]:port` parses as
    // a socket address. The SNI name goes through the shared bracket-aware
    // `server_name` helper.
    let tcp = TcpStream::connect(crate::http::socket_address(host, port)).await?;
    let dnsname = crate::http::server_name(host)?;
    let tls = connector.connect(dnsname, tcp).await?;
    Ok(tls)
}

/// Send one HTTP/2 request on a fresh connection and observe the response (or
/// stall). `end_stream_on_headers` controls whether END_STREAM rides the
/// HEADERS frame (the H2.CL/H2.TE attack: a declared body that is never sent)
/// or a DATA frame closes the stream (a well-formed request).
async fn h2_probe(
    host: &str,
    port: u16,
    req: &H2Request<'_>,
    end_stream_on_headers: bool,
    timeout: Duration,
) -> H2Outcome {
    let start = Instant::now();

    // Classify connection errors and connection timeouts as transport failures.
    let mut stream = match tokio::time::timeout(timeout, h2_connect(host, port)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) | Err(_) => {
            return H2Outcome {
                responded: false,
                status: None,
                reset: true,
                duration: start.elapsed(),
            };
        }
    };

    // Measure the exchange separately so slow connections do not skew its duration.
    // Each phase gets its own timeout, so the total can reach twice `timeout`.
    let exchange_start = Instant::now();
    let result = tokio::time::timeout(timeout, async {
        let mut out = Vec::new();
        out.extend_from_slice(PREFACE);
        put_frame(&mut out, FRAME_SETTINGS, 0, 0, &[])?;
        let hb = req.header_block();
        let mut hflags = FLAG_END_HEADERS;
        if end_stream_on_headers {
            hflags |= FLAG_END_STREAM;
        }
        put_frame(&mut out, FRAME_HEADERS, hflags, 1, &hb)?;
        if !end_stream_on_headers {
            put_frame(&mut out, FRAME_DATA, FLAG_END_STREAM, 1, req.body)?;
        }
        stream.write_all(&out).await?;

        read_response(&mut stream).await
    })
    .await;
    let exchange = exchange_start.elapsed();

    match result {
        Ok(Ok(outcome)) => H2Outcome {
            duration: exchange,
            ..outcome
        },
        // IO error on the exchange: treat as a fast reset, not a stall.
        Ok(Err(_)) => H2Outcome {
            responded: false,
            status: None,
            reset: true,
            duration: exchange,
        },
        // Timed out after a successful connect: the stream stalled — the signal.
        Err(_) => H2Outcome {
            responded: false,
            status: None,
            reset: false,
            duration: exchange,
        },
    }
}

/// A single declared frame larger than this is treated as a hostile/garbled
/// peer and rejected, instead of letting the accumulation buffer grow toward
/// the 16 MiB the 24-bit length field allows. A real response HEADERS frame is
/// tiny; 1 MiB is a generous ceiling.
const MAX_FRAME_BYTES: usize = 1 << 20;

/// Size of a frame header.
pub(crate) const FRAME_HEADER_BYTES: usize = 9;

/// One complete frame at the front of a receive buffer.
pub(crate) struct Frame<'a> {
    pub(crate) ftype: u8,
    pub(crate) flags: u8,
    pub(crate) stream_id: u32,
    pub(crate) payload: &'a [u8],
}

/// Result of looking for a frame at the front of a receive buffer.
pub(crate) enum FrameParse<'a> {
    Frame(Frame<'a>),
    /// The frame has not fully arrived yet.
    Incomplete,
    /// The declared length exceeds [`MAX_FRAME_BYTES`].
    Oversized,
}

/// Read the frame at the front of `buf`. The header is only read once all of it
/// arrived and the payload is only sliced once all of it did, so a hostile
/// length field can never index out of bounds.
pub(crate) fn parse_frame(buf: &[u8]) -> FrameParse<'_> {
    let Some((header, rest)) = buf.split_first_chunk::<FRAME_HEADER_BYTES>() else {
        return FrameParse::Incomplete;
    };
    let [l0, l1, l2, ftype, flags, s0, s1, s2, s3] = *header;
    let length = u32::from_be_bytes([0, l0, l1, l2]) as usize;
    if length > MAX_FRAME_BYTES {
        return FrameParse::Oversized;
    }
    match rest.get(..length) {
        Some(payload) => FrameParse::Frame(Frame {
            ftype,
            flags,
            stream_id: u32::from_be_bytes([s0 & 0x7f, s1, s2, s3]),
            payload,
        }),
        None => FrameParse::Incomplete,
    }
}

/// Outcome of scanning the accumulation buffer for a decisive frame.
enum FrameScan {
    /// A terminal frame (response HEADERS / RST / GOAWAY, or an oversized frame)
    /// decided the outcome. `send_settings_ack` is true if a non-ACK server
    /// SETTINGS frame was seen first and still needs acknowledging.
    Outcome {
        outcome: H2Outcome,
        send_settings_ack: bool,
    },
    /// No terminal frame yet; `consumed` leading bytes were fully parsed and can
    /// be drained. `send_settings_ack` flags an owed SETTINGS ACK.
    NeedMore {
        consumed: usize,
        send_settings_ack: bool,
    },
}

/// Pure scan over the accumulation buffer: walks the fully received frames and
/// decides the probe outcome.
fn scan_frames(acc: &[u8]) -> FrameScan {
    let terminal = |responded: bool, status: Option<u16>, reset: bool| H2Outcome {
        responded,
        status,
        reset,
        duration: Duration::ZERO,
    };
    let mut i = 0;
    let mut send_settings_ack = false;
    loop {
        let Frame {
            ftype,
            flags,
            stream_id,
            payload,
        } = match parse_frame(&acc[i..]) {
            FrameParse::Frame(frame) => frame,
            FrameParse::Incomplete => break,
            FrameParse::Oversized => {
                return FrameScan::Outcome {
                    outcome: terminal(false, None, true),
                    send_settings_ack,
                };
            }
        };

        if ftype == FRAME_SETTINGS && flags & FLAG_ACK == 0 {
            send_settings_ack = true;
        } else if ftype == FRAME_HEADERS && stream_id == 1 {
            let status = headers_status(payload, flags);
            // An interim 1xx is not the answer; the final HEADERS follows. One
            // that also ends the stream is malformed and nothing can follow it,
            // so it stays terminal instead of posing as a stall.
            let interim = matches!(status, Some(100..=199)) && flags & FLAG_END_STREAM == 0;
            if !interim {
                return FrameScan::Outcome {
                    outcome: terminal(true, status, false),
                    send_settings_ack,
                };
            }
        } else if (ftype == FRAME_RST_STREAM && stream_id == 1) || ftype == FRAME_GOAWAY {
            return FrameScan::Outcome {
                outcome: terminal(false, None, true),
                send_settings_ack,
            };
        }
        i += FRAME_HEADER_BYTES + payload.len();
    }
    FrameScan::NeedMore {
        consumed: i,
        send_settings_ack,
    }
}

/// Read frames until a response HEADERS for our stream arrives, or the peer
/// resets/closes. ACKs the server SETTINGS so the connection stays live.
async fn read_response<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<H2Outcome> {
    let mut buf = vec![0u8; 16384];
    let mut acc: Vec<u8> = Vec::new();
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(H2Outcome {
                responded: false,
                status: None,
                reset: true,
                duration: Duration::ZERO,
            });
        }
        acc.extend_from_slice(&buf[..n]);

        match scan_frames(&acc) {
            FrameScan::Outcome {
                outcome,
                send_settings_ack,
            } => {
                if send_settings_ack {
                    let mut ack = Vec::new();
                    put_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                    stream.write_all(&ack).await?;
                }
                return Ok(outcome);
            }
            FrameScan::NeedMore {
                consumed,
                send_settings_ack,
            } => {
                if send_settings_ack {
                    let mut ack = Vec::new();
                    put_frame(&mut ack, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                    stream.write_all(&ack).await?;
                }
                acc.drain(0..consumed);
            }
        }
    }
}

/// True when a probe stalled (no response and not a fast reset) for at least
/// 80% of the timeout — i.e. the stream hung rather than being rejected.
fn stalled(o: &H2Outcome, timeout: Duration) -> bool {
    !o.responded && !o.reset && o.duration.as_millis() * 100 >= timeout.as_millis() * 80
}

/// How a target showed that its back-end was left waiting for a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StallKind {
    /// Nothing came back until our own timeout.
    Silent,
    /// 504 after a real delay: the front-end gave up on its back-end.
    GatewayTimeout,
    /// 408 after a real delay: whoever read the request gave up on its body.
    RequestTimeout,
}

impl StallKind {
    /// Suffix of the shape-specific detection signal (`h2_cl_stall`, ...).
    fn signal(self) -> &'static str {
        match self {
            Self::Silent => "stall",
            Self::GatewayTimeout => "gateway_timeout",
            Self::RequestTimeout => "request_timeout",
        }
    }

    fn attack_status(self) -> &'static str {
        match self {
            Self::Silent => "stream stalled (no response)",
            Self::GatewayTimeout => "HTTP/2 504",
            Self::RequestTimeout => "HTTP/2 408",
        }
    }
}

/// Classify an attack outcome. A 504/408 only counts after a real delay by the
/// HTTP/1.1 scanner's thresholds; a fast 4xx/5xx is a rejection.
fn stall_kind(attack: &H2Outcome, baseline: Duration, timeout: Duration) -> Option<StallKind> {
    if stalled(attack, timeout) {
        return Some(StallKind::Silent);
    }
    let millis = attack.duration.as_millis();
    if millis <= MIN_DELAY_MS || millis <= baseline.as_millis() * TIMING_MULTIPLIER {
        return None;
    }
    match attack.status {
        Some(504) => Some(StallKind::GatewayTimeout),
        Some(408) => Some(StallKind::RequestTimeout),
        _ => None,
    }
}

/// True when a control was answered properly: a response that is not itself a
/// timeout status and did not take about as long as the attack (same 80% margin
/// as [`stalled`]).
fn control_answered(control: &H2Outcome, attack: &H2Outcome) -> bool {
    control.responded
        && !matches!(control.status, Some(408 | 504))
        && control.duration.as_millis() * 100 < attack.duration.as_millis() * 80
}

/// One downgrade vector: the malformed attack and its well-formed counterpart.
struct H2Shape<'a> {
    name: &'static str,
    desc: &'static str,
    /// Declares a body and ends the stream on HEADERS without sending it.
    attack: H2Request<'a>,
    /// Same framing header, followed by exactly the body it declares.
    control: H2Request<'a>,
}

/// Build the H2.CL and H2.TE shapes. Each control keeps the header its attack
/// relies on, so a target that stalls on the mere presence of that header stalls
/// on the control as well and is rejected.
fn downgrade_shapes<'a>(
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    extra: &[H2Header],
) -> [H2Shape<'a>; 2] {
    let request =
        |content_length: Option<&'a str>, transfer_encoding: Option<&str>, body: &'a [u8]| {
            let mut extra = extra.to_vec();
            extra.extend(transfer_encoding.map(|value| H2Header {
                name: "transfer-encoding".to_string(),
                value: value.to_string(),
            }));
            H2Request {
                method,
                scheme: "https",
                authority,
                path,
                extra,
                content_length,
                body,
            }
        };
    [
        H2Shape {
            name: "h2.cl",
            desc: "content-length: 50",
            attack: request(Some("50"), None, b""),
            control: request(Some("5"), None, b"hello"),
        },
        H2Shape {
            name: "h2.te",
            desc: "transfer-encoding: chunked",
            attack: request(None, Some("chunked"), b""),
            control: request(None, Some("chunked"), b"0\r\n\r\n"),
        },
    ]
}

/// Parameters for the real-HTTP/2 downgrade smuggling check.
pub struct H2DowngradeParams<'a> {
    pub host: &'a str,
    pub port: u16,
    pub authority: &'a str,
    pub path: &'a str,
    pub method: &'a str,
    pub custom_headers: &'a [String],
    pub cookies: &'a [String],
    pub timeout: u64,
    pub verbose: bool,
}

/// Sends one request on a fresh connection. The check only talks to the target
/// through this, so its probe sequence can be tested without a server.
trait Probe {
    fn send(
        &mut self,
        req: &H2Request<'_>,
        end_stream_on_headers: bool,
    ) -> impl Future<Output = H2Outcome> + Send;
}

struct NetworkProbe<'a> {
    host: &'a str,
    port: u16,
    timeout: Duration,
}

impl Probe for NetworkProbe<'_> {
    async fn send(&mut self, req: &H2Request<'_>, end_stream_on_headers: bool) -> H2Outcome {
        h2_probe(
            self.host,
            self.port,
            req,
            end_stream_on_headers,
            self.timeout,
        )
        .await
    }
}

/// How the route answers an ordinary request with the probe method. It is the
/// same request every time, so it is sent at most once, and only when needed.
async fn reference_outcome(
    probe: &mut impl Probe,
    cached: &mut Option<H2Outcome>,
    request: &H2Request<'_>,
) -> H2Outcome {
    if let Some(outcome) = *cached {
        return outcome;
    }
    let outcome = probe.send(request, false).await;
    *cached = Some(outcome);
    outcome
}

/// Run the real-HTTP/2 downgrade smuggling check (H2.CL / H2.TE) and return a
/// CheckResult. Requires TLS (ALPN h2).
pub async fn run_h2_downgrade_check(params: H2DowngradeParams<'_>) -> CheckResult {
    let probe = NetworkProbe {
        host: params.host,
        port: params.port,
        timeout: Duration::from_secs(params.timeout),
    };
    run_with_probe(params, probe).await
}

async fn run_with_probe(params: H2DowngradeParams<'_>, mut probe: impl Probe) -> CheckResult {
    let H2DowngradeParams {
        host: _,
        port: _,
        authority,
        path,
        method,
        custom_headers,
        cookies,
        timeout,
        verbose,
    } = params;
    let check_name = "h2-downgrade";
    let dur = Duration::from_secs(timeout);
    let not_vulnerable =
        |normal_status: String, normal_ms: u64, diagnostics: Vec<String>| CheckResult {
            check_type: check_name.to_string(),
            vulnerable: false,
            payload_index: None,
            normal_status,
            attack_status: None,
            normal_duration_ms: normal_ms,
            attack_duration_ms: None,
            timestamp: Utc::now().to_rfc3339(),
            payload: None,
            confidence: None,
            detection_signals: Vec::new(),
            diagnostics,
        };

    let extra_headers = parse_extra_headers(custom_headers, cookies);
    let probe_method = if method.trim().is_empty() {
        "POST"
    } else {
        method
    };

    // Baseline: a well-formed GET must answer promptly, establishing both that
    // we can speak HTTP/2 here and a reference latency. Caller headers and
    // cookies are included so authenticated virtual routes are tested.
    let baseline = H2Request {
        method: "GET",
        scheme: "https",
        authority,
        path,
        extra: extra_headers.clone(),
        content_length: None,
        body: b"",
    };
    let base = probe.send(&baseline, true).await;
    if !base.responded {
        return not_vulnerable(
            "no h2 response".to_string(),
            base.duration.as_millis() as u64,
            vec!["h2_baseline_no_response".to_string()],
        );
    }
    let base_ms = base.duration.as_millis();
    let normal_status = base
        .status
        .map(|s| format!("HTTP/2 {}", s))
        .unwrap_or_else(|| "HTTP/2 (ok)".to_string());

    let shapes = downgrade_shapes(probe_method, authority, path, &extra_headers);
    // The H2.CL control is an ordinary request with a content-length body, so
    // it doubles as the reference for this route. Comparing a malformed POST
    // directly to the GET baseline would turn ordinary method routing into a
    // misleading response-set difference.
    let reference_request = &shapes[0].control;
    let mut reference: Option<H2Outcome> = None;
    let mut response_diagnostics = Vec::new();

    for shape in &shapes {
        let name = shape.name;
        let is_te = shape.control.content_length.is_none();
        let attack = probe.send(&shape.attack, true).await;
        let kind = stall_kind(&attack, base.duration, dur);

        // Require ALL retries to reproduce the same kind of signal, each right
        // after a control that answers: transient hangs must not confirm a
        // finding, and the stall must stay tied to the malformed framing.
        let mut confirmed = kind.is_some();
        let mut retries = 0;
        while confirmed && retries < H2_CONFIRMATION_RETRIES {
            retries += 1;
            let control = probe.send(&shape.control, false).await;
            if !is_te {
                reference.get_or_insert(control);
            }
            confirmed = control_answered(&control, &attack);
            // A prompt error to the H2.TE control is ambiguous. A front-end that
            // forwards the header delivers a complete, empty chunked message, so
            // the route answers it like any other request: 2xx/3xx, or the 401,
            // 404 or 405 it gives everyone. An error that only the
            // transfer-encoding request gets means the header (or the header
            // plus DATA) was refused, which does not show that finishing the
            // chunked body is what unblocks a back-end. So an error counts only
            // when the content-length reference gets the same one. The cost is
            // missing a back-end that answers the completed chunked request
            // with an error of its own, e.g. a 400 because the front-end added
            // a second framing header.
            if confirmed && is_te && control.status.is_none_or(|status| status >= 400) {
                let normal = reference_outcome(&mut probe, &mut reference, reference_request).await;
                confirmed = normal.responded && normal.status == control.status;
            }
            if !confirmed {
                if verbose {
                    println!(
                        "  [*] {} {} control was not answered normally — rejecting",
                        check_name, name
                    );
                }
                break;
            }
            let retry = probe.send(&shape.attack, true).await;
            confirmed = stall_kind(&retry, base.duration, dur) == kind;
        }

        let Some(kind) = kind.filter(|_| confirmed) else {
            // Not this vector. An answered attack is still worth a note when
            // its status differs from the well-formed one; an unanswered one
            // has nothing to compare, so it costs no further connection.
            if let Some(status) = attack.status {
                let normal = reference_outcome(&mut probe, &mut reference, reference_request).await;
                if normal.responded && normal.status != Some(status) {
                    response_diagnostics.push(format!(
                        "h2_response_status_mismatch:{}:{}:{}",
                        name,
                        normal
                            .status
                            .map(|status| status.to_string())
                            .unwrap_or_else(|| "unknown".to_string()),
                        status
                    ));
                }
            }
            continue;
        };

        let signals = vec![
            format!("{}_{}", name.replace('.', "_"), kind.signal()),
            "h2_downgrade_desync".to_string(),
            "control_responds".to_string(),
            "confirmation_data_responds".to_string(),
            format!(
                "timing_anomaly:{:.1}x",
                attack.duration.as_millis() as f64 / base_ms.max(1) as f64
            ),
        ];
        let payload = format!(
            "HTTP/2 {} smuggling: :method {} :authority {} :path {} {} (declared body never sent, END_STREAM on HEADERS; a valid DATA confirmation responded)",
            name, probe_method, authority, path, shape.desc,
        );
        return CheckResult {
            check_type: check_name.to_string(),
            vulnerable: true,
            payload_index: Some(0),
            normal_status,
            attack_status: Some(kind.attack_status().to_string()),
            normal_duration_ms: base_ms as u64,
            attack_duration_ms: Some(attack.duration.as_millis() as u64),
            timestamp: Utc::now().to_rfc3339(),
            payload: Some(payload),
            confidence: Some(Confidence::High),
            detection_signals: signals,
            diagnostics: Vec::new(),
        };
    }

    not_vulnerable(normal_status, base_ms as u64, response_diagnostics)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &'static str, cl: Option<&'static str>) -> H2Request<'static> {
        H2Request {
            method,
            scheme: "https",
            authority: "h.test",
            path: "/",
            extra: Vec::new(),
            content_length: cl,
            body: b"",
        }
    }

    #[test]
    fn hpack_int_small_fits_prefix() {
        let mut out = Vec::new();
        hpack_int(&mut out, 0x80, 7, 2); // :method GET static index
        assert_eq!(out, vec![0x82]);
    }

    #[test]
    fn hpack_int_boundary_uses_continuation() {
        // value == max for a 6-bit prefix (63) must spill into continuation.
        let mut out = Vec::new();
        hpack_int(&mut out, 0x40, 6, 63);
        assert_eq!(out, vec![0x7f, 0x00]);
    }

    #[test]
    fn hpack_int_large_value() {
        // RFC 7541 example: encoding 1337 with a 5-bit prefix -> 31, 154, 10.
        let mut out = Vec::new();
        hpack_int(&mut out, 0x00, 5, 1337);
        assert_eq!(out, vec![31, 154, 10]);
    }

    #[test]
    fn hpack_string_no_huffman() {
        let mut out = Vec::new();
        hpack_string(&mut out, b"ab");
        assert_eq!(out, vec![0x02, b'a', b'b']);
    }

    #[test]
    fn header_block_get_root() {
        let b = req("GET", None).header_block();
        // :method GET, :scheme https, :path /, :authority literal(name idx 1)
        assert_eq!(b[0], 0x82);
        assert_eq!(b[1], 0x87);
        assert_eq!(b[2], 0x84);
        assert_eq!(b[3], 0x41);
        assert_eq!(b[4], 6); // len("h.test")
        assert_eq!(&b[5..11], b"h.test");
    }

    #[test]
    fn header_block_content_length_named_value() {
        let b = req("POST", Some("50")).header_block();
        // contains content-length literal (name idx 28 -> 0x5c) then "50"
        let pos = b.iter().position(|&x| x == 0x5c).unwrap();
        assert_eq!(b[pos + 1], 2); // len("50")
        assert_eq!(&b[pos + 2..pos + 4], b"50");
    }

    #[test]
    fn header_block_new_name_for_transfer_encoding() {
        let r = H2Request {
            method: "POST",
            scheme: "https",
            authority: "h.test",
            path: "/",
            extra: vec![H2Header {
                name: "transfer-encoding".to_string(),
                value: "chunked".to_string(),
            }],
            content_length: None,
            body: b"",
        };
        let b = r.header_block();
        // 0x40 (new name) somewhere, followed by len + "transfer-encoding".
        let pos = b.iter().position(|&x| x == 0x40).unwrap();
        assert_eq!(b[pos + 1], 17); // len("transfer-encoding")
        assert_eq!(&b[pos + 2..pos + 19], b"transfer-encoding");
    }

    #[test]
    fn parse_extra_headers_includes_cookies() {
        let headers = parse_extra_headers(
            &[
                "X-Test: value".to_string(),
                "Authorization: Bearer token".to_string(),
            ],
            &["sid=abc".to_string(), "theme=dark".to_string()],
        );
        assert_eq!(
            headers,
            vec![
                H2Header {
                    name: "x-test".to_string(),
                    value: "value".to_string()
                },
                H2Header {
                    name: "authorization".to_string(),
                    value: "Bearer token".to_string()
                },
                H2Header {
                    name: "cookie".to_string(),
                    value: "sid=abc; theme=dark".to_string()
                }
            ]
        );
    }

    #[test]
    fn status_decode_static() {
        assert_eq!(status_from_indexed(0x88), Some(200));
        assert_eq!(status_from_indexed(0x8d), Some(404));
        assert_eq!(status_from_indexed(0x12), None);
    }

    #[test]
    fn frame_header_layout() {
        let mut out = Vec::new();
        put_frame(
            &mut out,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            b"xy",
        )
        .unwrap();
        assert_eq!(&out[0..3], &[0, 0, 2]); // length
        assert_eq!(out[3], FRAME_HEADERS);
        assert_eq!(out[4], 0x5);
        assert_eq!(&out[5..9], &[0, 0, 0, 1]); // stream 1
        assert_eq!(&out[9..11], b"xy");
    }

    #[test]
    fn frame_writer_rejects_payload_over_24_bit_limit() {
        assert!(validate_frame_payload_len(MAX_FRAME_PAYLOAD).is_ok());
        assert!(validate_frame_payload_len(MAX_FRAME_PAYLOAD + 1).is_err());
    }

    #[test]
    fn stalled_requires_near_timeout() {
        let to = Duration::from_secs(10);
        let hang = H2Outcome {
            responded: false,
            status: None,
            reset: false,
            duration: Duration::from_secs(9),
        };
        assert!(stalled(&hang, to));
        let fast_reset = H2Outcome {
            responded: false,
            status: None,
            reset: true,
            duration: Duration::from_millis(50),
        };
        assert!(!stalled(&fast_reset, to));
        let ok = H2Outcome {
            responded: true,
            status: Some(200),
            reset: false,
            duration: Duration::from_millis(200),
        };
        assert!(!stalled(&ok, to));
    }

    #[tokio::test]
    async fn hanging_connect_is_reset_not_stall() {
        // A TCP peer that accepts without speaking TLS exercises the handshake timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut held = Vec::new();
            // Hold every accepted connection open, never responding, so the
            // client's TLS handshake hangs until its timeout fires.
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let req = H2Request {
            method: "GET",
            scheme: "https",
            authority: "127.0.0.1",
            path: "/",
            extra: Vec::new(),
            content_length: None,
            body: b"",
        };
        let timeout = Duration::from_millis(600);
        let outcome = h2_probe(&addr.ip().to_string(), addr.port(), &req, true, timeout).await;
        handle.abort();

        assert!(
            outcome.reset,
            "a hanging connect must be classified as a reset"
        );
        assert!(
            !stalled(&outcome, timeout),
            "a hanging connect must not count as a stream stall"
        );
    }

    #[test]
    fn scan_frames_decodes_headers_status() {
        let mut acc = Vec::new();
        put_frame(&mut acc, FRAME_HEADERS, FLAG_END_HEADERS, 1, &[0x88]).unwrap(); // :status 200
        match scan_frames(&acc) {
            FrameScan::Outcome { outcome, .. } => {
                assert!(outcome.responded);
                assert_eq!(outcome.status, Some(200));
            }
            _ => panic!("expected a terminal HEADERS outcome"),
        }
    }

    #[test]
    fn headers_block_offset_accounts_for_flags() {
        assert_eq!(headers_block_offset(FLAG_END_HEADERS), 0);
        assert_eq!(headers_block_offset(FLAG_PADDED), 1);
        assert_eq!(headers_block_offset(FLAG_PRIORITY), 5);
        // Both present: Pad Length (1) + priority section (5).
        assert_eq!(headers_block_offset(FLAG_PADDED | FLAG_PRIORITY), 6);
    }

    #[test]
    fn scan_frames_decodes_status_with_padded_headers() {
        // PADDED HEADERS: [pad_len=2][:status 200][pad][pad]. The status byte is
        // at offset 1, not 0 — decoding offset 0 (pad length) would misread it.
        let payload = [0x02u8, 0x88, 0x00, 0x00];
        let mut acc = Vec::new();
        put_frame(
            &mut acc,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_PADDED,
            1,
            &payload,
        )
        .unwrap();
        match scan_frames(&acc) {
            FrameScan::Outcome { outcome, .. } => {
                assert!(outcome.responded);
                assert_eq!(outcome.status, Some(200), "status read past the pad length");
            }
            _ => panic!("expected a terminal HEADERS outcome"),
        }
    }

    #[test]
    fn scan_frames_decodes_status_with_priority_headers() {
        // PRIORITY HEADERS: 5-byte priority section then the HPACK block.
        let payload = [0x00u8, 0x00, 0x00, 0x01, 0x10, 0x8d]; // ...then :status 404
        let mut acc = Vec::new();
        put_frame(
            &mut acc,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_PRIORITY,
            1,
            &payload,
        )
        .unwrap();
        match scan_frames(&acc) {
            FrameScan::Outcome { outcome, .. } => {
                assert!(outcome.responded);
                assert_eq!(
                    outcome.status,
                    Some(404),
                    "status read past priority fields"
                );
            }
            _ => panic!("expected a terminal HEADERS outcome"),
        }
    }

    #[test]
    fn headers_status_out_of_range_offset_is_none() {
        // A truncated PADDED frame whose payload is too short for the declared
        // prefix must not panic; it just yields no status (still `responded`).
        assert_eq!(headers_status(&[0x02], FLAG_PADDED | FLAG_PRIORITY), None);
        // The prefix is longer than what the padding leaves.
        assert_eq!(headers_status(&[0x01, 0x88, 0x00], FLAG_PRIORITY), None);
        assert_eq!(
            headers_status(&[0x00, 0x88], FLAG_PADDED | FLAG_PRIORITY),
            None
        );
    }

    #[test]
    fn headers_status_rejects_padding_that_overruns_payload() {
        // The pad length byte belongs to the HEADERS prefix; padding cannot
        // consume the HPACK block itself.
        assert_eq!(headers_status(&[0x03, 0x88], FLAG_PADDED), None);
        assert_eq!(headers_status(&[0x01, 0x88, 0x00], FLAG_PADDED), Some(200));
    }

    #[test]
    fn scan_frames_acks_settings_before_headers() {
        let mut acc = Vec::new();
        put_frame(&mut acc, FRAME_SETTINGS, 0, 0, &[]).unwrap(); // server SETTINGS (needs ACK)
        put_frame(&mut acc, FRAME_HEADERS, FLAG_END_HEADERS, 1, &[0x88]).unwrap();
        match scan_frames(&acc) {
            FrameScan::Outcome {
                outcome,
                send_settings_ack,
            } => {
                assert!(outcome.responded);
                assert!(send_settings_ack, "non-ACK SETTINGS must be acknowledged");
            }
            _ => panic!("expected a terminal outcome"),
        }
    }

    #[test]
    fn scan_frames_maps_rst_and_goaway_to_reset() {
        let mut rst = Vec::new();
        put_frame(&mut rst, FRAME_RST_STREAM, 0, 1, &[0, 0, 0, 0]).unwrap();
        match scan_frames(&rst) {
            FrameScan::Outcome { outcome, .. } => assert!(outcome.reset && !outcome.responded),
            _ => panic!("RST_STREAM(1) should be terminal"),
        }
        let mut goaway = Vec::new();
        put_frame(&mut goaway, FRAME_GOAWAY, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        match scan_frames(&goaway) {
            FrameScan::Outcome { outcome, .. } => assert!(outcome.reset),
            _ => panic!("GOAWAY should be terminal"),
        }
    }

    #[test]
    fn scan_frames_needs_more_on_partial_frame() {
        // A 9-byte header declaring a 10-byte payload with no body yet.
        let acc = vec![0, 0, 10, FRAME_HEADERS, FLAG_END_HEADERS, 0, 0, 0, 1];
        match scan_frames(&acc) {
            FrameScan::NeedMore { consumed, .. } => assert_eq!(consumed, 0),
            _ => panic!("a partial frame should request more bytes"),
        }
    }

    #[test]
    fn scan_frames_rejects_oversized_frame_without_buffering() {
        // 0xFFFFFF (16 MiB) exceeds MAX_FRAME_BYTES: reject fast, never slice.
        let acc = vec![0xFF, 0xFF, 0xFF, FRAME_HEADERS, 0, 0, 0, 0, 1];
        match scan_frames(&acc) {
            FrameScan::Outcome { outcome, .. } => assert!(outcome.reset),
            _ => panic!("an oversized declared frame must be rejected"),
        }
    }

    #[test]
    fn scan_frames_drains_settings_then_awaits_partial_headers() {
        let mut acc = Vec::new();
        put_frame(&mut acc, FRAME_SETTINGS, 0, 0, &[]).unwrap(); // 9 bytes, fully present
        acc.extend_from_slice(&[0, 0, 10, FRAME_HEADERS, FLAG_END_HEADERS, 0, 0, 0, 1]); // partial
        match scan_frames(&acc) {
            FrameScan::NeedMore {
                consumed,
                send_settings_ack,
            } => {
                assert_eq!(consumed, 9, "the complete SETTINGS frame should be drained");
                assert!(send_settings_ack);
            }
            _ => panic!("expected NeedMore after the complete SETTINGS frame"),
        }
    }

    #[tokio::test]
    async fn read_response_decodes_headers_over_duplex() {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let mut frames = Vec::new();
        put_frame(&mut frames, FRAME_SETTINGS, 0, 0, &[]).unwrap();
        put_frame(&mut frames, FRAME_HEADERS, FLAG_END_HEADERS, 1, &[0x88]).unwrap();
        server.write_all(&frames).await.unwrap();
        let outcome = read_response(&mut client).await.unwrap();
        assert!(outcome.responded);
        assert_eq!(outcome.status, Some(200));
    }

    #[tokio::test]
    async fn read_response_reset_on_eof() {
        let (server, mut client) = tokio::io::duplex(64);
        drop(server); // closing the peer makes the next read return 0 (EOF)
        let outcome = read_response(&mut client).await.unwrap();
        assert!(!outcome.responded);
        assert!(outcome.reset);
    }

    // ------------------------- `:status` decoding --------------------------

    /// `:status` as an HPACK Huffman string.
    const HUFFMAN_STATUS_NAME: &[u8] = &[0xb8, 0x84, 0x8d, 0x36, 0xa3];

    /// HPACK Huffman string for a string of digits (codes from RFC 7541 App. B).
    fn huffman_digits(digits: &str) -> Vec<u8> {
        let mut bits = String::new();
        for digit in digits.bytes().map(|b| b - b'0') {
            bits += &match digit {
                0..=2 => format!("{digit:05b}"),
                _ => format!("{:06b}", digit + 22),
            };
        }
        while !bits.len().is_multiple_of(8) {
            bits.push('1');
        }
        let mut out = vec![0x80 | (bits.len() / 8) as u8];
        for byte in bits.as_bytes().chunks(8) {
            let byte = std::str::from_utf8(byte).unwrap();
            out.push(u8::from_str_radix(byte, 2).unwrap());
        }
        out
    }

    #[test]
    fn status_decode_literal_with_indexed_name() {
        // Incremental indexing, without indexing, never indexed; `:status` is
        // static entry 8 (an encoder may name any of 8-14).
        for first in [0x48, 0x4e, 0x08, 0x0e, 0x18, 0x1e] {
            assert_eq!(
                decode_status(&[first, 0x03, b'5', b'0', b'4']),
                Some(504),
                "first byte {first:#04x}"
            );
        }
    }

    #[test]
    fn status_decode_literal_with_literal_name() {
        for first in [0x40, 0x00, 0x10] {
            let mut raw = vec![first, 0x07];
            raw.extend_from_slice(b":status\x03408");
            assert_eq!(decode_status(&raw), Some(408));

            let mut huffman = vec![first, 0x85];
            huffman.extend_from_slice(HUFFMAN_STATUS_NAME);
            huffman.extend_from_slice(&huffman_digits("403"));
            assert_eq!(decode_status(&huffman), Some(403));
        }
        // Same shape, different name.
        assert_eq!(decode_status(b"\x40\x07:method\x03504"), None);
    }

    #[test]
    fn status_decode_huffman_values() {
        // Fixed vectors: 504 worked out by hand, 302 and 307 from RFC 7541 C.6.
        assert_eq!(decode_status(&[0x48, 0x83, 0x6c, 0x0d, 0x7f]), Some(504));
        assert_eq!(decode_status(&[0x48, 0x82, 0x64, 0x02]), Some(302));
        assert_eq!(decode_status(&[0x48, 0x83, 0x64, 0x0e, 0xff]), Some(307));
        for status in 100..=999u16 {
            let mut block = vec![0x48];
            block.extend(huffman_digits(&status.to_string()));
            assert_eq!(decode_status(&block), Some(status));
        }
    }

    #[test]
    fn status_decode_rejects_bad_huffman() {
        // Zero padding bits, a letter ('a' = 00011), and too few/many digits.
        assert_eq!(decode_status(&[0x48, 0x83, 0x6c, 0x0d, 0x00]), None);
        assert_eq!(decode_status(&[0x48, 0x82, 0x18, 0xc7]), None);
        for digits in ["", "5", "50", "5040", "50400"] {
            let mut block = vec![0x48];
            block.extend(huffman_digits(digits));
            assert_eq!(decode_status(&block), None, "{digits:?}");
        }
    }

    #[test]
    fn status_decode_skips_table_size_updates() {
        assert_eq!(decode_status(&[0x20, 0x88]), Some(200));
        // Two updates, the second (4096) needing continuation bytes.
        assert_eq!(
            decode_status(&[0x20, 0x3f, 0xe1, 0x1f, 0x48, 0x03, b'5', b'0', b'4']),
            Some(504)
        );
        assert_eq!(decode_status(&[0x20]), None);
        assert_eq!(decode_status(&[0x3f, 0xe1]), None);
    }

    #[test]
    fn status_decode_ignores_fields_after_status() {
        assert_eq!(
            decode_status(b"\x48\x03504\x40\x06server\x05nginx"),
            Some(504)
        );
    }

    #[test]
    fn status_decode_truncated_or_garbage_is_none() {
        let mut huffman_name = vec![0x20, 0x40, 0x85];
        huffman_name.extend_from_slice(HUFFMAN_STATUS_NAME);
        huffman_name.extend(huffman_digits("504"));
        for block in [
            b"\x48\x03504".to_vec(),
            b"\x10\x07:status\x03504".to_vec(),
            huffman_name,
        ] {
            assert_eq!(decode_status(&block), Some(504));
            for end in 0..block.len() {
                assert_eq!(decode_status(&block[..end]), None, "cut at {end}");
            }
        }
        for garbage in [
            &[0x80][..],                                 // index 0
            &[0x82],                                     // :method, not :status
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff],       // unterminated index
            &[0x5c, 0x02, b'5', b'0'],                   // content-length name
            &[0x48, 0x03, b'5', b'x', b'4'],             // not a number
            &[0x48, 0x03, b'0', b'9', b'9'],             // below 100
            &[0x48, 0x02, b'5', b'0'],                   // two digits
            &[0x48, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x0f], // absurd length
        ] {
            assert_eq!(decode_status(garbage), None, "{garbage:02x?}");
        }
    }

    #[test]
    fn status_decode_never_panics() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..200_000usize {
            let mut block = [0u8; 12];
            for byte in &mut block {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            if let Some(status) = decode_status(&block[..round % 13]) {
                assert!((100..=999).contains(&status));
            }
        }
    }

    // --------------------------- full HPACK decoder --------------------------

    fn hex(text: &str) -> Vec<u8> {
        let digits: String = text.split_whitespace().collect();
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    }

    fn pairs(fields: &[(String, String)]) -> Vec<(&str, &str)> {
        fields
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect()
    }

    #[test]
    fn huffman_code_is_complete() {
        // Kraft's equality, with the 30 bits of EOS.
        let sum: u32 = HUFFMAN_CODE_LENGTHS
            .iter()
            .chain(&[30])
            .map(|length| 1 << (30 - length))
            .sum();
        assert_eq!(sum, 1 << 30);
        assert_eq!(
            decode_huffman(&hex("f1e3 c2e5 f23a 6ba0 ab90 f4ff")).as_deref(),
            Some(&b"www.example.com"[..])
        );
        // The longest codes: \n, \r and 0x16 with 30 bits, then padding.
        let encoded = hex("ffff fff3 ffff ffdf ffff ffbf");
        assert_eq!(decode_huffman(&encoded).as_deref(), Some(&b"\n\r\x16"[..]));
        // EOS inside a string and a whole byte of padding are errors.
        assert_eq!(decode_huffman(&[0xff, 0xff, 0xff, 0xff]), None);
        assert_eq!(decode_huffman(&[0x1f, 0xff]), None);
        assert_eq!(decode_huffman(&[]).as_deref(), Some(&b""[..]));
    }

    #[test]
    fn decoder_follows_the_dynamic_table() {
        // RFC 7541 C.6: three responses on one connection, table size 256.
        let mut decoder = HpackDecoder::new();
        decoder.capacity = 256;
        let first = hex(
            "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81
             66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
        );
        let date = "Mon, 21 Oct 2013 20:13:21 GMT";
        let location = ("location", "https://www.example.com");
        assert_eq!(
            pairs(&decoder.decode(&first).unwrap()),
            [
                (":status", "302"),
                ("cache-control", "private"),
                ("date", date),
                location
            ]
        );
        assert_eq!((decoder.dynamic.len(), decoder.size), (4, 222));
        assert_eq!(
            pairs(&decoder.decode(&hex("4883 640e ffc1 c0bf")).unwrap()),
            [
                (":status", "307"),
                ("cache-control", "private"),
                ("date", date),
                location
            ]
        );
        assert_eq!((decoder.dynamic.len(), decoder.size), (4, 222));
        let third = hex(
            "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a
             839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27
             0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        );
        let cookie = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1";
        assert_eq!(
            pairs(&decoder.decode(&third).unwrap()),
            [
                (":status", "200"),
                ("cache-control", "private"),
                ("date", "Mon, 21 Oct 2013 20:13:22 GMT"),
                location,
                ("content-encoding", "gzip"),
                ("set-cookie", cookie),
            ]
        );
        assert_eq!((decoder.dynamic.len(), decoder.size), (3, 215));
    }

    #[test]
    fn decoder_applies_table_size_updates() {
        let mut decoder = HpackDecoder::new();
        decoder.decode(b"\x40\x01a\x011\x40\x01b\x012").unwrap();
        assert_eq!(
            pairs(&decoder.decode(&[0xbf, 0xbe]).unwrap()),
            [("a", "1"), ("b", "2")]
        );
        // Room for one entry (34 bytes): the older one goes.
        assert_eq!(
            pairs(&decoder.decode(&[0x3f, 0x03, 0xbe]).unwrap()),
            [("b", "2")]
        );
        assert_eq!(decoder.decode(&[0xbf]), None);
        // An entry larger than the table empties it and is still a field.
        let fields = decoder.decode(b"\x40\x01c\x0233").unwrap();
        assert_eq!(pairs(&fields), [("c", "33")]);
        assert_eq!((decoder.dynamic.len(), decoder.size), (0, 0));
        // 4097 exceeds what this client allows.
        assert_eq!(decoder.decode(&[0x3f, 0xe2, 0x1f]), None);
    }

    #[test]
    fn decoder_rejects_malformed_blocks() {
        for block in [
            &[0x80][..],                           // index 0
            &[0xbe],                               // empty dynamic table
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // unterminated index
            &[0x40, 0x01],                         // name cut off
            &[0x40, 0x01, b'a', 0x7f, 0xff],       // value length cut off
            &[0x40, 0x81, 0x00],                   // bad Huffman padding
        ] {
            assert_eq!(HpackDecoder::new().decode(block), None, "{block:02x?}");
        }
    }

    #[test]
    fn decoder_limits_the_expanded_list() {
        // A 4 KB entry, referenced by one byte each.
        let mut block = vec![0x40, 0x01, b'a', 0x7f, 0x81, 0x1e];
        block.extend(vec![b'x'; 127 + 0x81 - 0x80 + (0x1e << 7)]);
        block.extend(vec![0xbe; 60]);
        assert!(HpackDecoder::new().decode(&block).is_some());
        block.extend(vec![0xbe; 60_000]);
        assert_eq!(HpackDecoder::new().decode(&block), None);
    }

    #[test]
    fn decoder_never_panics() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut decoder = HpackDecoder::new();
        for round in 0..200_000usize {
            let mut block = [0u8; 24];
            for byte in &mut block {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            let _ = decoder.decode(&block[..round % 25]);
            assert!(decoder.size <= decoder.capacity);
        }
    }

    #[test]
    fn parse_frame_handles_every_truncation() {
        let mut frame = Vec::new();
        put_frame(&mut frame, FRAME_HEADERS, 0x5, 3, &[0x88, 1, 2]).unwrap();
        for end in 0..frame.len() {
            assert!(matches!(parse_frame(&frame[..end]), FrameParse::Incomplete));
        }
        frame.push(0xff);
        let FrameParse::Frame(parsed) = parse_frame(&frame) else {
            panic!("the frame is complete");
        };
        assert_eq!((parsed.ftype, parsed.flags), (FRAME_HEADERS, 0x5));
        assert_eq!((parsed.stream_id, parsed.payload), (3, &[0x88, 1, 2][..]));
        let oversized = [0xff, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(parse_frame(&oversized), FrameParse::Oversized));
    }

    #[test]
    fn scan_frames_skips_interim_responses() {
        let mut acc = Vec::new();
        put_frame(&mut acc, FRAME_HEADERS, FLAG_END_HEADERS, 1, b"\x48\x03100").unwrap();
        let interim_len = acc.len();
        match scan_frames(&acc) {
            FrameScan::NeedMore { consumed, .. } => assert_eq!(consumed, interim_len),
            _ => panic!("an interim response must not be terminal"),
        }
        put_frame(&mut acc, FRAME_HEADERS, FLAG_END_HEADERS, 1, b"\x48\x03504").unwrap();
        match scan_frames(&acc) {
            FrameScan::Outcome { outcome, .. } => assert_eq!(outcome.status, Some(504)),
            _ => panic!("the final response must be terminal"),
        }

        // Nothing can follow a 1xx that ends the stream: do not wait for it.
        let mut ended = Vec::new();
        let flags = FLAG_END_HEADERS | FLAG_END_STREAM;
        put_frame(&mut ended, FRAME_HEADERS, flags, 1, b"\x48\x03100").unwrap();
        assert!(matches!(scan_frames(&ended), FrameScan::Outcome { .. }));
    }

    #[tokio::test]
    async fn read_response_waits_for_final_status_after_interim() {
        let (mut server, mut client) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            for block in [&b"\x48\x03103"[..], &b"\x48\x83\x6c\x0d\x7f"[..]] {
                let mut frame = Vec::new();
                put_frame(&mut frame, FRAME_HEADERS, FLAG_END_HEADERS, 1, block).unwrap();
                server.write_all(&frame).await.unwrap();
                tokio::task::yield_now().await;
            }
            server
        });
        let outcome = read_response(&mut client).await.unwrap();
        assert_eq!(outcome.status, Some(504));
        drop(writer.await.unwrap());
    }

    // ------------------------- signal classification ------------------------

    fn answer(status: u16, millis: u64) -> H2Outcome {
        H2Outcome {
            responded: true,
            status: Some(status),
            reset: false,
            duration: Duration::from_millis(millis),
        }
    }

    fn silence(millis: u64) -> H2Outcome {
        H2Outcome {
            responded: false,
            status: None,
            reset: false,
            duration: Duration::from_millis(millis),
        }
    }

    fn reset() -> H2Outcome {
        H2Outcome {
            reset: true,
            ..silence(5)
        }
    }

    #[test]
    fn stall_kind_separates_stalls_from_rejections() {
        let base = Duration::from_millis(50);
        let to = Duration::from_secs(5);
        let kind = |outcome: H2Outcome| stall_kind(&outcome, base, to);

        assert_eq!(kind(silence(5000)), Some(StallKind::Silent));
        assert_eq!(kind(answer(504, 2000)), Some(StallKind::GatewayTimeout));
        assert_eq!(kind(answer(408, 2000)), Some(StallKind::RequestTimeout));

        assert_eq!(kind(reset()), None);
        assert_eq!(kind(answer(504, 20)), None, "fast 504 is a rejection");
        assert_eq!(kind(answer(504, 1000)), None, "threshold is exclusive");
        assert_eq!(kind(answer(504, 1001)), Some(StallKind::GatewayTimeout));
        for status in [200, 400, 403, 500, 502, 503] {
            assert_eq!(kind(answer(status, 2000)), None, "slow {status}");
        }

        // A slow target needs more than three times its own baseline.
        let slow = Duration::from_millis(700);
        assert_eq!(stall_kind(&answer(504, 2100), slow, to), None);
        assert_eq!(
            stall_kind(&answer(504, 2101), slow, to),
            Some(StallKind::GatewayTimeout)
        );
    }

    #[test]
    fn control_answered_rejects_timeouts_and_slow_answers() {
        let attack = answer(504, 2000);
        assert!(control_answered(&answer(200, 30), &attack));
        assert!(control_answered(&answer(405, 30), &attack));
        assert!(!control_answered(&answer(504, 30), &attack));
        assert!(!control_answered(&answer(408, 30), &attack));
        assert!(!control_answered(&answer(200, 1900), &attack));
        assert!(!control_answered(&silence(5000), &attack));
        assert!(!control_answered(&reset(), &attack));
    }

    #[test]
    fn controls_keep_the_framing_header_and_complete_the_body() {
        let extra = parse_extra_headers(&["X-Test: 1".to_string()], &["sid=abc".to_string()]);
        let [cl, te] = downgrade_shapes("PUT", "h.test", "/a", &extra);

        assert_eq!(cl.name, "h2.cl");
        assert_eq!(cl.attack.content_length, Some("50"));
        assert_eq!(cl.control.content_length, Some("5"));
        assert_eq!(cl.control.body, b"hello");
        assert_eq!(cl.control.extra, extra);

        assert_eq!(te.name, "h2.te");
        assert_eq!(te.control.content_length, None);
        assert_eq!(te.control.body, b"0\r\n\r\n");
        // Attack and control differ in nothing but the body.
        assert_eq!(te.attack.header_block(), te.control.header_block());
        assert_eq!(te.control.extra[..extra.len()], extra);
        assert_eq!(
            te.control.extra.last(),
            Some(&H2Header {
                name: "transfer-encoding".to_string(),
                value: "chunked".to_string()
            })
        );

        for shape in [&cl, &te] {
            assert!(shape.attack.body.is_empty());
            for request in [&shape.attack, &shape.control] {
                assert_eq!(
                    (request.method, request.authority, request.path),
                    ("PUT", "h.test", "/a")
                );
            }
        }
    }

    // ------------------------------ probe flow ------------------------------

    /// Target model: maps a request kind to an outcome and records the order.
    struct FakeTarget<'a, F> {
        answer: F,
        log: &'a mut Vec<&'static str>,
    }

    impl<F: FnMut(&'static str, usize) -> H2Outcome + Send> Probe for FakeTarget<'_, F> {
        async fn send(&mut self, req: &H2Request<'_>, end_stream: bool) -> H2Outcome {
            let te = req.extra.iter().any(|h| h.name == "transfer-encoding");
            let kind = match (te, req.content_length, end_stream) {
                (false, None, true) => "baseline",
                (false, Some(_), true) => "cl-attack",
                (false, Some(_), false) => "cl-control",
                (true, None, true) => "te-attack",
                (true, None, false) => "te-control",
                _ => panic!("unexpected request shape"),
            };
            let earlier = self.log.iter().filter(|seen| **seen == kind).count();
            self.log.push(kind);
            (self.answer)(kind, earlier)
        }
    }

    /// Run the check against `target(kind, how_many_of_that_kind_came_before)`.
    async fn check(
        target: impl FnMut(&'static str, usize) -> H2Outcome + Send,
    ) -> (CheckResult, Vec<&'static str>) {
        let mut log = Vec::new();
        let params = H2DowngradeParams {
            host: "h.test",
            port: 443,
            authority: "h.test",
            path: "/",
            method: "POST",
            custom_headers: &[],
            cookies: &[],
            timeout: 5,
            verbose: false,
        };
        let probe = FakeTarget {
            answer: target,
            log: &mut log,
        };
        let result = run_with_probe(params, probe).await;
        (result, log)
    }

    #[tokio::test]
    async fn clean_target_shares_one_control() {
        let (result, log) = check(|_, _| answer(200, 10)).await;
        assert!(!result.vulnerable);
        assert!(result.diagnostics.is_empty());
        assert_eq!(log, ["baseline", "cl-attack", "cl-control", "te-attack"]);
    }

    #[tokio::test]
    async fn resetting_target_needs_no_control() {
        let (result, log) = check(|kind, _| match kind {
            "baseline" => answer(200, 10),
            _ => reset(),
        })
        .await;
        assert!(!result.vulnerable);
        assert_eq!(log, ["baseline", "cl-attack", "te-attack"]);
    }

    #[tokio::test]
    async fn status_mismatch_compares_with_the_well_formed_post() {
        let (result, _) = check(|kind, _| match kind {
            "baseline" => answer(200, 10),
            "cl-attack" => answer(400, 10),
            "te-attack" => answer(501, 10),
            _ => answer(405, 10),
        })
        .await;
        assert!(!result.vulnerable);
        assert_eq!(
            result.diagnostics,
            [
                "h2_response_status_mismatch:h2.cl:405:400",
                "h2_response_status_mismatch:h2.te:405:501"
            ]
        );
    }

    #[tokio::test]
    async fn h2_cl_signals_name_the_observed_stall() {
        for (attack, signal, status) in [
            (silence(5000), "h2_cl_stall", "stream stalled (no response)"),
            (answer(504, 2000), "h2_cl_gateway_timeout", "HTTP/2 504"),
            (answer(408, 2000), "h2_cl_request_timeout", "HTTP/2 408"),
        ] {
            let (result, log) = check(|kind, _| match kind {
                "cl-attack" => attack,
                _ => answer(200, 10),
            })
            .await;
            assert!(result.vulnerable, "{signal}");
            assert_eq!(result.detection_signals[0], signal);
            assert_eq!(result.attack_status.as_deref(), Some(status));
            assert_eq!(
                log,
                [
                    "baseline",
                    "cl-attack",
                    "cl-control",
                    "cl-attack",
                    "cl-control",
                    "cl-attack"
                ]
            );
        }
    }

    #[tokio::test]
    async fn retries_must_repeat_the_same_signal() {
        for (nth, other) in [
            (1, silence(5000)),
            (2, answer(408, 2000)),
            (2, answer(504, 20)),
            (1, answer(200, 10)),
        ] {
            let (result, _) = check(|kind, earlier| match kind {
                "cl-attack" if earlier == nth => other,
                "cl-attack" => answer(504, 2000),
                _ => answer(200, 10),
            })
            .await;
            assert!(!result.vulnerable);
        }
    }

    #[tokio::test]
    async fn a_failing_second_control_rejects_the_finding() {
        let (result, log) = check(|kind, earlier| match kind {
            "cl-attack" => answer(504, 2000),
            "cl-control" if earlier == 1 => answer(504, 2000),
            _ => answer(200, 10),
        })
        .await;
        assert!(!result.vulnerable);
        assert_eq!(log.iter().filter(|kind| **kind == "cl-attack").count(), 2);
    }

    #[tokio::test]
    async fn stalling_on_the_te_header_alone_is_not_a_finding() {
        for stall in [silence(5000), answer(504, 2000)] {
            let (result, log) = check(|kind, _| match kind {
                "te-attack" | "te-control" => stall,
                _ => answer(200, 10),
            })
            .await;
            assert!(!result.vulnerable);
            assert_eq!(log.len(), 5, "one rejected control ends it: {log:?}");
        }
    }

    #[tokio::test]
    async fn te_control_error_counts_only_when_the_route_gives_it_anyway() {
        // (H2.TE control, ordinary POST, vulnerable)
        for (te_control, cl_control, vulnerable) in [
            (200, 200, true),
            (302, 200, true),
            (405, 405, true),
            (400, 400, true),
            (400, 200, false),
            (400, 405, false),
            (403, 200, false),
            (502, 200, false),
        ] {
            let (result, log) = check(|kind, _| match kind {
                "te-attack" => silence(5000),
                "te-control" => answer(te_control, 10),
                "cl-control" => answer(cl_control, 10),
                "cl-attack" => reset(),
                _ => answer(200, 10),
            })
            .await;
            assert_eq!(result.vulnerable, vulnerable, "{te_control}/{cl_control}");
            assert!(
                log.iter().filter(|kind| **kind == "cl-control").count() <= 1,
                "the reference is sent at most once: {log:?}"
            );
            if vulnerable {
                assert_eq!(result.detection_signals[0], "h2_te_stall");
            }
        }
    }
}
