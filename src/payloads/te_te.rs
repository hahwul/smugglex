use super::{
    PayloadTier, ProbeDirection, format_cookies, format_custom_headers, framing::timing_probe,
};

/// The default dual-header set. Every pair must also be part of the full corpus.
const CORE_TE_PAIRS: &[(&str, &str)] = &[
    ("Transfer-Encoding: chunked", "Transfer-Encoding: identity"),
    ("Transfer-Encoding: chunked", "Transfer-Encoding: x-custom"),
    ("Transfer-Encoding: identity", "Transfer-Encoding: chunked"),
    ("Transfer-Encoding: chunked", "Transfer-Encoding: cow"),
];

/// Generate the full corpus of TE.TE (Transfer-Encoding obfuscation) probes.
///
/// See [`get_te_te_payloads_for`] for the request layout and ordering.
pub fn get_te_te_payloads(
    path: &str,
    host: &str,
    method: &str,
    custom_headers: &[String],
    cookies: &[String],
) -> Vec<Vec<u8>> {
    get_te_te_payloads_for(
        PayloadTier::Full,
        path,
        host,
        method,
        custom_headers,
        cookies,
    )
}

/// Generate TE.TE timing probes: two Transfer-Encoding header lines, one of
/// which only some parsers honor.
///
/// Which of the two servers falls back to Content-Length is unknown up front, so
/// every pair is sent in both directions. All CL.TE probes come first and all
/// TE.CL probes last: the scanner stops at the first finding, so a target that
/// is vulnerable in the CL.TE direction never receives the TE.CL probes that
/// would leave a byte on its back-end connection.
///
/// Returns raw request bytes (`Vec<Vec<u8>>`) so the extended-ASCII second-header
/// variants (NEL `0x85`, NBSP `0xA0`) embed the exact byte instead of the U+FFFD
/// replacement a UTF-8 `String` would produce.
pub fn get_te_te_payloads_for(
    tier: PayloadTier,
    path: &str,
    host: &str,
    method: &str,
    custom_headers: &[String],
    cookies: &[String],
) -> Vec<Vec<u8>> {
    let custom_header_str = format_custom_headers(custom_headers);
    let cookie_str = format_cookies(cookies);
    let head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         {custom_header_str}\
         {cookie_str}"
    );

    let pairs = match tier {
        PayloadTier::Core => CORE_TE_PAIRS
            .iter()
            .map(|(first, second)| header_pair(first, second.as_bytes()))
            .collect(),
        PayloadTier::Full => full_te_pairs(),
    };

    ProbeDirection::ALL
        .iter()
        .flat_map(|&direction| {
            pairs
                .iter()
                .map(|te_lines| timing_probe(&head, te_lines, direction))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Join two Transfer-Encoding header lines into one raw header fragment.
fn header_pair(first: &str, second: &[u8]) -> Vec<u8> {
    [first.as_bytes(), b"\r\n", second].concat()
}

/// Every dual-header combination, as raw header fragments. The curated pairs are
/// distinct, so no dedup pass is needed (guarded by
/// `all_te_te_payloads_are_unique`).
fn full_te_pairs() -> Vec<Vec<u8>> {
    let te_variations: &[(&str, &str)] = &[
        // === Basic dual header variations ===
        ("Transfer-Encoding: chunked", "Transfer-Encoding: identity"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: x-custom"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: cow"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: compress"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: deflate"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: gzip"),
        // === Reversed dual chunk (revdualchunk) ===
        ("Transfer-Encoding: identity", "Transfer-Encoding: chunked"),
        // === Combined encodings ===
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: gzip, chunked",
        ),
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: chunked, identity",
        ),
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: identity, chunked",
        ),
        // === Nested encodings (nested) ===
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: identity, chunked, identity",
        ),
        // === Whitespace variations for second header ===
        ("Transfer-Encoding: chunked", " Transfer-Encoding: chunked"),
        ("Transfer-Encoding: chunked", "\tTransfer-Encoding: chunked"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding : chunked"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding:\tchunked"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding:  chunked"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding:chunked"),
        // === Quote variations ===
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: \"chunked\"",
        ),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: 'chunked'"),
        // === Case variations ===
        ("Transfer-Encoding: chunked", "transfer-encoding: chunked"),
        ("Transfer-Encoding: chunked", "TRANSFER-ENCODING: CHUNKED"),
        ("Transfer-Encoding: chunked", "TRANSFER-ENCODING: chunked"),
        ("Transfer-Encoding: chunked", "TrAnSfEr-EnCoDiNg: ChUnKeD"),
        ("Transfer-Encoding: chunked", "Transfer-encoding: chunked"),
        // === Header name variations ===
        ("Transfer-Encoding: chunked", "Transfer_Encoding: chunked"),
        ("Transfer-Encoding: chunked", "Transfer Encoding: chunked"),
        ("Transfer-Encoding: chunked", "Transfer\\Encoding: chunked"),
        // === Line folding variations ===
        ("Transfer-Encoding: chunked", "Transfer-Encoding:\n chunked"),
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding:\r\n chunked",
        ),
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding:\r\n\tchunked",
        ),
        // === Control character variations ===
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding:\x0Bchunked",
        ),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: chunked\r"),
        ("Transfer-Encoding: chunked", "Transfer-Encoding: chunked\t"),
        (
            "Transfer-Encoding: chunked",
            "Transfer-Encoding: chunked\x00",
        ),
        // === Truncated/lazygrep variation ===
        ("Transfer-Encoding: chunked", "Transfer-Encoding: chunk"),
        // === Bad setup line endings ===
        (
            "Transfer-Encoding: chunked",
            "Foo: bar\rTransfer-Encoding: chunked",
        ),
        (
            "Transfer-Encoding: chunked",
            "Foo: bar\nTransfer-Encoding: chunked",
        ),
        // === Content-Encoding confusion (contentEnc) ===
        ("Transfer-Encoding: chunked", "Content-Encoding: chunked"),
        // === URL-encoded variations ===
        ("Transfer-Encoding: chunked", "Transfer-%45ncoding: chunked"),
        // === Connection header combination ===
        (
            "Transfer-Encoding: chunked",
            "Connection: Transfer-Encoding\r\nTransfer-Encoding: chunked",
        ),
    ];

    // Extended-ASCII second-header variations (bytes > 0x7F). The obfuscation
    // byte is spliced in raw, so the two variants (NEL vs NBSP) are genuinely
    // distinct on the wire instead of collapsing to the same U+FFFD string.
    let byte_second_header = |raw: u8| -> Vec<u8> {
        let mut v = Vec::with_capacity(b"Transfer-Encoding".len() + 1 + b": chunked".len());
        v.extend_from_slice(b"Transfer-Encoding");
        v.push(raw);
        v.extend_from_slice(b": chunked");
        v
    };
    let extended =
        [0x85, 0xA0] // NEL, NBSP
            .map(|raw| header_pair("Transfer-Encoding: chunked", &byte_second_header(raw)));

    te_variations
        .iter()
        .map(|(first, second)| header_pair(first, second.as_bytes()))
        .chain(extended)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        CORE_TE_PAIRS, PayloadTier, full_te_pairs, get_te_te_payloads, get_te_te_payloads_for,
        header_pair,
    };
    use std::collections::HashSet;

    #[test]
    fn core_pairs_are_a_subset_of_the_full_corpus() {
        let full: HashSet<Vec<u8>> = full_te_pairs().into_iter().collect();
        for (first, second) in CORE_TE_PAIRS {
            assert!(
                full.contains(&header_pair(first, second.as_bytes())),
                "core pair {first:?} / {second:?} is missing from the full corpus"
            );
        }
        let core = get_te_te_payloads_for(PayloadTier::Core, "/", "h.test", "POST", &[], &[]);
        assert_eq!(core.len(), CORE_TE_PAIRS.len() * 2, "both directions");
    }

    #[test]
    fn every_cl_te_probe_precedes_every_te_cl_probe() {
        let payloads = get_te_te_payloads("/", "h.test", "POST", &[], &[]);
        let half = payloads.len() / 2;
        assert!(
            payloads[..half]
                .iter()
                .all(|p| p.ends_with(b"\r\n\r\n1\r\nZ\r\nQ\r\n\r\n"))
        );
        assert!(
            payloads[half..]
                .iter()
                .all(|p| p.ends_with(b"\r\n\r\n0\r\n\r\nX"))
        );
    }

    #[test]
    fn all_te_te_payloads_are_unique() {
        // No dedup pass runs at generation time, so a duplicate curated pair (or
        // two extended variants that collapse to identical bytes — the pre-fix
        // NEL/NBSP bug) would silently send the same request twice. Guard it here.
        let payloads = get_te_te_payloads("/", "example.com", "POST", &[], &[]);
        let unique: HashSet<&Vec<u8>> = payloads.iter().collect();
        assert_eq!(
            payloads.len(),
            unique.len(),
            "get_te_te_payloads must not produce byte-identical duplicate requests"
        );
    }
}
