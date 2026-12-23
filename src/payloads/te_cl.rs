use super::{
    PayloadTier, ProbeDirection, format_cookies, format_custom_headers, framing::timing_probe,
    te_variations::get_te_header_variations_for,
};

/// Generate the full corpus of TE.CL (Transfer-Encoding vs Content-Length) timing probes.
///
/// See [`get_te_cl_payloads_for`] for the request layout.
pub fn get_te_cl_payloads(
    path: &str,
    host: &str,
    method: &str,
    custom_headers: &[String],
    cookies: &[String],
) -> Vec<Vec<u8>> {
    get_te_cl_payloads_for(
        PayloadTier::Full,
        path,
        host,
        method,
        custom_headers,
        cookies,
    )
}

/// Generate TE.CL timing probes, one per Transfer-Encoding technique in `tier`.
///
/// `Content-Length: 6` over `0\r\n\r\nX`: a front-end framing by chunks forwards
/// the 5 bytes `0\r\n\r\n`, and a back-end framing by Content-Length waits for the
/// sixth. A CL.TE target would keep the `X` on its back-end connection, so send
/// these only after the CL.TE probes came back clean.
///
/// Returns raw request bytes (`Vec<Vec<u8>>`) so the Transfer-Encoding
/// obfuscation variants that embed bytes > 0x7F (NEL, NBSP, soft-hyphen, …) are
/// sent verbatim rather than mangled into U+FFFD by a UTF-8 `String`.
pub fn get_te_cl_payloads_for(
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
         Connection: keep-alive\r\n\
         {custom_header_str}\
         {cookie_str}"
    );

    get_te_header_variations_for(tier)
        .iter()
        .map(|te_header| timing_probe(&head, te_header, ProbeDirection::TeCl))
        .collect()
}
