//! Framing of the TE/CL timing probes.
//!
//! A timing probe is a request whose body is complete under one framing and
//! incomplete under the other. Only the server that uses the "incomplete"
//! framing waits for more bytes, so the direction of the desync decides which
//! body has to be sent.

/// Which front-end/back-end framing disagreement a probe tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeDirection {
    /// Front-end frames by Content-Length, back-end by Transfer-Encoding.
    ClTe,
    /// Front-end frames by Transfer-Encoding, back-end by Content-Length.
    TeCl,
}

impl ProbeDirection {
    pub const ALL: [ProbeDirection; 2] = [ProbeDirection::ClTe, ProbeDirection::TeCl];

    /// Conventional name of the direction, as used in `detection_signals`.
    pub const fn label(self) -> &'static str {
        match self {
            ProbeDirection::ClTe => "CL.TE",
            ProbeDirection::TeCl => "TE.CL",
        }
    }

    /// `(Content-Length, body)` of the timing probe.
    ///
    /// - CL.TE: the front-end forwards the 4 bytes `1\r\nZ`, so the back-end
    ///   waits for the rest of the chunk. The invalid chunk size `Q` makes a
    ///   front-end that frames by Transfer-Encoding reject the request instead
    ///   of forwarding it, so the probe leaves nothing behind on a TE.CL target.
    /// - TE.CL: the front-end forwards the 5 bytes `0\r\n\r\n`, so the back-end
    ///   waits for the sixth. On a CL.TE target the `X` would stay on the shared
    ///   back-end connection, which is why this direction always runs second.
    pub const fn probe_framing(self) -> (usize, &'static [u8]) {
        match self {
            ProbeDirection::ClTe => (4, b"1\r\nZ\r\nQ\r\n\r\n"),
            ProbeDirection::TeCl => (6, b"0\r\n\r\nX"),
        }
    }

    /// `(Content-Length, body)` of the aligned control: the closest request to
    /// the probe on which both framings agree, so no server has a reason to wait.
    pub const fn aligned_framing(self) -> (usize, &'static [u8]) {
        match self {
            ProbeDirection::ClTe => (11, b"1\r\nZ\r\n0\r\n\r\n"),
            ProbeDirection::TeCl => (5, b"0\r\n\r\n"),
        }
    }
}

/// How much of the payload corpus a scan sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PayloadTier {
    /// The techniques that cover distinct parser behaviors (default).
    #[default]
    Core,
    /// Every known variation (`--thorough`).
    Full,
}

/// Assemble one timing probe. `head` holds everything up to the framing
/// headers, `te_lines` the raw Transfer-Encoding header line(s) without the
/// final line ending. The TE bytes are spliced in verbatim because several
/// obfuscations are not valid UTF-8.
pub(super) fn timing_probe(head: &str, te_lines: &[u8], direction: ProbeDirection) -> Vec<u8> {
    let (content_length, body) = direction.probe_framing();
    let content_length = format!("Content-Length: {content_length}\r\n");
    [
        head.as_bytes(),
        content_length.as_bytes(),
        te_lines,
        b"\r\n\r\n",
        body,
    ]
    .concat()
}

#[cfg(test)]
mod tests {
    use super::ProbeDirection;

    #[test]
    fn aligned_content_length_matches_the_body() {
        for direction in ProbeDirection::ALL {
            let (content_length, body) = direction.aligned_framing();
            assert_eq!(content_length, body.len(), "{}", direction.label());
        }
    }

    #[test]
    fn probe_framings_disagree_in_the_intended_direction() {
        let (content_length, body) = ProbeDirection::ClTe.probe_framing();
        assert_eq!(
            &body[..content_length],
            b"1\r\nZ",
            "CL-framed body must end inside the first chunk"
        );

        let (content_length, body) = ProbeDirection::TeCl.probe_framing();
        assert_eq!(content_length, body.len());
        assert_eq!(
            content_length,
            b"0\r\n\r\n".len() + 1,
            "the back-end must wait for exactly one byte the front-end drops"
        );
    }
}
