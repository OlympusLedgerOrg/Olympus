// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Carry a redaction bundle inside the redacted PDF it proves.
//!
//! The bundle binds byte offsets of the artifact, so nothing in the artifact may
//! move. The proof is therefore appended, as PDF comments, and the file ends by
//! repeating the artifact's own `startxref` so that readers open the same document:
//!
//! ```text
//! <artifact bytes, unchanged>
//! \n%OLYMPUS-REDACTION-PROOF-V1 <artifact length>\n
//! %<up to 76 base64 characters of the bundle JSON>\n   (repeated)
//! %OLYMPUS-REDACTION-PROOF-END\nstartxref\n<the artifact's offset>\n%%EOF\n
//! ```
//!
//! This is a container, not a signature: the appended bytes prove nothing until
//! the bundle verifies over the artifact under a trusted issuer key. A reader
//! rebuilds the file from its two parts and refuses any difference, so no other
//! bytes can ride along. The reader is `app/public-ui/src/lib/embeddedProof.ts`.

use base64::{engine::general_purpose::STANDARD, Engine as _};

const HEADER: &str = "\n%OLYMPUS-REDACTION-PROOF-V1 ";
const FOOTER: &str = "%OLYMPUS-REDACTION-PROOF-END\nstartxref\n";
const LINE: usize = 76;

/// The offset in the last `startxref` of `pdf`, as its decimal digits.
fn last_startxref(pdf: &[u8]) -> Option<&str> {
    const KEY: &[u8] = b"startxref";
    let at = pdf.windows(KEY.len()).rposition(|w| w == KEY)? + KEY.len();
    let rest = pdf[at..].trim_ascii_start();
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    let tail = rest[digits..].trim_ascii_start();
    if digits == 0 || digits > 10 || !tail.starts_with(b"%%EOF") {
        return None;
    }
    std::str::from_utf8(&rest[..digits]).ok()
}

/// `artifact` followed by `bundle_json`, or `None` when `artifact` is not a PDF
/// whose last `startxref` can be repeated.
pub fn embed_in_pdf(artifact: &[u8], bundle_json: &[u8]) -> Option<Vec<u8>> {
    if !artifact.starts_with(b"%PDF-") {
        return None;
    }
    let startxref = last_startxref(artifact)?;
    let encoded = STANDARD.encode(bundle_json);
    let mut out = Vec::with_capacity(artifact.len() + encoded.len() + encoded.len() / 32 + 128);
    out.extend_from_slice(artifact);
    out.extend_from_slice(format!("{HEADER}{}\n", artifact.len()).as_bytes());
    for line in encoded.as_bytes().chunks(LINE) {
        out.push(b'%');
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(format!("{FOOTER}{startxref}\n%%EOF\n").as_bytes());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same bytes are pinned in `embeddedProof.test.ts`, which reads them back.
    #[test]
    fn layout_is_pinned() {
        let json = format!("{{\"a\":\"{}\"}}", "x".repeat(60));
        let out = embed_in_pdf(b"%PDF-1.7\nstartxref\r\n9\r\n%%EOF\r\n", json.as_bytes()).unwrap();
        let expected = "%PDF-1.7\nstartxref\r\n9\r\n%%EOF\r\n\
            \n%OLYMPUS-REDACTION-PROOF-V1 30\n\
            %eyJhIjoieHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4\n\
            %eHh4eHh4eHh4In0=\n\
            %OLYMPUS-REDACTION-PROOF-END\nstartxref\n9\n%%EOF\n";
        assert_eq!(String::from_utf8(out).unwrap(), expected);
    }

    /// Each refused input differs from the accepted one in a single element, so
    /// the refusal can only come from that element.
    #[test]
    fn refuses_what_it_cannot_close() {
        let accepted = "%PDF-1.7\nstartxref\n9\n%%EOF\n";
        assert!(embed_in_pdf(accepted.as_bytes(), b"{}").is_some());
        for (element, replacement) in [
            ("%PDF-", "PK-"),
            ("startxref", "startref"),
            ("9\n", ""),
            ("9\n", "12345678901\n"),
            ("%%EOF", ""),
        ] {
            let refused = accepted.replacen(element, replacement, 1);
            assert_ne!(refused, accepted);
            assert!(
                embed_in_pdf(refused.as_bytes(), b"{}").is_none(),
                "{element:?} -> {replacement:?}"
            );
        }
    }
}
