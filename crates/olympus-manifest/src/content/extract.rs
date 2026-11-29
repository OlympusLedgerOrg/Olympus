// SPDX-License-Identifier: Apache-2.0

//! Deterministic source URI sanitization for extraction profiles.

use uriparse::URI;

use super::error::ContentError;
use super::version::ExtractionEntry;

mod jsonl;
pub use jsonl::{extract_jsonl, ExtractionRejection, JsonlFields, JsonlRejection};

/// One extracted occurrence before canonicalization and commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedItem {
    /// Raw item bytes.
    pub bytes: Vec<u8>,
    /// Sanitized source URI or dataset-relative path.
    pub source_uri: String,
    /// License as supplied by the extraction profile.
    pub license: String,
}

/// Extract a complete file as one occurrence using `file/whole` v1. `path` is
/// the file's path within the dataset as stored bytes; one that is not valid
/// UTF-8 is rejected, never repaired (RFC §0a rule 3).
pub fn extract_whole(path: &[u8], contents: &[u8]) -> Result<ExtractedItem, ExtractionRejection> {
    let path = std::str::from_utf8(path).map_err(|_| ExtractionRejection::NonUtf8Path)?;
    Ok(ExtractedItem {
        bytes: contents.to_vec(),
        source_uri: sanitize_source_uri(path),
        license: String::new(),
    })
}

/// Check that an extraction-table row carries exactly the parameters its
/// profile defines (RFC §0). `implementation_id` is not compared (§0a rule 1).
/// Repeated names and empty values are refused by the table encoding (§5).
pub fn check_extraction_entry(entry: &ExtractionEntry) -> Result<(), ContentError> {
    match (entry.id.as_str(), entry.version) {
        ("file/whole", 1) if entry.params.is_empty() => Ok(()),
        ("file/whole", 1) => Err(ContentError::InvalidExtractionParams(
            "file/whole v1 takes no parameters",
        )),
        ("jsonl/field", 1) => jsonl::check_params(&entry.params),
        (id, version) => Err(ContentError::UnknownExtractionProfile(format!(
            "{id}@{version}"
        ))),
    }
}

const SECRET_PARAMETERS: &[&str] = &[
    "access_token",
    "api_key",
    "apikey",
    "auth",
    "auth_token",
    "client_secret",
    "code",
    "credential",
    "jwt",
    "key",
    "passwd",
    "password",
    "pwd",
    "secret",
    "session",
    "session_id",
    "sessionid",
    "sig",
    "signature",
    "token",
    "x-amz-credential",
    "x-amz-security-token",
    "x-amz-signature",
    "x-goog-credential",
    "x-goog-signature",
];

fn decoded_name(name: &str) -> Vec<u8> {
    let bytes = name.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|v| v as u8);
            if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                result.push((high * 16 + low).to_ascii_lowercase());
                i += 3;
                continue;
            }
        }
        result.push(bytes[i].to_ascii_lowercase());
        i += 1;
    }
    result
}

/// Apply `uri-sanitize/1`, preserving the bytes of retained URI components.
pub fn sanitize_source_uri(input: &str) -> String {
    if URI::try_from(input).is_err() {
        return input.to_owned();
    }

    let fragment_start = input.find('#').unwrap_or(input.len());
    let query_start = input[..fragment_start].find('?');
    let base_end = query_start.unwrap_or(fragment_start);
    let base = &input[..base_end];
    let scheme_end = base.find(':').expect("validated URI has a scheme");
    let mut result = String::with_capacity(input.len());
    if base[scheme_end + 1..].starts_with("//") {
        let authority_start = scheme_end + 3;
        let authority_end = base[authority_start..]
            .find('/')
            .map_or(base.len(), |i| authority_start + i);
        let authority = &base[authority_start..authority_end];
        if let Some(at) = authority.rfind('@') {
            result.push_str(&base[..authority_start]);
            result.push_str(&authority[at + 1..]);
            result.push_str(&base[authority_end..]);
        } else {
            result.push_str(base);
        }
    } else {
        result.push_str(base);
    }

    if let Some(start) = query_start {
        let retained: Vec<&str> = input[start + 1..fragment_start]
            .split('&')
            .filter(|parameter| {
                let name = parameter.split('=').next().unwrap_or_default();
                let decoded = decoded_name(name);
                !SECRET_PARAMETERS
                    .iter()
                    .any(|secret| decoded == secret.as_bytes())
            })
            .collect();
        if !(retained.is_empty() || retained.len() == 1 && retained[0].is_empty()) {
            result.push('?');
            result.push_str(&retained.join("&"));
        }
    }
    result.push_str(&input[fragment_start..]);
    result
}

#[cfg(test)]
mod tests {
    use super::{extract_whole, sanitize_source_uri, SECRET_PARAMETERS};

    #[test]
    fn whole_file_preserves_bytes_and_relative_path() {
        let item = extract_whole(b"docs/file.bin", &[0, 255, 10]).unwrap();
        assert_eq!(item.bytes, [0, 255, 10]);
        assert_eq!(item.source_uri, "docs/file.bin");
        assert!(item.license.is_empty());
    }

    #[test]
    fn removes_every_secret_parameter() {
        for name in SECRET_PARAMETERS {
            let uri = format!(
                "https://example.org/?{}=secret&keep=ok",
                name.to_ascii_uppercase()
            );
            assert_eq!(
                sanitize_source_uri(&uri),
                "https://example.org/?keep=ok",
                "{name}"
            );
        }
    }

    #[test]
    fn removes_credentials_and_encoded_secret_names() {
        assert_eq!(
            sanitize_source_uri(
                "https://user:pass@example.com/a?%54oKeN=abc&ok=1&API%5FKEY=z#frag"
            ),
            "https://example.com/a?ok=1#frag"
        );
    }

    #[test]
    fn preserves_relative_and_invalid_values() {
        for value in [
            "folder/file?token=x",
            "https://host/%xx?token=x",
            "not a uri",
        ] {
            assert_eq!(sanitize_source_uri(value), value);
        }
    }

    #[test]
    fn preserves_nonsecret_bytes_and_drops_empty_query() {
        assert_eq!(sanitize_source_uri("mailto:x@y?token=a#F"), "mailto:x@y#F");
        assert_eq!(
            sanitize_source_uri("https://h/p?x=%2f&x=2#F"),
            "https://h/p?x=%2f&x=2#F"
        );
        assert_eq!(sanitize_source_uri("https://h/p?"), "https://h/p");
    }
}
