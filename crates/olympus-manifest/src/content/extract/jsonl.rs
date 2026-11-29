// SPDX-License-Identifier: Apache-2.0

//! `jsonl/field` v1 extraction.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use super::{sanitize_source_uri, ExtractedItem};
use crate::content::error::ContentError;

/// The name [`ExtractionRejection`] had when only `jsonl/field` could reject.
pub type JsonlRejection = ExtractionRejection;

/// JSON pointers selecting content and optional occurrence metadata.
#[derive(Debug, Clone)]
pub struct JsonlFields {
    /// Pointer to the string containing item content.
    pub field: String,
    /// Optional pointer to the source URI.
    pub uri_field: Option<String>,
    /// Optional pointer to the license.
    pub license_field: Option<String>,
}

/// Why a stored file, a JSONL line or extraction parameters were rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractionRejection {
    /// A `file/whole` path is not valid UTF-8 (RFC §0a rule 3).
    NonUtf8Path,
    /// A profile pointer is not an RFC 6901 JSON pointer.
    InvalidPointer,
    /// The line is not valid UTF-8 or JSON, contains a duplicate key,
    /// contains an unpaired surrogate, or exceeds the nesting limit.
    InvalidJson,
    /// The line's root is not an object.
    NotObject,
    /// The selected content is missing or is not a string.
    MissingContent,
}

enum Value {
    Object(BTreeMap<String, Value>),
    Array(Vec<Value>),
    String(String),
    Other,
}

struct ObjectEntries(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for ObjectEntries {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor;
        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = ObjectEntries;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with unique keys")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut keys = HashSet::new();
                let mut entries = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !keys.insert(key.clone()) {
                        return Err(de::Error::custom("duplicate object key"));
                    }
                    entries.push((key, map.next_value()?));
                }
                Ok(ObjectEntries(entries))
            }
        }
        deserializer.deserialize_map(ObjectVisitor)
    }
}

fn parse_value(raw: &RawValue, depth: usize) -> Result<Value, JsonlRejection> {
    let s = raw.get().trim_start();
    match s.as_bytes().first() {
        Some(b'{') => {
            if depth == 128 {
                return Err(JsonlRejection::InvalidJson);
            }
            let entries: ObjectEntries =
                serde_json::from_str(s).map_err(|_| JsonlRejection::InvalidJson)?;
            let mut object = BTreeMap::new();
            for (key, value) in entries.0 {
                object.insert(key, parse_value(&value, depth + 1)?);
            }
            Ok(Value::Object(object))
        }
        Some(b'[') => {
            if depth == 128 {
                return Err(JsonlRejection::InvalidJson);
            }
            let entries: Vec<Box<RawValue>> =
                serde_json::from_str(s).map_err(|_| JsonlRejection::InvalidJson)?;
            let values = entries
                .iter()
                .map(|v| parse_value(v, depth + 1))
                .collect::<Result<_, _>>()?;
            Ok(Value::Array(values))
        }
        Some(b'"') => serde_json::from_str(s)
            .map(Value::String)
            .map_err(|_| JsonlRejection::InvalidJson),
        Some(_) => Ok(Value::Other),
        None => Err(JsonlRejection::InvalidJson),
    }
}

fn pointer_tokens(pointer: &str) -> Result<Vec<String>, JsonlRejection> {
    if pointer.is_empty() {
        return Ok(Vec::new());
    }
    let Some(pointer) = pointer.strip_prefix('/') else {
        return Err(JsonlRejection::InvalidPointer);
    };
    pointer
        .split('/')
        .map(|part| {
            let mut token = String::new();
            let mut chars = part.chars();
            while let Some(c) = chars.next() {
                if c != '~' {
                    token.push(c);
                } else {
                    token.push(match chars.next() {
                        Some('0') => '~',
                        Some('1') => '/',
                        _ => return Err(JsonlRejection::InvalidPointer),
                    });
                }
            }
            Ok(token)
        })
        .collect()
}

/// The `jsonl/field` v1 parameter rules: `field`, optionally `uri_field` and
/// `license_field`, each an RFC 6901 pointer.
pub(super) fn check_params(params: &[(String, String)]) -> Result<(), ContentError> {
    let invalid = |why| Err(ContentError::InvalidExtractionParams(why));
    for (name, value) in params {
        if !matches!(name.as_str(), "field" | "uri_field" | "license_field") {
            return invalid("jsonl/field v1 takes only field, uri_field and license_field");
        }
        if pointer_tokens(value).is_err() {
            return invalid("jsonl/field v1 parameters must be RFC 6901 pointers");
        }
    }
    if !params.iter().any(|(name, _)| name == "field") {
        return invalid("jsonl/field v1 requires field");
    }
    Ok(())
}

fn lookup<'a>(root: &'a Value, tokens: &[String]) -> Option<&'a str> {
    let mut current = root;
    for token in tokens {
        current = match current {
            Value::Object(map) => map.get(token)?,
            Value::Array(values) => {
                if token.is_empty()
                    || (token.len() > 1 && token.starts_with('0'))
                    || !token.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                values.get(token.parse::<usize>().ok()?)?
            }
            _ => return None,
        };
    }
    match current {
        Value::String(s) => Some(s),
        _ => None,
    }
}

/// Extract each JSONL line, returning one result per line. A terminal LF
/// produces no extra line. Invalid pointers reject the profile before parsing.
pub fn extract_jsonl(
    input: &[u8],
    fields: &JsonlFields,
) -> Result<Vec<Result<ExtractedItem, JsonlRejection>>, JsonlRejection> {
    let field = pointer_tokens(&fields.field)?;
    let uri = fields
        .uri_field
        .as_deref()
        .map(pointer_tokens)
        .transpose()?;
    let license = fields
        .license_field
        .as_deref()
        .map(pointer_tokens)
        .transpose()?;
    let mut lines: Vec<&[u8]> = input.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    Ok(lines
        .into_iter()
        .map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let raw: Box<RawValue> =
                serde_json::from_slice(line).map_err(|_| JsonlRejection::InvalidJson)?;
            let value = parse_value(&raw, 0)?;
            if !matches!(value, Value::Object(_)) {
                return Err(JsonlRejection::NotObject);
            }
            let bytes = lookup(&value, &field)
                .ok_or(JsonlRejection::MissingContent)?
                .as_bytes()
                .to_vec();
            let source_uri = uri.as_deref().and_then(|p| lookup(&value, p)).unwrap_or("");
            let license = license
                .as_deref()
                .and_then(|p| lookup(&value, p))
                .unwrap_or("");
            Ok(ExtractedItem {
                bytes,
                source_uri: sanitize_source_uri(source_uri),
                license: license.to_owned(),
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> JsonlFields {
        JsonlFields {
            field: "/body/text".into(),
            uri_field: Some("/uri".into()),
            license_field: None,
        }
    }

    #[test]
    fn extracts_and_sanitizes_with_line_accounting() {
        let input =
            b"{\"body\":{\"text\":\"hello\"},\"uri\":\"https://u:p@h/?token=x&ok=1\"}\r\n\n{}\n";
        let results = extract_jsonl(input, &fields()).unwrap();
        assert_eq!(results.len(), 3);
        let first = results[0].as_ref().unwrap();
        assert_eq!(first.bytes, b"hello");
        assert_eq!(first.source_uri, "https://h/?ok=1");
        assert_eq!(results[1], Err(JsonlRejection::InvalidJson));
        assert_eq!(results[2], Err(JsonlRejection::MissingContent));
    }

    #[test]
    fn rejects_duplicate_keys_and_unpaired_surrogates_even_in_unused_fields() {
        for line in [
            r#"{"body":{"text":"x"},"unused":{"a":1,"a":2}}"#,
            r#"{"body":{"text":"x"},"unused":"\ud800"}"#,
        ] {
            assert_eq!(
                extract_jsonl(line.as_bytes(), &fields()).unwrap()[0],
                Err(JsonlRejection::InvalidJson)
            );
        }
    }

    #[test]
    fn accepts_large_json_numbers_without_converting_them() {
        let line = br#"{"body":{"text":"x"},"large":1e999999}"#;
        assert_eq!(
            extract_jsonl(line, &fields()).unwrap()[0]
                .as_ref()
                .unwrap()
                .bytes,
            b"x"
        );
    }

    #[test]
    fn validates_pointer_escapes_and_array_indices() {
        let mut profile = fields();
        profile.field = "/a~1b/0".into();
        assert_eq!(
            extract_jsonl(br#"{"a/b":["yes"]}"#, &profile).unwrap()[0]
                .as_ref()
                .unwrap()
                .bytes,
            b"yes"
        );
        profile.field = "/a~2b".into();
        assert_eq!(
            extract_jsonl(b"{}", &profile),
            Err(JsonlRejection::InvalidPointer)
        );
    }

    #[test]
    fn nesting_limit_counts_root_and_rejects_excess() {
        let make_line = |depth: usize| {
            format!(
                "{{\"body\":{{\"text\":\"x\"}},\"nested\":{}0{}}}",
                "[".repeat(depth),
                "]".repeat(depth)
            )
        };
        let accepted = make_line(127);
        let rejected = make_line(128);
        assert!(extract_jsonl(accepted.as_bytes(), &fields()).unwrap()[0].is_ok());
        assert_eq!(
            extract_jsonl(rejected.as_bytes(), &fields()).unwrap()[0],
            Err(JsonlRejection::InvalidJson)
        );
    }
}
