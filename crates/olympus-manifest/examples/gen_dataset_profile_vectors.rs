// SPDX-License-Identifier: Apache-2.0

//! Generate the dataset profile conformance vectors (RFC-0000 §0a rule 1).
//! Run with:
//! cargo run -p olympus-manifest --example gen_dataset_profile_vectors > verifiers/test_vectors/dataset_profile_vectors.json
//!
//! Expected outputs and rejections are written out here by hand, from the
//! profile definitions, and asserted against the implementation before
//! anything is printed. The exceptions are the MinHash bytes and band keys,
//! which only an implementation can compute; their normalized text and segment
//! counts are still written by hand.
//!
//! Every negative case names the rule it violates and carries a control that
//! differs in the offending detail and is accepted, so a coarse rejection such
//! as `InvalidJson` is still tied to that one rule.

use olympus_manifest::content::{
    canon::CanonProfile,
    error::ContentError,
    extract::{
        check_extraction_entry, extract_jsonl, extract_whole, ExtractedItem, ExtractionRejection,
        JsonlFields,
    },
    fingerprint::normalize_text,
    similarity::band_keys,
    version::{extraction_table_bytes, ExtractionEntry, FpProfileEntry},
    FpProfile,
};
use serde_json::{json, Map, Value};

fn item_json(item: &ExtractedItem) -> Value {
    json!({
        "bytes": hex::encode(&item.bytes),
        "source_uri": item.source_uri,
        "license": item.license,
    })
}

fn set(kind: &str, id: &str, positive: Vec<Value>, negative: Vec<Value>) -> Value {
    json!({
        "kind": kind,
        "id": id,
        "version": 1,
        "positive": positive,
        "negative": negative,
    })
}

/// Parameter `(name, value)` pairs of one extraction-table row.
type RowParams<'a> = &'a [(&'a str, &'a str)];

/// Add the table rows a profile accepts and rejects to its set. A row is
/// rejected at one of two stages: `profile` (the definition does not allow its
/// parameters) or `table` (§5 cannot encode it, although the profile check
/// passes).
fn with_rows(
    mut set: Value,
    accepted: &[RowParams<'_>],
    rejected: &[(&str, &str, RowParams<'_>, &str)],
    unencodable: &[(&str, &str, RowParams<'_>, &str)],
) -> Value {
    let id = set["id"].as_str().expect("id").to_owned();
    let entry = |params: RowParams<'_>| ExtractionEntry {
        id: id.clone(),
        version: 1,
        implementation_id: "generator=1".into(),
        params: params.iter().map(|&(k, v)| (k.into(), v.into())).collect(),
    };
    let accepted: Vec<Value> = accepted
        .iter()
        .map(|&params| {
            let row = entry(params);
            check_extraction_entry(&row).expect("accepted row");
            extraction_table_bytes(&[row]).expect("accepted row encodes");
            json!({ "params": params })
        })
        .collect();
    let case = |stage: &str, name: &str, rule: &str, params: RowParams<'_>, error: &str| {
        json!({
            "name": name,
            "rule": rule,
            "stage": stage,
            "params": params,
            "error": error,
        })
    };
    let mut cases: Vec<Value> = rejected
        .iter()
        .map(|&(name, rule, params, why)| {
            let error = format!("InvalidExtractionParams({why:?})");
            let got = check_extraction_entry(&entry(params)).expect_err(name);
            assert_eq!(format!("{got:?}"), error, "{name}");
            case("profile", name, rule, params, &error)
        })
        .collect();
    cases.extend(unencodable.iter().map(|&(name, rule, params, error)| {
        let row = entry(params);
        check_extraction_entry(&row).expect(name);
        let got = extraction_table_bytes(&[row]).expect_err(name);
        assert_eq!(format!("{got:?}"), error, "{name}");
        case("table", name, rule, params, error)
    }));
    set["accepted_rows"] = accepted.into();
    set["rejected_rows"] = cases.into();
    set
}

// ---------------------------------------------------------------------------
// file/whole v1
// ---------------------------------------------------------------------------

/// The `uri-sanitize/1` list, copied from RFC §2 rather than the code.
const SECRET_PARAMETERS: [&str; 25] = [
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

/// `(name, input, expected)` cases for `uri-sanitize/1`.
fn sanitize_cases() -> Vec<(String, String, String)> {
    let fixed = [
        ("relative-path", "docs/file.bin", "docs/file.bin"),
        (
            "relative-path-with-query-kept",
            "folder/file?token=x",
            "folder/file?token=x",
        ),
        ("not-a-uri-kept", "not a uri", "not a uri"),
        (
            "invalid-percent-escape-kept",
            "https://host/%xx?token=x",
            "https://host/%xx?token=x",
        ),
        (
            "non-ascii-path-not-normalized",
            "docs/cafe\u{301}.txt",
            "docs/cafe\u{301}.txt",
        ),
        (
            "userinfo-removed",
            "https://user:pass@example.com/a",
            "https://example.com/a",
        ),
        (
            "userinfo-without-password-removed",
            "ftp://user@example.com:21/a",
            "ftp://example.com:21/a",
        ),
        (
            "userinfo-removed-from-ipv6-authority",
            "https://u:p@[2001:db8::1]:8443/a?ok=1",
            "https://[2001:db8::1]:8443/a?ok=1",
        ),
        (
            "at-sign-outside-authority-kept",
            "https://example.com/a@b?x=c@d",
            "https://example.com/a@b?x=c@d",
        ),
        (
            "scheme-and-host-case-kept",
            "HTTPS://User@Example.COM/A?Keep=V",
            "HTTPS://Example.COM/A?Keep=V",
        ),
        (
            "order-and-spelling-of-kept-parameters",
            "https://h/p?b=%2F&token=1&a=%2f&a=2",
            "https://h/p?b=%2F&a=%2f&a=2",
        ),
        (
            "parameter-without-equals-removed",
            "https://h/p?token&x",
            "https://h/p?x",
        ),
        (
            "value-containing-equals",
            "https://h/p?sig=a=b&x=c=d",
            "https://h/p?x=c=d",
        ),
        (
            "all-parameters-removed-drops-question-mark",
            "https://h/p?token=1&key=2",
            "https://h/p",
        ),
        ("empty-query-dropped", "https://h/p?", "https://h/p"),
        (
            "empty-parameter-kept-between-others",
            "https://h/p?a&&b",
            "https://h/p?a&&b",
        ),
        (
            "fragment-kept",
            "https://h/p?token=1#access_token=2",
            "https://h/p#access_token=2",
        ),
        (
            "question-mark-in-fragment-is-not-a-query",
            "https://h/p#f?token=1",
            "https://h/p#f?token=1",
        ),
        ("no-authority-uri", "mailto:x@y?token=a#F", "mailto:x@y#F"),
        (
            "longer-name-kept",
            "https://h/p?tokens=1&my_key=2",
            "https://h/p?tokens=1&my_key=2",
        ),
        (
            "double-percent-encoding-decoded-once",
            "https://h/p?%2574oken=1",
            "https://h/p?%2574oken=1",
        ),
        (
            "plus-is-not-decoded",
            "https://h/p?api+key=1",
            "https://h/p?api+key=1",
        ),
        (
            "semicolon-does-not-split",
            "https://h/p?a=1;token=2",
            "https://h/p?a=1;token=2",
        ),
    ];
    let mut cases: Vec<(String, String, String)> = fixed
        .into_iter()
        .map(|(n, i, o)| (n.into(), i.into(), o.into()))
        .collect();
    for name in SECRET_PARAMETERS {
        let upper = name.to_ascii_uppercase();
        // The first character percent-encoded, the rest as listed.
        let encoded = format!("%{:02X}{}", upper.as_bytes()[0], &name[1..]);
        cases.push((
            format!("secret-parameter-{name}"),
            format!("https://user:pw@example.org/p?{name}=1&keep=%2f&{upper}=2&{encoded}=3&z#frag"),
            "https://example.org/p?keep=%2f&z#frag".into(),
        ));
    }
    cases
}

fn file_whole() -> Value {
    let positive_case = |name: &str, path: &str, contents: &[u8], uri: &str| {
        let item = extract_whole(path.as_bytes(), contents).expect(name);
        let expected = ExtractedItem {
            bytes: contents.to_vec(),
            source_uri: uri.into(),
            license: String::new(),
        };
        assert_eq!(item, expected, "{name}");
        json!({
            "name": name,
            "path": hex::encode(path),
            "contents": hex::encode(contents),
            "item": item_json(&item),
        })
    };
    let mut positive = vec![
        positive_case("empty-file", "empty", b"", "empty"),
        positive_case(
            "contents-unchanged",
            "bin/all",
            b"\xef\xbb\xbfa\r\n\x00\xff",
            "bin/all",
        ),
    ];
    for (name, input, expected) in sanitize_cases() {
        positive.push(positive_case(&name, &input, b"x", &expected));
    }
    let negative = [
        ("lone-continuation-byte", &b"a/\x80"[..]),
        ("invalid-byte", b"a/\xff"),
        ("truncated-sequence", b"a/\xc3"),
        ("encoded-surrogate", b"a/\xed\xa0\x80"),
        ("overlong-slash", b"a\xc0\xaf"),
    ]
    .into_iter()
    .map(|(name, path)| {
        let err = extract_whole(path, b"x").expect_err(name);
        assert_eq!(format!("{err:?}"), "NonUtf8Path", "{name}");
        let control = "a/\u{e9}";
        extract_whole(control.as_bytes(), b"x").expect(name);
        json!({
            "name": name,
            "rule": "path-not-utf8",
            "path": hex::encode(path),
            "contents": hex::encode(b"x"),
            "error": "NonUtf8Path",
            "control_path": hex::encode(control),
        })
    })
    .collect();
    with_rows(
        set("extraction", "file/whole", positive, negative),
        &[&[]],
        &[(
            "any-parameter",
            "unknown-parameter",
            &[("field", "/t")],
            "file/whole v1 takes no parameters",
        )],
        &[],
    )
}

// ---------------------------------------------------------------------------
// jsonl/field v1
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Params {
    field: &'static str,
    uri_field: Option<&'static str>,
    license_field: Option<&'static str>,
}

const TEXT: Params = Params {
    field: "/t",
    uri_field: None,
    license_field: None,
};

const FULL: Params = Params {
    field: "/t",
    uri_field: Some("/u"),
    license_field: Some("/l"),
};

const fn field(field: &'static str) -> Params {
    Params {
        field,
        uri_field: None,
        license_field: None,
    }
}

impl Params {
    fn fields(self) -> JsonlFields {
        JsonlFields {
            field: self.field.into(),
            uri_field: self.uri_field.map(Into::into),
            license_field: self.license_field.map(Into::into),
        }
    }

    /// Absent optional parameters are omitted (RFC §0a rule 4).
    fn json(self) -> Value {
        let mut m = Map::new();
        m.insert("field".into(), self.field.into());
        if let Some(v) = self.uri_field {
            m.insert("uri_field".into(), v.into());
        }
        if let Some(v) = self.license_field {
            m.insert("license_field".into(), v.into());
        }
        Value::Object(m)
    }
}

/// An expected line: `Ok((item, uri, license))` or the rejection's name.
type Line<'a> = Result<(&'a str, &'a str, &'a str), &'a str>;

/// Assert every line against its hand-written expectation, and record it.
fn expect_lines(
    name: &str,
    got: &[Result<ExtractedItem, ExtractionRejection>],
    expected: &[Line<'_>],
) -> Vec<Value> {
    assert_eq!(got.len(), expected.len(), "{name}: line count");
    got.iter()
        .zip(expected)
        .map(|(got, want)| match (got, want) {
            (Ok(item), Ok((bytes, uri, license))) => {
                assert_eq!(item.bytes, bytes.as_bytes(), "{name}");
                assert_eq!(item.source_uri, *uri, "{name}");
                assert_eq!(item.license, *license, "{name}");
                item_json(item)
            }
            (Err(e), Err(want)) => {
                assert_eq!(&format!("{e:?}"), want, "{name}");
                json!({ "error": want })
            }
            _ => panic!("{name}: got {got:?}, want {want:?}"),
        })
        .collect()
}

fn jsonl_positive(name: &str, params: Params, input: &[u8], expected: &[Line<'_>]) -> Value {
    let got = extract_jsonl(input, &params.fields()).expect(name);
    json!({
        "name": name,
        "params": params.json(),
        "input": hex::encode(input),
        "lines": expect_lines(name, &got, expected),
    })
}

/// A single-line input whose line is rejected.
fn jsonl_bad_line(name: &str, rule: &str, error: &str, input: &[u8], control: &[u8]) -> Value {
    let rejected = Rejected::Line(&[Err(error)]);
    jsonl_bad(name, rule, error, TEXT, input, rejected, TEXT, control)
}

/// Where a negative case is rejected.
enum Rejected<'a> {
    /// The parameters, before any line is read.
    Params,
    /// One line; every line's expected result is listed.
    Line(&'a [Line<'a>]),
}

#[allow(clippy::too_many_arguments)]
fn jsonl_bad(
    name: &str,
    rule: &str,
    error: &str,
    params: Params,
    input: &[u8],
    rejected: Rejected<'_>,
    control_params: Params,
    control: &[u8],
) -> Value {
    let got = extract_jsonl(input, &params.fields());
    // `lines` is null when the parameters are rejected.
    let lines = match rejected {
        Rejected::Params => {
            assert_eq!(format!("{:?}", got.expect_err(name)), error, "{name}");
            None
        }
        Rejected::Line(expected) => {
            let errors: Vec<&str> = expected.iter().filter_map(|l| l.err()).collect();
            assert_eq!(errors, [error], "{name}: exactly one rejected line");
            Some(expect_lines(name, &got.expect(name), expected))
        }
    };
    let accepted = extract_jsonl(control, &control_params.fields()).expect(name);
    assert!(
        !accepted.is_empty() && accepted.iter().all(Result::is_ok),
        "{name}: control {accepted:?}"
    );
    json!({
        "name": name,
        "rule": rule,
        "params": params.json(),
        "input": hex::encode(input),
        "lines": lines,
        "error": error,
        "control_params": control_params.json(),
        "control_input": hex::encode(control),
    })
}

/// `{"t":"x","n":[[…0…]]}` with `arrays` nested arrays under the root object.
fn nested_arrays(arrays: usize) -> Vec<u8> {
    format!(
        "{{\"t\":\"x\",\"n\":{}0{}}}",
        "[".repeat(arrays),
        "]".repeat(arrays)
    )
    .into_bytes()
}

/// A line of `objects` nested objects, the root included.
fn nested_objects(objects: usize) -> Vec<u8> {
    let inner = objects - 1;
    format!(
        "{{\"t\":\"x\",\"n\":{}0{}}}",
        "{\"n\":".repeat(inner),
        "}".repeat(inner)
    )
    .into_bytes()
}

fn jsonl_field() -> Value {
    let ok = |t: &'static str| -> Line<'static> { Ok((t, "", "")) };
    let positive = vec![
        jsonl_positive(
            "uri-and-license",
            FULL,
            br#"{"t":"hello","u":"https://u:p@h/?token=x&ok=1","l":"CC0-1.0"}"#,
            &[Ok(("hello", "https://h/?ok=1", "CC0-1.0"))],
        ),
        jsonl_positive(
            "absent-optional-values-are-empty",
            FULL,
            br#"{"t":"x"}"#,
            &[ok("x")],
        ),
        jsonl_positive(
            "non-string-optional-values-are-empty",
            FULL,
            br#"{"t":"x","u":7,"l":["a"]}"#,
            &[ok("x")],
        ),
        jsonl_positive(
            "relative-source-uri-kept",
            FULL,
            br#"{"t":"x","u":"a/b?token=1","l":""}"#,
            &[Ok(("x", "a/b?token=1", ""))],
        ),
        jsonl_positive("empty-input-has-no-lines", TEXT, b"", &[]),
        jsonl_positive(
            "one-trailing-empty-line-ignored",
            TEXT,
            b"{\"t\":\"a\"}\n{\"t\":\"b\"}\n",
            &[ok("a"), ok("b")],
        ),
        jsonl_positive(
            "last-line-without-lf",
            TEXT,
            b"{\"t\":\"a\"}\n{\"t\":\"b\"}",
            &[ok("a"), ok("b")],
        ),
        jsonl_positive(
            "one-trailing-cr-removed",
            TEXT,
            b"{\"t\":\"a\"}\r\n{\"t\":\"b\"}\r",
            &[ok("a"), ok("b")],
        ),
        jsonl_positive(
            "further-cr-is-json-whitespace",
            TEXT,
            b" \t{\"t\":\"a\"}\r\r\n",
            &[ok("a")],
        ),
        jsonl_positive(
            "rejected-lines-are-reported-in-place",
            TEXT,
            b"{\"t\":\"a\"}\n\n[]\n{}\n{\"t\":\"b\"}\n",
            &[
                ok("a"),
                Err("InvalidJson"),
                Err("NotObject"),
                Err("MissingContent"),
                ok("b"),
            ],
        ),
        jsonl_positive(
            "item-is-not-normalized",
            TEXT,
            "{\"t\":\"\u{feff}e\u{301}\\r\\n \"}".as_bytes(),
            &[ok("\u{feff}e\u{301}\r\n ")],
        ),
        jsonl_positive(
            "escapes-and-surrogate-pair-decoded",
            TEXT,
            br#"{"t":"\u0041\ud83d\ude00\t\/"}"#,
            &[ok("A\u{1f600}\t/")],
        ),
        jsonl_positive("empty-string-item", TEXT, br#"{"t":""}"#, &[ok("")]),
        jsonl_positive(
            "pointer-escapes",
            field("/a~1b/m~0n/~01"),
            br#"{"a/b":{"m~n":{"~1":"v"}}}"#,
            &[ok("v")],
        ),
        jsonl_positive(
            "pointer-array-index",
            field("/a/0/10"),
            br#"{"a":[[0,1,2,3,4,5,6,7,8,9,"ten"]]}"#,
            &[ok("ten")],
        ),
        jsonl_positive(
            "pointer-empty-token",
            field("/"),
            br#"{"":"v"}"#,
            &[ok("v")],
        ),
        jsonl_positive(
            "pointer-numeric-object-key",
            field("/01"),
            br#"{"01":"v"}"#,
            &[ok("v")],
        ),
        jsonl_positive(
            "numbers-are-not-converted",
            TEXT,
            br#"{"t":"x","n":1e999999,"m":123456789012345678901234567890}"#,
            &[ok("x")],
        ),
        jsonl_positive(
            "same-key-in-sibling-objects",
            TEXT,
            br#"{"t":"x","a":{"k":1},"b":[{"k":2},{"k":3}]}"#,
            &[ok("x")],
        ),
        jsonl_positive(
            "nesting-128-arrays-under-limit",
            TEXT,
            &nested_arrays(127),
            &[ok("x")],
        ),
        jsonl_positive(
            "nesting-128-objects-under-limit",
            TEXT,
            &nested_objects(128),
            &[ok("x")],
        ),
    ];

    let control: &[u8] = br#"{"t":"x"}"#;
    let mut negative = Vec::new();
    for (name, input, lines, control_input) in [
        (
            "interior-empty-line",
            &b"{\"t\":\"a\"}\n\n{\"t\":\"b\"}\n"[..],
            &[ok("a"), Err("InvalidJson"), ok("b")][..],
            &b"{\"t\":\"a\"}\n{\"t\":\"b\"}\n"[..],
        ),
        (
            "second-trailing-empty-line",
            b"{\"t\":\"a\"}\n\n",
            &[ok("a"), Err("InvalidJson")],
            b"{\"t\":\"a\"}\n",
        ),
        (
            "cr-only-line",
            b"{\"t\":\"a\"}\n\r\n",
            &[ok("a"), Err("InvalidJson")],
            b"{\"t\":\"a\"}\r\n",
        ),
    ] {
        negative.push(jsonl_bad(
            name,
            "empty-line",
            "InvalidJson",
            TEXT,
            input,
            Rejected::Line(lines),
            TEXT,
            control_input,
        ));
    }
    for (name, rule, input, control) in [
        (
            "invalid-utf8-in-content",
            "invalid-utf8",
            &b"{\"t\":\"\xff\"}"[..],
            control,
        ),
        (
            "invalid-utf8-in-unused-field",
            "invalid-utf8",
            b"{\"t\":\"x\",\"n\":\"\xed\xa0\x80\"}",
            b"{\"t\":\"x\",\"n\":\"y\"}",
        ),
        ("truncated-object", "invalid-json", b"{\"t\":\"x\"", control),
        ("trailing-comma", "invalid-json", b"{\"t\":\"x\",}", control),
        (
            "trailing-data",
            "invalid-json",
            b"{\"t\":\"x\"} {}",
            control,
        ),
        (
            "leading-bom",
            "invalid-json",
            b"\xef\xbb\xbf{\"t\":\"x\"}",
            control,
        ),
        (
            "nan-literal",
            "invalid-json",
            b"{\"t\":\"x\",\"n\":NaN}",
            b"{\"t\":\"x\",\"n\":0}",
        ),
        (
            "raw-control-character-in-string",
            "invalid-json",
            b"{\"t\":\"a\tb\"}",
            b"{\"t\":\"a\\tb\"}",
        ),
        (
            "duplicate-content-key",
            "duplicate-key",
            br#"{"t":"x","t":"y"}"#,
            control,
        ),
        (
            "duplicate-nested-key",
            "duplicate-key",
            br#"{"t":"x","n":{"a":1,"a":2}}"#,
            br#"{"t":"x","n":{"a":1,"b":2}}"#,
        ),
        (
            "duplicate-key-inside-array",
            "duplicate-key",
            br#"{"t":"x","n":[0,{"a":1,"a":1}]}"#,
            br#"{"t":"x","n":[0,{"a":1,"b":1}]}"#,
        ),
        (
            "duplicate-key-after-unescaping",
            "duplicate-key",
            br#"{"t":"x","a":1,"\u0061":2}"#,
            br#"{"t":"x","a":1,"\u0062":2}"#,
        ),
        (
            "lone-high-surrogate",
            "unpaired-surrogate",
            br#"{"t":"\ud800"}"#,
            br#"{"t":"\ud800\udc00"}"#,
        ),
        (
            "lone-low-surrogate",
            "unpaired-surrogate",
            br#"{"t":"x","n":"\udfff"}"#,
            br#"{"t":"x","n":"\ue000"}"#,
        ),
        (
            "high-surrogate-before-non-surrogate",
            "unpaired-surrogate",
            br#"{"t":"x","n":"\ud800\u0041"}"#,
            br#"{"t":"x","n":"\ud800\udc41"}"#,
        ),
        (
            "surrogate-in-key",
            "unpaired-surrogate",
            br#"{"t":"x","\ud800":1}"#,
            br#"{"t":"x","\ud7ff":1}"#,
        ),
    ] {
        negative.push(jsonl_bad_line(name, rule, "InvalidJson", input, control));
    }
    negative.push(jsonl_bad_line(
        "129-nested-arrays",
        "nesting-too-deep",
        "InvalidJson",
        &nested_arrays(128),
        &nested_arrays(127),
    ));
    negative.push(jsonl_bad_line(
        "129-nested-objects",
        "nesting-too-deep",
        "InvalidJson",
        &nested_objects(129),
        &nested_objects(128),
    ));
    for (name, input) in [
        ("root-array", &br#"["x"]"#[..]),
        ("root-string", br#""x""#),
        ("root-number", b"1"),
        ("root-null", b"null"),
        ("root-boolean", b"true"),
    ] {
        negative.push(jsonl_bad_line(
            name,
            "not-an-object",
            "NotObject",
            input,
            control,
        ));
    }
    for (name, rule, input) in [
        ("field-absent", "content-absent", &br#"{"T":"x"}"#[..]),
        ("content-number", "content-not-string", br#"{"t":1}"#),
        ("content-null", "content-not-string", br#"{"t":null}"#),
        ("content-boolean", "content-not-string", br#"{"t":false}"#),
        ("content-array", "content-not-string", br#"{"t":["x"]}"#),
        (
            "content-object",
            "content-not-string",
            br#"{"t":{"t":"x"}}"#,
        ),
    ] {
        negative.push(jsonl_bad_line(name, rule, "MissingContent", input, control));
    }
    for (name, pointer, input, control_pointer) in [
        (
            "array-index-leading-zero",
            "/a/01",
            &br#"{"a":["x","y"]}"#[..],
            "/a/1",
        ),
        (
            "array-index-past-end",
            "/a/2",
            br#"{"a":["x","y"]}"#,
            "/a/1",
        ),
        ("array-index-dash", "/a/-", br#"{"a":["x"]}"#, "/a/0"),
        ("array-index-signed", "/a/+0", br#"{"a":["x"]}"#, "/a/0"),
        ("array-index-empty", "/a/", br#"{"a":["x"]}"#, "/a/0"),
        ("pointer-through-string", "/a/0", br#"{"a":"x"}"#, "/a"),
    ] {
        negative.push(jsonl_bad(
            name,
            "content-absent",
            "MissingContent",
            field(pointer),
            input,
            Rejected::Line(&[Err("MissingContent")]),
            field(control_pointer),
            input,
        ));
    }
    for (name, bad) in [
        ("field-without-slash", field("t")),
        ("field-unknown-escape", field("/t~2")),
        ("field-trailing-tilde", field("/t~")),
        (
            "uri-field-without-slash",
            Params {
                uri_field: Some("u"),
                ..FULL
            },
        ),
        (
            "license-field-unknown-escape",
            Params {
                license_field: Some("/~x"),
                ..FULL
            },
        ),
    ] {
        let control_params = if name.starts_with("field") {
            TEXT
        } else {
            FULL
        };
        negative.push(jsonl_bad(
            name,
            "invalid-pointer",
            "InvalidPointer",
            bad,
            control,
            Rejected::Params,
            control_params,
            control,
        ));
    }
    // `uri-sanitize/1` is part of this profile's definition too (RFC §2).
    let mut positive = positive;
    for (name, input, expected) in sanitize_cases() {
        let line = json!({ "t": "x", "u": input }).to_string();
        positive.push(jsonl_positive(
            &format!("source-uri-{name}"),
            FULL,
            line.as_bytes(),
            &[Ok(("x", &expected, ""))],
        ));
    }
    const UNKNOWN: &str = "jsonl/field v1 takes only field, uri_field and license_field";
    const REQUIRED: &str = "jsonl/field v1 requires field";
    const POINTER: &str = "jsonl/field v1 parameters must be RFC 6901 pointers";
    with_rows(
        set("extraction", "jsonl/field", positive, negative),
        &[
            &[("field", "/t")],
            &[("field", "/a~1b/0"), ("uri_field", "/u")],
            &[
                ("field", "/t"),
                ("license_field", "/l"),
                ("uri_field", "/u"),
            ],
        ],
        &[
            ("no-parameters", "field-required", &[], REQUIRED),
            (
                "only-optional-parameters",
                "field-required",
                &[("uri_field", "/u")],
                REQUIRED,
            ),
            (
                "extra-parameter",
                "unknown-parameter",
                &[("field", "/t"), ("encoding", "/e")],
                UNKNOWN,
            ),
            (
                "parameter-name-case",
                "unknown-parameter",
                &[("Field", "/t")],
                UNKNOWN,
            ),
            (
                "field-not-a-pointer",
                "invalid-pointer",
                &[("field", "t")],
                POINTER,
            ),
            (
                "license-field-bad-escape",
                "invalid-pointer",
                &[("field", "/t"), ("license_field", "/~2")],
                POINTER,
            ),
        ],
        &[
            (
                "repeated-field",
                "duplicate-parameter",
                &[("field", "/a"), ("field", "/b")],
                "DuplicateParam(\"field\")",
            ),
            (
                "empty-pointer-value",
                "empty-value",
                &[("field", "")],
                "EmptyField(\"param_value\")",
            ),
            (
                "pointer-not-nfc",
                "value-not-nfc",
                &[("field", "/e\u{301}")],
                "NotNfc(\"param_value\")",
            ),
        ],
    )
}

// ---------------------------------------------------------------------------
// Canonicalization profiles
// ---------------------------------------------------------------------------

fn canon_positive(profile: CanonProfile, name: &str, input: &[u8], output: &[u8]) -> Value {
    assert_eq!(profile.canonicalize(input).expect(name), output, "{name}");
    json!({ "name": name, "input": hex::encode(input), "output": hex::encode(output) })
}

fn bytes_raw() -> Value {
    let all: Vec<u8> = (0..=255).collect();
    let positive = [
        ("empty", &b""[..]),
        ("every-byte-value", &all),
        ("invalid-utf8-kept", b"a\xff\xc3"),
        ("bom-and-newlines-kept", b"\xef\xbb\xbfa\r\nb\rc"),
        ("decomposed-text-kept", "e\u{301}".as_bytes()),
    ]
    .into_iter()
    .map(|(name, input)| canon_positive(CanonProfile::BytesRaw, name, input, input))
    .collect();
    // The profile defines no rejection.
    set("canonicalization", "bytes/raw", positive, Vec::new())
}

fn text_utf8_nfc() -> Value {
    let profile = CanonProfile::TextUtf8Nfc;
    let positive = [
        ("empty", "", ""),
        ("ascii-unchanged", "A b\tC  \n", "A b\tC  \n"),
        ("only-bom", "\u{feff}", ""),
        ("one-leading-bom-stripped", "\u{feff}x", "x"),
        ("second-bom-kept", "\u{feff}\u{feff}x", "\u{feff}x"),
        ("interior-bom-kept", "x\u{feff}", "x\u{feff}"),
        ("crlf-to-lf", "a\r\nb\r\n", "a\nb\n"),
        ("lone-cr-to-lf", "a\rb\r", "a\nb\n"),
        ("cr-cr-lf", "a\r\r\nb", "a\n\nb"),
        ("lf-cr", "a\n\rb", "a\n\nb"),
        ("bom-then-crlf", "\u{feff}\r\n", "\n"),
        (
            "other-line-separators-kept",
            "a\u{b}\u{c}\u{85}\u{2028}\u{2029}b",
            "a\u{b}\u{c}\u{85}\u{2028}\u{2029}b",
        ),
        (
            "no-trim-case-or-whitespace-change",
            "  A \u{a0} z\t\0 ",
            "  A \u{a0} z\t\0 ",
        ),
        ("compose", "e\u{301}", "\u{e9}"),
        ("precomposed-unchanged", "\u{e9}", "\u{e9}"),
        ("singleton-angstrom", "\u{212b}", "\u{c5}"),
        ("singleton-ohm", "\u{2126}", "\u{3a9}"),
        ("composition-exclusion", "\u{958}", "\u{915}\u{93c}"),
        ("canonical-reordering", "q\u{307}\u{323}", "q\u{323}\u{307}"),
        ("hangul-composition", "\u{1100}\u{1161}\u{11a8}", "\u{ac01}"),
        (
            "compatibility-characters-kept",
            "\u{fb01}\u{ff21}\u{2460}\u{b2}",
            "\u{fb01}\u{ff21}\u{2460}\u{b2}",
        ),
        // Fails on a Unicode version before 16.0.
        ("unicode-16-composition", "\u{1611e}\u{1611e}", "\u{16121}"),
        // U+1ACF is a combining mark new in 17.0 (class 230), so it moves
        // after U+0323 (class 220) only under 17.0 data.
        (
            "unicode-17-reordering",
            "q\u{1acf}\u{323}",
            "q\u{323}\u{1acf}",
        ),
    ]
    .into_iter()
    .map(|(name, i, o)| canon_positive(profile, name, i.as_bytes(), o.as_bytes()))
    .collect();
    let negative = [
        ("invalid-byte", &b"a\xff"[..], &b"a\xc3\xbf"[..]),
        ("lone-continuation-byte", b"\x80", b"\xc2\x80"),
        ("truncated-sequence", b"a\xe2\x82", b"a\xe2\x82\xac"),
        ("overlong-two-bytes", b"\xc0\xaf", b"/"),
        ("overlong-three-bytes", b"\xe0\x80\xaf", b"\xe0\xa0\x80"),
        ("encoded-surrogate", b"\xed\xa0\x80", b"\xed\x9f\xbf"),
        ("above-u-10ffff", b"\xf4\x90\x80\x80", b"\xf4\x8f\xbf\xbf"),
        ("utf16-byte-order-mark", b"\xff\xfea\x00", b"a\x00"),
    ]
    .into_iter()
    .map(|(name, input, control)| {
        assert_eq!(
            profile.canonicalize(input),
            Err(ContentError::InvalidUtf8),
            "{name}"
        );
        profile.canonicalize(control).expect(name);
        json!({
            "name": name,
            "rule": "invalid-utf8",
            "input": hex::encode(input),
            "error": "InvalidUtf8",
            "control_input": hex::encode(control),
        })
    })
    .collect();
    set("canonicalization", "text/utf8-nfc", positive, negative)
}

// ---------------------------------------------------------------------------
// text/minhash-120 v1
// ---------------------------------------------------------------------------

/// `w0 w1 …`, `n` tokens.
fn words(n: usize) -> String {
    (0..n)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn fp_positive(
    name: &str,
    canon: CanonProfile,
    input: &str,
    normalized: &str,
    segments: usize,
) -> Value {
    let profile = FpProfile::text_minhash_120();
    let fingerprints = if profile.applies_to(canon) {
        assert_eq!(normalize_text(input), normalized, "{name}");
        profile.fingerprints(input.as_bytes()).expect(name)
    } else {
        Vec::new()
    };
    assert_eq!(fingerprints.len(), segments, "{name}: segments");
    let keys: Vec<Vec<String>> = fingerprints
        .iter()
        .map(|f| {
            band_keys(profile, f)
                .expect(name)
                .iter()
                .map(hex::encode)
                .collect()
        })
        .collect();
    let mut v = json!({
        "name": name,
        "canonicalization": { "id": canon.id(), "version": canon.version() },
        "input": hex::encode(input),
        "fingerprints": fingerprints.iter().map(hex::encode).collect::<Vec<_>>(),
    });
    // Normalization is only defined for items the profile applies to.
    if profile.applies_to(canon) {
        v["normalized"] = normalized.into();
    }
    // One vector pins the banding.
    if name == "five-tokens" {
        v["band_keys"] = json!(keys);
    }
    v
}

fn row_json(row: &FpProfileEntry) -> Value {
    json!({
        "id": row.id,
        "version": row.version,
        "bands": row.bands,
        "rows": row.rows,
        "threshold": row.threshold,
    })
}

fn text_minhash_120() -> Value {
    let text = CanonProfile::TextUtf8Nfc;
    let fixed = [
        ("empty", "", "", 0),
        ("no-letters-or-numbers", "!!! --- \u{1f600}", "", 0),
        ("four-tokens", "one two three four", "one two three four", 0),
        (
            "five-tokens",
            "one two three four five",
            "one two three four five",
            1,
        ),
        (
            "ascii-case-and-separator-runs",
            "  The Quick-Brown  FOX,\njumps_over 42!",
            "the quick brown fox jumps over 42",
            1,
        ),
        (
            "nfkc-compatibility",
            "\u{fb01}le \u{ff26}\u{ff55}\u{ff4c}\u{ff4c} \u{2460} x\u{b2} end",
            "file full 1 x2 end",
            1,
        ),
        // U+0130 folds to `i` + U+0307, a mark, which separates tokens.
        (
            "full-case-folding",
            "Stra\u{df}e MASSE \u{130}stanbul \u{39f}\u{394}\u{39f}\u{3a3} end",
            "strasse masse i stanbul \u{3bf}\u{3b4}\u{3bf}\u{3c3} end",
            1,
        ),
        (
            "uncomposed-marks-separate",
            "caf\u{e9} q\u{307}x one two",
            "caf\u{e9} q x one two",
            1,
        ),
        // Beria Erfe, new in Unicode 17.0: letters with a case folding.
        (
            "unicode-17-letters",
            "\u{16ea0}\u{16ea1} a b c d",
            "\u{16ebb}\u{16ebc} a b c d",
            1,
        ),
    ];
    let mut positive: Vec<Value> = fixed
        .into_iter()
        .map(|(name, i, n, s)| fp_positive(name, text, i, n, s))
        .collect();
    for (n, segments) in [(256, 1), (257, 2), (384, 2), (385, 3)] {
        let w = words(n);
        positive.push(fp_positive(&format!("{n}-tokens"), text, &w, &w, segments));
    }
    positive.push(fp_positive(
        "other-canonicalization-gets-no-fingerprint",
        CanonProfile::BytesRaw,
        "one two three four five",
        "",
        0,
    ));

    let profile = FpProfile::text_minhash_120();
    assert_eq!(
        profile.fingerprints(b"one two three four five\xff"),
        Err(ContentError::InvalidUtf8)
    );
    let mut negative = vec![json!({
        "name": "item-not-utf8",
        "rule": "invalid-utf8",
        "stage": "item",
        "input": hex::encode(b"one two three four five\xff"),
        "error": "InvalidUtf8",
        "control_input": hex::encode(b"one two three four five"),
    })];
    let good = profile.entry();
    let row = |f: &dyn Fn(&mut FpProfileEntry)| {
        let mut r = good.clone();
        f(&mut r);
        r
    };
    for (name, rule, bad, error) in [
        (
            "other-profile-id",
            "unknown-profile",
            row(&|r| r.id = "image/pdq-256".into()),
            "UnknownFpProfile(\"image/pdq-256@1\")",
        ),
        (
            "version-0",
            "unknown-profile",
            row(&|r| r.version = 0),
            "UnknownFpProfile(\"text/minhash-120@0\")",
        ),
        (
            "version-2",
            "unknown-profile",
            row(&|r| r.version = 2),
            "UnknownFpProfile(\"text/minhash-120@2\")",
        ),
        (
            "bands-19",
            "banding",
            row(&|r| r.bands = 19),
            "InvalidFpParams(\"text/minhash-120 v1 requires b = 20, r = 6\")",
        ),
        (
            "rows-5",
            "banding",
            row(&|r| r.rows = 5),
            "InvalidFpParams(\"text/minhash-120 v1 requires b = 20, r = 6\")",
        ),
        (
            "threshold-0",
            "threshold",
            row(&|r| r.threshold = 0),
            "InvalidFpParams(\"threshold must be 1..=120 slots\")",
        ),
        (
            "threshold-121",
            "threshold",
            row(&|r| r.threshold = 121),
            "InvalidFpParams(\"threshold must be 1..=120 slots\")",
        ),
    ] {
        let err = FpProfile::from_entry(&bad).expect_err(name);
        assert_eq!(format!("{err:?}"), error, "{name}");
        negative.push(json!({
            "name": name,
            "rule": rule,
            "stage": "row",
            "row": row_json(&bad),
            "error": error,
        }));
    }
    let accepted_rows: Vec<Value> = [1, 84, 120]
        .into_iter()
        .map(|t| {
            let r = row(&|r| r.threshold = t);
            FpProfile::from_entry(&r).expect("accepted row");
            row_json(&r)
        })
        .collect();
    let mut v = set("fingerprint", "text/minhash-120", positive, negative);
    v["accepted_rows"] = accepted_rows.into();
    v
}

fn main() {
    let out = json!({
        "format": "olympus-dataset-profile-vectors/v1",
        "generator": "cargo run -p olympus-manifest --example gen_dataset_profile_vectors",
        "profiles": [
            file_whole(),
            jsonl_field(),
            bytes_raw(),
            text_utf8_nfc(),
            text_minhash_120(),
        ],
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).expect("serializable")
    );
}
