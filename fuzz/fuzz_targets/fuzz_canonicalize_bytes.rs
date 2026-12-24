// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Fuzz `olympus_crypto::canonical::canonicalize_bytes`.
//!
//! Two modes, picked by the first input byte:
//!
//! * **Raw bytes** (even first byte): the rest of the input goes in as is, so
//!   libFuzzer's mutations (and `fuzz/canonical_json.dict`) reach malformed
//!   UTF-8, number literals and escapes directly.
//! * **Structured** (odd first byte): an arbitrary JSON value is rendered twice
//!   in two different spellings (whitespace, `\uXXXX` versus raw characters,
//!   short escapes, composed versus decomposed accents, `1.50` versus `15e-1`,
//!   member order) and the two renderings are checked against each other.
//!
//! Invariants:
//!
//! 1. every input, both modes: it never panics, and `canonicalize_bytes`
//!    agrees with `canonicalize_str` (refusing exactly the inputs that are not
//!    UTF-8);
//! 2. every input, both modes: canonical output is a fixed point, so
//!    canonicalizing it again returns it unchanged;
//! 3. structured mode: two spellings of one value give the same canonical
//!    bytes, or are both refused;
//! 4. structured mode, when the value is an array: of its first eight
//!    numbers, two canonicalize to the same bytes exactly when they are the
//!    same decimal value (the property the i64 exponent wrap once broke).
//!
//! Comparing this encoder with the Python and JavaScript encoders needs a
//! second encoder and lives outside libFuzzer; this target covers the rest.
#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use olympus_crypto::canonical::{canonicalize_bytes, canonicalize_str, CanonError};

/// Pairs of spellings that NFC maps to the same string.
const NFC_PAIRS: &[(&str, &str)] = &[
    ("\u{e9}", "e\u{301}"),
    ("\u{c5}", "A\u{30a}"),
    ("\u{c5}", "\u{212b}"),
    ("\u{1e69}", "s\u{323}\u{307}"),
    ("\u{1e69}", "s\u{307}\u{323}"),
    ("\u{ac00}", "\u{1100}\u{1161}"),
    ("\u{1f600}", "\u{1f600}"),
];

#[derive(Debug, Arbitrary)]
enum Piece {
    /// Any scalar value; rendering picks raw, `\uXXXX` or a short escape.
    Char(char),
    /// One of [`NFC_PAIRS`]; rendering picks either side.
    Nfc(u8),
}

#[derive(Debug, Arbitrary)]
struct Num {
    negative: bool,
    /// Decimal digits of the coefficient (each taken mod 10).
    digits: Vec<u8>,
    exponent: i16,
}

#[derive(Debug, Arbitrary)]
enum Value {
    Null,
    Bool(bool),
    Num(Num),
    Str(Vec<Piece>),
    Arr(Vec<Value>),
    Obj(Vec<(Vec<Piece>, Value)>),
}

/// One way of spelling a value. Each choice is drawn per token.
struct Style<'a> {
    u: Unstructured<'a>,
}

impl<'a> Style<'a> {
    fn new(choices: &'a [u8]) -> Self {
        Self {
            u: Unstructured::new(choices),
        }
    }

    fn pick(&mut self, n: u8) -> u8 {
        self.u.int_in_range(0..=n - 1).unwrap_or(0)
    }

    fn ws(&mut self, out: &mut String) {
        for _ in 0..self.pick(3) {
            out.push([' ', '\t', '\n', '\r'][self.pick(4) as usize]);
        }
    }

    fn string(&mut self, pieces: &[Piece], out: &mut String) {
        out.push('"');
        for piece in pieces {
            match piece {
                Piece::Char(c) => self.char(*c, out),
                Piece::Nfc(i) => {
                    let (a, b) = NFC_PAIRS[*i as usize % NFC_PAIRS.len()];
                    for c in if self.pick(2) == 0 { a } else { b }.chars() {
                        self.char(c, out);
                    }
                }
            }
        }
        out.push('"');
    }

    fn char(&mut self, c: char, out: &mut String) {
        let short = match c {
            '"' => Some('"'),
            '\\' => Some('\\'),
            '/' => Some('/'),
            '\u{8}' => Some('b'),
            '\u{c}' => Some('f'),
            '\n' => Some('n'),
            '\r' => Some('r'),
            '\t' => Some('t'),
            _ => None,
        };
        let must_escape = matches!(c, '"' | '\\') || (c as u32) < 0x20;
        match self.pick(3) {
            0 if !must_escape => out.push(c),
            1 if short.is_some() => {
                out.push('\\');
                out.push(short.unwrap_or('\\'));
            }
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let hex = format!("{unit:04x}");
                    out.push_str("\\u");
                    if self.pick(2) == 0 {
                        out.push_str(&hex);
                    } else {
                        out.push_str(&hex.to_ascii_uppercase());
                    }
                }
            }
        }
    }

    /// Spell `n` with its decimal point moved `shift` places and the exponent
    /// compensating, plus optional trailing fraction zeros.
    fn number(&mut self, n: &Num, out: &mut String) {
        let mut digits: String = n.digits.iter().map(|d| char::from(b'0' + d % 10)).collect();
        if digits.is_empty() {
            digits.push('0');
        }
        let digits = digits.trim_start_matches('0');
        let digits = if digits.is_empty() { "0" } else { digits };
        if n.negative {
            out.push('-');
        }
        let shift = i64::from(self.pick(4)).min(digits.len() as i64 - 1);
        let (int_part, frac_part) = digits.split_at(digits.len() - shift as usize);
        out.push_str(int_part);
        let pad = self.pick(3);
        if !frac_part.is_empty() || pad > 0 {
            out.push('.');
            out.push_str(frac_part);
            for _ in 0..pad {
                out.push('0');
            }
        }
        let exp = i64::from(n.exponent) + shift;
        if exp != 0 || self.pick(2) == 1 {
            out.push(if self.pick(2) == 0 { 'e' } else { 'E' });
            if exp >= 0 && self.pick(2) == 1 {
                out.push('+');
            }
            out.push_str(&exp.to_string());
        }
    }

    fn value(&mut self, v: &Value, out: &mut String) {
        self.ws(out);
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Num(n) => self.number(n, out),
            Value::Str(s) => self.string(s, out),
            Value::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    self.value(item, out);
                }
                self.ws(out);
                out.push(']');
            }
            Value::Obj(members) => {
                // Member order is not part of the value: rotate it.
                let start = if members.is_empty() {
                    0
                } else {
                    self.pick(255) as usize % members.len()
                };
                out.push('{');
                for i in 0..members.len() {
                    let (k, val) = &members[(start + i) % members.len()];
                    if i > 0 {
                        out.push(',');
                    }
                    self.ws(out);
                    self.string(k, out);
                    self.ws(out);
                    out.push(':');
                    self.value(val, out);
                }
                self.ws(out);
                out.push('}');
            }
        }
        self.ws(out);
    }
}

/// `(negative, coefficient without leading or trailing zeros, exponent)`,
/// or `None` for zero. Two numbers are the same decimal value exactly when
/// these are equal.
fn decimal_value(n: &Num) -> Option<(bool, String, i64)> {
    let digits: String = n.digits.iter().map(|d| char::from(b'0' + d % 10)).collect();
    let digits = digits.trim_start_matches('0');
    if digits.is_empty() {
        return None;
    }
    let coeff = digits.trim_end_matches('0');
    let exp = i64::from(n.exponent) + (digits.len() - coeff.len()) as i64;
    Some((n.negative, coeff.to_owned(), exp))
}

/// Invariants 1 and 2 for any byte input; returns the canonical bytes.
fn check_bytes(input: &[u8]) -> Result<Vec<u8>, CanonError> {
    let got = canonicalize_bytes(input);
    match std::str::from_utf8(input) {
        Ok(s) => assert_eq!(
            got.as_ref().map(|c| c.as_slice()).map_err(Clone::clone),
            canonicalize_str(s)
                .as_ref()
                .map(|c| c.as_bytes())
                .map_err(Clone::clone),
            "canonicalize_bytes and canonicalize_str disagree"
        ),
        Err(_) => assert_eq!(got, Err(CanonError::InvalidUtf8)),
    }
    if let Ok(canonical) = &got {
        assert_eq!(
            canonicalize_bytes(canonical).as_ref(),
            Ok(canonical),
            "canonical output is not a fixed point: {:?}",
            String::from_utf8_lossy(canonical)
        );
    }
    got
}

/// Same canonical bytes, or both refused. The refusal reason may differ:
/// with members reordered, a duplicate key can be met before or after a
/// too-deep value.
fn same_outcome(a: &Result<Vec<u8>, CanonError>, b: &Result<Vec<u8>, CanonError>) -> bool {
    match (a, b) {
        (Ok(x), Ok(y)) => x == y,
        (Err(_), Err(_)) => true,
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let _ = check_bytes(rest);
        return;
    }

    // The value is drawn from the front of `rest` and the two spellings from
    // its two halves, so mutations move the value and its spellings apart.
    let mut u = Unstructured::new(rest);
    let Ok(value) = Value::arbitrary(&mut u) else {
        return;
    };
    let tail = u.take_rest();
    // Two empty halves would spell the value the same way twice.
    if tail.len() < 2 {
        return;
    }
    let (sa, sb) = tail.split_at(tail.len() / 2);
    let (mut a, mut b) = (String::new(), String::new());
    Style::new(sa).value(&value, &mut a);
    Style::new(sb).value(&value, &mut b);
    let ra = check_bytes(a.as_bytes());
    let rb = check_bytes(b.as_bytes());
    assert!(
        same_outcome(&ra, &rb),
        "one value, two spellings, two answers:\n  {a:?} -> {ra:?}\n  {b:?} -> {rb:?}"
    );

    // Invariant 4 on the top-level array's numbers.
    if let Value::Arr(items) = &value {
        let nums: Vec<&Num> = items
            .iter()
            .filter_map(|v| match v {
                Value::Num(n) => Some(n),
                _ => None,
            })
            .take(8)
            .collect();
        let mut style = Style::new(sa);
        // Every spelling `number` writes is a valid literal with an exponent
        // far inside i64, so each must canonicalize.
        let canon: Vec<Vec<u8>> = nums
            .iter()
            .map(|n| {
                let mut s = String::new();
                style.number(n, &mut s);
                canonicalize_bytes(s.as_bytes())
                    .unwrap_or_else(|e| panic!("number {s:?} was refused: {e}"))
            })
            .collect();
        for i in 0..nums.len() {
            for j in i + 1..nums.len() {
                // Zero is unsigned in canonical form (`-0` -> `0`).
                let (vi, vj) = (decimal_value(nums[i]), decimal_value(nums[j]));
                assert_eq!(
                    canon[i] == canon[j],
                    vi == vj,
                    "number injectivity: {:?} vs {:?} -> {:?} / {:?}",
                    nums[i],
                    nums[j],
                    String::from_utf8_lossy(&canon[i]),
                    String::from_utf8_lossy(&canon[j])
                );
            }
        }
    }
});
