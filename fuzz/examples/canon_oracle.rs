// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! The Rust side of the canonical-JSON differential harness.
//!
//! ```text
//! cargo run --release --manifest-path fuzz/Cargo.toml --example canon_oracle
//! ```
//!
//! Reads one hex-encoded input per stdin line and answers each with one line:
//! `ok <canonical bytes as hex>` or `err <CanonError variant>`. The oracle
//! scripts in `fuzz/differential/` speak the same protocol, so
//! `fuzz/differential/run.py` can feed all three encoders the same bytes.

use std::io::{self, BufRead, BufWriter, Write};

use olympus_crypto::canonical::{canonicalize_bytes, CanonError};

fn variant(e: &CanonError) -> &'static str {
    match e {
        CanonError::InvalidUtf8 => "InvalidUtf8",
        CanonError::Parse(_) => "Parse",
        CanonError::TrailingData => "TrailingData",
        CanonError::DuplicateKey(_) => "DuplicateKey",
        CanonError::NonStringKey => "NonStringKey",
        CanonError::DepthExceeded => "DepthExceeded",
        CanonError::InvalidNumber(_) => "InvalidNumber",
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line?;
        let Ok(input) = hex::decode(line.trim()) else {
            writeln!(out, "bad-hex")?;
            continue;
        };
        match canonicalize_bytes(&input) {
            Ok(canonical) => writeln!(out, "ok {}", hex::encode(canonical))?,
            Err(e) => writeln!(out, "err {}", variant(&e))?,
        }
        // The driver writes one line and waits for its answer.
        out.flush()?;
    }
    Ok(())
}
