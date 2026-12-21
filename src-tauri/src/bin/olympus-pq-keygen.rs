// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Generate a persistent SLH-DSA-SHA2-256s signing key file for one PQ
//! role (ADR-0043 Phase 0).
//!
//! Usage: `olympus-pq-keygen --purpose checkpoint|credential|redaction|trust --out <path>`
//!
//! The file is created owner-only (Unix `0600`, Windows owner-only DACL)
//! and never overwritten. Only the public key and its key ID are printed,
//! for pinning in `OLYMPUS_CHECKPOINT_PQ_TRUSTED_KEYS` /
//! `OLYMPUS_CREDENTIAL_PQ_TRUSTED_KEYS` / `OLYMPUS_REDACTION_PQ_TRUSTED_KEYS`;
//! private bytes never leave the file. A `trust` key signs ADR-0041
//! trust-list approvals offline with `olympus-trust sign`; it has no key ID,
//! so its trust-list key object is printed instead.

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let mut purpose: Option<&'static str> = None;
    let mut out: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--purpose") => match iter.next().and_then(|value| value.to_str()) {
                Some("checkpoint") if purpose.is_none() => purpose = Some("checkpoint"),
                Some("credential") if purpose.is_none() => purpose = Some("credential"),
                Some("redaction") if purpose.is_none() => purpose = Some("redaction"),
                Some("trust") if purpose.is_none() => purpose = Some("trust"),
                other => {
                    eprintln!(
                        "error: --purpose must be checkpoint, credential, redaction or trust, \
                         got {other:?}"
                    );
                    return ExitCode::FAILURE;
                }
            },
            Some("--out") => match iter.next() {
                Some(path) if out.is_none() => out = Some(PathBuf::from(path)),
                Some(_) => {
                    eprintln!("error: --out may only be supplied once");
                    return ExitCode::FAILURE;
                }
                None => {
                    eprintln!("error: --out requires a path");
                    return ExitCode::FAILURE;
                }
            },
            Some("-h" | "--help") => {
                println!(
                    "usage: olympus-pq-keygen --purpose checkpoint|credential|redaction|trust \
                     --out <path>"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument {other:?}");
                return ExitCode::FAILURE;
            }
        }
    }
    let (Some(purpose), Some(out)) = (purpose, out) else {
        eprintln!(
            "usage: olympus-pq-keygen --purpose checkpoint|credential|redaction|trust --out <path>"
        );
        return ExitCode::FAILURE;
    };
    match olympus_tauri_lib::anchoring::checkpoint_pq::generate_signing_key_file(&out, purpose) {
        Ok((public_key_hex, _)) if purpose == "trust" => {
            println!("purpose: trust");
            println!("key_file: {}", out.display());
            println!("public_key: {public_key_hex}");
            println!(
                "trust_list_key: {{\"suite\": \"slh-dsa-sha2-256s\", \"public_key\": \"{public_key_hex}\"}}"
            );
            println!(
                "Put the trust_list_key object in the snapshot's policy signers or \
                 recovery keys, keep the key file offline, and use it only with \
                 olympus-trust sign."
            );
            ExitCode::SUCCESS
        }
        Ok((public_key_hex, key_id_hex)) => {
            println!("purpose: {purpose}");
            println!("key_file: {}", out.display());
            println!("public_key: {public_key_hex}");
            println!("key_id: {key_id_hex}");
            println!(
                "Pin \"{key_id_hex}\": \"{public_key_hex}\" in the matching \
                 OLYMPUS_*_PQ_TRUSTED_KEYS, escrow the key file offline, and \
                 never reuse it for another role."
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}
