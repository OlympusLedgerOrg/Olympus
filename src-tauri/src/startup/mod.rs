// SPDX-FileCopyrightText: 2026 Olympus Contributors
// SPDX-License-Identifier: Apache-2.0

//! Startup-time ZK-artifact resolution, ceremony-manifest verification and the
//! phases `main()` runs at bring-up.
//!
//! Split from a single ~2,000-line `startup.rs` into cohesive files (pure move,
//! no behaviour change): `artifacts` for the pure configuration and circuit
//! artifact half, `phases` for the Tauri-dependent startup phases, and `tests`
//! for the unit tests. Everything is re-exported here so the existing
//! `use startup::*;` in `main.rs` keeps working unchanged.

mod artifacts;
mod phases;

#[cfg(test)]
mod tests;

pub(crate) use artifacts::*;
pub(crate) use phases::*;
