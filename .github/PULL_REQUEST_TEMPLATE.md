## Summary

<!-- What does this PR change, and why? Link the issue if one exists. -->

## Scope

<!--
The paths this PR intends to touch, one repo-root-relative glob per list item.
The PR Scope Drift check fails if the diff reaches outside them.

  "*" and "?" stay within one path segment; "**" crosses directories;
  a trailing "/" means everything beneath; a plain path with no wildcards
  covers itself and everything under it.

Reaching further can be right — widen this list if the extra paths were always
part of the task, or apply the `scope-override` label and say why below.
`AGENTS.md` is the single agent-instructions file — edit it directly; nothing regenerates it.

  ## Scope

  - app/public-ui/src/components/**
  - src-tauri/src/api/ledger.rs
-->

## Checklist

- [ ] Non-DB `cargo nextest`, shared-process embedded-Postgres `cargo test`, workspace doctests, and Clippy pass locally (prefer the `.githooks/pre-push` hook, which runs the canonical commands)
- [ ] Frontend changes: `pnpm exec tsc -b` + `pnpm exec eslint . --max-warnings 0` pass **from inside** `app/public-ui` (`tsc -b` is what the build runs; without `--max-warnings 0` eslint exits 0 on warnings)

**If this PR touches cryptographic code** (leaf/node hashing, SMT, Poseidon, canonicalization, signatures):

- [ ] Domain constants come from `crates/olympus-crypto` — not redefined locally
- [ ] Any leaf/SMT hash layout change updates `olympus-crypto`, both verifiers (`verifiers/rust`, `verifiers/javascript`), the `smt_leaves` schema, **and** regenerates the SSMF golden vectors (`cargo run -p olympus-crypto --example gen_ssmf_vectors --features smt`) in this same PR

**If this PR touches circuits, vkeys, or ceremony artifacts:**

- [ ] Regenerated the signed ceremony manifest in the same commit (never hand-edit `proofs/keys/manifests/*.json`). The Groth16 ceremony is retired (ADR-0045) and its PTAU is no longer published, so the committed pair is frozen; a change that needs a new manifest is blocked until step 6 deletes the stack
- [ ] `bash proofs/circomspect.sh` passes (or the baseline diff is reviewed and updated intentionally)

**If this PR adds or bumps dependencies:**

- [ ] No GPL in the runtime graph (`cargo deny check bans licenses sources`); Baby Jubjub / Poseidon stay on the vendored permissive crates
