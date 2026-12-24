# Incident response

What to do when something has already gone wrong: a key leaked, a release is bad, a dependency is
compromised, or someone else has access to a maintainer's GitHub account. For handling a
vulnerability _report_, start with [SECURITY.md](../../SECURITY.md).

This plan has not been rehearsed. It assumes one maintainer does everything, so the steps are in
the order one person should take them.

## Every incident

1. **Write it down as you go.** Start a private log with UTC times: what you saw, what you did and
   who you told. A draft GitHub Security Advisory is a good place, unless the GitHub account itself
   is suspect.
2. **Contain first.** Stop the damage from spreading before you look for the cause.
3. **Keep the evidence.** Copy logs, the affected files and their hashes, and the database before you
   wipe or rebuild anything. Never edit or delete ledger rows to "fix" an incident: the ledger is
   insert-only, and changing it destroys evidence.
4. **Work out who is affected**: other operators, federation peers, people relying on proofs, or
   people who installed a release.
5. **Fix, then check.** Confirm the fix from a machine or account that the incident did not touch.
6. **Tell people** (see [Telling people](#telling-people)).
7. **Write a short review** within two weeks: what happened, when, why, and what will change. Put it
   in the advisory or in `docs/audits/`.

| Severity | Examples                                                                   | Start                          |
| -------- | -------------------------------------------------------------------------- | ------------------------------ |
| Critical | Signing key leaked, malicious code in a release, GitHub account taken over | Immediately; drop other work   |
| High     | Admin key leaked, compromised dependency that has not been released        | Same day                       |
| Other    | Leaked low-scope API key, suspicious activity without confirmed access     | Within 2 business days         |

## A key or secret leaked

Treat a secret as leaked if it reached a commit, log, chat, screenshot or a machine you no longer
trust. Deleting it from Git is not enough. If the machine itself is suspect, move to a clean one
first, or the new key leaks too.

- **Checkpoint, credential or redaction key** — Stop using it, generate a successor, and remove the
  old pin instead of only closing its window. Then follow the
  [compromise steps](key-rotation.md#post-quantum-signing-keys-checkpoint-credential-and-redaction).
  Olympus cannot revoke these keys in-band, so anyone who misses your notice will keep trusting the
  old one. Removing a pin can also make genuine older evidence unverifiable; say so in the notice.
- **`OLYMPUS_INGEST_SIGNING_KEY`** — [Rotate it](key-rotation.md#rotating-the-ed25519-ingest-signing-key).
  Checkpoints are not affected.
- **`OLYMPUS_REDACTION_BLIND_SECRET`** — Do not rotate by reflex. Rotation makes earlier blindings
  permanently unreproducible and does not hide again what the leak exposed. Read the
  [runbook](key-rotation.md#avoid-rotating-olympus_redaction_blind_secret), and treat already
  redacted content as possibly exposed.
- **`OLYMPUS_ADMIN_KEY`** — [Set a new value and restart](key-rotation.md#rotating-olympus_admin_key).
  Then review accounts, API keys, shards and peers for changes you did not make.
- **An API key** — Create a replacement and revoke the old key. For an admin key, make the same
  review as above. A lost admin key has its own
  [recovery steps](key-rotation.md#recovering-a-lost-or-expired-admin-key).
- **A PostgreSQL password** — [Rotate the role credentials](../reference/external-postgresql-roles.md#credential-rotation).

To judge the damage from a signing key, compare the checkpoints you know you signed with those seen
by peers, exported bundles and external timestamps. A checkpoint that you did not make is proof of
misuse; finding none does not prove that there was no misuse.
If a federation peer reports conflicting checkpoints, also follow the
[equivocation response](federation.md#5-acceptance-and-equivocation-response).

## A bad release

1. **Stop it spreading.** Mark the GitHub release as a pre-release and put a warning at the top of
   its notes. If it contains malicious code, save copies of every asset and then remove the
   installers. Cancel any release workflow that is still running.
2. **Leave the tag alone.** `v*` tags are protected against being moved or deleted;
   `preview-v*` tags are not, so record the commit a preview tag points to. Ship the fix under
   a new version; never reuse a number.
3. **Find out where it went wrong.** Run
   `scripts/verify-release.sh --dir <assets> --level 3 --tag <tag>`, adding
   `--channel preview` for a preview release. If it fails, the files may have
   been replaced after the build. If it passes, this repository's release workflow built them, so
   look at the source, the dependencies and the workflow. A pass does **not** mean that the code is
   safe. See [release-provenance.md](../reference/release-provenance.md).
4. **If a code-signing certificate is involved**, ask the certificate authority (Windows) or Apple
   (macOS) to revoke it, and replace the GitHub secrets.
5. **Tell users which versions are affected**, how to check theirs and what to install instead. You
   cannot recall installed copies. If the bad version could read keys, tell operators to treat those
   keys as leaked.

## A compromised dependency

1. **Stop merging and releasing**, and do not install or build the bad version anywhere else.
2. **Find every use.** This repository has several Cargo workspaces and JavaScript and Python
   packages, so search every lockfile and Python manifest:
   `git grep -n '<package>' -- '*.lock' '*lock.yaml' '*lock.json' '*requirements.txt' '*pyproject.toml'`.
   Check the SBOMs of published releases too.
3. **Find out whether it ran.** Build scripts, proc macros and npm install scripts run at build time,
   so a developer machine or CI job can be exposed even if nothing was released.
4. **Pin to a known-good version or remove it**, and add a rule to `deny.toml` for a bad Rust crate.
   Regenerate the lockfile on a clean machine.
5. **Clear build caches** in CI and locally. Replace every secret the affected job or machine could
   read.
6. If a release contained it, also follow [A bad release](#a-bad-release).

## A compromised GitHub account

Assume that whoever has a maintainer's account can change code, workflows, secrets and releases.
Administrators can bypass the review rule on `main`.

1. **Take the account back** from a clean device: change the password, reset two-factor
   authentication and recovery codes, and sign out other sessions. Secure the linked email account
   too. If you are locked out, contact GitHub Support.
2. **Remove other ways in**: personal access tokens, SSH and GPG keys, OAuth and GitHub Apps, deploy
   keys, webhooks, self-hosted runners and unknown collaborators.
3. **Stop automation.** Disable GitHub Actions until the workflows have been checked.
4. **Review the audit or security log** from before the first sign of trouble. Compare `main`, tags,
   workflows, rulesets, repository settings and release assets with a clone you trust.
5. **Replace the Actions secrets**: the Windows and Apple signing credentials and `OLYMPUS_API_KEY`.
   Someone who can edit a workflow can use or copy its secrets, even though GitHub does not show them.
6. **Undo bad changes with new commits**, so the history stays as evidence. Treat any release
   published during the incident as [bad](#a-bad-release) until it is checked.
7. Say publicly, through a channel other than GitHub, when the account is safe again.

## Telling people

Publish a [GitHub Security Advisory](https://github.com/OlympusLedgerOrg/Olympus/security/advisories)
as soon as people can act on it; do not wait for the full story. If GitHub is part of the incident,
use another channel first. Contact federation peers and known operators directly, because Olympus
sends no revocation notices itself.

A notice should say:

- what happened, and when (UTC);
- which versions, key IDs or dates are affected;
- what the reader should do now;
- what is still unknown; and
- when the next update will come.

Do not guess, and correct mistakes openly. If personal data may have been exposed, or a deployment
holds government records, get legal advice early: some laws set short reporting deadlines.

## Get ready now

- [ ] Turn on two-factor authentication with a hardware key, and store recovery codes offline.
- [ ] Keep tested, offline copies of keys and backups ([backup-restore.md](backup-restore.md)).
- [ ] Keep a trusted clone of the repository off GitHub.
- [ ] Keep contact details for operators and peers somewhere other than GitHub.
- [ ] Choose a second public channel for notices, and name it here: _not chosen yet_.
- [ ] Choose a second person who can act if the maintainer cannot: _not chosen yet_.
- [ ] Rehearse one scenario a year and fix whatever was missing.
