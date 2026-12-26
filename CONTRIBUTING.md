# Contributing to Olympus

Thanks for your interest in contributing. Before you start:

- **Code of Conduct** — participation is governed by
  [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- **Governance & decisions** — how changes are reviewed, voted on, and released
  is documented in [`docs/project/governance.md`](docs/project/governance.md).
- **Who maintains what / how to become a maintainer** —
  [`MAINTAINERS.md`](docs/project/MAINTAINERS.md).
- **Proposing substantial changes** — protocol, ZK, threat-model, or governance
  changes go through the [RFC process](docs/rfcs/README.md) (most PRs do not
  need one).
- **Roadmap** — see [`ROADMAP.md`](docs/ROADMAP.md) for direction and where help is
  wanted.
- **Reporting a vulnerability** — do not open a public issue; follow
  [`SECURITY.md`](SECURITY.md).
- **Getting set up** — [`docs/guides/quickstart.md`](docs/guides/quickstart.md) and
  [`docs/guides/development.md`](docs/guides/development.md).

## Reporting documentation and setup problems

Use the **Documentation or setup problem** issue form for stale, unclear,
missing, or non-reproducible instructions. A useful report includes:

- the exact file, section, command, and observed error or unexpected behavior;
- operating system, shell, and relevant tool versions;
- whether the result came from a fresh clone; and
- the smallest documentation correction that would make the path reproducible,
  when known.

Do not silently work around a broken documented command. Report the mismatch so
other first-time contributors do not hit the same failure.

Security vulnerabilities must still be reported privately through
[`SECURITY.md`](SECURITY.md), not through a public documentation issue.

## Documentation pull-request checklist

Before opening a documentation PR:

- [ ] In a disposable, non-production environment, run every replay-safe
      changed command by copy-pasting it from the rendered document. Exclude
      production-bundling commands and trusted-setup or ceremony commands that
      must not be replayed against live production or ceremony state.
- [ ] Treat command verification as reproducibility evidence only; it does not
      establish safety for production or live ceremony execution. Evaluate
      security properties against the [threat model](docs/threat-model.md).
- [ ] Record the operating system and shell used for command verification.
- [ ] Check changed links and confirm anchors resolve to the intended section.
- [ ] Verify pinned Rust toolchain claims against `rust-toolchain.toml` when
      present and minimum Rust claims against Cargo `rust-version` fields;
      verify Node and package-manager claims against the relevant manifest or
      version configuration, and dependency-version claims against lockfiles.
- [ ] Keep local development, production bundling, and trusted-setup ceremony
      instructions clearly separated.
- [ ] Confirm instructions work from a fresh clone or clearly state any required
      pre-existing state.
- [ ] Update duplicate commands in other active entry-point documents so the
      repository does not publish conflicting setup paths.
- [ ] Flag protocol, cryptographic, trusted-setup, threat-model,
      production-safety, and court-evidence wording for maintainer review rather
      than casually rewriting security-sensitive claims.
- [ ] List commands actually verified in the PR description, along with any
      platform paths that were not tested.

## Licensing and Contributions

All contributions are licensed under Apache 2.0.

### Commit attribution

Use accurate author and committer identities. Only add a co-author trailer if
the identified person actually contributed and their identity has been verified.
Never derive a GitHub noreply address from an AI tool's display name. Describe
AI assistance in prose or the pull request description instead. DCO sign-offs
must identify the contributor making the certification; AI tool names are not
a substitute for that certification.

#### Historical attribution correction (December 23, 2026)

The following pre-v1 commits have AI-assistance trailers with mistakenly
constructed GitHub noreply addresses. Those addresses resolve to unrelated
GitHub users, rather than the intended AI tools.

| Commit                                                                                                  | Erroneous address               | Trailer                       |
| ------------------------------------------------------------------------------------------------------- | ------------------------------- | ----------------------------- |
| [46af85c3](https://github.com/OlympusLedgerOrg/Olympus/commit/46af85c311506ed5b6aa1233bfbf445bc6a59ad6) | `dot@users.noreply.github.com`  | Co-authored-by, Signed-off-by |
| [49e64c1f](https://github.com/OlympusLedgerOrg/Olympus/commit/49e64c1fb06b9c8abb807f1b565348cbabd984fe) | `dot@users.noreply.github.com`  | Co-authored-by                |
| [5821d06e](https://github.com/OlympusLedgerOrg/Olympus/commit/5821d06e2aee738e34ca5ac2eb28dbb3ec249a0e) | `juno@users.noreply.github.com` | Co-authored-by                |

These credits were intended to describe AI-assisted development, not human
contributions from the unrelated accounts. The maintainer's history review
found no matching author or committer identity for those accounts. The
mistaken trailers are not evidence of a contribution or DCO certification by
those users, nor evidence of wrongdoing on their part.

The original commit history is preserved. This note corrects attribution
only; it does not change the project's license, the obligations of legitimate
contributors, or any underlying code.

### Developer Certificate of Origin (DCO)

Every commit must be signed off under the [Developer Certificate of Origin
1.1](https://developercertificate.org/). The DCO is a lightweight per-commit
attestation — reproduced in full below — by which you certify that you wrote
the patch (or otherwise have the right to submit it under the project's
Apache-2.0 license).

This replaces a separate contributor-license-agreement (CLA) workflow. It is
the same mechanism used by the Linux kernel, Docker, and many other
Apache/MIT-licensed projects.

#### How to sign off a commit

Append a `Signed-off-by` trailer to every commit message:

```text
Signed-off-by: Jane Doe <jane@example.com>
```

The trailer must match the author identity in `git config user.name` /
`user.email`. The easiest way to add it is the `-s` flag:

```bash
git commit -s -m "your message"
```

To sign off every commit on an existing branch you forgot to sign:

```bash
git rebase --signoff main
```

The `DCO sign-off on every commit` check (`.github/workflows/dco.yml`) fails a
pull request if any commit it adds has no `Signed-off-by` trailer naming that
commit's author: the email must match, ignoring case, and so must the name,
ignoring case and extra spaces. A sign-off in the message body does not count;
it has to be in the trailer block `git commit -s` writes. Merge commits, such as
the ones GitHub's "Update branch" button makes, are not checked. In a pull
request opened by Dependabot, the bot's own commits are not checked either, nor
is the lockfile refresh from `dependabot-pnpm-lockfile.yml` when
`pnpm-lock.yaml` is the only file it changes, because a bot cannot make the
certification; anything else pushed to that branch is.

A commit authored by an AI tool (listed in `AI_AUTHOR_EMAILS` in
`scripts/check-dco.mjs`) needs a maintainer's sign-off instead, because the
tool cannot make the certification: the maintainer who submits the tool's work
makes it, and only a maintainer in `MAINTAINER_SIGN_OFFS` counts. The tool's own
sign-off does not. When that commit is the branch's latest, the maintainer can
run `git commit --amend --no-edit --signoff`, which signs only the latest
commit. For earlier commits, run `git rebase --signoff <commit>`, where
`<commit>` is the one just before the first to sign; it signs every commit
after that one. The authors stay as they are. The check matches the
trailer's text and does not authenticate who wrote it, so a pass is not proof
that the maintainer signed off: before approving, the maintainer confirms that
any sign-off in their name is one they made.

Only you can add your sign-off. Neither the check nor any project tooling adds
one for you, and an AI assistant's name is not a sign-off.

#### Developer Certificate of Origin 1.1

```text
By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I have the
    right to submit it under the open source license indicated in the file;
    or

(b) The contribution is based upon previous work that, to the best of my
    knowledge, is covered under an appropriate open source license and I
    have the right under that license to submit that work with modifications,
    whether created in whole or in part by me, under the same open source
    license (unless I am permitted to submit under a different license), as
    indicated in the file; or

(c) The contribution was provided directly to me by some other person who
    certified (a), (b) or (c) and I have not modified it.

(d) I understand and agree that this project and the contribution are public
    and that a record of the contribution (including all personal information
    I submit with it, including my sign-off) is maintained indefinitely and
    may be redistributed consistent with this project or the open source
    license(s) involved.
```
