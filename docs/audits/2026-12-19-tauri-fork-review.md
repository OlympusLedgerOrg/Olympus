# Tauri fork review: `OlympusLedgerOrg/tauri` at `4be4382`

**Date:** 2026-12-19
**Reviewed fork commit:** `4be4382de0260ea320d80d911bb113f1dca00eff` (fork `dev`, 2026-11-28, "Merge pull request #19 … sync-upstream-dev-2026-11-28")
**Upstream compared:** `tauri-apps/tauri` `dev` at `acbafd45` (2026-12-18); `tauri-apps/wry` tag `wry-v0.58.2` and `dev` at `53c99f5`; `tauri-apps/tao` tag `tao-v0.38.0` and `dev` at `0157f9a`
**Olympus commit:** `main` at `ee8a4d95`
**Type:** read-only review. No code in either repository was changed.
**Launch check this answers:** "Tauri fork diff against upstream reviewed and recorded" (pre-launch audit plan, *Done before launch*), and the review that the comment above the pin in the root `Cargo.toml` asks for before the rev moves.

## Verdict

No P0 or P1. One P2 (the fork's code is outside `cargo vet` enforcement) and six
P3s. The fork does what it was made for: Olympus builds on GTK4 / WebKitGTK 6,
no GTK3 crate is left in `Cargo.lock`, and `glib` resolves to 0.22.11, so
GHSA-wrw7-89jp-8q8g (RUSTSEC-2024-0429, `glib::VariantStrIter`, fixed in 0.20)
is gone from the graph. The webview's security-relevant behaviour on Linux
(IPC bridge, custom protocols, settings, navigation and permission handlers)
matches upstream wry. The fork is 54 commits behind upstream Tauri, none of
them a published advisory, four of them hardening worth having before the tag.

## 1. Pin check

| Question | Answer |
| --- | --- |
| What does Olympus pin? | All eight Tauri crates plus `tao` and `wry` in `[patch.crates-io]` (`Cargo.toml:69-83`) at `4be4382d…`. `Cargo.lock` resolves 11 packages from that rev. |
| Is that the fork's latest? | Yes. Fork `dev` head is `4be4382` (2026-11-28); no fork commit since. |
| Fork vs upstream `dev` | 106 commits ahead (75 non-merge), 54 behind. Merge base `74ff201f` (2026-11-27). |
| Tauri version | `tauri` 2.12.7, `tauri-runtime-wry` 2.12.5. Upstream has since released `tauri` 2.13.0 and 2.13.1 and `tauri-runtime-wry` 2.14.0. |
| GTK3 left in the graph? | No. No `gtk`, `gtk-sys`, `webkit2gtk` in `Cargo.lock`. `gtk4` 0.11.5, `webkit6` 0.6.1, `soup3` 0.9.0, `javascriptcore6` 0.6.0, `glib`/`gio` 0.22.11. |
| `muda` / `tray-icon` / `rfd` | From crates.io: `muda` 0.22.2 (depends on `gtk4`), `tray-icon` 0.27.0 (`ksni`, no libappindicator), `rfd` 0.16.0 (xdg-portal, no GTK). |
| `wayland-scanner` | crates.io 0.31.11 with `quick-xml` 0.41.0, so RUSTSEC-2026-0194/0195 do not apply. |
| `cargo deny` source policy | `allow-git` is scoped to exactly `https://github.com/OlympusLedgerOrg/tauri.git` (`deny.toml:108`). |

## 2. What the fork changes

Diff `74ff201f..4be4382`: 482 files, +103,904 / −908. Almost all of it is
vendored code under `ports/` and `vendor/`; the Tauri crates themselves change
little.

| Area | Size | What it is |
| --- | --- | --- |
| `ports/wry` (0.58.2) | ~2.1k changed lines vs `wry-v0.58.2` | WebKitGTK 6 port. The real changes are in `src/webkitgtk/` (`mod.rs`, `web_context.rs`, `drag_drop.rs`, `synthetic_mouse_events.rs`) and `src/lib.rs`. Other platform files carry licence headers, formatting and a few small fixes. |
| `ports/tao` (0.38.0) | ~3.6k changed lines vs `tao-v0.38.0` | GTK4 port of `src/platform_impl/linux/` (`event_loop.rs`, `window.rs`, `keyboard.rs`, `monitor.rs`, new `gtk_window/`) and `src/platform/unix.rs`. |
| `ports/muda` (0.19.3), `ports/tray-icon` (0.24.1) | whole crates | Not used: the fork's root `[patch.crates-io]` does not redirect them and its lock takes `muda` 0.22.0 / `tray-icon` 0.27.0 from crates.io. See P3-6. |
| `vendor/wayland-scanner` (0.31.10) | whole crate | quick-xml 0.41 backport for RUSTSEC-2026-0194/0195. The fork's root patches to it; Olympus does not, and does not need to. |
| `crates/tauri*` | ~900 lines in 40 files | `gtk`→`gtk4` and `webkit2gtk`→`webkit6` type swaps, `Send + Sync` added to IPC/navigation/page-load handler types, GTK4 window code in `tauri-runtime-wry/src/window/linux.rs` and `undecorated_resizing.rs`, a plugin-store fix so a plugin added at runtime is not initialised twice (`plugin.rs`, with a test), and `tauri-cli` / bundler adjustments. |
| CI and docs | — | Fork workflows, `AGENTS.md`, `FORK_NOTES.md`, `audits/GTK4_WebKit6_supply_chain_notes.md`. |

The ports were first vendored on 2026-07-07, forward-ported to tao 0.36 / wry
0.56 on 2026-08-03, and brought to 0.38.0 / 0.58.2 in the 2026-11-28 sync.

## 3. Security-relevant surfaces

Linux is where the port replaces upstream code, so it got a line-by-line read.
On macOS, Windows, iOS and Android the ports match upstream apart from the small
changes noted.

### IPC bridge (wry `webkitgtk/mod.rs`)

- `window.ipc` is injected only when an IPC handler is set, into the main frame
  only, as a frozen object (same as upstream, including upstream's #1839).
- The script-message handler holds the `WebView` weakly (upstream #1939) and
  builds the request with `Request::builder()`, so an unparsable URI is dropped,
  not a panic (upstream #1772).
- The request URI is the top-level page URI, as upstream. A message posted from
  a subframe is attributed to the top-level page. That is upstream behaviour,
  and Olympus's CSP (`default-src 'self'`, no `frame-src`) keeps remote frames
  out, so it is not a finding here.
- The message body is now read with the JSC value's `to_string()` instead of
  `js_value().to_string()`; same result for the string payloads Tauri sends.

### Custom protocols (wry `webkitgtk/web_context.rs`)

- Same handler flow as upstream: the request body is read until a zero-length
  read (upstream #1911), headers copied, the response sent through
  `URISchemeResponse`.
- Downloads: each download keeps its own failure flag (upstream #1893). On
  macOS the port also strips directories from the suggested filename
  (`wkwebview/download.rs`), which upstream does not.
- New in the port: a queue (`WebViewUriLoader`) that loads one webview's first
  URL at a time. See P3-5.

### Webview settings, CSP, navigation, permissions

- Settings are identical to upstream: developer extras only when the
  `devtools` attribute is set, no file-URL access flags, automation off unless
  asked, clipboard only when asked. Olympus does not enable the `devtools`
  feature.
- CSP injection is Tauri core, unchanged by the fork. Olympus's CSP has no
  `data:` or `blob:` in `script-src`, so CVE-2026-95626 (nonce bypass through
  those sources) does not apply.
- Navigation and new-window policy decisions now use the typed `use_()` /
  `ignore()` calls instead of raw `webkit_policy_decision_*` FFI.
- Permission requests: display-capture detection falls back to "neither audio
  nor video" instead of WebKit 2.42's `is_for_display_device`. Same outcome for
  the requests Olympus can receive.
- JavaScript `window.close()` now closes the GTK toplevel (which goes through
  Tauri's `CloseRequested`) instead of destroying only the webview. Behaviour
  change, not a weakness.

### Unsafe code

| | upstream Linux | fork Linux |
| --- | --- | --- |
| wry `src/webkitgtk/` | 28 `unsafe` sites | 8 |
| tao `platform_impl/linux` + `platform/unix.rs` | 56 | 43 |

The X11 child-window code and the hand-written cookie FFI in wry are gone. The
new unsafe in tao is the `MainThreadGtk` wrapper in `window.rs`: `Send`/`Sync`
over GTK objects, but every access asserts it is on the event-loop thread, and
`Drop` hands the last reference back to that thread (or leaks it rather than
dropping off-thread). That reads as sound, and stricter than before. The X11
device-event thread now frees each `XGetEventData` and checks for a null
display, two fixes upstream lacks.

## 4. Upstream fixes the fork does not have

### Published advisories

None since the fork point. Checked: RustSec advisory-db (no `tauri`, `wry`,
`tao`, `gtk4`, `webkit6` entries after 2022; `glib` and `quick-xml` entries are
resolved, see §1) and the CVE list for the `tauri` product (latest updated
2026-09-24). The September upstream security merges (`f45ec0dc` updater
signature, `20143730` channel binding) are in the fork.

### Commits on upstream `dev` the fork lacks (54)

Most are CI, dependency bumps, bundler and CLI work that never runs inside the
Olympus app. These four touch runtime code Olympus ships:

| Commit | What | Why it matters here |
| --- | --- | --- |
| `cb16ec1a` | CSP nonce from 64 to 128 bits, one nonce per page | Meets the CSP spec's 128-bit guidance. |
| `acbafd45` | Error instead of `expect` on an unparsable IPC URL | Olympus builds with `panic = "abort"`, so any reachable panic ends the app. On Linux the URL comes from WebKit and always parses, so this is hardening. |
| `f581294f` | Do not hold the windows lock while checking focus | Fixes a deadlock. |
| `28cd9068` | Stop inlining command wrappers in `generate_handler!` | Release-build stack overflow on Windows with many commands. Olympus registers few, so low risk. |

### Upstream wry/tao Linux fixes the port does not carry

The port started from older upstream Linux code and was rewritten for GTK4, so
each upstream Linux fix between wry 0.56 / tao 0.36 and today was checked
against the port. Carried (or not applicable to GTK4): #1772, #1839, #1893,
#1911, #1939, the tao WaitUntil wake, the scancode table, theme changes, the
raw display handle on a failed open. Not carried: see P3-4.

## 5. Findings

| ID | Severity | Finding | Where |
| --- | --- | --- | --- |
| P2-1 | P2 | The fork is outside `cargo vet` enforcement | `supply-chain/config.toml` |
| P3-1 | P3 | Fork is 54 commits behind upstream, including four runtime hardening fixes | fork `dev` |
| P3-2 | P3 | `@tauri-apps/api` 2.13.0 runs against Rust `tauri` 2.12.7 | `app/public-ui/package.json`, `pnpm-lock.yaml` |
| P3-3 | P3 | Dropping a webview no longer destroys its GTK widget | `ports/wry/src/webkitgtk/mod.rs` |
| P3-4 | P3 | Three upstream wry Linux fixes are missing from the port | `ports/wry/src/webkitgtk/` |
| P3-5 | P3 | The first-load queue leaks a signal handler per load and can stall | `ports/wry/src/webkitgtk/web_context.rs` |
| P3-6 | P3 | Dead vendored code in the fork | `ports/muda`, `ports/tray-icon`, `vendor/wayland-scanner` |

### P2-1: the fork is outside `cargo vet` enforcement

cargo-vet treats git dependencies as first-party, trusted and not audited,
unless a `[policy]` entry sets `audit-as-crates-io`. `supply-chain/config.toml`
has policies only for `pg-embed` and `ppv-lite86`, and its exemptions for `tao`
(0.35.3) and `wry` (0.55.1) name versions no longer in the lock. So about
100k lines of webview and windowing code, which runs every page Olympus shows,
pass `cargo vet` without any audit. (This review read the config; it did not
run `cargo vet`.) The launch check "`cargo vet` clean, or
each ignore carries a dated reachability note" is met on paper only.

Fix: add `[policy.<crate>]` entries for all eleven packages `Cargo.lock`
resolves from the fork: the eight Tauri crates, `tao`, `wry`, and `tao-macros`
(pulled in by the fork's `tao`, not patched directly). Either set
`audit-as-crates-io = true` and record delta audits from the crates.io base to
`<version>@git:4be4382de0260ea320d80d911bb113f1dca00eff` that cite this
review, or set it to `false` with a dated note that points here. Drop the stale
`tao` 0.35.3 and `wry` 0.55.1 exemptions. Repeat whenever the rev moves.

### P3-1: fork is 54 commits behind upstream

See §4. None is a published advisory. Sync the fork (merge, never force-sync,
per the fork's `FORK_NOTES.md`), then move the Olympus pin and `Cargo.lock` in
one PR, as the `Cargo.toml` comment says. Re-run this review on the new rev.

### P3-2: JavaScript API and Rust core are on different minor versions

`app/public-ui` locks `@tauri-apps/api` 2.13.0 from npm, while the Rust core is
the fork's 2.12.7. The npm package is upstream's and expects the 2.13 core.
Nothing broken was seen, and this review did not check whether `tauri-cli`'s
version-mismatch check fires in `tauri-action`. Fix: pin `@tauri-apps/api` to
`~2.12` until the fork is synced to 2.13, or sync the fork (P3-1) and keep the
two minor versions equal after that.

### P3-3: dropping a webview no longer destroys its widget

Upstream wry's `InnerWebView` has `Drop` that destroys the `WebView`; the port
removed it (GTK4 has no `destroy` on widgets) and added nothing in its place.
`tauri-runtime-wry` closes a child webview by dropping it, so on Linux a closed
child webview stays in its parent container and keeps running its page. Olympus
has one window with one webview and no child webviews, so this is not reachable
today. Fix in the fork: on drop, `unparent()` the webview or remove it from its
`Box`/`Fixed`/`Window`, and close the standalone `gtk_window` when there is one.

### P3-4: three upstream wry Linux fixes are missing from the port

- `69dfb2a` (#1962): a webview created for a new window is keyed by the opener
  window's id, so closing the new window removes the opener's entry from
  `related_webviews`. The port reintroduces the bug this fixed
  (`let id = window.id()` is taken before the new window is built).
- `12c3bc8` (#1930): `bounds()` returns position (0, 0) and `set_bounds()` sets
  an allocation the next layout pass can undo, for a webview in a `gtk::Fixed`.
  Multi-webview only.
- `9f351c5` (#1915): the synthetic back/forward mouse event dispatches on
  `elementFromPoint`, which can be null.

None is reachable in Olympus today (no `on_new_window` handler, no child
webviews). Fix in the fork when it next syncs the ports.

### P3-5: first-load queue

`WebViewUriLoader` connects a `load-changed` handler on every load and never
disconnects it, so each later navigation in that webview runs `unlock()` and
`flush()` again. A first load that never finishes (a custom protocol that never
answers) blocks every other webview's first load. With one webview this has no
effect. Fix in the fork: disconnect the handler after `Finished`, or drop the
queue if the WebKitGTK bug it works around no longer reproduces.

### P3-6: dead vendored code in the fork

`ports/muda` 0.19.3 and `ports/tray-icon` 0.24.1 are excluded from the fork's
workspace and not patched in, and both Olympus and the fork use crates.io
`muda` 0.22 / `tray-icon` 0.27, which already target GTK4 / `ksni`.
`vendor/wayland-scanner` 0.31.10 is no longer needed now that crates.io 0.31.11
carries `quick-xml` 0.41. Removing all three cuts the fork's review surface
without changing what Olympus builds. `FORK_NOTES.md` also still describes the
fork as "~82 commits ahead" (August).

## 6. What this review did not cover

- Nothing was built or run. Linux runtime evidence comes from the V8 audit's
  test run (desktop library tests pass on Linux against this pin, 2026-12-18).
- The fork's own CI on `4be4382` was not checked; this session could read the
  fork's git history but not its GitHub API.
- GitHub's advisory database for `tauri-apps/*` was not queried directly; §4
  relies on RustSec and the published CVE list.
- macOS, Windows, iOS and Android port diffs were read for intent, not line by
  line; Olympus ships on all three desktop platforms, so a closer pass on
  `ports/wry/src/wkwebview/` and `webview2/` belongs in the next review.
- `ports/tao` Linux event-loop changes (~1.2k lines) were read for unsafe code,
  threading and resource handling, not for every input-handling path.
- Plugins (`tauri-plugin-dialog`, `tauri-plugin-fs`) come from crates.io, not
  the fork, and are out of scope.

## 7. How this was done

```bash
mkdir review && cd review

# The fork, with upstream Tauri added as a second remote
git clone --bare --filter=blob:none https://github.com/OlympusLedgerOrg/tauri fork.git
git -C fork.git remote add upstream https://github.com/tauri-apps/tauri
git -C fork.git fetch --filter=blob:none upstream dev:refs/remotes/upstream/dev
# The two commits this review compared (fork pin, upstream dev on 2026-12-18)
FORK=4be4382de0260ea320d80d911bb113f1dca00eff
UP=acbafd457c499f61f1dab258b9c25838f2389164
git -C fork.git rev-list --left-right --count "$FORK...$UP"         # 106  54
MB=$(git -C fork.git merge-base "$FORK" "$UP")                     # 74ff201f
git -C fork.git diff --stat "$MB" "$FORK"
git -C fork.git log --format='%h %cs %s' "$FORK..$UP"
git -C fork.git worktree add --detach "$PWD/fork-dev" "$FORK"

# Upstream wry and tao release trees, to compare with ports/
git clone --bare --filter=blob:none https://github.com/tauri-apps/wry up-wry.git
git clone --bare --filter=blob:none https://github.com/tauri-apps/tao up-tao.git
mkdir wry-tag tao-tag
git -C up-wry.git archive wry-v0.58.2 | tar -x -C wry-tag
git -C up-tao.git archive tao-v0.38.0 | tar -x -C tao-tag
diff -ru --strip-trailing-cr wry-tag fork-dev/ports/wry
diff -ru --strip-trailing-cr tao-tag fork-dev/ports/tao

# Upstream Linux fixes since the versions the ports were forward-ported from
# (upstream heads at review time: wry 53c99f5, tao 0157f9a)
git -C up-wry.git log --format='%h %cs %s' wry-v0.56.0..53c99f5 -- src/webkitgtk src/lib.rs
git -C up-tao.git log --format='%h %cs %s' tao-v0.36.0..0157f9a -- src/platform_impl/linux src/platform/unix.rs

# Olympus side: leave review/ and run from the Olympus repository root
cd /path/to/Olympus
grep -n 'OlympusLedgerOrg/tauri' Cargo.toml Cargo.lock deny.toml
```
