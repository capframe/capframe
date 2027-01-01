# Changelog

All notable changes to the Capframe dispatcher CLI + findings schema land here.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [SemVer](https://semver.org).

The three underlying modules (`mcp-recon`, `capnagent`, `mcp-guard`) keep their
own changelogs in their own repos.

---

## [Unreleased]

## [0.2.4] — 2027-01-01

### Added

- **`capframe find` accepts an MCP client config.** `capframe find
  ./claude_desktop_config.json` (or a Cursor/Cline config, detected by its
  `mcpServers` key) launches each server with the installed, version-checked
  `mcp-recon enumerate` and classifies the live tool surface. Before this,
  `find` only read an existing inventory, so the README's first step failed.
  It fails closed: if no server yields a tool, it exits 1 instead of writing a
  "clean" 0-finding result.

### Fixed

- **PDF reports with a relative `--out` were silently not written.**
  `--out report.pdf` (the README example) gave the browser a broken file URL.
  Chrome exits 0 on a failed page load, so `report` exited 0 with no PDF.
  `--out` is now resolved to absolute, and the output must start with `%PDF-`
  or `report` fails.

### Changed

- **Leaderboard: README-only clean scans are marked `limited`** (not graded)
  and sort after every scored row. A registry scan with no findings and no
  parameter schemas never ran the input rules, so its 100 carried no signal.

## [0.2.3] — 2027-01-01

### Changed

- **`capframe install` installs pinned, tested module versions** (`Module::pinned_tag`:
  mcp-recon v0.0.15, capnagent v0.9.0, mcp-guard v0.5.9) instead of asking the
  GitHub API for "latest". That means no API calls, so installs can't be
  rate-limited (60 requests/hour per IP unauthenticated, easily exhausted on
  office or CI networks). It also means a new module release can't install
  something this build's version band refuses, which is how `capframe bind`
  broke from May to December 2026. A unit test asserts every pin sits inside
  its band. `--version <tag>` still overrides the pin.
- **New `capframe install --latest`:** installs each module's newest release,
  resolved through the `github.com/.../releases/latest` web redirect (no API).
  It is refused if that release is outside the supported band.
- **`install.sh` / `install.ps1` no longer call api.github.com** to find the
  latest capframe; they follow the same web redirect.

### Added

- **`install-e2e` workflow + `tests/e2e/fresh-install.sh`:** runs the real install
  path on Debian 12, Ubuntu 22.04, Rocky 9 and Ubuntu 24.04 (daily, on release,
  and on installer PRs) and checks install, doctor, find, bind, guard and report.

## [0.2.2] — 2027-01-01

### Fixed

- **Linux x86_64 binary now starts on glibc older than 2.39.** v0.2.1 was built
  natively on ubuntu-latest and failed on Ubuntu 22.04, Debian 12 and RHEL 9.
  It is now built with `cross`, like aarch64.
- **`capframe bind` works with capnagent 0.9.x.** v0.2.1's version band stopped
  at <0.8, so bind refused every capnagent the installer fetched after May.
  (Fix merged as #44; first release to ship it.)
- **`capframe doctor` checks the same version band as dispatch**, so it no longer
  reports `OK` for a module that `bind` / `find` / `guard` would refuse.

Also ships everything merged since v0.2.1 (see entries below), including the
in-process `find` engine on mcp-recon-core v0.0.14 (R11 tool-poisoning).

### Fixed

- **Leaderboard: scans with nothing to inspect no longer score a perfect
  100.** A findings document with no findings and no inspectable tool
  surface (zero tools, or only bare-name stubs with neither description
  nor schema) is now unscored and left off the board, instead of earning
  a zero-penalty 100. `pypi:mcp-atlassian@0.21.1` sat on the live board
  at 100 with `tool_count: 0`: it advertises no tools until configured.
  Unscored scans drop out before source precedence, so an empty sandbox
  capture can no longer displace an inspectable registry scan of the same
  package. Documents with findings are always scored. A run where every
  document is unscored errors instead of publishing an empty board.

## [v0.2.1] — 2026-05-19

### Fixed

- **`capframe guard` actually works now.** v0.2.0 sent `--policy <p>
  --addr <a>` to `mcp-guard`, but `mcp-guard`'s argparse CLI takes one of
  three positional subcommands (`synthesize` / `evaluate` / `backtest`).
  Any user who tried `capframe guard ...` end-to-end hit a dead dispatch.

### Changed

- `capframe guard` now mirrors `mcp-guard` 1:1:
  - `capframe guard synthesize <detail> [--technique-id X] [--kind K]`
  - `capframe guard evaluate <policy> <tool> <args> [--user-context J]`
  - `capframe guard backtest <policy>`
- README + landing-page `Demo` section updated to match.
- Pairs with **mcp-guard v0.5.6**, which adds the `--version` flag
  Capframe's semver gate needs (hardcoded so it works in PyInstaller bundles).

### Tests

- Three new integration tests (Windows + Unix mock dispatch) confirm each
  guard subcommand forwards the right argv. Total test count now **22**
  in capframe + **21** in mcp-recon + smaller suites in the other modules.

---

## [v0.2.0] — 2026-05-19

### Added

- **`capframe install [find|bind|guard]`** — downloads each module from
  its GitHub Releases, verifies the `.sha256` sidecar, extracts into
  `~/.capframe/bin/`, and records the pinned version + hash in
  `~/.capframe/state.json`. State.json doubles as a supply-chain receipt.
- **Semver gating on dispatch** — every `capframe <module> ...`
  invocation first runs `<bin> --version` and matches against
  `Module::version_req`. Mismatches fail fast with a `capframe install
  <module>` hint instead of dispatching and getting a wrong-arg error
  three layers deep.
- **`--limit key=value`** on `capframe bind` — generic, repeatable
  constraint passthrough. Replaces the Shopify-specific
  `--max-refund` flag.
- **Real templated HTML report** via `maud` (severity cards, per-finding
  cards, mappings table, print CSS), plus a `--format pdf` path that
  auto-detects `weasyprint` / `chromium` on `PATH`.
- **JSON Schema conformance test suite** for `findings.v1` (5 tests:
  example validates, Rust roundtrip validates, synthetic minimal
  validates, unknown severity rejected, malformed OWASP ID rejected).
- **Cross-platform integration tests** for the dispatcher — Unix uses
  `#!/bin/sh` mocks, Windows uses `.bat` mocks (via PATHEXT lookup).

### Fixed

- `install.sh` couldn't find the binary inside the release archive's
  `capframe-<ver>-<target>/` subdirectory. Now uses
  `tar --strip-components=1`. (Surfaced by the first Docker smoke
  test; commit `9d7a3c5`.)
- `install.sh` no longer prints a dead `capframe.ai/discord` URL —
  no such redirect exists.

### Changed

- Workspace deps: `dirs`, `maud`, `semver`, `sha2`, `ureq` (+
  `jsonschema`, `assert_cmd`, `predicates`, `tempfile` in dev).
- README rewritten — accurate about the three modules living in
  separate repos, the version-pinning policy, the `capframe install`
  flow, and the PDF tool requirement.

---

## [v0.1.0] — 2026-05-18

### Added

- Initial public release. Dispatcher CLI that resolves the
  Find / Bind / Guard modules via `which::which` on `PATH` and shells
  out to each. `capframe-findings` crate carrying the `findings.v1`
  Rust types matching a public JSON Schema (Draft 2020-12). Static
  marketing site at `capframe.ai`. Cross-compiled to 6 targets
  via the tag-driven release workflow.
- `install.sh` + `install.ps1` with `.sha256` verification.

---

[v0.2.1]: https://github.com/capframe/capframe/releases/tag/v0.2.1
[v0.2.0]: https://github.com/capframe/capframe/releases/tag/v0.2.0
[v0.1.0]: https://github.com/capframe/capframe/releases/tag/v0.1.0
