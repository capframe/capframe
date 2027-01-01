//! Module dispatch — locate the underlying module binary, version-check it, run it.
use anyhow::{anyhow, bail, Context, Result};
use std::path::PathBuf;
use std::process::Command;

#[derive(Clone, Copy, Debug)]
pub enum Module {
    Find,
    Bind,
    Guard,
}

impl Module {
    /// Binary name we shell out to today.
    pub fn underlying_binary(self) -> &'static str {
        match self {
            Module::Find => "mcp-recon",
            Module::Bind => "capnagent",
            Module::Guard => "mcp-guard",
        }
    }

    pub fn install_hint(self) -> &'static str {
        match self {
            Module::Find => "https://github.com/euanmcrosson-dotcom/mcp-recon",
            Module::Bind => "https://github.com/euanmcrosson-dotcom/capnagent",
            Module::Guard => "https://github.com/euanmcrosson-dotcom/mcp-guard",
        }
    }

    /// Semver range this capframe build is known to be wire-compatible with.
    /// Bump in lockstep with breaking changes to the underlying binary's CLI.
    pub fn version_req(self) -> &'static str {
        match self {
            Module::Find => ">=0.0.1, <0.1.0",
            // 0.8 and 0.9 kept the flat `--agent/--tools/--limit/--ttl`
            // invocation this CLI dispatches; 0.9's additions are subcommands.
            Module::Bind => ">=0.7.0, <0.10.0",
            Module::Guard => ">=0.5.0, <0.6.0",
        }
    }

    /// The exact module release `capframe install` fetches by default: the
    /// version this capframe build was tested against. Pinning (instead of
    /// asking GitHub's API for "latest") means installs make no API calls, so
    /// they can't be rate-limited, and a new module release can't silently
    /// install something this build's `version_req` band refuses (which is how
    /// `capframe bind` broke from May to Dec 2026). Must sit inside
    /// `version_req`; a unit test enforces it. Bump with the band, in a
    /// capframe release, after the fresh-install e2e passes.
    pub fn pinned_tag(self) -> &'static str {
        match self {
            Module::Find => "v0.0.15",
            Module::Bind => "v0.9.0",
            Module::Guard => "v0.5.9",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            Module::Find => "find",
            Module::Bind => "bind",
            Module::Guard => "guard",
        }
    }
}

pub fn resolve(m: Module) -> Result<PathBuf> {
    which::which(m.underlying_binary()).map_err(|_| {
        anyhow!(
            "module not found: `{}` is not on PATH.\n\nInstall with: capframe install {}\nOr see: {}",
            m.underlying_binary(),
            m.short_name(),
            m.install_hint()
        )
    })
}

/// Whether `v` satisfies `req`, treating a pre-release build as in-band when
/// its release core is in band. semver only matches a pre-release when a
/// comparator names that exact major.minor.patch with a pre-release, so a band
/// like `>=0.0.1, <0.1.0` would reject a legitimate `0.0.13-rc.1` build of a
/// compatible module. We accept the RC iff stripping the pre-release lands in
/// band; an out-of-band version stays rejected, release or pre-release.
pub(crate) fn version_in_band(req: &semver::VersionReq, v: &semver::Version) -> bool {
    if req.matches(v) {
        return true;
    }
    if !v.pre.is_empty() {
        let core = semver::Version::new(v.major, v.minor, v.patch);
        return req.matches(&core);
    }
    false
}

/// Resolve the module binary AND verify its version satisfies `Module::version_req`.
pub fn resolve_compatible(m: Module) -> Result<PathBuf> {
    let bin = resolve(m)?;
    let req = semver::VersionReq::parse(m.version_req())
        .with_context(|| format!("parse version_req for {}", m.underlying_binary()))?;
    let v =
        binary_version(&bin).with_context(|| format!("read --version from {}", bin.display()))?;
    if !version_in_band(&req, &v) {
        bail!(
            "module `{}` is version {} but capframe requires {}.\n\
             Reinstall with: capframe install {}",
            m.underlying_binary(),
            v,
            m.version_req(),
            m.short_name(),
        );
    }
    tracing::debug!(module = m.underlying_binary(), version = %v, "version ok");
    Ok(bin)
}

pub fn binary_version(bin: &std::path::Path) -> Result<semver::Version> {
    let out = Command::new(bin).arg("--version").output()?;
    if !out.status.success() {
        bail!("`{} --version` exited {}", bin.display(), out.status);
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_version(&stdout)
}

/// Accepts both `prog 0.3.1` (clap default) and `prog v0.3.1`.
///
/// Parses the version from the FIRST line only, taking the first whitespace
/// token that is a valid semver (after stripping a leading `v`). Scanning the
/// whole output for the *last* token let a multi-line banner — `prog 0.5.0\n
/// built with rustc 1.80.0` — have an unrelated trailing token parsed as the
/// tool's version, slipping an out-of-band binary past the compatibility gate.
/// Fail closed: if the first line carries no parseable version, error rather
/// than scan further.
pub(crate) fn parse_version(s: &str) -> Result<semver::Version> {
    let first_line = s
        .lines()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| anyhow!("empty --version output"))?;
    first_line
        .split_whitespace()
        .find_map(|tok| semver::Version::parse(tok.trim_start_matches('v')).ok())
        .ok_or_else(|| {
            anyhow!(
                "no semver version in --version line `{}`",
                first_line.trim()
            )
        })
}

pub fn dispatch(m: Module, args: &[String]) -> Result<()> {
    let bin = resolve_compatible(m)?;
    tracing::debug!(?bin, ?args, "dispatching");
    let status = Command::new(&bin)
        .args(args)
        .status()
        .with_context(|| format!("failed to launch {}", bin.display()))?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_clap_default_output() {
        let v = parse_version("mcp-recon 0.3.1\n").unwrap();
        assert_eq!(v, semver::Version::new(0, 3, 1));
    }

    #[test]
    fn parse_v_prefixed() {
        let v = parse_version("capnagent v1.2.0").unwrap();
        assert_eq!(v, semver::Version::new(1, 2, 0));
    }

    #[test]
    fn multiline_banner_uses_first_line_version_not_trailing_token() {
        // A tool whose --version prints a build/toolchain line after the
        // version must NOT have the trailing token parsed as its version —
        // that let an out-of-band binary slip through the compat gate.
        let v = parse_version("mcp-recon 0.5.0\nrelease build 0.0.9\n").unwrap();
        assert_eq!(v, semver::Version::new(0, 5, 0));

        let v = parse_version("mcp-guard 0.5.2\nbuilt with rustc 1.80.0\n").unwrap();
        assert_eq!(v, semver::Version::new(0, 5, 2));
    }

    #[test]
    fn errors_when_first_line_has_no_version() {
        assert!(parse_version("some-tool\nversion: 1.2.3\n").is_err());
    }

    #[test]
    fn version_band_accepts_in_band_prerelease_but_not_out_of_band() {
        let req = semver::VersionReq::parse(">=0.0.1, <0.1.0").unwrap();
        // a release-candidate of an in-band version is accepted (its release
        // core 0.0.13 is in band) — semver's default would reject it
        assert!(version_in_band(
            &req,
            &semver::Version::parse("0.0.13-rc.1").unwrap()
        ));
        assert!(version_in_band(
            &req,
            &semver::Version::parse("0.0.13").unwrap()
        ));
        // out-of-band stays rejected, release or pre-release
        assert!(!version_in_band(
            &req,
            &semver::Version::parse("0.5.0").unwrap()
        ));
        assert!(!version_in_band(
            &req,
            &semver::Version::parse("0.5.0-rc.1").unwrap()
        ));
    }

    /// Each module's declared band must accept the version we actually ship.
    ///
    /// capnagent 0.9.0 kept the flat `--agent/--tools/--limit/--ttl` shape
    /// that `capframe bind` dispatches (see its CHANGELOG: "the legacy flat
    /// invocation ... is unchanged"), but the band was never bumped past
    /// 0.8.0 — so the gate rejected a wire-compatible binary and `bind` was
    /// unreachable. Pin the shipped versions here so a band and its module
    /// can't drift apart silently again.
    ///
    /// These are hand-maintained constants, so this test is a lagging check —
    /// it only notices drift once someone updates the pin (Guard sat at 0.5.6
    /// against a 0.5.7 release). `scripts/check_module_bands.py`, run weekly by
    /// `.github/workflows/module-bands.yml`, is the leading one: it resolves
    /// the shipped versions live from GitHub Releases and PyPI. Keep both —
    /// this runs offline on every push, that one catches releases made
    /// elsewhere.
    ///
    /// Since v0.2.3 the "shipped versions" are `Module::pinned_tag`, which is
    /// exactly what `capframe install` fetches, so the pin and band can't drift.
    #[test]
    fn bands_accept_the_pinned_install_versions() {
        for m in [Module::Find, Module::Bind, Module::Guard] {
            let tag = m.pinned_tag();
            let req = semver::VersionReq::parse(m.version_req()).unwrap();
            let v = semver::Version::parse(tag.trim_start_matches('v'))
                .unwrap_or_else(|e| panic!("pinned tag `{tag}` is not semver: {e}"));
            assert!(
                version_in_band(&req, &v),
                "band `{}` for `{}` rejects its own pinned install tag {tag}",
                m.version_req(),
                m.underlying_binary(),
            );
        }
    }

    /// Widening a band must not make it unbounded — the next major/minor
    /// series may break the CLI shape, and that has to fail closed.
    #[test]
    fn bind_band_still_rejects_out_of_band_versions() {
        let req = semver::VersionReq::parse(Module::Bind.version_req()).unwrap();
        for bad in ["0.6.9", "0.10.0", "1.0.0"] {
            assert!(
                !version_in_band(&req, &semver::Version::parse(bad).unwrap()),
                "bind band must reject {bad}",
            );
        }
    }
}
