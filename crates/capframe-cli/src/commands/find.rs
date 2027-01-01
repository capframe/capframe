//! `capframe find` — discover the tool surface of an MCP server.
//!
//! Defaults to **in-process** dispatch: pulls in `mcp-recon-core` as a
//! library, calls the deterministic classifier directly, and emits the
//! `capframe.findings.v1` envelope. Skipping the subprocess hop trims
//! ~30–100ms of startup (PATH resolution + binary load + clap parse) and
//! removes a flaky integration point — the on-PATH binary no longer needs
//! to exist, match a version range, or speak a stable CLI surface.
//!
//! `--external` falls back to the legacy subprocess path against whichever
//! `mcp-recon` is on PATH. Useful when:
//! - The on-PATH binary is a newer release than the version capframe
//!   compiled against and the user wants the newer rules.
//! - Cross-checking that the in-process output matches the subprocess
//!   output bit-for-bit.

use anyhow::{Context, Result};
use capframe_findings as cff;
use clap::Args as ClapArgs;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;

use crate::modules::{dispatch, resolve_compatible, Module};

/// Version of `mcp-recon-core` we compile against. Keep in lockstep with
/// the `tag` value in this crate's Cargo.toml. Used as `scanner.version`
/// in the emitted envelope so consumers can see exactly which classifier
/// did the work.
const MCP_RECON_CORE_VERSION: &str = "0.0.14";

#[derive(ClapArgs, Debug)]
#[command(about = "Discover the tool surface of an MCP server")]
pub struct Args {
    /// What to scan: an MCP client config with `mcpServers` (Claude Desktop,
    /// Cursor, Cline), whose servers are launched and enumerated live, or an
    /// existing mcp-recon.inventory.v1 JSON file.
    pub target: PathBuf,

    /// Per-server handshake + tools/list timeout when scanning a config.
    #[arg(long, default_value_t = 60)]
    pub timeout_secs: u64,

    /// Write findings to this file (default: ./capframe.findings.json)
    #[arg(short, long, default_value = "capframe.findings.json")]
    pub out: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Json)]
    pub format: Format,

    /// Skip the in-process classifier and shell out to the on-PATH
    /// `mcp-recon` binary instead. The on-PATH version must satisfy
    /// `Module::Find::version_req`; mismatches are rejected.
    #[arg(long)]
    pub external: bool,
}

#[derive(clap::ValueEnum, Clone, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Pretty,
}

pub fn run(mut args: Args) -> Result<()> {
    // A client config is enumerated live into a temp inventory first; both
    // classify paths then work on that inventory. The guard removes it.
    let _tmp = match classify_target(&args.target)? {
        TargetKind::Inventory => None,
        TargetKind::McpConfig => {
            let inv = enumerate_config(&args.target, &args.out, args.timeout_secs)?;
            args.target = inv.0.clone();
            Some(inv)
        }
    };
    if args.external {
        return run_external(&args);
    }
    run_inprocess(&args)
}

#[derive(Debug, PartialEq, Eq)]
enum TargetKind {
    Inventory,
    McpConfig,
}

/// Decide what `target` is from its contents, not its extension: a JSON
/// object with an `mcpServers` object is a client config; anything else is
/// handed to the inventory parser (which reports its own error).
fn classify_target(path: &Path) -> Result<TargetKind> {
    // Unreadable target: not a config we can enumerate. Leave it to the
    // normal path, so `--external` still version-gates before touching it
    // and the in-process path reports the read error itself.
    match fs::read_to_string(path) {
        Ok(body) => Ok(kind_of(&body)),
        Err(_) => Ok(TargetKind::Inventory),
    }
}

fn kind_of(body: &str) -> TargetKind {
    match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) if v.get("mcpServers").is_some_and(|s| s.is_object()) => TargetKind::McpConfig,
        _ => TargetKind::Inventory,
    }
}

/// Temp inventory path, removed on drop.
struct TempInventory(PathBuf);
impl Drop for TempInventory {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Launch and enumerate every server in a client config with the installed,
/// version-checked `mcp-recon enumerate`, writing an inventory beside `out`.
fn enumerate_config(config: &Path, out: &Path, timeout_secs: u64) -> Result<TempInventory> {
    let bin = resolve_compatible(Module::Find).context(
        "scanning an MCP config launches its servers via the Find module; install it with `capframe install find`",
    )?;
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::env::current_dir().context("resolve current directory")?,
    };
    let inv = TempInventory(dir.join(format!(
        ".capframe-inventory-{}-{}.json",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    )));
    let mut child = std::process::Command::new(&bin)
        .arg("enumerate")
        .arg(config)
        .arg("--out")
        .arg(&inv.0)
        .arg("--timeout-secs")
        .arg(timeout_secs.to_string())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn {} enumerate", bin.display()))?;
    // mcp-recon writes progress to stderr. Stream it live, minus its closing
    // "wrote <inventory> — classify with: ..." hint: that temp file is
    // classified and deleted here, so the hint would point at nothing.
    if let Some(progress) = child.stderr.take() {
        use std::io::BufRead as _;
        for line in std::io::BufReader::new(progress)
            .lines()
            .map_while(Result::ok)
        {
            if !line.contains("classify with:") {
                eprintln!("{line}");
            }
        }
    }
    let status = child.wait().context("wait for mcp-recon enumerate")?;
    if !status.success() {
        anyhow::bail!("`mcp-recon enumerate {}` exited {status}", config.display());
    }
    if !inv.0.exists() {
        anyhow::bail!("`mcp-recon enumerate` reported success but wrote no inventory");
    }
    // Fail closed: if no server yielded a single tool, nothing was scanned.
    // Writing "0 findings" and exiting 0 would read as a clean result.
    let body = fs::read_to_string(&inv.0).context("read enumerated inventory")?;
    let scanned: mcp_recon_core::McpInventory =
        serde_json::from_str(&body).context("parse enumerated inventory")?;
    ensure_something_scanned(&scanned, config)?;
    Ok(inv)
}

fn ensure_something_scanned(inv: &mcp_recon_core::McpInventory, config: &Path) -> Result<()> {
    let tools: usize = inv.servers.iter().map(|s| s.tools.len()).sum();
    if tools == 0 {
        anyhow::bail!(
            "no server in {} could be enumerated (0 tools), so nothing was scanned. \
             See the per-server errors above; check each server's `command` starts on its own.",
            config.display()
        );
    }
    Ok(())
}

fn run_external(args: &Args) -> Result<()> {
    tracing::info!(target = %args.target.display(), "capframe find (external / subprocess)");
    let mut raw = vec![
        "--target".to_string(),
        args.target.display().to_string(),
        "--out".to_string(),
        args.out.display().to_string(),
    ];
    if args.format == Format::Pretty {
        raw.push("--pretty".into());
    }
    dispatch(Module::Find, &raw)
}

fn run_inprocess(args: &Args) -> Result<()> {
    tracing::info!(target = %args.target.display(), "capframe find (in-process)");
    let body = fs::read_to_string(&args.target)
        .with_context(|| format!("read {}", args.target.display()))?;
    let inv: mcp_recon_core::McpInventory = serde_json::from_str(&body).with_context(|| {
        format!(
            "{} is neither an MCP client config (a JSON object with `mcpServers`, \
             e.g. claude_desktop_config.json) nor an mcp-recon.inventory.v1 file",
            args.target.display()
        )
    })?;
    let core_findings = mcp_recon_core::classify(&inv);
    let envelope = build_envelope(&inv, &core_findings, &args.target);
    let json = if args.format == Format::Pretty {
        serde_json::to_string_pretty(&envelope)?
    } else {
        serde_json::to_string(&envelope)?
    };
    fs::write(&args.out, json).with_context(|| format!("write {}", args.out.display()))?;
    println!(
        "capframe: wrote {} ({} findings across {} tools)",
        args.out.display(),
        envelope.findings.len(),
        envelope.tools.len()
    );
    tracing::debug!(
        path = %args.out.display(),
        findings = envelope.findings.len(),
        "wrote capframe.findings.v1"
    );
    Ok(())
}

fn build_envelope(
    inv: &mcp_recon_core::McpInventory,
    core_findings: &[mcp_recon_core::Finding],
    target_path: &Path,
) -> cff::Findings {
    let findings: Vec<cff::Finding> = core_findings.iter().map(translate_finding).collect();
    let tools: Vec<cff::Tool> = inv
        .servers
        .iter()
        .flat_map(|s| &s.tools)
        .map(translate_tool)
        .collect();
    let by_severity = severity_counts(&findings);
    let total = by_severity.info
        + by_severity.low
        + by_severity.medium
        + by_severity.high
        + by_severity.critical;
    let by_category = category_counts(&findings);

    cff::Findings {
        schema_version: cff::SCHEMA_VERSION.to_string(),
        scanned_at: OffsetDateTime::now_utc(),
        scan_id: None,
        scanner: cff::Scanner {
            name: "mcp-recon".to_string(),
            version: MCP_RECON_CORE_VERSION.to_string(),
        },
        target: cff::Target {
            kind: cff::TargetKind::McpServer,
            name: None,
            url: None,
            path: Some(target_path.display().to_string()),
            transport: None,
        },
        tools,
        findings,
        summary: cff::Summary {
            total,
            by_severity,
            by_category,
            mappings: cff::Mappings::default(),
        },
    }
}

fn translate_finding(f: &mcp_recon_core::Finding) -> cff::Finding {
    cff::Finding {
        id: f.id.clone(),
        severity: translate_severity(f.severity),
        category: translate_category(f.category),
        cast_category: category_to_cast(f.category),
        title: f.title.clone(),
        description: f.description.clone(),
        tool: f.tool.clone(),
        evidence: None,
        remediation: f.remediation.clone(),
        mappings: cff::Mappings {
            owasp_llm: f.mappings.owasp_llm.clone(),
            nist_rmf: f.mappings.nist_rmf.clone(),
            mitre_atlas: f.mappings.mitre_atlas.clone(),
        },
        first_seen: None,
        last_seen: None,
    }
}

fn translate_severity(s: mcp_recon_core::Severity) -> cff::Severity {
    use mcp_recon_core::Severity as M;
    match s {
        M::Info => cff::Severity::Info,
        M::Low => cff::Severity::Low,
        M::Medium => cff::Severity::Medium,
        M::High => cff::Severity::High,
        M::Critical => cff::Severity::Critical,
    }
}

fn translate_category(c: mcp_recon_core::Category) -> cff::Category {
    use mcp_recon_core::Category as M;
    // mcp-recon-core and capframe-findings carry the same 13 categories
    // today. Exhaustive match — the compiler will surface any drift between
    // the two type families the moment one side adds a new variant.
    match c {
        M::IndirectInjection => cff::Category::IndirectInjection,
        M::ExcessiveAgency => cff::Category::ExcessiveAgency,
        M::UnconstrainedInput => cff::Category::UnconstrainedInput,
        M::MissingAuthz => cff::Category::MissingAuthz,
        M::InsecureOutputHandling => cff::Category::InsecureOutputHandling,
        M::SecretExposure => cff::Category::SecretExposure,
        M::ToolNamingConflict => cff::Category::ToolNamingConflict,
        M::Deserialization => cff::Category::Deserialization,
        M::SsrfSurface => cff::Category::SsrfSurface,
        M::FilesystemEgress => cff::Category::FilesystemEgress,
        M::NetworkEgress => cff::Category::NetworkEgress,
        M::UntrustedDependency => cff::Category::UntrustedDependency,
        M::Other => cff::Category::Other,
    }
}

fn translate_tool(t: &mcp_recon_core::Tool) -> cff::Tool {
    cff::Tool {
        name: t.name.clone(),
        description: t.description.clone(),
        parameters: t.parameters.clone(),
        side_effects: t
            .side_effects
            .iter()
            .map(|s| translate_side_effect(*s))
            .collect(),
        auth_required: t.auth_required,
        rate_limited: t.rate_limited,
    }
}

fn translate_side_effect(s: mcp_recon_core::SideEffect) -> cff::SideEffect {
    use mcp_recon_core::SideEffect as M;
    match s {
        M::Read => cff::SideEffect::Read,
        M::Write => cff::SideEffect::Write,
        M::Network => cff::SideEffect::Network,
        M::Filesystem => cff::SideEffect::Filesystem,
        M::Execute => cff::SideEffect::Execute,
        M::Money => cff::SideEffect::Money,
        M::Irreversible => cff::SideEffect::Irreversible,
    }
}

fn category_to_cast(c: mcp_recon_core::Category) -> Vec<cff::CastCategory> {
    use cff::CastCategory::*;
    use mcp_recon_core::Category as M;
    match c {
        M::ExcessiveAgency => vec![Cast01],
        M::IndirectInjection => vec![Cast02],
        M::UnconstrainedInput => vec![Cast03],
        M::MissingAuthz => vec![Cast03],
        M::InsecureOutputHandling => vec![Cast01],
        M::SecretExposure => vec![Cast01],
        M::SsrfSurface => vec![Cast02],
        M::FilesystemEgress => vec![Cast01],
        M::NetworkEgress => vec![Cast02],
        M::ToolNamingConflict => vec![Cast04],
        M::UntrustedDependency => vec![Cast04],
        M::Deserialization => vec![Cast01],
        M::Other => vec![],
    }
}

fn severity_counts(findings: &[cff::Finding]) -> cff::SeverityCounts {
    let mut c = cff::SeverityCounts::default();
    for f in findings {
        match f.severity {
            cff::Severity::Info => c.info += 1,
            cff::Severity::Low => c.low += 1,
            cff::Severity::Medium => c.medium += 1,
            cff::Severity::High => c.high += 1,
            cff::Severity::Critical => c.critical += 1,
        }
    }
    c
}

fn category_counts(findings: &[cff::Finding]) -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    for f in findings {
        let key = serde_json::to_value(f.category)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_else(|| "other".to_string());
        *map.entry(key).or_default() += 1;
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config whose servers all fail to start must not produce a "clean"
    /// 0-finding result with exit 0.
    #[test]
    fn config_scan_with_zero_tools_fails_closed() {
        let empty: mcp_recon_core::McpInventory =
            serde_json::from_str(r#"{"schema":"mcp-recon.inventory.v1","servers":[]}"#).unwrap();
        assert!(ensure_something_scanned(&empty, Path::new("c.json")).is_err());
    }

    #[test]
    fn mcp_client_config_is_detected_by_content() {
        let cfg = r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","x"]}}}"#;
        assert_eq!(kind_of(cfg), TargetKind::McpConfig);
        // Cursor/Cline configs carry extra top-level keys; still a config.
        let cursor = r#"{"mcpServers":{},"other":1}"#;
        assert_eq!(kind_of(cursor), TargetKind::McpConfig);
    }

    #[test]
    fn inventories_and_junk_go_to_the_inventory_parser() {
        let inv = r#"{"schema":"mcp-recon.inventory.v1","servers":[]}"#;
        assert_eq!(kind_of(inv), TargetKind::Inventory);
        // `mcpServers` must be an object; a string is not a config.
        assert_eq!(kind_of(r#"{"mcpServers":"x"}"#), TargetKind::Inventory);
        // Non-JSON (e.g. the old README's .toml) falls through to the parser,
        // which now explains both accepted inputs.
        assert_eq!(kind_of("[server]\nname = \"x\""), TargetKind::Inventory);
    }

    fn inv_with_one_tool(
        name: &str,
        desc: &str,
        params: serde_json::Value,
    ) -> mcp_recon_core::McpInventory {
        mcp_recon_core::McpInventory {
            schema: mcp_recon_core::INVENTORY_SCHEMA.into(),
            servers: vec![mcp_recon_core::McpServer {
                name: "t".into(),
                transport: Some(mcp_recon_core::Transport::Stdio),
                tools: vec![mcp_recon_core::Tool {
                    name: name.into(),
                    description: Some(desc.into()),
                    parameters: if params.is_null() { None } else { Some(params) },
                    side_effects: vec![],
                    auth_required: Some(true),
                    rate_limited: None,
                }],
            }],
        }
    }

    #[test]
    fn build_envelope_emits_schema_tag_and_scanner_metadata() {
        let inv = inv_with_one_tool("run_shell", "Run a shell command", serde_json::json!(null));
        let findings = mcp_recon_core::classify(&inv);
        let env = build_envelope(&inv, &findings, Path::new("test.json"));
        assert_eq!(env.schema_version, cff::SCHEMA_VERSION);
        assert_eq!(env.scanner.name, "mcp-recon");
        assert_eq!(env.scanner.version, MCP_RECON_CORE_VERSION);
        // R7 should have fired on "run_shell" + "Run a shell command".
        assert!(env.findings.iter().any(|f| f.id.contains("r7")));
        assert_eq!(env.summary.by_severity.critical, 1);
        assert_eq!(env.summary.total, 1);
        // by_category must be populated, not an empty map.
        assert!(
            !env.summary.by_category.is_empty(),
            "by_category must not be empty when there are findings"
        );
        assert_eq!(
            env.summary
                .by_category
                .get("excessive_agency")
                .copied()
                .unwrap_or(0),
            1,
            "R7 maps to excessive_agency; by_category: {:?}",
            env.summary.by_category
        );
    }

    #[test]
    fn mcp_recon_core_version_matches_cargo_tag() {
        // The stamped scanner.version is a hand-maintained constant; this guards
        // it against drifting from the git tag the classifier is actually pinned
        // to, so an envelope can't silently mislabel which classifier ran.
        let manifest = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"));
        let line = manifest
            .lines()
            .find(|l| l.contains("mcp-recon-core") && l.contains("tag"))
            .expect("mcp-recon-core dependency line with a tag");
        let tag = line
            .split("tag")
            .nth(1)
            .and_then(|rest| rest.split('"').nth(1))
            .expect("tag = \"...\" value");
        assert_eq!(
            tag.trim_start_matches('v'),
            MCP_RECON_CORE_VERSION,
            "MCP_RECON_CORE_VERSION ({MCP_RECON_CORE_VERSION}) is out of sync with the \
             Cargo.toml git tag ({tag}); bump them together"
        );
    }

    #[test]
    fn translate_finding_emits_cast_for_excessive_agency() {
        let core = mcp_recon_core::Finding {
            id: "f-r4-test".into(),
            severity: mcp_recon_core::Severity::High,
            category: mcp_recon_core::Category::ExcessiveAgency,
            title: "T".into(),
            description: None,
            tool: None,
            remediation: None,
            mappings: mcp_recon_core::Mappings::default(),
            // Left empty on purpose: translate_finding must derive CAST
            // from `category` itself, not trust the core-provided tag.
            cast_category: Vec::new(),
        };
        let out = translate_finding(&core);
        assert!(
            !out.cast_category.is_empty(),
            "ExcessiveAgency must map to at least one CAST category"
        );
        assert!(
            out.cast_category.contains(&cff::CastCategory::Cast01),
            "ExcessiveAgency maps to CAST-01; got: {:?}",
            out.cast_category
        );
    }

    #[test]
    fn translate_finding_emits_cast_for_indirect_injection() {
        let core = mcp_recon_core::Finding {
            id: "f-r6-test".into(),
            severity: mcp_recon_core::Severity::Medium,
            category: mcp_recon_core::Category::IndirectInjection,
            title: "T".into(),
            description: None,
            tool: None,
            remediation: None,
            mappings: mcp_recon_core::Mappings::default(),
            // Left empty on purpose: translate_finding must derive CAST
            // from `category` itself, not trust the core-provided tag.
            cast_category: Vec::new(),
        };
        let out = translate_finding(&core);
        assert!(
            out.cast_category.contains(&cff::CastCategory::Cast02),
            "IndirectInjection maps to CAST-02; got: {:?}",
            out.cast_category
        );
    }

    #[test]
    fn translator_preserves_severity_category_and_mappings() {
        // Construct a synthetic core finding (all the fields we care about).
        let core = mcp_recon_core::Finding {
            id: "f-r4-test".into(),
            severity: mcp_recon_core::Severity::High,
            category: mcp_recon_core::Category::ExcessiveAgency,
            title: "T".into(),
            description: Some("D".into()),
            tool: Some("t".into()),
            remediation: Some("R".into()),
            mappings: mcp_recon_core::Mappings {
                owasp_llm: vec!["LLM08".into()],
                nist_rmf: vec!["MANAGE-2.2".into()],
                mitre_atlas: vec!["T0051".into()],
            },
            cast_category: Vec::new(),
        };
        let out = translate_finding(&core);
        assert_eq!(out.id, "f-r4-test");
        assert!(matches!(out.severity, cff::Severity::High));
        assert!(matches!(out.category, cff::Category::ExcessiveAgency));
        assert_eq!(out.mappings.owasp_llm, vec!["LLM08"]);
        assert_eq!(out.mappings.nist_rmf, vec!["MANAGE-2.2"]);
        assert_eq!(out.mappings.mitre_atlas, vec!["T0051"]);
        assert!(out.evidence.is_none());
        assert!(out.first_seen.is_none());
        assert!(out.last_seen.is_none());
    }
}
