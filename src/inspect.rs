// SPDX-License-Identifier: AGPL-3.0-only

//! Discovery and single-file inspection commands (`--formats`, `--inspect`,
//! `--outline`, `--extract`, `--doctor`, `--mcp-config`).

use std::io::IsTerminal as _;
use std::sync::Arc;

use rgx_core::{Ctx, Result};

use crate::adapters::{build_registry_for_args, registry};
use crate::cli_args::{Args, built_format_groups, parse_size};
use crate::index_cmd::FactsCollector;
use crate::search::MAX_ARCHIVE_MEMBERS;
use crate::sinks::{json_esc, slash_path};
use crate::{pick, rc};

pub(crate) fn print_formats(json: bool) {
    let mut groups = built_format_groups();
    for (_, items) in &mut groups {
        items.sort_unstable();
    }
    let total: usize = groups.iter().map(|(_, items)| items.len()).sum();
    if json {
        let mut out = format!("{{\"total\":{total},\"categories\":{{");
        for (idx, (cat, items)) in groups.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&json_esc(cat));
            out.push_str("\":[");
            for (j, item) in items.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&json_esc(item));
                out.push('"');
            }
            out.push(']');
        }
        out.push_str("}}");
        println!("{out}");
        return;
    }
    println!("Built-in readable formats ({total}):");
    for (cat, items) in &groups {
        println!("  {cat} ({}): {}", items.len(), items.join(", "));
    }
    println!("\nTip: use `rgx --inspect <FILE>` to see which adapter claims a file.");
}

fn format_fact_value(v: &str) -> String {
    if v.is_empty() || v.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", v.replace('"', "\\\""))
    } else {
        v.to_string()
    }
}

struct ExtractedFile {
    data: Vec<u8>,
    units: Vec<rgx_core::Found>,
    facts: Vec<rgx_core::Field>,
    fell_through_raw: bool,
}

fn extract_file_units_and_facts(flag: &str, target: &str, args: &Args) -> Result<ExtractedFile> {
    let meta = std::fs::metadata(target)
        .map_err(|e| rgx_core::anyhow!("{flag}: cannot access '{target}': {e}"))?;
    if !meta.is_file() {
        rgx_core::bail!("{flag}: '{target}' is not a regular file");
    }
    let max = parse_size(&args.max_filesize)?;
    if meta.len() > max {
        rgx_core::bail!(
            "{flag}: '{target}' ({} bytes) exceeds --max-filesize ({})",
            meta.len(),
            args.max_filesize
        );
    }
    let data = std::fs::read(target)
        .map_err(|e| rgx_core::anyhow!("{flag}: failed to read '{target}': {e}"))?;
    let registry = Arc::new(build_registry_for_args(args)?);
    let collector = Arc::new(FactsCollector::new());
    let ctx = Arc::new(Ctx {
        max_depth: args.max_adapter_depth,
        max_members: MAX_ARCHIVE_MEMBERS,
        max_file_size: max as usize,
        filter: None,
        facts_sink: Some(Arc::clone(&collector) as Arc<dyn rgx_core::FactsSink>),
    });
    let mut units = Vec::new();
    let fell_through_raw = rgx_core::process(&registry, target, &data, 0, &ctx, &mut units);
    let records = collector.take();
    let facts: Vec<rgx_core::Field> = records.into_iter().flat_map(|r| r.facts).collect();
    Ok(ExtractedFile {
        data,
        units,
        facts,
        fell_through_raw,
    })
}

pub(crate) fn inspect_file(target: &str, args: &Args) -> Result<()> {
    let ExtractedFile {
        data,
        units,
        facts,
        fell_through_raw,
    } = extract_file_units_and_facts("--inspect", target, args)?;

    let mut adapters: Vec<&'static str> = Vec::new();
    for u in &units {
        if !adapters.contains(&u.via) {
            adapters.push(u.via);
        }
    }
    if adapters.is_empty() {
        adapters.push("raw");
    }

    const MAX_PREVIEW_LINES: usize = 12;
    const MAX_PREVIEW_BYTES: usize = 800;
    let mut preview_lines: Vec<String> = Vec::new();
    let mut preview_bytes = 0usize;
    'outer: for u in &units {
        let text = String::from_utf8_lossy(&u.bytes);
        for raw_line in text.lines() {
            let cleaned: String = raw_line
                .chars()
                .map(|c| if c.is_control() && c != '\t' { ' ' } else { c })
                .collect();
            let trimmed = cleaned.trim();
            if trimmed.is_empty() {
                continue;
            }
            preview_bytes += trimmed.len();
            preview_lines.push(trimmed.to_string());
            if preview_lines.len() >= MAX_PREVIEW_LINES || preview_bytes >= MAX_PREVIEW_BYTES {
                break 'outer;
            }
        }
    }
    let preview = preview_lines.join("\n");

    if args.json {
        let adapters_json: Vec<String> = adapters
            .iter()
            .map(|a| format!("\"{}\"", json_esc(a)))
            .collect();
        let facts_json: Vec<String> = facts
            .iter()
            .map(|f| {
                format!(
                    "{{\"name\":\"{}\",\"value\":\"{}\"}}",
                    json_esc(&f.name),
                    json_esc(&f.value)
                )
            })
            .collect();
        println!(
            "{{\"path\":\"{}\",\"size\":{},\"fell_through_raw\":{},\"adapters\":[{}],\"units\":{},\"facts\":[{}],\"preview\":\"{}\"}}",
            json_esc(target),
            data.len(),
            fell_through_raw,
            adapters_json.join(","),
            units.len(),
            facts_json.join(","),
            json_esc(&preview)
        );
        return Ok(());
    }

    println!("File: {target} ({} bytes)", data.len());
    println!(
        "Adapters: {} (units: {}{})",
        adapters.join(", "),
        units.len(),
        if fell_through_raw {
            ", raw fallback"
        } else {
            ""
        }
    );
    if !facts.is_empty() {
        println!("\nFacts (usable with --filter):");
        for f in &facts {
            println!("  {}: {}", f.name, format_fact_value(&f.value));
        }
        if let Some(sample) = facts
            .iter()
            .find(|f| f.name == "mime")
            .or_else(|| facts.iter().find(|f| f.name == "format"))
        {
            println!(
                "  Example: rgx \"term\" --filter '{}:{}' .",
                sample.name,
                format_fact_value(&sample.value)
            );
        }
    }
    println!("\nText preview:");
    if preview.is_empty() {
        println!(
            "  (no searchable text extracted — binary-only container, encrypted file, or scanned image needing tesseract)"
        );
    } else {
        for line in &preview_lines {
            println!("  {line}");
        }
    }
    Ok(())
}

pub(crate) fn outline_file(target: &str, args: &Args) -> Result<()> {
    let extracted = extract_file_units_and_facts("--outline", target, args)?;
    let outline = rgx_core::semantic::build_outline(
        target,
        extracted.data.len(),
        &extracted.units,
        &extracted.facts,
    );
    if args.json {
        println!("{}", outline.render_json());
    } else {
        print!("{}", outline.render_text());
    }
    Ok(())
}

pub(crate) fn extract_file(target: &str, args: &Args) -> Result<()> {
    let extracted = extract_file_units_and_facts("--extract", target, args)?;
    let mut adapters: Vec<&'static str> = Vec::new();
    for u in &extracted.units {
        if !adapters.contains(&u.via) {
            adapters.push(u.via);
        }
    }
    if adapters.is_empty() {
        adapters.push("raw");
    }

    if args.json {
        let adapters_json: Vec<String> = adapters
            .iter()
            .map(|a| format!("\"{}\"", json_esc(a)))
            .collect();
        let units_json: Vec<String> = extracted
            .units
            .iter()
            .map(|u| {
                let text = String::from_utf8_lossy(&u.bytes);
                format!(
                    "{{\"path\":\"{}\",\"adapter\":\"{}\",\"bytes\":{},\"text\":\"{}\"}}",
                    json_esc(&u.path),
                    json_esc(u.via),
                    u.bytes.len(),
                    json_esc(&text)
                )
            })
            .collect();
        println!(
            "{{\"path\":\"{}\",\"size\":{},\"fell_through_raw\":{},\"adapters\":[{}],\"units\":[{}]}}",
            json_esc(target),
            extracted.data.len(),
            extracted.fell_through_raw,
            adapters_json.join(","),
            units_json.join(","),
        );
        return Ok(());
    }

    use std::io::Write as _;
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if extracted.units.len() <= 1 {
        if let Some(u) = extracted.units.first() {
            out.write_all(&u.bytes)?;
            if !u.bytes.ends_with(b"\n") && std::io::stdout().is_terminal() {
                writeln!(out)?;
            }
        }
    } else {
        for (idx, u) in extracted.units.iter().enumerate() {
            if idx > 0 {
                writeln!(out)?;
            }
            writeln!(out, "=== {} (via {}) ===", u.path, u.via)?;
            out.write_all(&u.bytes)?;
            if !u.bytes.ends_with(b"\n") {
                writeln!(out)?;
            }
        }
    }
    out.flush()?;
    Ok(())
}

pub(crate) fn run_doctor(args: &Args) -> Result<()> {
    let profile = rgx_core::detect::probe_profile();
    let tier = rgx_core::detect::decide_tier(profile);
    let config_path = rc::locate().map(|p| slash_path(&p.display().to_string()));
    let bin = mcp_binary_command();
    let reg = registry();
    let adapter_count = reg.chain().count();

    let mut tools: Vec<(&'static str, &'static str, Option<String>)> = vec![
        ("tesseract", "OCR / scanned images", pick::scan("tesseract")),
        (
            "pdftoppm",
            "PDF page rasteriser (for OCR)",
            pick::scan("pdftoppm"),
        ),
        (
            "pdftocairo",
            "PDF page rasteriser (for OCR)",
            pick::scan("pdftocairo"),
        ),
        ("soffice", "Legacy Office converter", pick::scan("soffice")),
        (
            "libreoffice",
            "Legacy Office converter",
            pick::scan("libreoffice"),
        ),
    ];
    for &cand in pick::CANDIDATES {
        tools.push((cand, "Interactive picker (--pick)", pick::scan(cand)));
    }

    if args.json {
        let cfg_json = config_path
            .as_deref()
            .map(|p| format!("\"{}\"", json_esc(p)))
            .unwrap_or_else(|| "null".to_string());
        let tools_json: Vec<String> = tools
            .iter()
            .map(|(name, role, path)| {
                let path_json = path
                    .as_deref()
                    .map(|p| format!("\"{}\"", json_esc(p)))
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "{{\"name\":\"{}\",\"role\":\"{}\",\"available\":{},\"path\":{}}}",
                    json_esc(name),
                    json_esc(role),
                    path.is_some(),
                    path_json
                )
            })
            .collect();
        println!(
            "{{\"version\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"cpu_tier\":\"{}\",\"binary\":\"{}\",\"config\":{},\"adapters\":{},\"optional_tools\":[{}]}}",
            json_esc(env!("CARGO_PKG_VERSION")),
            json_esc(std::env::consts::OS),
            json_esc(std::env::consts::ARCH),
            json_esc(tier.name()),
            json_esc(&bin),
            cfg_json,
            adapter_count,
            tools_json.join(",")
        );
        return Ok(());
    }

    println!("rgx {}", env!("CARGO_PKG_VERSION"));
    println!("Binary:   {bin}");
    println!(
        "Platform: {}/{} (SIMD tier: {})",
        std::env::consts::OS,
        std::env::consts::ARCH,
        tier.name()
    );
    println!(
        "Config:   {}",
        config_path
            .as_deref()
            .unwrap_or("(none — using built-in defaults)")
    );
    println!("Adapters: {adapter_count} enabled in-process");
    println!("\nOptional external tools:");
    for (name, role, found) in &tools {
        match found {
            Some(p) => println!("  [ok]      {name:<12} ({role}) -> {p}"),
            None => println!("  [missing] {name:<12} ({role})"),
        }
    }
    Ok(())
}

fn mcp_binary_command() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "rgx".to_string();
    };
    let resolved = std::fs::canonicalize(&exe).unwrap_or(exe);
    let s = slash_path(&resolved.display().to_string());
    s.strip_prefix("//?/").unwrap_or(&s).to_string()
}

fn mcp_server_args(args: &Args) -> (Vec<String>, Vec<String>) {
    let roots: Vec<String> = if !args.mcp_root.is_empty() {
        args.mcp_root.clone()
    } else {
        let cwd = std::env::current_dir()
            .map(|p| slash_path(&p.display().to_string()))
            .unwrap_or_else(|_| ".".to_string());
        vec![cwd]
    };
    let mut cli_args = vec!["--mcp".to_string()];
    if args.mcp_allow_any_path {
        cli_args.push("--mcp-allow-any-path".to_string());
    } else {
        for r in &roots {
            cli_args.push("--mcp-root".to_string());
            cli_args.push(r.clone());
        }
    }
    (roots, cli_args)
}

fn render_mcp_servers_json(command: &str, cli_args: &[String]) -> String {
    let args_json: Vec<String> = cli_args
        .iter()
        .map(|a| format!("\"{}\"", json_esc(a)))
        .collect();
    format!(
        "{{\n  \"mcpServers\": {{\n    \"rgx\": {{\n      \"command\": \"{}\",\n      \"args\": [{}]\n    }}\n  }}\n}}",
        json_esc(command),
        args_json.join(", ")
    )
}

fn render_vscode_mcp_json(command: &str, cli_args: &[String]) -> String {
    let args_json: Vec<String> = cli_args
        .iter()
        .map(|a| format!("\"{}\"", json_esc(a)))
        .collect();
    format!(
        "{{\n  \"servers\": {{\n    \"rgx\": {{\n      \"type\": \"stdio\",\n      \"command\": \"{}\",\n      \"args\": [{}]\n    }}\n  }}\n}}",
        json_esc(command),
        args_json.join(", ")
    )
}

fn toml_esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn render_codex_mcp_toml(command: &str, cli_args: &[String]) -> String {
    let args_toml: Vec<String> = cli_args
        .iter()
        .map(|a| format!("\"{}\"", toml_esc(a)))
        .collect();
    format!(
        "[mcp_servers.rgx]\ncommand = \"{}\"\nargs = [{}]",
        toml_esc(command),
        args_toml.join(", ")
    )
}

pub(crate) fn print_mcp_config(client: &str, args: &Args) -> Result<()> {
    let command = mcp_binary_command();
    let (roots, cli_args) = mcp_server_args(args);
    let mcp_json = render_mcp_servers_json(&command, &cli_args);
    let vscode_json = render_vscode_mcp_json(&command, &cli_args);
    let codex_toml = render_codex_mcp_toml(&command, &cli_args);

    match client {
        "claude" | "cursor" | "antigravity" | "json" => {
            println!("{mcp_json}");
        }
        "vscode" => {
            println!("{vscode_json}");
        }
        "codex" | "toml" => {
            if args.json {
                println!(
                    "{{\"client\":\"{}\",\"format\":\"toml\",\"toml\":\"{}\"}}",
                    json_esc(client),
                    json_esc(&codex_toml)
                );
            } else {
                println!("{codex_toml}");
            }
        }
        "all" => {
            if args.json {
                let roots_json: Vec<String> = roots
                    .iter()
                    .map(|r| format!("\"{}\"", json_esc(r)))
                    .collect();
                let args_json: Vec<String> = cli_args
                    .iter()
                    .map(|a| format!("\"{}\"", json_esc(a)))
                    .collect();
                let cmd_json = json_esc(&command);
                let mcp_compact = format!(
                    "{{\"mcpServers\":{{\"rgx\":{{\"command\":\"{cmd_json}\",\"args\":[{}]}}}}}}",
                    args_json.join(",")
                );
                let vscode_compact = format!(
                    "{{\"servers\":{{\"rgx\":{{\"type\":\"stdio\",\"command\":\"{cmd_json}\",\"args\":[{}]}}}}}}",
                    args_json.join(",")
                );
                println!(
                    "{{\"command\":\"{}\",\"roots\":[{}],\"args\":[{}],\"claude\":{},\"cursor\":{},\"antigravity\":{},\"vscode\":{},\"codex\":{{\"toml\":\"{}\"}}}}",
                    cmd_json,
                    roots_json.join(","),
                    args_json.join(","),
                    mcp_compact,
                    mcp_compact,
                    mcp_compact,
                    vscode_compact,
                    json_esc(&codex_toml)
                );
            } else {
                println!("# Claude Code / Claude Desktop (.mcp.json):");
                println!("{mcp_json}\n");
                println!("# Cursor (.cursor/mcp.json):");
                println!("{mcp_json}\n");
                println!("# Antigravity (~/.gemini/antigravity/mcp_config.json):");
                println!("{mcp_json}\n");
                println!("# VS Code (.vscode/mcp.json):");
                println!("{vscode_json}\n");
                println!("# Codex CLI (~/.codex/config.toml):");
                println!("{codex_toml}");
            }
        }
        other => {
            rgx_core::bail!(
                "--mcp-config: unsupported client '{other}' (expected claude, cursor, antigravity, vscode, codex, json, toml, all)"
            );
        }
    }
    Ok(())
}
