// SPDX-License-Identifier: Apache-2.0

//! Model Context Protocol (`--mcp`) stdio server entry point.

use std::sync::Arc;

use rgx_core::{Ctx, Registry, Result};

use crate::cli_args::{Args, parse_size};
use crate::search::MAX_ARCHIVE_MEMBERS;

/// Serve the Model Context Protocol on stdio.
///
/// The framing is the one `--serve` already uses: one JSON object per
/// line, newline-delimited, in both directions. The difference is what
/// the objects say. `--serve` takes rgx's own argv arrays; this takes
/// the protocol's methods, and the tools it offers are named by
/// `tools/list`.
///
/// The server owns stdin and never exits on its own: the client closes
/// the stream, and the server answers what came before that.
pub(crate) fn mcp_serve(registry: &Arc<Registry>, args: &Args) -> Result<()> {
    let env_flag = |k: &str| -> bool {
        std::env::var(k)
            .map(|v| {
                let t = v.trim();
                t == "1" || t.eq_ignore_ascii_case("true")
            })
            .unwrap_or(false)
    };
    let env_usize =
        |k: &str| -> Option<usize> { std::env::var(k).ok().and_then(|v| v.trim().parse().ok()) };
    let env_u64 =
        |k: &str| -> Option<u64> { std::env::var(k).ok().and_then(|v| v.trim().parse().ok()) };

    let path_policy = if args.mcp_allow_any_path || env_flag("RGX_MCP_ALLOW_ANY_PATH") {
        rgx_core::mcp::PathPolicy::AllowAll
    } else if !args.mcp_root.is_empty() {
        rgx_core::mcp::PathPolicy::ConfineTo(
            args.mcp_root.iter().map(std::path::PathBuf::from).collect(),
        )
    } else if let Ok(raw_roots) = std::env::var("RGX_MCP_ROOT") {
        let roots: Vec<std::path::PathBuf> = std::env::split_paths(&raw_roots)
            .filter(|p| !p.as_os_str().is_empty())
            .collect();
        if roots.is_empty() {
            rgx_core::mcp::PathPolicy::ConfineTo(vec![std::env::current_dir()?])
        } else {
            rgx_core::mcp::PathPolicy::ConfineTo(roots)
        }
    } else {
        rgx_core::mcp::PathPolicy::ConfineTo(vec![std::env::current_dir()?])
    };

    let mut policy = rgx_core::mcp::McpSecurityPolicy {
        path_policy,
        ..Default::default()
    };
    if let Some(n) = env_usize("RGX_MCP_MAX_FRAME_BYTES").filter(|&n| n >= 1024) {
        policy.max_frame_bytes = n;
    }
    if let Some(n) = env_usize("RGX_MCP_MAX_INLINE_BYTES").filter(|&n| n >= 512) {
        policy.max_inline_bytes = n;
    }
    if let Some(n) = env_u64("RGX_MCP_MAX_QUERY_MS").filter(|&n| n >= 100) {
        policy.max_query_ms = n;
    }
    if env_flag("RGX_MCP_ALLOW_SECRETS") {
        policy.block_sensitive_files = false;
    }
    if env_flag("RGX_NO_SANITIZE_ENV") {
        policy.sanitize_env = false;
    }

    let ctx = Ctx {
        max_depth: args.max_adapter_depth,
        max_members: MAX_ARCHIVE_MEMBERS,
        max_file_size: parse_size(&args.max_filesize)? as usize,
        filter: None,
        facts_sink: None,
    };
    let server = rgx_core::mcp::McpServer::with_security(Arc::clone(registry), ctx, policy);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    server
        .serve(&mut input, &mut output)
        .map_err(|e| rgx_core::anyhow!("mcp: {e}"))
}
