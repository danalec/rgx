// SPDX-License-Identifier: AGPL-3.0-only

//! Model Context Protocol (MCP) server over newline-delimited JSON-RPC 2.0 (`stdio`),
//! exposing `search`, `multi_search`, `facts`, `inspect`, `outline`, `formats`, and
//! `artifact_query` with root confinement, sensitive-file blocking, and `ArtifactStore` spilling.

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::tanukijson::{self, TapeValue};
use crate::{Ctx, Registry};
#[cfg(feature = "std")]
use crate::{
    FactsSink, Field, Outcome, Policy, Reach, filter, matcher::Matcher as _, regex::ByteRegex,
};

/// Default MCP protocol version used when the client requests an unsupported version.
pub const PROTOCOL_VERSION: &str = "2025-03-26";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
pub const SERVER_NAME: &str = "rgx";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const TOOL_SEARCH: &str = "search";
pub const TOOL_MULTI_SEARCH: &str = "multi_search";
pub const TOOL_FACTS: &str = "facts";
pub const TOOL_INSPECT: &str = "inspect";
pub const TOOL_OUTLINE: &str = "outline";
pub const TOOL_FORMATS: &str = "formats";
pub const TOOL_ARTIFACT_QUERY: &str = "artifact_query";

pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;

pub const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_MAX_INLINE_BYTES: usize = 16_384;
pub const MAX_HARD_INLINE_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_MAX_LINE_CHARS: usize = 512;
pub const DEFAULT_MAX_QUERY_MS: u64 = 15_000;

#[cfg_attr(not(feature = "std"), allow(dead_code))]
const MAX_FILES: usize = 20_000;
#[cfg_attr(not(feature = "std"), allow(dead_code))]
const MAX_MATCHES: usize = 1_000;
#[cfg_attr(not(feature = "std"), allow(dead_code))]
const DEFAULT_MAX_MATCHES: usize = 200;

/// Filesystem confinement policy for MCP tool calls.
#[cfg(feature = "std")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PathPolicy {
    AllowAll,
    ConfineTo(Vec<std::path::PathBuf>),
}

/// Runtime Security 3-Lite & context budget policy for [`McpServer`].
#[derive(Clone, Debug)]
pub struct McpSecurityPolicy {
    pub max_frame_bytes: usize,
    pub max_inline_bytes: usize,
    pub max_artifact_bytes: usize,
    pub max_line_chars: usize,
    pub max_query_ms: u64,
    pub block_sensitive_files: bool,
    pub sanitize_env: bool,
    #[cfg(feature = "std")]
    pub path_policy: PathPolicy,
}

impl Default for McpSecurityPolicy {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_inline_bytes: DEFAULT_MAX_INLINE_BYTES,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            max_line_chars: DEFAULT_MAX_LINE_CHARS,
            max_query_ms: DEFAULT_MAX_QUERY_MS,
            block_sensitive_files: true,
            sanitize_env: true,
            #[cfg(feature = "std")]
            path_policy: PathPolicy::AllowAll,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Id {
    Null,
    Int(i64),
    Num(f64),
    Str(String),
}

impl Id {
    fn write_to(&self, w: &mut tanukijson::JsonWriter<'_>) {
        match self {
            Id::Null => {
                w.value_null();
            }
            Id::Int(i) => {
                w.value_i64(*i);
            }
            Id::Num(f) => {
                w.value_f64(*f);
            }
            Id::Str(s) => {
                w.value_str(s);
            }
        }
    }
}

const MCP_INSTRUCTIONS: &str = "\
Optimal rgx MCP workflow:\n\
1. Narrow broad directories first: call `search` with `files_only: true`, `glob` (e.g. '*.pdf'), or `filter` (e.g. 'mime:pdf AND author:\"ACME\"') to identify relevant files before pulling match lines.\n\
2. Map structure cheaply: call `outline(path)` on large PDFs, spreadsheets, SQLite DBs, ONNX/TFLite models, or archives to see pages, sheets, tables, ops, or member trees before deep-searching; use `inspect(path)` for raw filterable facts.\n\
3. Control token budgets & batch patterns: use `max_tokens` (and `rank: true`) on `search` to keep only highest-relevance matches within your context budget, and use `multi_search(patterns=[...])` to scan multiple patterns in a single pass.\n\
4. Large responses spill automatically into `ArtifactStore` (`artifactId: art-XXXX`): inspect them surgically with `artifact_query(id, mode='search'|'slice'|'stats')` instead of repeating broad searches.\n\
5. Security boundaries: paths are confined to allowed MCP roots and sensitive secret files (.env, private keys, certificates, credentials) are blocked unless explicitly permitted. Read `rgx://guide/optimal-usage` for examples and `--filter` syntax.";

const GUIDE_RESOURCE_URI: &str = "rgx://guide/optimal-usage";
const POLICY_RESOURCE_URI: &str = "rgx://security/policy";

const GUIDE_MARKDOWN: &str = r#"# rgx Optimal Usage Playbook (MCP & CLI)

## 1. Decision Tree
1. **Locate candidate files first** (`files_only: true` + `glob` or `filter`): prevents dumping thousands of lines across archives/PDFs.
2. **Map structure first** (`outline(path)` or `inspect(path)`): reveals pages, sheets, database tables, ONNX ops, archive trees, exact filterable facts, and previews.
3. **Run targeted or batched searches** (`search` with `max_tokens` ranking, or `multi_search` for 2–32 patterns in one pass without re-extracting PDFs/archives).
4. **Navigate spilled outputs** (`art-XXXX`): when output exceeds `maxInlineBytes`, use `artifact_query(id, mode="search"|"slice"|"stats")`.
5. **CLI pipelines / sub-second local runs**: use `rgx "pattern" path --chunk=2048 --max-tokens 1500 --json` for LLM RAG windows, and `--cache` on repeated searches over large PDF/Office folders.

## 2. High-Leverage `--filter` Predicates
Combine predicates with `AND`, `OR`, `NOT`, and parentheses:
- Formats & types: `ext:pdf`, `mime:application/pdf`, `format:zip`, `lang:python`
- Archives & containers: `container:zip AND lang:rust`, `archive.entry:>5`
- PDFs & Office: `mime:pdf AND author:"ACME"`, `pdf:pages:>10`
- E-mail: `mail:from:"alice@example.com"`, `mail:subject:invoice`
- Media & Images: `exif:gps`, `exif:make:Canon`
- ML Models: `tensor:name AND mime:safetensors`, `onnx:op:Conv`

Operators: `:` (case-insensitive substring), `:=` (exact), `:!=` (not equal), `:<`, `:<=`, `:>` , `:>=`.

## 3. Token-Efficient vs Wasteful Patterns
- **Good**: `outline(path="report.pdf")` -> `search(pattern="revenue", path="report.pdf", max_tokens=1000)`
- **Good**: `multi_search(patterns=["TODO", "FIXME", "panic!"], path="src")`
- **Bad**: `search(pattern="a", path=".", max_matches=1000, inline=true)`
- **Bad**: trial-and-error calls with guessed `--filter` namespaces
"#;

const SEARCH_DESCRIPTION: &str = "Search files (including PDFs, Office docs, archives, databases, \
AI models, e-mail, logs, and source code) via rgx's in-process adapters. Supports literal or regex \
matching, metadata filters (`filter`), path `glob`, `files_only` discovery, `context_lines`, and \
token-budget relevance ranking (`max_tokens` + `rank`). Oversized outputs spill to `ArtifactStore`.";

const MULTI_SEARCH_DESCRIPTION: &str = "Search multiple patterns (up to 32) across files and \
containers in a SINGLE walk and single adapter extraction per file, saving round-trips on large \
PDF/Office/archive trees.";

const FACTS_DESCRIPTION: &str = "Report what is known about one file: path, extension, format, \
MIME type, language, and adapter-reported metadata facts. Optionally evaluate a `filter` \
expression (`\"ext:pdf AND mime:application/pdf\"`).";

const INSPECT_DESCRIPTION: &str = "Inspect a single file: report which rgx adapter claimed it, \
the extracted unit count, all filterable facts (with a ready-to-use `--filter` example), and a \
bounded text preview (or compact structural outline when `outline=true`).";

const OUTLINE_DESCRIPTION: &str = "Build a compact structural TOC/outline for a file: PDF pages, \
Excel sheets, SQLite/Parquet tables, ONNX/TFLite/CoreML I/O & ops, archive member trees, or \
top-level source symbols — ideal for orienting before searching.";

const FORMATS_DESCRIPTION: &str = "List the in-process file formats and adapters enabled in this \
rgx build, optionally filtered by a substring `query` (e.g. \"pdf\", \"zip\", \"mail\").";

const ARTIFACT_QUERY_DESCRIPTION: &str = "Inspect a large output spilled as `art-XXXX`: list \
stored artifacts (`mode=\"list\"`), view byte/line stats (`mode=\"stats\"`), page lines \
(`mode=\"slice\"`), or search inside an artifact (`mode=\"search\"` with optional `regex` and \
`case_insensitive`).";

fn write_tool_schema(
    w: &mut tanukijson::JsonWriter<'_>,
    name: &str,
    description: &str,
    properties: &[(&str, &str, &str)],
    required: &[&str],
) {
    w.object(|w| {
        w.field_str("name", name)
            .field_str("description", description)
            .field_object("inputSchema", |w| {
                w.field_str("type", "object")
                    .field_object("properties", |w| {
                        for (property, kind, doc) in properties {
                            w.field_object(property, |w| {
                                if *kind == "string[]" {
                                    w.field_str("type", "array")
                                        .field_object("items", |w| {
                                            w.field_str("type", "string");
                                        })
                                        .field_str("description", doc);
                                } else {
                                    w.field_str("type", kind).field_str("description", doc);
                                }
                            });
                        }
                    })
                    .field_array("required", |w| {
                        for req in required {
                            w.value_str(req);
                        }
                    });
            });
    });
}

#[cfg_attr(not(feature = "std"), allow(dead_code))]
struct ToolArgs<'a> {
    pattern: Option<&'a str>,
    patterns: Vec<&'a str>,
    path: Option<&'a str>,
    filter: Option<&'a str>,
    glob: Option<&'a str>,
    query: Option<&'a str>,
    id: Option<&'a str>,
    mode: Option<&'a str>,
    regex: bool,
    case_insensitive: bool,
    files_only: bool,
    inline: bool,
    outline: bool,
    rank: Option<bool>,
    max_matches: Option<usize>,
    max_tokens: Option<usize>,
    context_lines: Option<usize>,
    offset: Option<usize>,
    limit: Option<usize>,
}

impl<'a> ToolArgs<'a> {
    fn read(arguments: Option<TapeValue<'a, '_>>) -> Self {
        let get_str = |key: &str| -> Option<&'a str> {
            arguments.and_then(|a| a.get(key)).and_then(|v| v.as_str())
        };
        let get_bool_opt = |key: &str| -> Option<bool> {
            arguments.and_then(|a| a.get(key)).and_then(|v| v.as_bool())
        };
        let get_bool = |key: &str| -> bool { get_bool_opt(key).unwrap_or(false) };
        let get_usize = |key: &str| -> Option<usize> {
            arguments
                .and_then(|a| a.get(key))
                .and_then(|v| v.as_u64())
                .map(|n| n as usize)
        };
        let patterns = arguments
            .and_then(|a| a.get("patterns"))
            .filter(|v| v.is_array())
            .map(|items| {
                items
                    .array_iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        ToolArgs {
            pattern: get_str("pattern"),
            patterns,
            path: get_str("path"),
            filter: get_str("filter"),
            glob: get_str("glob"),
            query: get_str("query"),
            id: get_str("id"),
            mode: get_str("mode"),
            regex: get_bool("regex"),
            case_insensitive: get_bool("case_insensitive"),
            files_only: get_bool("files_only"),
            inline: get_bool("inline"),
            outline: get_bool("outline"),
            rank: get_bool_opt("rank"),
            max_matches: get_usize("max_matches"),
            max_tokens: get_usize("max_tokens"),
            context_lines: get_usize("context_lines"),
            offset: get_usize("offset"),
            limit: get_usize("limit"),
        }
    }
}

#[cfg(feature = "std")]
const ART_LRU_NIL: u32 = u32::MAX;

#[cfg(feature = "std")]
struct ArtifactEntry {
    id: String,
    tool: String,
    content: String,
    line_count: usize,
    prev: u32,
    next: u32,
}

#[cfg(feature = "std")]
struct ArtifactStore {
    next_id: u64,
    nodes: Vec<ArtifactEntry>,
    free: Vec<u32>,
    index: std::collections::HashMap<String, u32>,
    head: u32,
    tail: u32,
    total_bytes: usize,
    max_total_bytes: usize,
}

#[cfg(feature = "std")]
impl ArtifactStore {
    fn new(max_total_bytes: usize) -> Self {
        Self {
            next_id: 1,
            nodes: Vec::new(),
            free: Vec::new(),
            index: std::collections::HashMap::new(),
            head: ART_LRU_NIL,
            tail: ART_LRU_NIL,
            total_bytes: 0,
            max_total_bytes,
        }
    }

    #[inline]
    fn detach(&mut self, idx: u32) {
        let (p, n) = {
            let node = &self.nodes[idx as usize];
            (node.prev, node.next)
        };
        if p != ART_LRU_NIL {
            self.nodes[p as usize].next = n;
        } else {
            self.head = n;
        }
        if n != ART_LRU_NIL {
            self.nodes[n as usize].prev = p;
        } else {
            self.tail = p;
        }
        self.nodes[idx as usize].prev = ART_LRU_NIL;
        self.nodes[idx as usize].next = ART_LRU_NIL;
    }

    #[inline]
    fn push_tail(&mut self, idx: u32) {
        let old_tail = self.tail;
        self.nodes[idx as usize].prev = old_tail;
        self.nodes[idx as usize].next = ART_LRU_NIL;
        if old_tail != ART_LRU_NIL {
            self.nodes[old_tail as usize].next = idx;
        } else {
            self.head = idx;
        }
        self.tail = idx;
    }

    #[inline]
    fn len(&self) -> usize {
        self.index.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn insert(&mut self, tool: &str, content: String) -> (String, usize) {
        let id = format!("art-{:04}", self.next_id);
        self.next_id += 1;
        let line_count = content.lines().count();
        let bytes = content.len();
        self.total_bytes += bytes;
        let entry = ArtifactEntry {
            id: id.clone(),
            tool: tool.to_string(),
            content,
            line_count,
            prev: ART_LRU_NIL,
            next: ART_LRU_NIL,
        };
        let slot = if let Some(s) = self.free.pop() {
            self.nodes[s as usize] = entry;
            s
        } else {
            let s = self.nodes.len() as u32;
            self.nodes.push(entry);
            s
        };
        self.push_tail(slot);
        self.index.insert(id.clone(), slot);
        while self.total_bytes > self.max_total_bytes && self.index.len() > 1 {
            let evict = self.head;
            if evict == ART_LRU_NIL {
                break;
            }
            self.detach(evict);
            let old = &mut self.nodes[evict as usize];
            self.total_bytes = self.total_bytes.saturating_sub(old.content.len());
            let old_id = core::mem::take(&mut old.id);
            old.content = String::new();
            self.index.remove(&old_id);
            self.free.push(evict);
        }
        (id, line_count)
    }

    fn get_mut(&mut self, id: &str) -> Option<&ArtifactEntry> {
        let &slot = self.index.get(id)?;
        if self.tail != slot {
            self.detach(slot);
            self.push_tail(slot);
        }
        Some(&self.nodes[slot as usize])
    }
}

/// The hardened MCP server: protocol layer, Security 3-Lite controls, Session
/// RAG artifact store, guidance prompts/resources, and the search/inspection tools.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub struct McpServer {
    registry: Arc<Registry>,
    ctx: Ctx,
    policy: McpSecurityPolicy,
    #[cfg(feature = "std")]
    canonical_roots: Vec<std::path::PathBuf>,
    #[cfg(feature = "std")]
    artifacts: std::sync::Mutex<ArtifactStore>,
    #[cfg(feature = "tv-runtime")]
    tv_stores: std::sync::Mutex<
        std::collections::HashMap<std::path::PathBuf, Arc<crate::tv_runtime::MappedStore>>,
    >,
}

impl McpServer {
    pub fn new(registry: Registry) -> Self {
        Self::with_context(registry, Ctx::default())
    }

    pub fn with_shared_registry(registry: Arc<Registry>) -> Self {
        Self::with_shared_context(registry, Ctx::default())
    }

    pub fn with_context(registry: Registry, ctx: Ctx) -> Self {
        Self::with_shared_context(Arc::new(registry), ctx)
    }

    pub fn with_shared_context(registry: Arc<Registry>, ctx: Ctx) -> Self {
        Self::with_security(registry, ctx, McpSecurityPolicy::default())
    }

    pub fn with_security(registry: Arc<Registry>, ctx: Ctx, policy: McpSecurityPolicy) -> Self {
        #[cfg(feature = "std")]
        let canonical_roots = match &policy.path_policy {
            PathPolicy::ConfineTo(roots) => roots
                .iter()
                .filter_map(|r| std::fs::canonicalize(r).ok())
                .collect(),
            PathPolicy::AllowAll => Vec::new(),
        };
        #[cfg(feature = "std")]
        let artifacts = std::sync::Mutex::new(ArtifactStore::new(policy.max_artifact_bytes));
        #[cfg(feature = "tv-runtime")]
        let tv_stores = std::sync::Mutex::new(std::collections::HashMap::new());
        McpServer {
            registry,
            ctx,
            policy,
            #[cfg(feature = "std")]
            canonical_roots,
            #[cfg(feature = "std")]
            artifacts,
            #[cfg(feature = "tv-runtime")]
            tv_stores,
        }
    }

    pub fn security_policy(&self) -> &McpSecurityPolicy {
        &self.policy
    }

    /// The tools this server offers, as the `tools/list` result.
    pub fn tools_json(&self) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_array("tools", |w| {
                    write_tool_schema(
                        w,
                        TOOL_SEARCH,
                        SEARCH_DESCRIPTION,
                        &[
                            (
                                "pattern",
                                "string",
                                "Text or regex pattern to match (regex disabled by default).",
                            ),
                            (
                                "path",
                                "string",
                                "File or directory to search within allowed MCP roots. Defaults to '.'.",
                            ),
                            (
                                "regex",
                                "boolean",
                                "Treat pattern as a byte regex instead of a literal substring (default false).",
                            ),
                            (
                                "case_insensitive",
                                "boolean",
                                "Enable ASCII case-insensitive matching (default false).",
                            ),
                            (
                                "filter",
                                "string",
                                "Optional metadata filter expression, e.g. 'mime:pdf AND author:\"ACME\"'.",
                            ),
                            (
                                "glob",
                                "string",
                                "Optional path/filename glob filter, e.g. '*.pdf' or '!*.log'.",
                            ),
                            (
                                "files_only",
                                "boolean",
                                "Return only matching file/unit paths instead of full lines (default false).",
                            ),
                            (
                                "max_matches",
                                "integer",
                                "Maximum matches/paths to return (default 200, cap 1000).",
                            ),
                            (
                                "context_lines",
                                "integer",
                                "Lines of before/after context around each match (0..=10, default 0).",
                            ),
                            (
                                "max_tokens",
                                "integer",
                                "Token budget ceiling (~4 bytes/token). Enables relevance ranking when set.",
                            ),
                            (
                                "rank",
                                "boolean",
                                "Rank matches by relevance score (match density & section match) instead of walk order.",
                            ),
                            (
                                "inline",
                                "boolean",
                                "Bypass artifact spilling up to 256 KiB when true (default false).",
                            ),
                        ],
                        &["pattern"],
                    );
                    write_tool_schema(
                        w,
                        TOOL_MULTI_SEARCH,
                        MULTI_SEARCH_DESCRIPTION,
                        &[
                            (
                                "patterns",
                                "string[]",
                                "List of 1..=32 patterns to evaluate in a single pass.",
                            ),
                            (
                                "path",
                                "string",
                                "File or directory to search within allowed MCP roots. Defaults to '.'.",
                            ),
                            (
                                "regex",
                                "boolean",
                                "Treat patterns as byte regexes instead of literal substrings (default false).",
                            ),
                            (
                                "case_insensitive",
                                "boolean",
                                "Enable ASCII case-insensitive matching (default false).",
                            ),
                            ("filter", "string", "Optional metadata filter expression."),
                            ("glob", "string", "Optional path/filename glob filter."),
                            (
                                "files_only",
                                "boolean",
                                "Return only matching file/unit paths per pattern (default false).",
                            ),
                            (
                                "max_matches",
                                "integer",
                                "Maximum matches per pattern (default 200, cap 1000).",
                            ),
                            (
                                "max_tokens",
                                "integer",
                                "Combined token budget ceiling across all patterns (~4 bytes/token).",
                            ),
                            (
                                "context_lines",
                                "integer",
                                "Lines of before/after context around each match (0..=10, default 0).",
                            ),
                            (
                                "inline",
                                "boolean",
                                "Bypass artifact spilling up to 256 KiB when true (default false).",
                            ),
                        ],
                        &["patterns"],
                    );
                    write_tool_schema(
                        w,
                        TOOL_FACTS,
                        FACTS_DESCRIPTION,
                        &[
                            ("path", "string", "The file to report on."),
                            ("filter", "string", "A filter expression over the facts."),
                        ],
                        &["path"],
                    );
                    write_tool_schema(
                        w,
                        TOOL_INSPECT,
                        INSPECT_DESCRIPTION,
                        &[
                            ("path", "string", "The file to inspect."),
                            (
                                "outline",
                                "boolean",
                                "Return a compact structural TOC instead of plain text preview (default false).",
                            ),
                            (
                                "inline",
                                "boolean",
                                "Bypass artifact spilling up to 256 KiB when true.",
                            ),
                        ],
                        &["path"],
                    );
                    write_tool_schema(
                        w,
                        TOOL_OUTLINE,
                        OUTLINE_DESCRIPTION,
                        &[
                            ("path", "string", "The file to map."),
                            (
                                "inline",
                                "boolean",
                                "Bypass artifact spilling up to 256 KiB when true (default false).",
                            ),
                        ],
                        &["path"],
                    );
                    write_tool_schema(
                        w,
                        TOOL_FORMATS,
                        FORMATS_DESCRIPTION,
                        &[(
                            "query",
                            "string",
                            "Optional substring to filter adapter names or extensions.",
                        )],
                        &[],
                    );
                    write_tool_schema(
                        w,
                        TOOL_ARTIFACT_QUERY,
                        ARTIFACT_QUERY_DESCRIPTION,
                        &[
                            (
                                "id",
                                "string",
                                "Artifact ID such as 'art-0001' (omit for mode='list').",
                            ),
                            (
                                "mode",
                                "string",
                                "Inspection mode: 'list', 'stats' (default with id), 'slice', or 'search'.",
                            ),
                            (
                                "query",
                                "string",
                                "Substring or regex pattern when mode='search'.",
                            ),
                            (
                                "regex",
                                "boolean",
                                "Treat query as regex when mode='search' (default false).",
                            ),
                            (
                                "case_insensitive",
                                "boolean",
                                "ASCII case-insensitive search when mode='search' (default false).",
                            ),
                            (
                                "offset",
                                "integer",
                                "0-based line offset for mode='slice' (default 0).",
                            ),
                            (
                                "limit",
                                "integer",
                                "Maximum lines to return for mode='slice' (default 50, max 200).",
                            ),
                        ],
                        &[],
                    );
                });
            });
        })
    }

    pub fn prompts_json(&self) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_array("prompts", |w| {
                    w.object(|w| {
                        w.field_str("name", "search-documents")
                            .field_str(
                                "description",
                                "Guided 2-step workflow to narrow binary/text corpora with low token overhead.",
                            )
                            .field_array("arguments", |w| {
                                w.object(|w| {
                                    w.field_str("name", "query")
                                        .field_str(
                                            "description",
                                            "Topic, identifier, or phrase to search for.",
                                        )
                                        .field_bool("required", true);
                                })
                                .object(|w| {
                                    w.field_str("name", "path")
                                        .field_str(
                                            "description",
                                            "Directory or file to search (defaults to '.').",
                                        )
                                        .field_bool("required", false);
                                });
                            });
                    })
                    .object(|w| {
                        w.field_str("name", "triage-file")
                            .field_str(
                                "description",
                                "Inspect an unknown binary/archive/document to learn its adapter, filter facts, and readable text.",
                            )
                            .field_array("arguments", |w| {
                                w.object(|w| {
                                    w.field_str("name", "path")
                                        .field_str("description", "File path to inspect.")
                                        .field_bool("required", true);
                                });
                            });
                    })
                    .object(|w| {
                        w.field_str("name", "build-filter")
                            .field_str(
                                "description",
                                "Help compose an accurate rgx `--filter` expression after discovering real file facts.",
                            )
                            .field_array("arguments", |w| {
                                w.object(|w| {
                                    w.field_str("name", "goal")
                                        .field_str(
                                            "description",
                                            "Natural-language description of the files you want to match.",
                                        )
                                        .field_bool("required", true);
                                });
                            });
                    });
                });
            });
        })
    }

    fn prompt_get_json(
        &self,
        name: &str,
        arguments: Option<TapeValue<'_, '_>>,
    ) -> Result<String, String> {
        let arg =
            |k: &str| -> Option<&str> { arguments.and_then(|a| a.get(k)).and_then(|v| v.as_str()) };
        let (desc, text) = match name {
            "search-documents" => {
                let query = arg("query").unwrap_or("<query>");
                let path = arg("path").unwrap_or(".");
                (
                    "Two-stage low-token search workflow",
                    format!(
                        "Find \"{query}\" under \"{path}\" using rgx MCP efficiently:\n\
                         1. Run `search` with `pattern=\"{query}\"`, `path=\"{path}\"`, `files_only=true`, `case_insensitive=true` (add `glob` or `filter` if scope is obvious).\n\
                         2. Inspect unfamiliar binary files with `inspect(path=...)` to verify how adapters read them.\n\
                         3. Run targeted `search` on candidate files with `context_lines=2` and bounded `max_matches`.\n\
                         4. If output spills into `art-XXXX`, use `artifact_query(id, mode=\"search\"|\"slice\")`."
                    ),
                )
            }
            "triage-file" => {
                let path = arg("path").unwrap_or("<path>");
                (
                    "Single-file adapter & metadata triage",
                    format!(
                        "Triage \"{path}\" using rgx MCP:\n\
                         1. Call `inspect(path=\"{path}\")` to identify the claimed adapter, extracted units, filterable facts, and preview.\n\
                         2. Call `formats(query=...)` if you suspect a missing external tool or alternate format."
                    ),
                )
            }
            "build-filter" => {
                let goal = arg("goal").unwrap_or("<goal>");
                (
                    "Compose an exact rgx filter expression",
                    format!(
                        "Compose an rgx `--filter` expression for: {goal}\n\
                         1. Read `rgx://guide/optimal-usage` for filter grammar (`AND`, `OR`, `NOT`, `:`, `=`, `!=`, `<`, `>`).\n\
                         2. Run `inspect` or `facts` on one sample file to confirm exact fact names (`mime`, `format`, `author`, `mail:from`, `container`, etc.).\n\
                         3. Test the candidate expression via `facts(path=..., filter=...)` -> verify `match: yes`."
                    ),
                )
            }
            _ => return Err(format!("unknown prompt: {name}")),
        };
        Ok(tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_str("description", desc)
                    .field_array("messages", |w| {
                        w.object(|w| {
                            w.field_str("role", "user").field_object("content", |w| {
                                w.field_str("type", "text").field_str("text", &text);
                            });
                        });
                    });
            });
        }))
    }

    pub fn resources_json(&self) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_array("resources", |w| {
                    w.object(|w| {
                        w.field_str("uri", GUIDE_RESOURCE_URI)
                            .field_str("name", "optimal-usage-guide")
                            .field_str(
                                "description",
                                "Compact decision tree, `--filter` syntax, and token-efficiency playbook for rgx.",
                            )
                            .field_str("mimeType", "text/markdown");
                    })
                    .object(|w| {
                        w.field_str("uri", POLICY_RESOURCE_URI)
                            .field_str("name", "security-policy")
                            .field_str(
                                "description",
                                "Active Security 3-Lite policy, workspace root confinement, and budget limits.",
                            )
                            .field_str("mimeType", "application/json");
                    });
                });
            });
        })
    }

    fn security_policy_json(&self) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                #[cfg(feature = "std")]
                match &self.policy.path_policy {
                    PathPolicy::AllowAll => {
                        w.field_str("pathPolicy", "allow_all")
                            .field_array("allowedRoots", |_| {});
                    }
                    PathPolicy::ConfineTo(roots) => {
                        w.field_str("pathPolicy", "confine_to")
                            .field_array("allowedRoots", |w| {
                                for p in roots {
                                    w.value_str(&display_path(p));
                                }
                            });
                    }
                }
                #[cfg(not(feature = "std"))]
                {
                    w.field_str("pathPolicy", "no_std")
                        .field_array("allowedRoots", |_| {});
                }
                w.field_u64("maxFrameBytes", self.policy.max_frame_bytes as u64)
                    .field_u64("maxInlineBytes", self.policy.max_inline_bytes as u64)
                    .field_u64("maxArtifactBytes", self.policy.max_artifact_bytes as u64)
                    .field_u64("maxLineChars", self.policy.max_line_chars as u64)
                    .field_u64("maxQueryMs", self.policy.max_query_ms)
                    .field_bool("blockSensitiveFiles", self.policy.block_sensitive_files)
                    .field_bool("sanitizeEnv", self.policy.sanitize_env);
            });
        })
    }

    fn resource_read_json(&self, uri: &str) -> Result<String, String> {
        let (mime, text) = match uri {
            GUIDE_RESOURCE_URI => ("text/markdown", GUIDE_MARKDOWN.to_string()),
            POLICY_RESOURCE_URI => ("application/json", self.security_policy_json()),
            _ => return Err(format!("unknown resource: {uri}")),
        };
        Ok(tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_array("contents", |w| {
                    w.object(|w| {
                        w.field_str("uri", uri)
                            .field_str("mimeType", mime)
                            .field_str("text", &text);
                    });
                });
            });
        }))
    }

    /// Answer one line of a JSON-RPC stream.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let mut scratch = tanukijson::ParserScratch::with_capacity(line.len().clamp(256, 4096));
        self.handle_line_with_scratch(line, &mut scratch)
    }

    /// Answer one line of a JSON-RPC stream reusing `scratch` across frames.
    pub fn handle_line_with_scratch(
        &self,
        line: &str,
        scratch: &mut tanukijson::ParserScratch,
    ) -> Option<String> {
        if line.len() > self.policy.max_frame_bytes {
            return Some(Self::error(
                &Id::Null,
                INVALID_REQUEST,
                "Request exceeds max_frame_bytes",
            ));
        }
        let mut tape = tanukijson::Tape::new();
        if tanukijson::parse_tape_into(line, scratch, &mut tape).is_err() {
            return Some(Self::error(&Id::Null, PARSE_ERROR, "Parse error"));
        }
        let root = tape.root();
        if !root.is_object() {
            return Some(Self::error(&Id::Null, INVALID_REQUEST, "Invalid Request"));
        }
        let method = match root.get("method").and_then(|v| v.as_str()) {
            Some(m) => m,
            None => return Some(Self::error(&Id::Null, INVALID_REQUEST, "Invalid Request")),
        };
        let id = Self::id_of(root.get("id")?);
        if method.starts_with("notifications/") {
            return None;
        }
        let params = root.get("params");
        Some(match method {
            "initialize" => {
                let requested = params
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(|v| v.as_str());
                Self::result(&id, &self.initialize_result(requested))
            }
            "ping" => Self::result(&id, "{}"),
            "tools/list" => Self::result(&id, &self.tools_json()),
            "prompts/list" => Self::result(&id, &self.prompts_json()),
            "prompts/get" => {
                let Some(p) = params else {
                    return Some(Self::error(&id, INVALID_PARAMS, "Invalid params"));
                };
                let Some(name) = p.get("name").and_then(|v| v.as_str()) else {
                    return Some(Self::error(&id, INVALID_PARAMS, "Invalid params"));
                };
                let arguments = p.get("arguments");
                match self.prompt_get_json(name, arguments) {
                    Ok(body) => Self::result(&id, &body),
                    Err(msg) => Self::error(&id, INVALID_PARAMS, &msg),
                }
            }
            "resources/list" => Self::result(&id, &self.resources_json()),
            "resources/read" => {
                let Some(p) = params else {
                    return Some(Self::error(&id, INVALID_PARAMS, "Invalid params"));
                };
                let Some(uri) = p.get("uri").and_then(|v| v.as_str()) else {
                    return Some(Self::error(&id, INVALID_PARAMS, "Invalid params"));
                };
                match self.resource_read_json(uri) {
                    Ok(body) => Self::result(&id, &body),
                    Err(msg) => Self::error(&id, INVALID_PARAMS, &msg),
                }
            }
            "tools/call" => {
                let params = match params {
                    Some(p) => p,
                    None => return Some(Self::error(&id, INVALID_PARAMS, "Invalid params")),
                };
                let name = match params.get("name").and_then(|v| v.as_str()) {
                    Some(n) => n,
                    None => return Some(Self::error(&id, INVALID_PARAMS, "Invalid params")),
                };
                let arguments = params.get("arguments");
                let args = ToolArgs::read(arguments);
                let outcome = match name {
                    TOOL_SEARCH => self.tool_search(&args),
                    TOOL_MULTI_SEARCH => self.tool_multi_search(&args),
                    TOOL_FACTS => self.tool_facts(&args),
                    TOOL_INSPECT => self.tool_inspect(&args),
                    TOOL_OUTLINE => self.tool_outline(&args),
                    TOOL_FORMATS => self.tool_formats(&args),
                    TOOL_ARTIFACT_QUERY => self.tool_artifact_query(&args),
                    other => Err(format!("unknown tool: {other}")),
                };
                match outcome {
                    Ok(text) => Self::result(&id, &Self::tool_result(&text, false)),
                    Err(message) => Self::result(&id, &Self::tool_result(&message, true)),
                }
            }
            _ => Self::error(&id, METHOD_NOT_FOUND, "Method not found"),
        })
    }

    /// Read bounded requests from `input` and write answers to `output`, one
    /// JSON object per line. Over-sized frames (> `max_frame_bytes`) are drained
    /// without unbounded allocation and answered with JSON-RPC `-32600`.
    #[cfg(feature = "std")]
    pub fn serve(
        &self,
        input: &mut impl std::io::BufRead,
        output: &mut impl std::io::Write,
    ) -> std::io::Result<()> {
        let mut raw: Vec<u8> = Vec::new();
        let mut scratch = tanukijson::ParserScratch::with_capacity(4096);
        loop {
            raw.clear();
            let (read_bytes, overflowed) =
                read_line_bounded(input, &mut raw, self.policy.max_frame_bytes)?;
            if read_bytes == 0 && !overflowed {
                break;
            }
            if overflowed {
                let response = Self::error(
                    &Id::Null,
                    INVALID_REQUEST,
                    "Request exceeds max_frame_bytes",
                );
                writeln!(output, "{response}")?;
                output.flush()?;
                continue;
            }
            let line = String::from_utf8_lossy(&raw);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.trim().is_empty() {
                continue;
            }
            if let Some(response) = self.handle_line_with_scratch(line, &mut scratch) {
                writeln!(output, "{response}")?;
                output.flush()?;
            }
        }
        Ok(())
    }

    fn initialize_result(&self, requested: Option<&str>) -> String {
        let version = match requested {
            Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
            _ => PROTOCOL_VERSION,
        };
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_str("protocolVersion", version)
                    .field_object("capabilities", |w| {
                        w.field_object("tools", |_| {})
                            .field_object("prompts", |_| {})
                            .field_object("resources", |_| {});
                    })
                    .field_object("serverInfo", |w| {
                        w.field_str("name", SERVER_NAME)
                            .field_str("version", SERVER_VERSION);
                    })
                    .field_str("instructions", MCP_INSTRUCTIONS);
            });
        })
    }

    fn tool_result(text: &str, is_error: bool) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_array("content", |w| {
                    w.object(|w| {
                        w.field_str("type", "text").field_str("text", text);
                    });
                })
                .field_bool("isError", is_error);
            });
        })
    }

    fn result(id: &Id, result: &str) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_str("jsonrpc", "2.0").key("id");
                id.write_to(w);
                w.field_raw("result", result);
            });
        })
    }

    fn error(id: &Id, code: i32, message: &str) -> String {
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_str("jsonrpc", "2.0").key("id");
                id.write_to(w);
                w.field_object("error", |w| {
                    w.field_i64("code", i64::from(code))
                        .field_str("message", message);
                });
            });
        })
    }

    fn id_of(value: TapeValue<'_, '_>) -> Id {
        if value.is_null() {
            Id::Null
        } else if let Some(s) = value.as_str() {
            Id::Str(s.to_string())
        } else if let Some(n) = value.as_number() {
            match n.as_i64() {
                Some(i) => Id::Int(i),
                None => Id::Num(n.as_f64()),
            }
        } else {
            Id::Null
        }
    }

    #[cfg_attr(not(feature = "std"), allow(dead_code))]
    fn pipeline_ctx(&self) -> Ctx {
        Ctx {
            max_depth: self.ctx.max_depth,
            max_members: self.ctx.max_members,
            max_file_size: self.ctx.max_file_size,
            filter: None,
            facts_sink: None,
        }
    }

    #[cfg(feature = "std")]
    fn resolve_confined_path(&self, raw: &str) -> Result<std::path::PathBuf, String> {
        let p = std::path::Path::new(raw);
        if !p.exists() {
            return Err(format!("no such path: {raw}"));
        }
        if let PathPolicy::ConfineTo(ref roots) = self.policy.path_policy {
            let canon = std::fs::canonicalize(p)
                .map_err(|e| format!("cannot resolve path '{raw}': {e}"))?;
            let allowed = self.canonical_roots.iter().any(|cr| canon.starts_with(cr))
                || (self.canonical_roots.len() < roots.len()
                    && roots.iter().any(|r| {
                        std::fs::canonicalize(r)
                            .map(|cr| canon.starts_with(&cr))
                            .unwrap_or(false)
                    }));
            if !allowed {
                return Err(format!(
                    "access denied: path '{raw}' escapes allowed MCP root(s)"
                ));
            }
        }
        Ok(p.to_path_buf())
    }

    #[cfg(feature = "std")]
    fn is_blocked_sensitive(&self, p: &std::path::Path) -> bool {
        if !self.policy.block_sensitive_files {
            return false;
        }
        if is_sensitive_file(p) {
            return true;
        }
        // `is_sensitive_file` inspects only the leaf `file_name()` and `extension()`,
        // which can differ after `canonicalize` only when `p` has no normal leaf
        // component (e.g. trailing `.` / `..`) or when `p` itself is a symlink.
        let needs_canon = p.file_name().is_none()
            || std::fs::symlink_metadata(p)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false);
        needs_canon
            && std::fs::canonicalize(p)
                .ok()
                .is_some_and(|c| is_sensitive_file(&c))
    }

    #[cfg(feature = "std")]
    fn maybe_spill(&self, tool: &str, text: String, inline: bool) -> String {
        if text.len() <= self.policy.max_inline_bytes {
            return text;
        }
        if inline {
            if text.len() <= MAX_HARD_INLINE_BYTES {
                return text;
            }
            let mut cut = MAX_HARD_INLINE_BYTES;
            while cut > 0 && !text.is_char_boundary(cut) {
                cut -= 1;
            }
            return format!(
                "{}\n[rgx: inline response capped at {} bytes; total was {} bytes]",
                &text[..cut],
                MAX_HARD_INLINE_BYTES,
                text.len()
            );
        }
        let total_bytes = text.len();
        let preview = text.lines().take(10).collect::<Vec<_>>().join("\n");
        let (id, total_lines) = {
            let mut store = self.artifacts.lock().expect("artifact store");
            store.insert(tool, text)
        };
        let hint = format!(
            "Output exceeded {} bytes. Call artifact_query(id='{}', mode='search'|'slice'|'stats') to inspect.",
            self.policy.max_inline_bytes, id
        );
        tanukijson::JsonWriter::build(|w| {
            w.object(|w| {
                w.field_bool("spilled", true)
                    .field_str("artifactId", &id)
                    .field_str("tool", tool)
                    .field_u64("totalBytes", total_bytes as u64)
                    .field_u64("totalLines", total_lines as u64)
                    .field_str("preview", &preview)
                    .field_str("hint", &hint);
            });
        })
    }

    #[cfg(feature = "std")]
    fn tool_search(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        let pattern = args
            .pattern
            .ok_or_else(|| "the search tool needs a 'pattern' argument".to_string())?;
        if pattern.is_empty() {
            return Err("the search tool needs a non-empty 'pattern'".to_string());
        }
        let raw_path = args.path.unwrap_or(".");
        let root = self.resolve_confined_path(raw_path)?;
        if root.is_file() && self.is_blocked_sensitive(&root) {
            return Err(format!(
                "access denied: '{raw_path}' is blocked by sensitive-file policy"
            ));
        }

        let filter_expr = match args.filter {
            Some(expr) => Some(filter::Filter::parse(expr)?),
            None => None,
        };
        let compiled_regex = if args.regex || args.case_insensitive {
            let pat_bytes: Vec<u8> = if args.regex {
                pattern.as_bytes().to_vec()
            } else {
                escape_regex_literal(pattern).into_bytes()
            };
            Some(
                ByteRegex::new_flags(&pat_bytes, args.case_insensitive)
                    .map_err(|e| format!("invalid regex pattern: {e}"))?,
            )
        } else {
            None
        };
        let max_matches = args
            .max_matches
            .unwrap_or(DEFAULT_MAX_MATCHES)
            .clamp(1, MAX_MATCHES);
        let context_lines = args.context_lines.unwrap_or(0).min(10);
        let use_ranking = args.rank.unwrap_or(args.max_tokens.is_some());

        let mut out: Vec<String> = Vec::new();
        let mut ranked_hits: Vec<RankedHit> = Vec::new();
        let mut state = SearchState {
            max_matches,
            collect_all: use_ranking,
            started: std::time::Instant::now(),
            ..SearchState::default()
        };
        let query = SearchQuery {
            needle: pattern.as_bytes(),
            finder: crate::memchr::memmem::Finder::new(pattern.as_bytes()),
            regex: compiled_regex.as_ref(),
            filter: filter_expr.as_ref(),
            glob: args.glob,
            files_only: args.files_only,
            context_lines,
        };
        #[cfg(feature = "tv-runtime")]
        let tv_clauses = if args.case_insensitive || crate::ablate_ngram() {
            None
        } else if args.regex {
            crate::tv_runtime::subsig::query_subsig_clauses(pattern, false)
        } else {
            let single = [pattern.to_string()];
            crate::tv_runtime::subsig::query_subsig_clauses_multi(&single, true, false, false)
        };
        #[cfg(not(feature = "tv-runtime"))]
        let tv_clauses: Option<()> = None;
        if use_ranking {
            self.search_path_ranked(
                &root,
                &query,
                tv_clauses.as_ref(),
                &mut ranked_hits,
                &mut state,
            );
        } else {
            self.search_path(&root, &query, tv_clauses.as_ref(), &mut out, &mut state);
        }

        let mut rank_summary: Option<String> = None;
        if use_ranking && !ranked_hits.is_empty() {
            let total_candidates = ranked_hits.len();
            let token_budget = args.max_tokens.unwrap_or(usize::MAX);
            // Every non-empty hit carries `tokens >= 1`, and at least 1 hit is always admitted
            // when `out.is_empty()`, so at most `k_cap` top-scoring hits can ever be emitted.
            let k_cap = max_matches.min(token_budget.max(1));
            let selected_indices: Vec<usize> = if total_candidates > k_cap.saturating_mul(2) {
                let mut heap: crate::bpath_prim::Heap4<u32> =
                    crate::bpath_prim::Heap4::with_capacity(k_cap);
                let hits_ref = &ranked_hits;
                let tie_worse = |ia: u32, ib: u32| {
                    let a = &hits_ref[ia as usize];
                    let b = &hits_ref[ib as usize];
                    a.path
                        .cmp(&b.path)
                        .then_with(|| a.line.cmp(&b.line))
                        .is_gt()
                };
                for (idx, h) in hits_ref.iter().enumerate() {
                    heap.push_top_k_with_tie(
                        k_cap,
                        crate::bpath_prim::f64_to_ord64(h.score),
                        idx as u32,
                        tie_worse,
                    );
                }
                let mut idxs = Vec::with_capacity(heap.len());
                while let Some((_, idx)) = heap.pop_with_tie(tie_worse) {
                    idxs.push(idx as usize);
                }
                idxs.reverse();
                idxs
            } else {
                let mut order: Vec<(u64, u32)> = ranked_hits
                    .iter()
                    .enumerate()
                    .map(|(i, h)| (crate::bpath_prim::f64_to_ord64(h.score), i as u32))
                    .collect();
                order.sort_by(|&(ka, ia), &(kb, ib)| {
                    kb.cmp(&ka).then_with(|| {
                        let a = &ranked_hits[ia as usize];
                        let b = &ranked_hits[ib as usize];
                        a.path.cmp(&b.path).then_with(|| a.line.cmp(&b.line))
                    })
                });
                order.truncate(k_cap);
                order.into_iter().map(|(_, i)| i as usize).collect()
            };
            if selected_indices.len() < total_candidates {
                state.truncated = true;
            }
            let mut used_tokens = 0usize;
            for idx in selected_indices {
                let hit = &mut ranked_hits[idx];
                if out.len() >= max_matches {
                    state.truncated = true;
                    break;
                }
                if args.max_tokens.is_some()
                    && !out.is_empty()
                    && used_tokens.saturating_add(hit.tokens) > token_budget
                {
                    state.truncated = true;
                    break;
                }
                used_tokens = used_tokens.saturating_add(hit.tokens);
                out.push(core::mem::take(&mut hit.block));
            }
            if args.max_tokens.is_some() || state.truncated {
                rank_summary = Some(format!(
                    "[rgx: ranked {}/{} hits ({} estimated tokens)]\n",
                    out.len(),
                    total_candidates,
                    used_tokens
                ));
            }
        }

        if out.is_empty() {
            let mut msg = if state.timed_out {
                format!(
                    "[rgx: query reached time budget ({} ms); no matches found before limit]\n",
                    self.policy.max_query_ms
                )
            } else if state.truncated {
                "[rgx: the search stopped early; more results may exist]\n".to_string()
            } else {
                "no matches\n".to_string()
            };
            if state.skipped_sensitive > 0 {
                msg.push_str(&format!(
                    "[rgx: skipped {} sensitive file(s) under security policy]\n",
                    state.skipped_sensitive
                ));
            }
            return Ok(msg);
        }

        let mut text = String::new();
        for line in &out {
            text.push_str(line);
            text.push('\n');
        }
        if let Some(summary) = rank_summary {
            text.push_str(&summary);
        }
        if state.timed_out {
            text.push_str(&format!(
                "[rgx: stopped early at {} ms time budget]\n",
                self.policy.max_query_ms
            ));
        } else if state.truncated {
            text.push_str("[rgx: the search stopped early; more results may exist]\n");
        }
        if state.skipped_sensitive > 0 {
            text.push_str(&format!(
                "[rgx: skipped {} sensitive file(s) under security policy]\n",
                state.skipped_sensitive
            ));
        }
        Ok(self.maybe_spill(TOOL_SEARCH, text, args.inline))
    }

    #[cfg(not(feature = "std"))]
    fn tool_search(&self, _args: &ToolArgs<'_>) -> Result<String, String> {
        Err("the search tool reads files, and this build of rgx-core has no std".to_string())
    }

    /// The `multi_search` tool: evaluate 1..=32 patterns in a single walk and
    /// single adapter extraction per file.
    #[cfg(feature = "std")]
    fn tool_multi_search(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        if args.patterns.is_empty() {
            return Err("the multi_search tool needs a non-empty 'patterns' array".to_string());
        }
        if args.patterns.len() > 32 {
            return Err("multi_search accepts at most 32 patterns per call".to_string());
        }
        if args.patterns.iter().any(|p| p.is_empty()) {
            return Err("multi_search patterns must all be non-empty strings".to_string());
        }
        let raw_path = args.path.unwrap_or(".");
        let root = self.resolve_confined_path(raw_path)?;
        if root.is_file() && self.is_blocked_sensitive(&root) {
            return Err(format!(
                "access denied: '{raw_path}' is blocked by sensitive-file policy"
            ));
        }
        let filter_expr = match args.filter {
            Some(expr) => Some(filter::Filter::parse(expr)?),
            None => None,
        };
        let max_matches = args
            .max_matches
            .unwrap_or(DEFAULT_MAX_MATCHES)
            .clamp(1, MAX_MATCHES);
        let context_lines = args.context_lines.unwrap_or(0).min(10);

        let mut compiled_regexes: Vec<Option<ByteRegex>> = Vec::with_capacity(args.patterns.len());
        for &pat in &args.patterns {
            let re = if args.regex || args.case_insensitive {
                let pat_bytes: Vec<u8> = if args.regex {
                    pat.as_bytes().to_vec()
                } else {
                    escape_regex_literal(pat).into_bytes()
                };
                Some(
                    ByteRegex::new_flags(&pat_bytes, args.case_insensitive)
                        .map_err(|e| format!("invalid regex pattern '{pat}': {e}"))?,
                )
            } else {
                None
            };
            compiled_regexes.push(re);
        }

        let mut per_pat_hits: Vec<Vec<String>> = vec![Vec::new(); args.patterns.len()];
        let mut per_pat_states: Vec<SearchState> = (0..args.patterns.len())
            .map(|_| SearchState {
                max_matches,
                started: std::time::Instant::now(),
                ..SearchState::default()
            })
            .collect();
        let mut walk_state = SearchState {
            max_matches,
            started: std::time::Instant::now(),
            ..SearchState::default()
        };

        let queries: Vec<SearchQuery<'_>> = args
            .patterns
            .iter()
            .enumerate()
            .map(|(idx, &pat)| SearchQuery {
                needle: pat.as_bytes(),
                finder: crate::memchr::memmem::Finder::new(pat.as_bytes()),
                regex: compiled_regexes[idx].as_ref(),
                filter: filter_expr.as_ref(),
                glob: args.glob,
                files_only: args.files_only,
                context_lines,
            })
            .collect();

        #[cfg(feature = "tv-runtime")]
        let tv_multi_clauses = if args.case_insensitive || crate::ablate_ngram() {
            None
        } else {
            let owned_pats: Vec<String> = args.patterns.iter().map(|s| (*s).to_string()).collect();
            crate::tv_runtime::subsig::query_subsig_clauses_multi(
                &owned_pats,
                !args.regex,
                false,
                false,
            )
        };
        #[cfg(not(feature = "tv-runtime"))]
        let tv_multi_clauses: Option<()> = None;

        self.walk_confined_files(
            &root,
            args.glob,
            tv_multi_clauses.as_ref(),
            &mut walk_state,
            |path_str, data, is_pre_extracted, walk_state| {
                let process_needed = !is_pre_extracted
                    && (self.registry.may_claim_for_path(path_str)
                        || self.registry.has_magic_claimants()
                        || filter_expr.is_some());
                let mut units_storage: Vec<crate::Found> = Vec::new();
                if process_needed {
                    let mut ctx = self.pipeline_ctx();
                    ctx.filter = filter_expr.clone();
                    crate::process(&self.registry, path_str, data, 0, &ctx, &mut units_storage);
                } else if is_pre_extracted
                    && let Some(ref fexpr) = filter_expr
                    && !fexpr.matches(&filter::file_facts(path_str, "pre-extract"))
                {
                    return;
                }
                let raw_via = if is_pre_extracted {
                    "pre-extract"
                } else {
                    "raw"
                };

                for (idx, q) in queries.iter().enumerate() {
                    if per_pat_states[idx].truncated {
                        continue;
                    }
                    if process_needed {
                        for u in &units_storage {
                            self.search_unit_with_via(
                                &u.path,
                                u.via,
                                &u.bytes,
                                q,
                                &mut per_pat_hits[idx],
                                None,
                                &mut per_pat_states[idx],
                            );
                            if per_pat_states[idx].truncated {
                                break;
                            }
                        }
                    } else {
                        self.search_unit_with_via(
                            path_str,
                            raw_via,
                            data,
                            q,
                            &mut per_pat_hits[idx],
                            None,
                            &mut per_pat_states[idx],
                        );
                    }
                }
                if per_pat_states.iter().all(|s| s.truncated) {
                    walk_state.truncated = true;
                }
            },
        );

        let mut text = String::new();
        let mut used_tokens = 0usize;
        let token_budget = args.max_tokens.unwrap_or(usize::MAX);
        let mut total_hits = 0usize;
        for (idx, pat) in args.patterns.iter().enumerate() {
            let hits = &per_pat_hits[idx];
            total_hits += hits.len();
            if hits.is_empty() {
                text.push_str(&format!("=== pattern: {pat:?} (0 matches) ===\n"));
                continue;
            }
            text.push_str(&format!(
                "=== pattern: {pat:?} ({} match{}) ===\n",
                hits.len(),
                if hits.len() == 1 { "" } else { "es" }
            ));
            for line in hits {
                let lt = crate::semantic::estimate_tokens(line.as_bytes());
                if args.max_tokens.is_some()
                    && used_tokens > 0
                    && used_tokens.saturating_add(lt) > token_budget
                {
                    walk_state.truncated = true;
                    break;
                }
                used_tokens = used_tokens.saturating_add(lt);
                text.push_str(line);
                text.push('\n');
            }
        }
        if total_hits == 0 {
            if walk_state.timed_out {
                text.push_str(&format!(
                    "[rgx: query reached time budget ({} ms)]\n",
                    self.policy.max_query_ms
                ));
            }
        } else if args.max_tokens.is_some() || walk_state.truncated {
            text.push_str(&format!(
                "[rgx: multi_search scanned {} files ({} estimated tokens)]\n",
                walk_state.files, used_tokens
            ));
        }
        if walk_state.skipped_sensitive > 0 {
            text.push_str(&format!(
                "[rgx: skipped {} sensitive file(s) under security policy]\n",
                walk_state.skipped_sensitive
            ));
        }
        Ok(self.maybe_spill(TOOL_MULTI_SEARCH, text, args.inline))
    }

    #[cfg(not(feature = "std"))]
    fn tool_multi_search(&self, _args: &ToolArgs<'_>) -> Result<String, String> {
        Err("multi_search reads files, and this build of rgx-core has no std".to_string())
    }

    #[cfg(feature = "std")]
    fn tool_facts(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        let raw_path = args
            .path
            .ok_or_else(|| "the facts tool needs a 'path' argument".to_string())?;
        let file = match self.resolve_confined_path(raw_path) {
            Ok(p) => p,
            Err(msg) if msg.starts_with("no such path:") => {
                return Err(format!("no such file: {raw_path}"));
            }
            Err(msg) => return Err(msg),
        };
        if self.is_blocked_sensitive(&file) {
            return Err(format!(
                "access denied: '{raw_path}' is blocked by sensitive-file policy"
            ));
        }
        let meta = match std::fs::metadata(&file) {
            Ok(m) => m,
            Err(_) => return Err(format!("no such file: {raw_path}")),
        };
        if !meta.is_file() {
            return Err(format!("not a file: {raw_path}"));
        }
        if meta.len() > self.ctx.max_file_size as u64 {
            return Err(format!("file is too large to report on: {raw_path}"));
        }
        let data = std::fs::read(&file).map_err(|e| format!("cannot read {raw_path}: {e}"))?;
        let path_str = display_path(&file);
        let (format, reported) = self.claimed_by(&path_str, &data);
        let facts = filter::facts_with(&path_str, format, &reported);
        let mut text = String::new();
        for fact in &facts {
            text.push_str(&fact.name);
            text.push_str(": ");
            text.push_str(&fact.value);
            text.push('\n');
        }
        if let Some(expression) = args.filter {
            let expr = filter::parse(expression)?;
            let matched = filter::matches(&expr, &facts);
            text.push_str(if matched {
                "match: yes\n"
            } else {
                "match: no\n"
            });
        }
        Ok(text)
    }

    #[cfg(not(feature = "std"))]
    fn tool_facts(&self, _args: &ToolArgs<'_>) -> Result<String, String> {
        Err("the facts tool reads files, and this build of rgx-core has no std".to_string())
    }

    #[cfg(feature = "std")]
    fn inspect_file_units(&self, raw_path: &str, action: &str) -> Result<InspectedFile, String> {
        let file = self.resolve_confined_path(raw_path)?;
        if self.is_blocked_sensitive(&file) {
            return Err(format!(
                "access denied: '{raw_path}' is blocked by sensitive-file policy"
            ));
        }
        let meta =
            std::fs::metadata(&file).map_err(|e| format!("cannot access '{raw_path}': {e}"))?;
        if !meta.is_file() {
            return Err(format!("not a regular file: {raw_path}"));
        }
        if meta.len() > self.ctx.max_file_size as u64 {
            return Err(format!("file is too large to {action}: {raw_path}"));
        }
        let data = std::fs::read(&file).map_err(|e| format!("cannot read {raw_path}: {e}"))?;
        let path_str = display_path(&file);
        let collector = Arc::new(McpFactsCollector::default());
        let ctx = Ctx {
            max_depth: self.ctx.max_depth,
            max_members: self.ctx.max_members,
            max_file_size: self.ctx.max_file_size,
            filter: None,
            facts_sink: Some(Arc::clone(&collector) as Arc<dyn FactsSink>),
        };
        let mut units = Vec::new();
        let fell_through_raw =
            crate::process(&self.registry, &path_str, &data, 0, &ctx, &mut units);
        let mut facts = collector.take();
        if facts.is_empty() {
            let (format, reported) = self.claimed_by(&path_str, &data);
            facts = filter::facts_with(&path_str, format, &reported);
        }
        Ok(InspectedFile {
            path_str,
            data,
            units,
            fell_through_raw,
            facts,
        })
    }

    /// The `inspect` tool: adapter chain + facts + bounded extracted preview (or outline).
    #[cfg(feature = "std")]
    fn tool_inspect(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        let raw_path = args
            .path
            .ok_or_else(|| "the inspect tool needs a 'path' argument".to_string())?;
        let inspected = self.inspect_file_units(raw_path, "inspect")?;
        if args.outline {
            let text = crate::semantic::build_outline(
                &inspected.path_str,
                inspected.data.len(),
                &inspected.units,
                &inspected.facts,
            )
            .render_text();
            return Ok(self.maybe_spill(TOOL_INSPECT, text, args.inline));
        }

        let path_str = inspected.path_str;
        let data = inspected.data;
        let units = inspected.units;
        let fell_through_raw = inspected.fell_through_raw;
        let facts = inspected.facts;

        let mut adapters: Vec<&'static str> = Vec::new();
        for u in &units {
            if !adapters.contains(&u.via) {
                adapters.push(u.via);
            }
        }
        if adapters.is_empty() {
            adapters.push("raw");
        }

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
                let clipped = truncate_chars(trimmed, self.policy.max_line_chars);
                preview_bytes += clipped.len();
                preview_lines.push(clipped);
                if preview_lines.len() >= 12 || preview_bytes >= 800 {
                    break 'outer;
                }
            }
        }

        let mut out = String::new();
        out.push_str(&format!("File: {path_str} ({} bytes)\n", data.len()));
        out.push_str(&format!(
            "Adapters: {} (units: {}{})\n",
            adapters.join(", "),
            units.len(),
            if fell_through_raw {
                ", raw fallback"
            } else {
                ""
            }
        ));
        if !facts.is_empty() {
            out.push_str("\nFacts (usable with filter):\n");
            for f in &facts {
                out.push_str(&format!("  {}: {}\n", f.name, format_fact_value(&f.value)));
            }
        }
        out.push_str("\nText preview:\n");
        if preview_lines.is_empty() {
            out.push_str(
                "  (no searchable text extracted — binary-only container, encrypted file, or scanned image needing tesseract)\n",
            );
        } else {
            for line in &preview_lines {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
        }
        Ok(self.maybe_spill(TOOL_INSPECT, out, args.inline))
    }

    #[cfg(not(feature = "std"))]
    fn tool_inspect(&self, _args: &ToolArgs<'_>) -> Result<String, String> {
        Err("the inspect tool reads files, and this build of rgx-core has no std".to_string())
    }

    /// The `outline` tool: structural TOC / schema / member tree for one file.
    #[cfg(feature = "std")]
    fn tool_outline(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        let raw_path = args
            .path
            .ok_or_else(|| "the outline tool needs a 'path' argument".to_string())?;
        let inspected = self.inspect_file_units(raw_path, "outline")?;
        let text = crate::semantic::build_outline(
            &inspected.path_str,
            inspected.data.len(),
            &inspected.units,
            &inspected.facts,
        )
        .render_text();
        Ok(self.maybe_spill(TOOL_OUTLINE, text, args.inline))
    }

    #[cfg(not(feature = "std"))]
    fn tool_outline(&self, _args: &ToolArgs<'_>) -> Result<String, String> {
        Err("the outline tool reads files, and this build of rgx-core has no std".to_string())
    }

    /// The `formats` tool: list available registered adapters in this binary.
    fn tool_formats(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        let needle = args.query.map(|q| q.to_ascii_lowercase());
        let mut rows: Vec<String> = Vec::new();
        for adapter in &self.registry.adapters {
            let name = adapter.name();
            let exts = adapter.extensions().join(",");
            let matches_query = match &needle {
                None => true,
                Some(q) => {
                    name.to_ascii_lowercase().contains(q) || exts.to_ascii_lowercase().contains(q)
                }
            };
            if !matches_query {
                continue;
            }
            let status = if adapter.available() {
                "ready"
            } else {
                "unavailable (missing external tool)"
            };
            if exts.is_empty() {
                rows.push(format!("{name}: {status}"));
            } else {
                rows.push(format!("{name} [{exts}]: {status}"));
            }
        }
        if rows.is_empty() {
            return Ok(if self.registry.adapters.is_empty() {
                "0 adapters registered in this engine-only registry (raw text passthrough only).\n"
                    .to_string()
            } else {
                "no registered adapters matched query\n".to_string()
            });
        }
        rows.sort();
        Ok(format!(
            "Registered adapters ({}):\n  {}\n",
            rows.len(),
            rows.join("\n  ")
        ))
    }

    /// The `artifact_query` tool: list, stats, slice, or search spilled outputs.
    #[cfg(feature = "std")]
    fn tool_artifact_query(&self, args: &ToolArgs<'_>) -> Result<String, String> {
        let mode = match args.mode {
            Some(m) => m,
            None if args.id.is_some() => "stats",
            None => "list",
        };
        let mut store = self.artifacts.lock().expect("artifact store");
        if mode == "list" {
            if store.is_empty() {
                return Ok("no spilled artifacts stored yet\n".to_string());
            }
            let mut out = format!(
                "Stored artifacts ({} total, {} / {} bytes):\n",
                store.len(),
                store.total_bytes,
                store.max_total_bytes
            );
            let mut cur = store.head;
            while cur != ART_LRU_NIL {
                let e = &store.nodes[cur as usize];
                out.push_str(&format!(
                    "  {} (tool: {}, bytes: {}, lines: {})\n",
                    e.id,
                    e.tool,
                    e.content.len(),
                    e.line_count
                ));
                cur = e.next;
            }
            return Ok(out);
        }
        let id = args
            .id
            .ok_or_else(|| "artifact_query requires 'id' unless mode='list'".to_string())?;
        let entry = store
            .get_mut(id)
            .ok_or_else(|| format!("unknown or evicted artifact: {id}"))?;

        match mode {
            "stats" => Ok(format!(
                "artifact: {}\ntool: {}\nbytes: {}\nlines: {}\n",
                entry.id,
                entry.tool,
                entry.content.len(),
                entry.line_count
            )),
            "slice" => {
                let offset = args.offset.unwrap_or(0);
                let limit = args.limit.unwrap_or(50).clamp(1, 200);
                let lines: Vec<String> = entry
                    .content
                    .lines()
                    .enumerate()
                    .skip(offset)
                    .take(limit)
                    .map(|(i, l)| {
                        format!(
                            "{}: {}",
                            i + 1,
                            truncate_chars(l, self.policy.max_line_chars)
                        )
                    })
                    .collect();
                if lines.is_empty() {
                    return Ok(format!(
                        "(empty slice at offset {offset} of {} lines)\n",
                        entry.line_count
                    ));
                }
                Ok(format!(
                    "artifact {} lines {}..{} of {}:\n{}\n",
                    entry.id,
                    offset + 1,
                    offset + lines.len(),
                    entry.line_count,
                    lines.join("\n")
                ))
            }
            "search" => {
                let query = args
                    .query
                    .ok_or_else(|| "artifact_query mode='search' requires 'query'".to_string())?;
                if query.is_empty() {
                    return Err("artifact_query 'query' must be non-empty".to_string());
                }
                let regex = if args.regex || args.case_insensitive {
                    let pat: Vec<u8> = if args.regex {
                        query.as_bytes().to_vec()
                    } else {
                        escape_regex_literal(query).into_bytes()
                    };
                    Some(
                        ByteRegex::new_flags(&pat, args.case_insensitive)
                            .map_err(|e| format!("invalid regex query: {e}"))?,
                    )
                } else {
                    None
                };
                let finder = regex
                    .is_none()
                    .then(|| crate::memchr::memmem::Finder::new(query.as_bytes()));
                let mut hits: Vec<String> = Vec::new();
                for (idx, line) in entry.content.lines().enumerate() {
                    let matched = match &regex {
                        Some(re) => re.find_at(line.as_bytes(), 0).is_some(),
                        None => finder
                            .as_ref()
                            .is_some_and(|f| f.find(line.as_bytes()).is_some()),
                    };
                    if matched {
                        hits.push(format!(
                            "{}: {}",
                            idx + 1,
                            truncate_chars(line, self.policy.max_line_chars)
                        ));
                        if hits.len() >= 100 {
                            break;
                        }
                    }
                }
                if hits.is_empty() {
                    Ok(format!("no matches in {} for {query:?}\n", entry.id))
                } else {
                    Ok(format!(
                        "artifact {} matches ({}):\n{}\n",
                        entry.id,
                        hits.len(),
                        hits.join("\n")
                    ))
                }
            }
            other => Err(format!(
                "unknown artifact_query mode '{other}' (expected list, stats, slice, or search)"
            )),
        }
    }

    #[cfg(not(feature = "std"))]
    fn tool_artifact_query(&self, _args: &ToolArgs<'_>) -> Result<String, String> {
        Err("artifact_query stores filesystem outputs, and this build has no std".to_string())
    }

    #[cfg(feature = "std")]
    fn claimed_by(&self, path: &str, data: &[u8]) -> (&'static str, Vec<Field>) {
        let pol = crate::policy();
        for adapter in self.registry.candidates_for_path_bytes(path, data) {
            if pol == Policy::Source
                && adapter.reach_for(data) == Reach::Render
                && !adapter.reach_needs_bytes()
            {
                continue;
            }
            match adapter.extract(data, path) {
                Ok(Outcome::Text(_)) | Ok(Outcome::Members(_)) => {
                    return (adapter.name(), adapter.facts(data, path));
                }
                Ok(Outcome::Bail(_)) | Err(_) => continue,
            }
        }
        ("raw", Vec::new())
    }

    #[cfg(feature = "std")]
    fn visit_confined_file(
        &self,
        path: &std::path::Path,
        state: &mut SearchState,
        visit: &mut impl FnMut(&str, &[u8], bool, &mut SearchState),
    ) {
        if state.over_budget(self.policy.max_query_ms) {
            return;
        }
        if state.files >= MAX_FILES {
            state.truncated = true;
            return;
        }
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return,
        };
        if meta.len() > self.ctx.max_file_size as u64 {
            return;
        }
        let data = match std::fs::read(path) {
            Ok(data) => data,
            Err(_) => return,
        };
        state.files += 1;
        let path_str = display_path(path);
        visit(&path_str, &data, false, state);
    }

    #[cfg(feature = "tv-runtime")]
    fn try_walk_confined_via_tv(
        &self,
        root: &std::path::Path,
        glob: Option<&str>,
        subsig_clauses: Option<&Vec<Vec<crate::tanukijson::tesla::JsonSig512>>>,
        state: &mut SearchState,
        visit: &mut impl FnMut(&str, &[u8], bool, &mut SearchState),
    ) -> bool {
        let store_dir = if root.join(".rgx-tv").join("manifest.tvm").is_file() {
            root.join(".rgx-tv")
        } else if root
            .join(".rgx")
            .join("store")
            .join("manifest.tvm")
            .is_file()
        {
            root.join(".rgx").join("store")
        } else {
            return false;
        };
        let canon_store = std::fs::canonicalize(&store_dir).unwrap_or_else(|_| store_dir.clone());
        let pool = {
            let mut map = self.tv_stores.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&canon_store) {
                Arc::clone(existing)
            } else {
                let limits = crate::tv_runtime::PoolLimits {
                    search_binary: true,
                    ..crate::tv_runtime::PoolLimits::default()
                };
                let Ok(opened) = crate::tv_runtime::MappedStore::open(&canon_store, limits) else {
                    return false;
                };
                let arc = Arc::new(opened);
                if map.len() >= 16 {
                    map.clear();
                }
                map.insert(canon_store, Arc::clone(&arc));
                arc
            }
        };
        let Ok(snap) = pool.snapshot() else {
            return false;
        };
        // Only serve from the store when `snap.manifest.root_path` actually resolves to `root`
        // and the mapped pool covers every pack (so we never drop cold packs silently).
        if !snap.complete {
            return false;
        }
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            return false;
        };
        let Ok(canon_manifest_root) =
            std::fs::canonicalize(std::path::Path::new(&snap.manifest.root_path))
        else {
            return false;
        };
        if canon_root != canon_manifest_root {
            return false;
        }

        let (_, stale_indices) = crate::tv_runtime::stale_list_in(&snap.manifest);
        // Pre-extracted stores with dirty container records need the CLI extractor pipeline;
        // fall back cleanly to the live filesystem walk if any pre-extracted record is dirty.
        if stale_indices
            .iter()
            .any(|&i| snap.manifest.files[i].is_pre_extracted)
        {
            return false;
        }
        let dirty_set: std::collections::HashSet<usize> = stale_indices.into_iter().collect();

        for (idx, f) in snap.manifest.files.iter().enumerate() {
            if f.is_deleted {
                continue;
            }
            if state.over_budget(self.policy.max_query_ms) {
                return true;
            }
            if state.files >= MAX_FILES {
                state.truncated = true;
                return true;
            }
            let rel_path = std::path::Path::new(&f.rel_path);
            if rel_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                continue;
            }
            let full_path = root.join(rel_path);
            let blocked = self.is_blocked_sensitive(&full_path)
                || (f.is_pre_extracted
                    && crate::tv_runtime::owner_rel(root, &f.rel_path)
                        .is_some_and(|o| self.is_blocked_sensitive(&root.join(o))));
            if blocked {
                state.skipped_sensitive += 1;
                continue;
            }
            let display = display_path(&full_path);
            if let Some(g) = glob
                && !simple_glob_matches(g, &display)
            {
                continue;
            }

            if dirty_set.contains(&idx) {
                let Ok(md) = std::fs::metadata(&full_path) else {
                    continue;
                };
                if md.len() > self.ctx.max_file_size as u64 {
                    continue;
                }
                let Ok(data) = std::fs::read(&full_path) else {
                    continue;
                };
                state.files += 1;
                visit(&display, &data, false, state);
                if state.truncated || state.timed_out {
                    return true;
                }
                continue;
            }

            if f.length > self.ctx.max_file_size as u64 {
                continue;
            }
            if f.is_empty {
                state.files += 1;
                visit(&display, &[], f.is_pre_extracted, state);
                if state.truncated || state.timed_out {
                    return true;
                }
                continue;
            }

            // Diodic signature pruning on clean raw or pre-extracted records.
            let covered_direct = f.is_pre_extracted
                || (!self.registry.may_claim_for_path(&display)
                    && !self.registry.has_magic_claimants());
            if covered_direct
                && let (Some(sv), Some(cls)) = (snap.subsig.as_deref(), subsig_clauses)
                && sv.may_reject(idx, true, false, cls)
            {
                state.files += 1;
                continue;
            }

            let Some(Some(mmap)) = snap.packs.get(f.pack_id as usize) else {
                return false;
            };
            let pack_bytes = &mmap[crate::tv_runtime::PackHeader::SIZE..];
            let start = f.offset as usize;
            let Some(end) = start.checked_add(f.length as usize) else {
                continue;
            };
            if end > pack_bytes.len() {
                continue;
            }
            state.files += 1;
            visit(&display, &pack_bytes[start..end], f.is_pre_extracted, state);
            if state.truncated || state.timed_out {
                return true;
            }
        }
        true
    }

    #[cfg(feature = "std")]
    fn walk_confined_files<C>(
        &self,
        root: &std::path::Path,
        glob: Option<&str>,
        subsig_clauses: Option<&C>,
        state: &mut SearchState,
        mut visit: impl FnMut(&str, &[u8], bool, &mut SearchState),
    ) where
        C: TvClauseArg,
    {
        let meta = match std::fs::metadata(root) {
            Ok(m) => m,
            Err(_) => return,
        };
        if meta.is_file() {
            self.visit_confined_file(root, state, &mut visit);
            return;
        }
        if !meta.is_dir() {
            return;
        }
        #[cfg(feature = "tv-runtime")]
        if self.try_walk_confined_via_tv(
            root,
            glob,
            subsig_clauses.and_then(TvClauseArg::as_tv_clauses),
            state,
            &mut visit,
        ) {
            return;
        }
        #[cfg(not(feature = "tv-runtime"))]
        let _ = subsig_clauses;
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if state.over_budget(self.policy.max_query_ms) {
                return;
            }
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(_) => continue,
                };
                let path = entry.path();
                let kind = match entry.file_type() {
                    Ok(kind) => kind,
                    Err(_) => continue,
                };
                if kind.is_dir() {
                    if is_repo_state(&path) || path.join("manifest.tvm").is_file() {
                        continue;
                    }
                    stack.push(path);
                    continue;
                }
                if !kind.is_file() {
                    continue;
                }
                if self.is_blocked_sensitive(&path) {
                    state.skipped_sensitive += 1;
                    continue;
                }
                if let Some(g) = glob {
                    let display = display_path(&path);
                    if !simple_glob_matches(g, &display) {
                        continue;
                    }
                }
                self.visit_confined_file(&path, state, &mut visit);
                if state.truncated || state.timed_out {
                    return;
                }
            }
        }
    }

    #[cfg(feature = "std")]
    fn search_path<C: TvClauseArg>(
        &self,
        root: &std::path::Path,
        query: &SearchQuery<'_>,
        subsig_clauses: Option<&C>,
        out: &mut Vec<String>,
        state: &mut SearchState,
    ) {
        self.walk_confined_files(
            root,
            query.glob,
            subsig_clauses,
            state,
            |path_str, data, is_pre_extracted, state| {
                if is_pre_extracted {
                    if let Some(fexpr) = query.filter
                        && !fexpr.matches(&filter::file_facts(path_str, "pre-extract"))
                    {
                        return;
                    }
                    self.search_unit_with_via(
                        path_str,
                        "pre-extract",
                        data,
                        query,
                        out,
                        None,
                        state,
                    );
                } else {
                    self.dispatch_file_units(path_str, data, query, out, None, state);
                }
            },
        );
    }

    #[cfg(feature = "std")]
    fn search_path_ranked<C: TvClauseArg>(
        &self,
        root: &std::path::Path,
        query: &SearchQuery<'_>,
        subsig_clauses: Option<&C>,
        ranked: &mut Vec<RankedHit>,
        state: &mut SearchState,
    ) {
        let mut dummy_out = Vec::new();
        self.walk_confined_files(
            root,
            query.glob,
            subsig_clauses,
            state,
            |path_str, data, is_pre_extracted, state| {
                if is_pre_extracted {
                    if let Some(fexpr) = query.filter
                        && !fexpr.matches(&filter::file_facts(path_str, "pre-extract"))
                    {
                        return;
                    }
                    self.search_unit_with_via(
                        path_str,
                        "pre-extract",
                        data,
                        query,
                        &mut dummy_out,
                        Some(ranked),
                        state,
                    );
                } else {
                    self.dispatch_file_units(
                        path_str,
                        data,
                        query,
                        &mut dummy_out,
                        Some(ranked),
                        state,
                    );
                }
            },
        );
    }

    #[cfg(feature = "std")]
    fn dispatch_file_units(
        &self,
        path_str: &str,
        data: &[u8],
        query: &SearchQuery<'_>,
        out: &mut Vec<String>,
        mut ranked: Option<&mut Vec<RankedHit>>,
        state: &mut SearchState,
    ) {
        if self.registry.may_claim_for_path(path_str)
            || self.registry.has_magic_claimants()
            || query.filter.is_some()
        {
            let mut ctx = self.pipeline_ctx();
            ctx.filter = query.filter.cloned();
            let mut found: Vec<crate::Found> = Vec::new();
            crate::process(&self.registry, path_str, data, 0, &ctx, &mut found);
            for unit in &found {
                self.search_unit_with_via(
                    &unit.path,
                    unit.via,
                    &unit.bytes,
                    query,
                    out,
                    ranked.as_deref_mut(),
                    state,
                );
                if state.truncated || state.timed_out {
                    return;
                }
            }
        } else {
            self.search_unit_with_via(path_str, "raw", data, query, out, ranked, state);
        }
    }

    #[cfg(feature = "std")]
    #[allow(clippy::too_many_arguments)]
    fn search_unit_with_via(
        &self,
        unit_path: &str,
        unit_via: &str,
        bytes: &[u8],
        query: &SearchQuery<'_>,
        out: &mut Vec<String>,
        ranked: Option<&mut Vec<RankedHit>>,
        state: &mut SearchState,
    ) {
        if query.needle.is_empty() || bytes.is_empty() {
            return;
        }
        let mut matched_lines: Vec<usize> = Vec::new();
        let line_cap = if state.collect_all {
            MAX_MATCHES * 2
        } else {
            state.max_matches
        };
        let starts = match query.regex {
            None => {
                let mut iter = query.finder.find_iter(bytes);
                let Some(first) = iter.next() else {
                    return;
                };
                if query.files_only && ranked.is_none() {
                    out.push(unit_path.to_string());
                    state.matches += 1;
                    if state.matches >= state.max_matches {
                        state.truncated = true;
                    }
                    return;
                }
                let starts = line_starts(bytes);
                let mut reported: Option<usize> = None;
                for start in core::iter::once(first).chain(iter) {
                    let line = match starts.binary_search(&start) {
                        Ok(i) => i,
                        Err(0) => 0,
                        Err(i) => i - 1,
                    };
                    if reported == Some(line) {
                        continue;
                    }
                    reported = Some(line);
                    matched_lines.push(line);
                    if matched_lines.len() >= line_cap {
                        break;
                    }
                }
                starts
            }
            Some(re) => {
                let starts = line_starts(bytes);
                let total_lines = starts.len();
                for line in 0..total_lines {
                    let from = starts[line];
                    let to = if line + 1 < total_lines {
                        starts[line + 1].saturating_sub(1)
                    } else {
                        bytes.len()
                    };
                    let slice = trim_cr(&bytes[from..to]);
                    if re.find_at(slice, 0).is_some() {
                        matched_lines.push(line);
                        if (query.files_only && ranked.is_none()) || matched_lines.len() >= line_cap
                        {
                            break;
                        }
                    }
                }
                starts
            }
        };
        let total_lines = starts.len();

        if matched_lines.is_empty() {
            return;
        }

        if let Some(rhits) = ranked {
            let unit_hits = matched_lines.len();
            if query.files_only {
                let tokens = crate::semantic::estimate_tokens(unit_path.as_bytes());
                rhits.push(RankedHit {
                    score: crate::semantic::score_chunk(unit_hits, bytes.len(), false),
                    path: unit_path.to_string(),
                    line: 0,
                    block: format!("{unit_path} ({unit_hits} hits)"),
                    tokens,
                });
                return;
            }
            let sections = crate::semantic::find_sections(unit_via, bytes);
            for mline in matched_lines {
                if rhits.len() >= 2000 {
                    state.truncated = true;
                    return;
                }
                let byte_off = starts.get(mline).copied().unwrap_or(0);
                let sec = crate::semantic::section_for_offset(&sections, byte_off);
                let sec_tag = sec.map(|s| format!(" [{}]", s.label)).unwrap_or_default();
                let mut block = String::new();
                if query.context_lines == 0 {
                    let text = line_text_at(bytes, &starts, mline);
                    block = format!(
                        "{unit_path}:{}{sec_tag}:{}",
                        mline + 1,
                        truncate_chars(&text, self.policy.max_line_chars)
                    );
                } else {
                    let lo = mline.saturating_sub(query.context_lines);
                    let hi = (mline + query.context_lines).min(total_lines - 1);
                    for line in lo..=hi {
                        if line > lo {
                            block.push('\n');
                        }
                        let text = line_text_at(bytes, &starts, line);
                        let sep = if line == mline { ':' } else { '-' };
                        let tag = if line == mline { sec_tag.as_str() } else { "" };
                        block.push_str(&format!(
                            "{unit_path}{sep}{}{tag}{sep}{}",
                            line + 1,
                            truncate_chars(&text, self.policy.max_line_chars)
                        ));
                    }
                }
                let line_len = block.len();
                let tokens = crate::semantic::estimate_tokens(block.as_bytes());
                let score = crate::semantic::score_chunk(unit_hits, line_len, sec.is_some());
                rhits.push(RankedHit {
                    score,
                    path: unit_path.to_string(),
                    line: mline + 1,
                    block,
                    tokens,
                });
            }
            return;
        }

        if query.files_only {
            out.push(unit_path.to_string());
            state.matches += 1;
            if state.matches >= state.max_matches {
                state.truncated = true;
            }
            return;
        }

        if query.context_lines == 0 {
            for line in matched_lines {
                let text = line_text_at(bytes, &starts, line);
                out.push(format!(
                    "{unit_path}:{}:{}",
                    line + 1,
                    truncate_chars(&text, self.policy.max_line_chars)
                ));
                state.matches += 1;
                if state.matches >= state.max_matches {
                    state.truncated = true;
                    return;
                }
            }
            return;
        }

        let mut emitted: Vec<bool> = vec![false; total_lines];
        for &mline in &matched_lines {
            let lo = mline.saturating_sub(query.context_lines);
            let hi = (mline + query.context_lines).min(total_lines - 1);
            for (line, seen) in emitted.iter_mut().enumerate().take(hi + 1).skip(lo) {
                if *seen {
                    continue;
                }
                *seen = true;
                let text = line_text_at(bytes, &starts, line);
                let sep = if matched_lines.binary_search(&line).is_ok() {
                    ':'
                } else {
                    '-'
                };
                out.push(format!(
                    "{unit_path}{sep}{}{sep}{}",
                    line + 1,
                    truncate_chars(&text, self.policy.max_line_chars)
                ));
            }
            state.matches += 1;
            if state.matches >= state.max_matches {
                state.truncated = true;
                return;
            }
        }
    }
}

#[cfg(feature = "std")]
struct InspectedFile {
    path_str: String,
    data: Vec<u8>,
    units: Vec<crate::Found>,
    fell_through_raw: bool,
    facts: Vec<Field>,
}

#[cfg(feature = "std")]
struct RankedHit {
    score: f64,
    path: String,
    line: usize,
    block: String,
    tokens: usize,
}

#[cfg(feature = "std")]
#[derive(Default)]
struct McpFactsCollector {
    facts: std::sync::Mutex<Vec<Field>>,
}

#[cfg(feature = "std")]
impl McpFactsCollector {
    fn take(&self) -> Vec<Field> {
        let mut guard = self.facts.lock().expect("facts collector");
        core::mem::take(&mut *guard)
    }
}

#[cfg(feature = "std")]
impl FactsSink for McpFactsCollector {
    fn record(&self, _path: &str, facts: Vec<Field>) {
        let mut guard = self.facts.lock().expect("facts collector");
        if guard.is_empty() {
            *guard = facts;
        }
    }
}

#[cfg(feature = "std")]
struct SearchQuery<'a> {
    needle: &'a [u8],
    finder: crate::memchr::memmem::Finder<'a>,
    regex: Option<&'a ByteRegex>,
    filter: Option<&'a filter::Filter>,
    glob: Option<&'a str>,
    files_only: bool,
    context_lines: usize,
}

#[cfg(feature = "std")]
struct SearchState {
    files: usize,
    matches: usize,
    max_matches: usize,
    collect_all: bool,
    skipped_sensitive: usize,
    truncated: bool,
    timed_out: bool,
    started: std::time::Instant,
}

#[cfg(feature = "std")]
impl Default for SearchState {
    fn default() -> Self {
        Self {
            files: 0,
            matches: 0,
            max_matches: DEFAULT_MAX_MATCHES,
            collect_all: false,
            skipped_sensitive: 0,
            truncated: false,
            timed_out: false,
            started: std::time::Instant::now(),
        }
    }
}

#[cfg(feature = "std")]
impl SearchState {
    fn over_budget(&mut self, max_ms: u64) -> bool {
        if self.timed_out {
            return true;
        }
        if self.started.elapsed().as_millis() >= u128::from(max_ms) {
            self.timed_out = true;
            self.truncated = true;
            return true;
        }
        false
    }
}

/// Read up to `\n` from `reader` without allowing an attacker/malformed client
/// to blow past `max_bytes`. If exceeded, drains through `\n` (or EOF) and
/// returns `(bytes_seen, true)`.
#[cfg(feature = "std")]
fn read_line_bounded(
    reader: &mut impl std::io::BufRead,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool)> {
    let mut total = 0usize;
    let mut overflowed = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok((total, overflowed));
        }
        if let Some(pos) = crate::memchr::memchr(b'\n', buf) {
            let slice = &buf[..=pos];
            total += slice.len();
            if !overflowed && out.len() + slice.len() > max_bytes {
                overflowed = true;
                out.clear();
            } else if !overflowed {
                out.extend_from_slice(slice);
            }
            reader.consume(pos + 1);
            return Ok((total, overflowed));
        }
        let len = buf.len();
        total += len;
        if !overflowed && out.len() + len > max_bytes {
            overflowed = true;
            out.clear();
        } else if !overflowed {
            out.extend_from_slice(buf);
        }
        reader.consume(len);
    }
}

#[cfg(feature = "std")]
fn is_sensitive_file(path: &std::path::Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        ".env.example" | ".env.sample" | ".env.template" | ".env.dist"
    ) {
        return false;
    }
    if lower == ".env"
        || lower.starts_with(".env.")
        || matches!(
            lower.as_str(),
            "id_rsa"
                | "id_ed25519"
                | "id_ecdsa"
                | "id_dsa"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".git-credentials"
                | "credentials.json"
                | "secrets.yaml"
                | "secrets.yml"
        )
    {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("pem" | "key" | "p12" | "pfx" | "kdbx")
    )
}

#[cfg(feature = "std")]
fn simple_glob_matches(glob: &str, path: &str) -> bool {
    let (negate, pat) = match glob.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, glob),
    };
    let target = if pat.contains('/') || pat.contains('\\') {
        path
    } else {
        path.rsplit('/').next().unwrap_or(path)
    };
    let pat = pat.strip_prefix("**/").unwrap_or(pat);
    let matched = wildcard_match(pat.as_bytes(), target.as_bytes());
    if negate { !matched } else { matched }
}

#[cfg(feature = "std")]
fn wildcard_match(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let (mut star, mut star_t) = (None, 0usize);
    while t < text.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == text[t]) {
            p += 1;
            t += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(s) = star {
            p = s + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

#[cfg(feature = "std")]
fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(feature = "std")]
fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        match chars.next() {
            Some(c) => out.push(c),
            None => return out,
        }
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

#[cfg(feature = "std")]
fn format_fact_value(v: &str) -> String {
    if v.is_empty() || v.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", v.replace('"', "\\\""))
    } else {
        v.to_string()
    }
}

#[cfg(feature = "std")]
fn trim_cr(s: &[u8]) -> &[u8] {
    s.strip_suffix(b"\r").unwrap_or(s)
}

#[cfg(feature = "std")]
fn line_text_at(bytes: &[u8], starts: &[usize], line: usize) -> String {
    let from = starts[line];
    let to = if line + 1 < starts.len() {
        starts[line + 1].saturating_sub(1)
    } else {
        bytes.len()
    };
    String::from_utf8_lossy(trim_cr(&bytes[from..to])).into_owned()
}

#[cfg(feature = "std")]
fn line_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = vec![0usize];
    starts.extend(crate::memchr::memchr_iter(b'\n', bytes).map(|i| i + 1));
    starts
}

#[cfg(feature = "std")]
fn display_path(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

#[cfg(feature = "std")]
trait TvClauseArg {
    #[cfg(feature = "tv-runtime")]
    fn as_tv_clauses(&self) -> Option<&Vec<Vec<crate::tanukijson::tesla::JsonSig512>>>;
}

#[cfg(feature = "std")]
impl TvClauseArg for () {
    #[cfg(feature = "tv-runtime")]
    fn as_tv_clauses(&self) -> Option<&Vec<Vec<crate::tanukijson::tesla::JsonSig512>>> {
        None
    }
}

#[cfg(feature = "tv-runtime")]
impl TvClauseArg for Vec<Vec<crate::tanukijson::tesla::JsonSig512>> {
    fn as_tv_clauses(&self) -> Option<&Vec<Vec<crate::tanukijson::tesla::JsonSig512>>> {
        Some(self)
    }
}

#[cfg(feature = "std")]
fn is_repo_state(path: &std::path::Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|name| matches!(name, ".git" | ".hg" | ".svn" | ".jj" | ".rgx-tv"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn server() -> McpServer {
        McpServer::new(Registry::new(Vec::new()))
    }

    fn request(id: &str, method: &str, params: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
    }

    #[test]
    fn initialize_answers_with_a_protocol_version_and_instructions() {
        let answer = server()
            .handle_line(&request("1", "initialize", "{}"))
            .expect("a response");
        assert!(answer.contains("\"protocolVersion\":\"2025-03-26\""));
        assert!(answer.contains("\"prompts\":{}"));
        assert!(answer.contains("\"resources\":{}"));
        assert!(answer.contains("\"instructions\":\""));
        assert!(answer.contains("Optimal rgx MCP workflow"));
    }

    #[test]
    fn initialize_echoes_a_version_the_server_speaks() {
        let answer = server()
            .handle_line(&request(
                "1",
                "initialize",
                r#"{"protocolVersion":"2024-11-05"}"#,
            ))
            .expect("a response");
        assert!(answer.contains("\"protocolVersion\":\"2024-11-05\""));
    }

    #[test]
    fn initialize_answers_with_its_own_version_for_one_it_does_not_speak() {
        let answer = server()
            .handle_line(&request(
                "1",
                "initialize",
                r#"{"protocolVersion":"1999-01-01"}"#,
            ))
            .expect("a response");
        assert!(answer.contains("\"protocolVersion\":\"2025-03-26\""));
    }

    #[test]
    fn tools_list_names_all_seven_tools() {
        let answer = server()
            .handle_line(&request("2", "tools/list", "{}"))
            .expect("a response");
        for name in [
            "search",
            "multi_search",
            "facts",
            "inspect",
            "outline",
            "formats",
            "artifact_query",
        ] {
            assert!(answer.contains(&format!("\"name\":\"{name}\"")), "{answer}");
        }
        assert!(answer.contains("\"type\":\"array\""));
        assert!(answer.contains("\"inputSchema\""));
    }

    #[test]
    fn prompts_and_resources_work_without_std() {
        let srv = server();
        let plist = srv
            .handle_line(&request("1", "prompts/list", "{}"))
            .expect("prompts/list");
        assert!(plist.contains("\"search-documents\""));
        assert!(plist.contains("\"triage-file\""));
        assert!(plist.contains("\"build-filter\""));

        let pget = srv
            .handle_line(&request(
                "2",
                "prompts/get",
                r#"{"name":"search-documents","arguments":{"query":"invoice","path":"docs"}}"#,
            ))
            .expect("prompts/get");
        assert!(pget.contains("invoice"));
        assert!(pget.contains("docs"));

        let rlist = srv
            .handle_line(&request("3", "resources/list", "{}"))
            .expect("resources/list");
        assert!(rlist.contains("rgx://guide/optimal-usage"));
        assert!(rlist.contains("rgx://security/policy"));

        let rread = srv
            .handle_line(&request(
                "4",
                "resources/read",
                r#"{"uri":"rgx://security/policy"}"#,
            ))
            .expect("resources/read");
        assert!(rread.contains("maxFrameBytes"));
    }

    #[test]
    fn oversize_frame_is_rejected_without_crashing() {
        let policy = McpSecurityPolicy {
            max_frame_bytes: 64,
            ..Default::default()
        };
        let srv =
            McpServer::with_security(Arc::new(Registry::new(Vec::new())), Ctx::default(), policy);
        let huge = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}",
            "x".repeat(128)
        );
        let answer = srv.handle_line(&huge).expect("a response");
        assert!(answer.contains("-32600"), "{answer}");
        assert!(answer.contains("max_frame_bytes"), "{answer}");
    }

    #[test]
    fn a_notification_is_not_answered() {
        let answer =
            server().handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        assert!(answer.is_none());
    }

    #[test]
    fn a_request_without_an_id_is_not_answered() {
        let answer = server().handle_line(r#"{"jsonrpc":"2.0","method":"tools/list"}"#);
        assert!(answer.is_none());
    }

    #[test]
    fn malformed_json_is_a_parse_error() {
        let answer = server().handle_line("{not json").expect("a response");
        assert!(answer.contains("\"code\":-32700"));
        assert!(answer.contains("\"message\":\"Parse error\""));
    }

    #[test]
    fn an_unknown_method_is_a_method_not_found() {
        let answer = server()
            .handle_line(&request("7", "no/such/method", "{}"))
            .expect("a response");
        assert!(answer.contains("\"code\":-32601"));
        assert!(answer.contains("\"message\":\"Method not found\""));
    }

    #[test]
    fn an_unknown_tool_is_a_tool_error() {
        let answer = server()
            .handle_line(&request(
                "8",
                "tools/call",
                r#"{"name":"nosuchtool","arguments":{}}"#,
            ))
            .expect("a response");
        assert!(answer.contains("\"isError\":true"));
        assert!(answer.contains("nosuchtool"));
    }

    #[test]
    fn the_answer_carries_the_id_of_the_request() {
        let answer = server()
            .handle_line(&request("42", "ping", "{}"))
            .expect("a response");
        assert!(answer.contains("\"id\":42"));
        assert!(answer.contains("\"jsonrpc\":\"2.0\""));
    }

    #[test]
    fn a_string_id_comes_back_as_the_same_string() {
        let answer = server()
            .handle_line(r#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#)
            .expect("a response");
        assert!(answer.contains("\"id\":\"abc\""));
    }

    #[test]
    fn ping_answers_with_an_empty_result() {
        let answer = server()
            .handle_line(&request("1", "ping", "{}"))
            .expect("a response");
        assert!(answer.contains("\"result\":{}"));
    }

    #[cfg(feature = "std")]
    #[test]
    fn facts_reports_the_facts_of_a_file() {
        let dir = std::env::temp_dir().join(format!("rgx-mcp-facts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("report.txt");
        std::fs::write(&file, "hello\n").unwrap();
        let path = display_path(&file);
        let answer = server()
            .handle_line(&request(
                "1",
                "tools/call",
                &format!(r#"{{"name":"facts","arguments":{{"path":"{path}"}}}}"#),
            ))
            .expect("a response");
        assert!(answer.contains("\"isError\":false"));
        assert!(answer.contains("path: "));
        assert!(answer.contains("format: raw"));
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[cfg(feature = "std")]
    #[test]
    fn search_reports_the_lines_that_hold_the_pattern() {
        let dir = std::env::temp_dir().join(format!("rgx-mcp-search-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("notes.txt");
        std::fs::write(&file, "first line\nneedle here\nlast line\n").unwrap();
        let path = display_path(&file);
        let answer = server()
            .handle_line(&request(
                "1",
                "tools/call",
                &format!(
                    r#"{{"name":"search","arguments":{{"pattern":"needle","path":"{path}"}}}}"#
                ),
            ))
            .expect("a response");
        assert!(answer.contains("\"isError\":false"));
        assert!(answer.contains("needle here"));
        assert!(!answer.contains("first line"));
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[cfg(feature = "std")]
    #[test]
    fn sensitive_files_and_path_escape_are_blocked() {
        let dir = std::env::temp_dir().join(format!("rgx-mcp-sec-{}", std::process::id()));
        let inside = dir.join("inside");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let secret = inside.join(".env");
        let example = inside.join(".env.example");
        let ext = outside.join("ext.txt");
        std::fs::write(&secret, "SECRET_TOKEN=123\n").unwrap();
        std::fs::write(&example, "EXAMPLE_TOKEN=demo\n").unwrap();
        std::fs::write(&ext, "outside needle\n").unwrap();

        let policy = McpSecurityPolicy {
            path_policy: PathPolicy::ConfineTo(vec![inside]),
            ..Default::default()
        };
        let srv =
            McpServer::with_security(Arc::new(Registry::new(Vec::new())), Ctx::default(), policy);

        let blocked = srv
            .handle_line(&request(
                "1",
                "tools/call",
                &format!(
                    r#"{{"name":"inspect","arguments":{{"path":"{}"}}}}"#,
                    display_path(&secret)
                ),
            ))
            .unwrap();
        assert!(blocked.contains("\"isError\":true"));
        assert!(blocked.contains("sensitive-file"));

        let allowed = srv
            .handle_line(&request(
                "2",
                "tools/call",
                &format!(
                    r#"{{"name":"inspect","arguments":{{"path":"{}"}}}}"#,
                    display_path(&example)
                ),
            ))
            .unwrap();
        assert!(allowed.contains("\"isError\":false"), "{allowed}");

        let escaped = srv
            .handle_line(&request(
                "3",
                "tools/call",
                &format!(
                    r#"{{"name":"search","arguments":{{"pattern":"needle","path":"{}"}}}}"#,
                    display_path(&ext)
                ),
            ))
            .unwrap();
        assert!(escaped.contains("\"isError\":true"));
        assert!(escaped.contains("escapes allowed MCP root"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "std")]
    #[test]
    fn ranked_search_outline_and_multi_search_work() {
        let dir = std::env::temp_dir().join(format!("rgx-mcp-ai-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let sparse = dir.join("a_sparse.md");
        let dense = dir.join("z_dense.md");
        std::fs::write(&sparse, "# Intro\njust one target line here\n").unwrap();
        std::fs::write(
            &dense,
            "# Architecture\ntarget one\ntarget two\n## Pipeline\ntarget three with TODO and FIXME\n",
        )
        .unwrap();

        let srv = McpServer::with_security(
            Arc::new(Registry::new(Vec::new())),
            Ctx::default(),
            McpSecurityPolicy {
                path_policy: PathPolicy::ConfineTo(vec![dir.clone()]),
                ..Default::default()
            },
        );

        // 1. Ranked search within max_tokens puts dense file ahead of a_sparse
        let ranked = srv
            .handle_line(&request(
                "10",
                "tools/call",
                &format!(
                    r#"{{"name":"search","arguments":{{"pattern":"target","path":"{}","max_tokens":45}}}}"#,
                    display_path(&dir)
                ),
            ))
            .unwrap();
        assert!(ranked.contains("\"isError\":false"), "{ranked}");
        assert!(ranked.contains("z_dense.md"), "{ranked}");
        assert!(ranked.contains("ranked "), "{ranked}");

        // 2. Outline reports markdown headings and section previews
        let outlined = srv
            .handle_line(&request(
                "11",
                "tools/call",
                &format!(
                    r#"{{"name":"outline","arguments":{{"path":"{}"}}}}"#,
                    display_path(&dense)
                ),
            ))
            .unwrap();
        assert!(outlined.contains("\"isError\":false"), "{outlined}");
        assert!(outlined.contains("heading=Architecture"), "{outlined}");
        assert!(outlined.contains("heading=Pipeline"), "{outlined}");

        // 3. multi_search scans all patterns in one call
        let multi = srv
            .handle_line(&request(
                "12",
                "tools/call",
                &format!(
                    r#"{{"name":"multi_search","arguments":{{"patterns":["TODO","FIXME","target"],"path":"{}"}}}}"#,
                    display_path(&dir)
                ),
            ))
            .unwrap();
        assert!(multi.contains("\"isError\":false"), "{multi}");
        assert!(multi.contains("pattern: \\\"TODO\\\""), "{multi}");
        assert!(multi.contains("pattern: \\\"FIXME\\\""), "{multi}");
        assert!(multi.contains("pattern: \\\"target\\\""), "{multi}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "tv-runtime")]
    #[test]
    fn mcp_search_and_multi_search_use_warm_tv_pack_store_and_honor_security_and_dirty_files() {
        let dir = std::env::temp_dir().join(format!("rgx-mcp-tv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let alpha = dir.join("alpha.txt");
        let beta = dir.join("beta.txt");
        let secret = dir.join("credentials.json");
        let dot_env = dir.join(".env");
        std::fs::write(&alpha, "alpha_header\nMCP_TV_WARM_HIT_ONE\n").unwrap();
        std::fs::write(&beta, "beta_header\nordinary text without hit\n").unwrap();
        std::fs::write(
            &secret,
            "{\"token\":\"MCP_TV_WARM_HIT_ONE=leaked_secret\"}\n",
        )
        .unwrap();
        std::fs::write(&dot_env, "MCP_TV_WARM_HIT_ONE=leaked_secret\n").unwrap();

        crate::tv_runtime::build_store(
            &dir,
            &dir.join(".rgx-tv"),
            &crate::tv_runtime::BuildConfig {
                hidden: true,
                ..crate::tv_runtime::BuildConfig::default()
            },
        )
        .unwrap();

        let srv = McpServer::with_security(
            Arc::new(Registry::new(Vec::new())),
            Ctx::default(),
            McpSecurityPolicy {
                path_policy: PathPolicy::ConfineTo(vec![dir.clone()]),
                ..Default::default()
            },
        );

        let res1 = srv
            .handle_line(&request(
                "20",
                "tools/call",
                &format!(
                    r#"{{"name":"search","arguments":{{"pattern":"MCP_TV_WARM_HIT_ONE","path":"{}"}}}}"#,
                    display_path(&dir)
                ),
            ))
            .unwrap();
        assert!(res1.contains("\"isError\":false"), "{res1}");
        assert!(res1.contains("alpha.txt:2:MCP_TV_WARM_HIT_ONE"), "{res1}");
        assert!(
            !res1.contains("leaked_secret"),
            "sensitive files must be blocked: {res1}"
        );
        assert!(
            !res1.contains(".rgx-tv"),
            "pack files must never appear as raw matches: {res1}"
        );
        assert!(res1.contains("skipped 2 sensitive file"), "{res1}");

        // Verify warm MappedStore cache was populated and reused on second query.
        {
            let map = srv.tv_stores.lock().unwrap();
            assert_eq!(map.len(), 1);
            let pool = map.values().next().unwrap();
            assert!(pool.stats().warm);
        }

        // Modify `beta.txt` on disk without rebuilding `.rgx-tv` — dirty overlay must catch it!
        std::fs::write(&beta, "beta_header\nMCP_TV_DIRTY_OVERLAY_HIT\n").unwrap();
        let res2 = srv
            .handle_line(&request(
                "21",
                "tools/call",
                &format!(
                    r#"{{"name":"multi_search","arguments":{{"patterns":["MCP_TV_WARM_HIT_ONE","MCP_TV_DIRTY_OVERLAY_HIT"],"path":"{}"}}}}"#,
                    display_path(&dir)
                ),
            ))
            .unwrap();
        assert!(res2.contains("\"isError\":false"), "{res2}");
        assert!(res2.contains("alpha.txt:2:MCP_TV_WARM_HIT_ONE"), "{res2}");
        assert!(
            res2.contains("beta.txt:2:MCP_TV_DIRTY_OVERLAY_HIT"),
            "{res2}"
        );
        assert!(!res2.contains("leaked_secret"), "{res2}");

        // Subdirectory search (whose canonical path != manifest.root_path) must fall back
        // to `walk_confined_files` while still skipping `.rgx-tv`.
        let sub = dir.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join("nested.txt"), "SUBDIR_FALLBACK_HIT\n").unwrap();
        let res3 = srv
            .handle_line(&request(
                "22",
                "tools/call",
                &format!(
                    r#"{{"name":"search","arguments":{{"pattern":"SUBDIR_FALLBACK_HIT","path":"{}"}}}}"#,
                    display_path(&sub)
                ),
            ))
            .unwrap();
        assert!(res3.contains("nested.txt:1:SUBDIR_FALLBACK_HIT"), "{res3}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
