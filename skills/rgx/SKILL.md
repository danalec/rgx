---
name: rgx
description: Optimal token-efficient playbook for AI agents using rgx (CLI and `rgx --mcp`) to search inside PDFs, Office documents, archives, databases, e-mail, ML checkpoints, and source trees while respecting Security 3-Lite boundaries.
---

# Using `rgx` Optimally (MCP & CLI Agent Playbook)

`rgx` searches **inside** binary and container formats in-process (PDF, `.docx`/`.xlsx`/`.pptx`, `.zip`/`.tar.gz`/`.7z`/`.rar`, SQLite/DuckDB/Parquet, `.eml`/`.mbox`/`.pst`, `.gguf`/`.safetensors`, CAD/3D, EXIF/media) with the same interface as `rg`.

---

## 1. Decision Tree (Pick the Lowest-Token Path)

1. **Need to locate matching files in a broad/unknown folder first?**
   - MCP: `search(pattern="...", path="docs", files_only=true, glob="*.pdf")` or add `filter="mime:pdf"`
   - CLI: `rgx -l "pattern" docs`
2. **Unsure whether/how `rgx` reads a binary file, or unsure what `--filter` keys exist?**
   - MCP: `inspect(path="report.pdf")` (reveals claimed adapter, extracted units, ready-to-copy facts, and a 12-line preview)
   - CLI: `rgx --inspect report.pdf`
3. **Found candidate files and need exact lines or surrounding LLM context?**
   - MCP: `search(pattern="...", path="target.pdf", regex=true, case_insensitive=true, context_lines=2, max_matches=50)`
   - CLI for RAG: `rgx --chunk=2048 --json "pattern" target.pdf` (emits paragraph-aware 2 KiB windows)
4. **Output exceeded 16 KiB and spilled to `art-XXXX`?**
   - Never re-run the broad search with `inline=true`.
   - Call `artifact_query(id="art-0001", mode="search", query="...")` or `mode="slice"` (`offset=0, limit=50`).
5. **Repeated queries over heavy PDF/Office/archive folders on CLI?**
   - Add `--cache` (`rgx --cache "pattern" docs`).
6. **Whole-disk filename/fuzzy lookup across millions of files?**
   - Prefer `rgy` when installed; `rgx` excels at **content inside files**.

---

## 2. Token-Efficient vs. Wasteful Few-Shot Patterns

| Goal | Good (low tokens, high precision) | Bad (bloated / blind) |
|---|---|---|
| Find invoices in mixed folder | `search(pattern="total", path="docs", glob="*.pdf", files_only=true)` -> targeted `search` | `search(pattern="total", path=".", max_matches=1000, inline=true)` |
| Learn PDF/archive filter fields | `inspect(path="bundle.zip")` -> copy reported facts | Guessing `--filter 'pdf.meta.author:...'` blindly |
| Search case-insensitively with regex | `search(pattern="err(or\|no)\\s+\\d+", regex=true, case_insensitive=true, max_matches=40)` | Running 4 separate literal `search` calls |
| Inspect a 100 KB `search` reply | `artifact_query(id="art-0001", mode="search", query="deadline")` | Repeating `search` or slicing whole file into chat |
| Feed RAG chunks from CLI | `rgx --chunk=2048 --json -n "architecture" docs/` | Piping entire extracted PDFs to stdout |

---

## 3. High-Leverage `--filter` Syntax Reference

Grammar: `predicate` expressions combined with `AND`, `OR`, `NOT`, and `(...)`.
Operators:
- `key:val` — case-insensitive substring match (default)
- `key:=val` — exact case-sensitive match
- `key:!=val` — not equal (true when absent)
- `key:<N>`, `key:<=N`, `key:>N`, `key:>=N` — numeric/byte comparison

Common built-in & adapter fact namespaces (confirm exact fields on any file via `inspect`):
- **Core file facts**: `path:...`, `ext:pdf`, `format:zip`, `mime:application/pdf`, `lang:rust`
- **Containers**: `container:zip AND lang:python`, `archive.entry:>3`
- **Documents / PDF**: `mime:pdf AND author:"ACME"`, `pdf:pages:>5`
- **E-mail**: `mail:from:"admin@example.com"`, `mail:subject:invoice`
- **Images & EXIF**: `exif:gps`, `exif:make:Sony`
- **LLM & Models**: `tensor:name AND mime:safetensors`

---

## 4. Security Boundaries (`--mcp`)

By default (`rgx --mcp`), the server enforces Security 3-Lite controls modeled on `ahk-mcp`:
- **Workspace confinement**: file reads are confined to `--mcp-root` (`$RGX_MCP_ROOT`, defaulting to the launch directory; disable only intentionally with `--mcp-allow-any-path`).
- **Sensitive-file guard**: `.env`, `.env.*` (except `.env.example`/`.sample`/`.template`/`.dist`), SSH keys (`id_rsa`, `id_ed25519`, ...), `.netrc`/`.npmrc`/`.pypirc`/`.git-credentials`, `credentials.json`, `secrets.yaml`, `.pem`/`.key`/`.p12`/`.pfx`/`.kdbx` are blocked from direct inspection and skipped in directory walks unless `RGX_MCP_ALLOW_SECRETS=1`.
- **Child env sanitization**: external adapters (`soffice`, `tesseract`, `pdftoppm`) receive stripped environments free of `*_TOKEN`, `*_API_KEY`, `*_SECRET`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `AWS_*`.
- **Bounded resources**: 16 MiB max JSON-RPC frame, 16 KiB default inline threshold (`ArtifactStore` 32 MiB LRU), 512-char line clip, and 15 s query deadline. Inspect live active limits anytime by reading MCP resource `rgx://security/policy`.
