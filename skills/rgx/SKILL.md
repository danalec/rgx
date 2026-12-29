---
name: rgx
description: Optimal token-efficient playbook for AI agents using rgx (CLI and `rgx --mcp`) to search inside PDFs, Office documents, archives, databases, e-mail, ML checkpoints, and source trees while respecting Security 3-Lite boundaries.
---

# Using `rgx` Optimally (MCP & CLI Agent Playbook)

`rgx` searches **inside** 167 binary, container, and structured formats in-process (PDF, `.docx`/`.xlsx`/`.pptx`/`.ipynb`, `.zip`/`.tar.gz`/`.7z`/`.rar`, SQLite/DuckDB/Parquet/CBOR/MsgPack/FlatGeobuf/SourceMap/HAR/SARIF/GeoJSON, `.eml`/`.mbox`/`.pst`, `.gguf`/`.safetensors`/`.onnx`/`.tflite`/`.mlmodel`, Graphviz `.gv`/`.dot`, CAD/3D/USD, PCAP/EVTX/systemd journal, `.class`/`.pyc`, EXIF/media) with the same interface as `rg`.

---

## 1. Decision Tree (Pick the Lowest-Token Path)

1. **Need to locate matching files in a broad/unknown folder first?**
   - MCP: `search(pattern="...", path="docs", files_only=true, glob="*.pdf")` or add `filter="mime:pdf"`
   - CLI: `rgx -l "pattern" docs`
2. **Need a table of contents or full decoded text of a binary or JSON/NDJSON file?**
   - MCP: `outline(path="report.pdf")` (or `outline(path="events.jsonl")` / `inspect(path="report.pdf", outline=true)`) — returns pages, sheets, headings, tables, ML DAG topology, zero-DOM JSON/JSONC/NDJSON schema keys, or code declarations without dumping raw text
   - CLI: `rgx --outline report.pdf` (structure/TOC), `rgx --extract report.pdf` (full adapter text), `rgx --inspect report.pdf` (facts/preview), `rgx "needle" --json-path '/config/mode' app.jsonc` or `rgx "needle" --json-path '$.items[*].name' data.json` (single-pass SIMD JSON/JSONC/NDJSON projection), or `rgx --doctor` (verify external OCR/legacy Office tools)
3. **Found candidate files and need exact lines or ranked LLM context?**
   - MCP: `search(pattern="...", path="target.pdf", regex=true, case_insensitive=true, context_lines=2, max_tokens=2000)` (or `multi_search(patterns=[...], path="docs")` for up to 32 patterns in one pass)
   - CLI for RAG: `rgx --chunk=2048 --max-tokens 2000 --json "pattern" target.pdf` (emits section-clamped, relevance-ranked NDJSON chunks)
4. **Output exceeded 16 KiB and spilled to `art-XXXX`?**
   - Never re-run the broad search with `inline=true`.
   - Call `artifact_query(id="art-0001", mode="search", query="...")` or `mode="slice"` (`offset=0, limit=50`).
5. **Repeated queries over large source/JSONC trees or heavy PDF/Office/archive folders on CLI?**
   - Heavy binary/document folders: add `--cache` (`rgx --cache "pattern" docs`).
   - Large static source or `.json`/`.jsonc`/`.ndjson` trees: build a pack store once (`rgx --tv-build repo/`) so `--tesla-venturi` (including `--json-path`) prunes via 4 KiB `subsig.tvs` sub-block signatures in sub-millisecond in-process time.
6. **Whole-disk filename/fuzzy lookup across millions of files?**
   - Prefer `rgy` when installed; `rgx` excels at **content inside files**.

---

## 2. Token-Efficient vs. Wasteful Few-Shot Patterns

| Goal | Good (low tokens, high precision) | Bad (bloated / blind) |
|---|---|---|
| Find invoices in mixed folder | `search(pattern="total", path="docs", glob="*.pdf", files_only=true)` -> targeted `search` | `search(pattern="total", path=".", max_matches=1000, inline=true)` |
| Learn PDF/archive filter fields | `inspect(path="bundle.zip")` -> copy reported facts | Guessing `--filter 'pdf.meta.author:...'` blindly |
| Search case-insensitively with regex | `search(pattern="err(or\|no)\\s+\\d+", regex=true, case_insensitive=true, max_matches=40)` | Running separate calls for one pattern variant |
| Search multiple independent terms in docs | `multi_search(patterns=["TODO", "FIXME", "panic!"], path="src")` | Calling `search` 3 times and re-extracting PDFs/archives |
| Get file structure before reading | `outline(path="spec.pdf")` / `rgx --outline spec.pdf` | Dumping entire extracted PDF text to find section names |
| Inspect a 100 KB `search` reply | `artifact_query(id="art-0001", mode="search", query="deadline")` | Repeating `search` or slicing whole file into chat |
| Feed RAG chunks from CLI | `rgx --chunk=2048 --max-tokens 2000 --json --max-columns 400 -n "architecture" docs/` | Piping entire extracted PDFs or giant single-line blobs to stdout |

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
- **LLM & Models**: `tensor:name AND mime:safetensors`, `safetensors.layers:>=32`, `onnx.depth:>10`, `tflite.op:CONV_2D`
- **Web, Static Analysis & Graphs**: `sourcemap.embedded:>0`, `har.host:"api.example.com"`, `sarif.level:error`, `geojson.components:>1`, `dot.cyclic:true`, `ipynb.kernel:python3`

---

## 4. Security Boundaries (`--mcp`)

By default (`rgx --mcp`), the server enforces Security 3-Lite controls modeled on `ahk-mcp`:
- **Workspace confinement**: file reads are confined to `--mcp-root` (`$RGX_MCP_ROOT`, defaulting to the launch directory; disable only intentionally with `--mcp-allow-any-path`).
- **Sensitive-file guard**: `.env`, `.env.*` (except `.env.example`/`.sample`/`.template`/`.dist`), SSH keys (`id_rsa`, `id_ed25519`, ...), `.netrc`/`.npmrc`/`.pypirc`/`.git-credentials`, `credentials.json`, `secrets.yaml`, `.pem`/`.key`/`.p12`/`.pfx`/`.kdbx` are blocked from direct inspection and skipped in directory walks unless `RGX_MCP_ALLOW_SECRETS=1`.
- **Child env sanitization**: external adapters (`soffice`, `tesseract`, `pdftoppm`) receive stripped environments free of `*_TOKEN`, `*_API_KEY`, `*_SECRET`, `OPENAI_*`, `ANTHROPIC_*`, `GEMINI_*`, `AWS_*`.
- **Bounded resources**: 16 MiB max JSON-RPC frame, 16 KiB default inline threshold (`ArtifactStore` 32 MiB LRU), 512-char line clip, and 15 s query deadline. Inspect live active limits anytime by reading MCP resource `rgx://security/policy`.
