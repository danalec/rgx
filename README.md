# rgx

[![License: AGPL-3.0 or Commercial](https://img.shields.io/badge/License-AGPL--3.0%20or%20Commercial-blue.svg)](LICENSE-COMMERCIAL.md)

**`ripgrep` that reads inside 167 file formats — in-process, zero helper subprocesses.**

PDFs, Word/Excel/PowerPoint, archives, disk images, AI/ML models, network captures, Event Logs, databases, 3D scenes, and media metadata — searched with the exact same `rg` flags, `path:line:text` output, and `0 / 1 / 2` exit codes.

- **Drop-in `rg` compatible** — works anywhere `ripgrep` already fits in your shell or scripts.
- **Zero subprocess overhead** — unlike tools such as [`rga`](https://github.com/phiresky/ripgrep-all) that spawn helpers per file, every `rgx` adapter decodes directly in-process (`bytes in -> searchable text out`), keeping formats fast, bounded, and pure Rust (`#![no_std]` + `alloc` across adapter families).
- **Rich metadata filtering & AI-ready** — query file attributes with `--filter`, inspect structure with `--outline` / `--inspect`, pack relevance-ranked `--chunk --max-tokens` snippets or stream `--json`, or plug straight into AI agents via `--mcp` / `--mcp-config`.

## See it work

[![rgx -- a demo on YouTube](https://img.youtube.com/vi/R-td9S8gBn4/hqdefault.jpg)](https://www.youtube.com/watch?v=R-td9S8gBn4)

## Quick start

Just run `rgx PATTERN [PATHS...]` — nothing to index or configure first:

```sh
# Search inside documents, archives, and disk images that `rg` skips as binary
rgx "invoice total" ~/Documents
rgx "password" secrets.tar.gz app.7z

# Inspect AI/ML models, graphs, and tokenizers (weights skipped in O(1))
rgx "LayerNorm|SelfAttention" model.onnx model.tflite model.mlmodel spm.model
rgx "hidden_dim" model.gguf

# Search logs, packet captures, and compiled bytecode
rgx "LogonSuccess|192.0.2" Security.evtx system.journal capture.pcapng
rgx "secret_token|Worker" Worker.class worker.cpython-311.pyc

# Plain source code: the exact `rg` flags you already know
rgx "fn main" -t rust --sort path .
```

On a mixed corpus of source code plus RAR / 7z / tar / brotli / zstd / lz4 / xz / lzma fixtures, from one command line:

| | paths returned |
|---|---:|
| **rgx** | **20** |
| ripgrep | 9 |

**+122% more hits.** ripgrep treats those archives as binary and skips them; `rgx` unpacks and searches them in-process. Full table and verification gate: [`benchmark/status.md`](benchmark/status.md).

## Install

**Windows** — installs the best SIMD tier (`znver4`, `avx2`, or `portable` on x64, or native `arm64`) automatically:

```powershell
winget install danalec.rgx
# or without admin rights:
irm https://raw.githubusercontent.com/danalec/rgx/main/install.ps1 | iex
```

**macOS, Linux & FreeBSD** — auto-detects OS, architecture (`x86_64`/`arm64`, Rosetta 2), `glibc`/`musl`, and best CPU SIMD tier:

```sh
curl -fsSL https://raw.githubusercontent.com/danalec/rgx/main/install.sh | bash
```

<details>
<summary><b>More install options (Homebrew, Scoop, .deb/.rpm/AUR, Nix, Cargo, manual tiers &amp; Haiku/Renku)</b></summary>

- **Windows installers & Scoop:** Graphical `.exe` setup installers (`rgx-<version>-x86_64-setup.exe`, `rgx-<version>-aarch64-setup.exe`) and standalone `.msi` packages are on the [Releases page](https://github.com/danalec/rgx/releases/latest), or via [Scoop](https://scoop.sh/):

```powershell
scoop bucket add danalec_scoop-alts https://github.com/danalec/scoop-alts
scoop install danalec_scoop-alts/rgx
```

- **Homebrew** (macOS & Linux):

```sh
brew tap danalec/rgx
brew install rgx
```

- **Linux distro packages & Arch AUR:**
  - Debian / Ubuntu (`.deb`), Fedora / Rocky / openSUSE (`.rpm`), Alpine (`.apk`), Arch (`.pkg.tar.zst`), Void (`.xbps`), and portable `.AppImage`s are on the [release page](https://github.com/danalec/rgx/releases/latest).
  - Arch AUR: [`rgx-search-bin`](https://aur.archlinux.org/packages/rgx-search-bin) (or [`rgx-search-git`](https://aur.archlinux.org/packages/rgx-search-git) from source): `yay -S rgx-search-bin`
  - Optional `ripgrep` drop-in shim: install `rgx-ripgrep-compat` (`.deb`, `.rpm`, `.pkg.tar.zst`, `.apk`, `.xbps`, or AUR [`rgx-ripgrep-compat`](https://aur.archlinux.org/packages/rgx-ripgrep-compat)) alongside `rgx` to symlink `/usr/bin/rg -> rgx` and satisfy `ripgrep` package dependencies.

- **Nix / NixOS & Cargo:**

```sh
nix profile install github:danalec/rgx
cargo install rgx-search
```

- **Manual CPU tier overrides & additional architectures:** Every portable build detects `AVX2`, `AVX-512BW`, `SHA`, and `PCLMULQDQ` at runtime. Inspect your detected tier or pick a channel manually:

```sh
rgx --cpu-tier
bash install.sh --channel portable   # or: gnu, musl, avx2, znver4, arm64-gnu, arm64-musl, macos-arm64, macos-x64, freebsd
```

```powershell
.\install.ps1 --channel portable     # or: x64, avx2, znver4, arm64
```

On NixOS you can also opt into `.#rgx-search-musl`, `.#rgx-search-avx2`, or `.#rgx-search-znver4`. Standalone tarballs for `riscv64`, `armv7`, `powerpc64le`, `s390x`, Android/Termux (`aarch64`/`x86_64`), OpenBSD, NetBSD, DragonFly BSD, illumos, and **Haiku/Renku** are published under the release assets.

</details>

## Overview

- **167 in-process formats** — PDF, Office, archives, disk images, AI/ML models, databases, web/GIS, 3D/CAD, bytecode, packet captures, Event Logs, systemd journals, media metadata, and e-mail (`rgx --formats`).
- **Metadata filtering (`--filter`)** — boolean predicates (`AND`, `OR`, `XOR`, `NOT`, `ITE`) over MIME type, author, e-mail headers, EXIF, ML ops, DNS/SNI, Java classes, and containers, plus optional `--facts-build` / `--facts-index`.
- **Built for AI agents & LLMs (`--mcp`)** — workspace-confined JSON-RPC 2.0 MCP server with secret-file blocking, `--chunk --max-tokens`, `--outline`, `--inspect`, and paginated `ArtifactStore` handles (`artifact_query`).
- **Faster than `ripgrep 16.0.0`** — parity-gated wins on large files (`1.09×–4.00×`), 20k-file walks (`1.91×` `--files`), parallel raw/log/JSON/NDJSON (`1.92×–3.02×`), and `--tv` packs (`3.98×–4.10×`).
- **Modular & `rg`-compatible** — `#![no_std]` + `alloc` core with per-format Cargo features, `--json-path`, `--serve`, `--json`, and `.rgxrc`.

<details>
<summary><b>Built for AI agents &amp; LLMs (`--chunk`, `--mcp`, `artifact_query`)</b></summary>

Coding agents (Claude Code, Cursor, Codex, Antigravity, DeepSeek Harness) rely on `ripgrep` for fast codebase search — yet `rg` skips PDFs, Word/Excel/PowerPoint files, archives, SQLite/Parquet/DuckDB databases, ONNX/GGUF/TFLite/CoreML models, PCAP/EVTX/systemd logs, and `.class`/`.pyc` bytecode. Without `rgx`, a model has to burn turns writing throwaway Python or shell scripts just to peek inside those files, often overflowing its context window in the process.

- **One tool call instead of throwaway glue scripts** — decode **167 binary, container & structured formats** in-process with zero external runtimes or helper binaries required.
- **Context-window friendly by design** — `--chunk` clamps snippets to semantic section boundaries (headings, PDF pages, sheets, mail messages, tables), `--max-tokens` ranks chunks by relevance to fit a strict token budget, `--outline` extracts a table of contents before searching full text, `--extract` dumps clean decoded text directly, `--filter` narrows by metadata first (`-u` / `--iglob` / `--adapter` / `--max-columns` handle noisy trees cleanly), and `--mcp` spills oversized outputs into paginated `ArtifactStore` handles (`artifact_query`).
- **Safe for autonomous runs** — bounded `#![no_std]` + `alloc` clean-room parsers, `--mcp-root` workspace confinement, and built-in secret-file blocking (`.env`, `.pem`, `.key`, credentials).

```console
$ rgx --mcp-config claude     # generates .mcp.json snippet pinned to your workspace
$ rgx --mcp --mcp-root ~/Documents
```

`--mcp` speaks JSON-RPC 2.0 over stdin/stdout (MCP `2025-03-26`, also accepting `2024-11-05`). Pass `--mcp-allow-any-path` only when unrestricted path access is explicitly wanted. `--mcp` cannot be combined with `--serve`.

| MCP surface | Purpose |
|---|---|
| `search` | Search text, PDFs, Office docs, archives, models, logs, and databases (`regex`, `filter`, `glob`, `max_matches`, `context_lines`, `max_tokens`, `rank`); spills large responses to `ArtifactStore` |
| `multi_search` | Search 1–32 patterns in one directory walk and one adapter pass per file |
| `facts` | Return path/ext/MIME/adapter facts for a file and optionally evaluate a `--filter` |
| `inspect` | Explain claimed adapters, facts, and a bounded text preview for one file (or full TOC with `outline=true`) |
| `outline` | Print a structural table of contents (pages, sheets, headings, tables, ML graphs, JSON/JSONC/NDJSON schemas, declarations) for a file |
| `formats` | List enabled in-process adapters and extensions |
| `artifact_query` | List, stat, slice, or search large `art-XXXX` outputs without flooding context |
| `prompts` & `resources` | `search-documents`, `triage-file`, `build-filter` prompts; `rgx://guide/optimal-usage` and `rgx://security/policy` |

Agent Skill playbook: [`skills/rgx/SKILL.md`](skills/rgx/SKILL.md).

</details>

<details>
<summary><b>All 167 in-process formats &amp; newly added decoders</b></summary>

Run `rgx --formats` anytime to list what your build includes. Full format-by-format breakdown and documented gaps: [**FORMATS.md**](FORMATS.md).

| Category | Built-in formats (highlights) |
|---|---|
| **Documents & Office** | PDF (with xref/object streams, empty-password encrypted PDFs, hidden-text & OCR handoff), Word (`docx`/`doc`), Excel (`xlsx`/`xls`), PowerPoint (`pptx`/`ppt`), ODF, EPUB, RTF, LaTeX, Visio (`vsd`/`vsdx`), XPS, WordPerfect, AbiWord, Markdown/HTML/Jupyter `.ipynb` (zero-DOM `TokenOndemand` + `ipynb.*` facts) |
| **Archives & Disk Images** | ZIP (+35 aliases), 7z, RAR/RAR5, tar, cpio, ar, deb, gz/bz2/xz/lzma/tlz/zstd/lz4/brotli, ISO 9660, SquashFS, WIM, VHD/VHDX, QCOW2, VMDK, VDI, APFS, EROFS, HFS+, DMG, git pack/bundle, Subversion dump, Borg |
| **AI / ML Models & Tokenizers** | **ONNX** (`.onnx`, incl. DAG topology), **TFLite** (`.tflite`, incl. DAG topology), **CoreML** (`.mlmodel`), **SentencePiece** (`.spm`, `.model`), GGUF, Safetensors (incl. `safetensors.layers`), NumPy (`.npy`), PyTorch, Keras, Pickle, Protobuf (`.pb`), tiktoken |
| **Databases, Web & GIS** | SQLite, DuckDB, Parquet, Arrow, **SourceMap** (`.js.map`/`.mjs.map`/`.cjs.map`/`.css.map`/`.ts.map`), **HAR** (`.har`), **SARIF** (`.sarif`), **GeoJSON / TopoJSON** (`.geojson`, `.topojson`), **CBOR** (`.cbor`), **MessagePack** (`.msgpack`, `.mpk`), **FlatGeobuf** (`.fgb`), BSON, Redis (RDB/AOF), LevelDB/RocksDB, LMDB, Access (`mdb`/`accdb`), DBF/FoxPro, Shapefile, Zarr, HDF5, NetCDF, MAT, CDF, DIF, SYLK, Lotus 1-2-3, Firebird |
| **3D, CAD, Graphs & Genomics** | **Pixar USD** (`.usdc`, `.usdz`), **Graphviz DOT** (`.gv`, `.dot`), glTF/GLB, FBX, STL, PLY, PCD, LAS/LAZ, Blend, 3DS, VTK, NIfTI, MRC/CCP4, DWG, DGN, Revit, Parasolid, ACIS, DXF/STEP/IGES, BAM/SAM/BCF/CRAM, FASTA/FASTQ/VCF/GFF/PDB/mmCIF |
| **Bytecode, Network & Logs** | **Java bytecode** (`.class`), **Python bytecode** (`.pyc`), **PCAP / PCAPNG** (`.pcap`, `.pcapng`, `.cap`), **Windows Event Log** (`.evtx`), **systemd binary journal** (`.journal`), PE `.rsrc`, ELF, Mach-O, DEX, WASM, LNK, X.509 |
| **Media & E-mail** | EXIF, PSD, JPEG 2000, JPEG XL, OpenEXR, TIFF/DjVu/CALS/JEDMICS, audio/video tags (ID3, FLAC, Vorbis/Opus, Matroska, ASF, ISO-BMFF), FITS, DICOM, fonts, MOBI/AZW, mbox, eml, emlx, msg, pst/ost, Thunderbird `.msf` |

#### New formats

| Format | Extensions | What `rgx` extracts | Filterable facts |
|---|---|---|---|
| **SourceMap v3** | `.js.map`, `.mjs.map`, `.cjs.map`, `.css.map`, `.ts.map` | Unpacks embedded `sourcesContent` (and Index Map `sections`) into searchable virtual source members | `sourcemap.version`, `sourcemap.file`, `sourcemap.sources`, `sourcemap.embedded` |
| **HAR** | `.har` | HTTP transactions, headers, host deduplication, Top-K endpoints, and automatic Base64 response body decoding | `har.version`, `har.entries`, `har.host`, `har.method`, `har.status` |
| **SARIF** | `.sarif` | Static-analysis findings (`[level] ruleId uri:line:col: message`) and Top-K rule frequency summary | `sarif.version`, `sarif.tool`, `sarif.results`, `sarif.rule`, `sarif.level` |
| **GeoJSON / TopoJSON** | `.geojson`, `.topojson` | Coordinate bounding box, feature/object properties, and spatial vertex-graph component topology | `geojson.type`, `geojson.features`, `geojson.geometry`, `geojson.components`, `geojson.bbox` |
| **Graphviz DOT** | `.gv`, `.dot` | `#![no_std]` `digraph`/`graph` parser computing DAG critical depth, connected components, cycles, degree hubs, and labels | `dot.kind`, `dot.nodes`, `dot.edges`, `dot.components`, `dot.dag_depth`, `dot.cyclic`, `dot.hub` |
| **ONNX** | `.onnx` | `ModelProto` / `GraphProto` metadata, opsets, nodes, attributes, I/O shapes, functions, DAG critical depth & components; weight blobs skipped in O(1) | `onnx.ir_version`, `onnx.producer`, `onnx.opset`, `onnx.op`, `onnx.input`, `onnx.output`, `onnx.depth`, `onnx.components`, `onnx.max_fanout`, `tensor.*` |
| **TFLite** | `.tflite` | FlatBuffers `TFL3` metadata, `BuiltinOperator` op counts, subgraph I/O, quantization, `SignatureDef`, DAG depth & components; buffers skipped in O(1) | `tflite.version`, `tflite.op`, `tflite.depth`, `tflite.components`, `tflite.max_fanout`, `tensor.*` |
| **CoreML** | `.mlmodel` | `Specification.Model` inputs/outputs (`ImageFeatureType`/`ArrayFeatureType`), `NeuralNetwork` & `MLProgram` MIL op summaries; weights skipped in O(1) | `coreml.spec_version`, `coreml.type`, `coreml.author`, `coreml.license`, `coreml.input`, `coreml.output`, `coreml.op` |
| **SentencePiece** | `.spm`, `.model` | `TrainerSpec`, `NormalizerSpec`/`DenormalizerSpec`, vocabulary pieces and scores (declines non-SentencePiece `.model` files cleanly) | `spm.model_type`, `spm.vocab_size`, `spm.normalizer` |
| **CBOR** | `.cbor` | RFC 8949 + RFC 8742 sequences, indefinite strings/arrays/maps, tags, `f16`/`f32`/`f64`, signed integers | `cbor.items`, `cbor.key` |
| **MessagePack** | `.msgpack`, `.mpk` | Nested maps/arrays, typed scalars, extensions, concatenated streams | `msgpack.items`, `msgpack.key` |
| **FlatGeobuf** | `.fgb` | `Header` metadata, CRS, column schemas, feature geometry & typed properties; skips Hilbert R-tree in O(1) | `fgb.name`, `fgb.geometry_type`, `fgb.features_count`, `fgb.crs`, `fgb.column` |
| **Pixar USD** | `.usdc`, `.usdz` | `.usdc` (`TOKENS`, `STRINGS`, `PATHS` scene tree, inline `FIELDS` scalars, LZ4 + `Usd_IntegerCompression`) & `.usdz` zip containers | `usd.version`, `usd.section`, `usd.tokens` |
| **Java `.class`** | `.class` | Modified UTF-8 / CESU-8 constant pool, flags, fields, methods, `SourceFile`, `Signature`, `ConstantValue`, `Exceptions`, annotations, `Record`, `Module` (declines Mach-O fat binaries) | `java.major`, `java.class`, `java.super`, `java.source`, `java.module` |
| **Python `.pyc`** | `.pyc` | Python 3.6–3.14 headers and `marshal` code objects (`filename`, `name`/`qualname`, `names`, `varnames`, `co_consts` incl. floats/complex/ints/bytes) | `pyc.magic`, `pyc.filename`, `pyc.symbol` |
| **PCAP / PCAPNG** | `.pcap`, `.pcapng`, `.cap` | Ethernet/VLAN, BSD Null, SLL/SLL2, Raw IP, IPv4/IPv6 endpoints, DNS queries & compressed RRs, TLS SNI, HTTP requests/responses & headers, PCAPNG NRB | `pcap.format`, `pcap.packets`, `pcap.dns`, `pcap.sni`, `pcap.http_host`, `pcap.endpoint` |
| **Windows Event Log** | `.evtx` | 64 KiB `ElfChnk` records, BinXML elements, inline/table names & templates, SIDs, nested BinXML, arrays, ISO-8601 FILETIMEs | `evtx.chunks`, `evtx.records` |
| **systemd journal** | `.journal` | Two-pass `OBJECT_DATA` (uncompressed/XZ/LZ4/ZSTD, standard & `COMPACT`) + chronological `OBJECT_ENTRY` log lines with ISO-8601 timestamps | `journal.state`, `journal.objects`, `journal.entries` |

</details>

<details>
<summary><b>Searching by file facts (`--filter` grammar, containers &amp; `--facts-build`)</b></summary>

A pattern searches *content*. `--filter` queries structured *facts* about the file itself — MIME type, PDF author, e-mail sender, EXIF camera/GPS, tensor names, network hosts, or Java classes:

```console
$ rgx 'contrato' --filter 'mime:pdf AND author:"ACME"'
$ rgx 'senha|password' --filter 'mail:from:"admin@example.com"'
$ rgx 'Conv|MatMul' --filter 'onnx:op:Conv OR tflite:op:CONV_2D'
$ rgx '192\.0\.2' --filter 'pcap:dns:"api.internal"'
$ rgx 'Service' --filter 'java:class:"com.example"'
$ rgx 'api_key' --filter 'container:zip AND lang:python'
```

See the full fact catalogue in [**FORMATS.md**](FORMATS.md#the-facts-each-format-gives).

#### Grammar & matching semantics

```text
expr      := or
or        := and ( ("OR" | "XOR") and )*
and       := unary ( "AND" unary )*
unary     := "NOT" unary | primary
primary   := "ITE" "(" expr "," expr "," expr ")" | "(" expr ")" | predicate
predicate := path [ ":" [ op ] value ]
path      := ident ( (":" | ".") ident )*
op        := "=" | "!=" | "<" | "<=" | ">" | ">="
value     := '"' text '"' | "'" text '"' | bare
```

- **Path vs. value:** Splitting happens at the *last* colon outside quotes (`mail:from:"admin@example.com"` has path `mail:from` and value `admin@example.com`). `:` and `.` are equivalent (`mail:from` == `mail.from`).
- **Name vs. namespace:** If the path matches a fact's *name* (like `author:"Jane Doe"`), its *value* is compared. If it matches a fact's *namespace* (like `exif:gps`), it checks whether that fact exists. Unreported facts evaluate to `false`, never an error.
- **Containers:** A member inside an archive carries its own facts *plus* the container's (`container:zip AND lang:python`). Containers yield members rather than a standalone unit, so filter on `container:zip` rather than `ext:zip`.
- **Zero cost when unused:** Facts are only computed when `--filter` is passed.

#### Pre-built JSON Lines facts index (`--facts-build` / `--facts-index`)

For large static trees queried repeatedly with `--filter`, `--facts-build` caches file facts into `<root>/.rgx-facts.jsonl` (readable by `rg`, `jq`, or humans):

```console
$ rgx --facts-build ~/corpus
$ rgx --facts-index ~/corpus --filter 'mime:pdf'
$ rgx --facts-index ~/corpus --facts-export ~/facts.jsonl
```

Records carry `size` and `mtime`; stale files are reported to `stderr` rather than silently misanswered. Pass `--facts-store <PATH>` for read-only trees.

</details>

<details>
<summary><b>Common recipes, caching &amp; `rgy` vs `rgx`</b></summary>

| What you want | Command |
|---|---|
| Quick command reference | `rgx -h` (full flag list: `rgx --help`) |
| See supported formats by category | `rgx --formats` |
| Inspect why/how a file is read | `rgx --inspect file.pdf` |
| Filter by file metadata (`--filter`) | `rgx "total" --filter 'mime:pdf' ~/Documents` |
| Project JSON / JSONC / NDJSON fields | `rgx "admin" --json-path '$.users[*].role' users.json` |
| Structural TOC (PDF, DB, ML, JSON/NDJSON) | `rgx --outline report.pdf` (or `tsconfig.json` / `events.jsonl`) |
| Interactive selection with `fzf` | `rgx "TODO" --pick` |
| Reuse extracted PDF/Office text across runs | `rgx "clause" --cache ~/Documents` |
| Paragraph-aware context windows for LLMs | `rgx "authentication" --chunk ~/docs` |

#### Do I need an index or cache?

- **Most searches:** no — just run `rgx "pattern" path`.
- **Repeated searches over large PDF / Office / archive folders:** add `--cache` (or put `--cache` in `~/.rgxrc`).
- **Always-on, instant disk-wide search:** use [`rgy`](https://github.com/danalec/rgy) instead.
- **`--tesla-venturi` / `--tv-*` / `--index-*` / `--facts-*`:** optional engine and pre-built store modes (`--engine tesla-venturi` unifies pack stores, Venturi JSON/NDJSON & shredded-stripe constriction, and automated SIMD prefiltering; `--tv` stays as a legacy pack-store alias); skip them unless you need them.

#### `rgy` or `rgx`?

| | [rgy](https://github.com/danalec/rgy) | `rgx` (this repo) |
|---|---|---|
| Shape | app — CLI, TUI (`search-ui`) and daemon (`searchd`) | single binary: `rgx PATTERN [PATHS]` |
| Find a **file by name** | fuzzy, ranked, typo-tolerant | `--files` and `-g` globs (searches *contents*) |
| Read **inside** binaries/containers | plain-text confirmation path | **167 in-process adapters** ([FORMATS.md](FORMATS.md)) |
| Freshness | background index across runs | live walk per query (plus opt-in `--cache` / `--tesla-venturi`) |
| Exit codes | 0 matches · 1 none · 2 error | identical |

</details>

<details>
<summary><b>Speed &amp; parity-gated benchmarks vs `ripgrep 16.0.0`</b></summary>

Every ratio below sits behind a strict match-count / exact-output parity gate against `ripgrep 16.0.0` (bare-metal Linux, AMD Ryzen 7 255 Zen 4, 10 CPUs, AVX-512BW, default portable release build). Full per-row timings and corpus SHA-256 digests: [`benchmark/status.md`](benchmark/status.md).

- **One large file, the engine alone (`big235.rs`, 246.5 MB, `-j1`)** — **7 separated wins (1.09×–4.00×), 1 overlap (+5.8%), 1 tie, and zero ripgrep wins** (`e.` **4.00×**, `e` **3.52×**, `a|b|c` **2.94×**, `(pub|fn) [a-z]+` **1.39×**, `pub fn` **1.35×**, `foo.*bar` **1.16×**, `e[0-9]` **1.09×**, `fn main` **1.06×**, `let mut` 0.97× tie).
- **Directory walk & search (20,000 files, 417.7 MB, `-j10`)** — **1.91×** faster isolated `--files` walk (**3.1 ms** vs. 6.0 ms) via direct `getdents64` on Linux, **1.23×–1.87×** separated wins on dense patterns (`e.` **1.87×**, `e` **1.58×**, `a|b|c` **1.23×**), **1.50×** on repo `crates/`, and **zero ripgrep wins** across all 22 `status_table` rows.
- **Parallel large-file, sparse alternations, JSON/JSONC/NDJSON (`tanukijson 0.8.0` + `subsig.tvs` + `JsoncDirectCursor`) & `--tv` packs** — **2.71×–3.02×** faster on 128 MB raw/log files (`-j10`), winning every sparse/alternation/regex/caseless row (`-i` sparse **3.02×**, dense `-c` **3.00×**, `-i` rare **2.94×**, sparse `-n` **2.93×**, alt rare **2.89×**, `.log` rare **2.79×**; **25/25 `EXACT` parity**), **1.92×–2.37×** vs `rg` on 64 MB `.ndjson` (`-j10`; **1.08×** vs `rg` on `-j1` 3-arm alt rare via `SharedBigram23`), **1.32×** faster than `rg` on 200×66 KiB raw `.json` directories via zero-copy `Zarr` head filtering, sub-millisecond resident `--serve` & `--mcp` `--tv` / `--tesla-venturi` queries over 200×66 KiB `.jsonc` (**0.11–0.19 ms** `--serve --tv --tv-assume-fresh`, **0.30–0.38 ms** `--serve --tv` with live stat freshness, **1.23–1.49 ms** in `--mcp` — **2.2×–2.9×** faster than unindexed MCP walks — and **2.42–3.35 ms** one-shot CLI via warm manifest/subsig/pack-mmap caching, digit-partitioned 4 KiB `subsig.tvs` windows, `\u`-exact escape diode, and zero-Stage-1 `JsoncDirectCursor`), and **3.98×–4.10×** vs `rg` on 192 MB `--tv` pack stores.

</details>

<details>
<summary><b>Build only what you need, ripgrep differences &amp; maintainer scripts</b></summary>

#### Minimal & custom Cargo builds

Every adapter sits behind its own Cargo feature (`format-<name>`), and `rgx-core` is `#![no_std]` + `alloc`:

```sh
# Engine alone: no adapters (~3.5 MB vs ~8.8 MB full build)
cargo build --release --no-default-features

# Pick only specific formats
cargo build --release --no-default-features \
  --features format-pdf,format-zip,format-onnx,format-pcap

# Enable a whole adapter crate family
cargo build --release --no-default-features --features adapters-archive
```

Run `rgx --version` to list every compiled format in your binary, or `rgx --formats` to see them grouped by category. See [`MANUAL.md`](MANUAL.md#5-the-pack-store) and [`MANUAL.md`](MANUAL.md#6-adapters-and-the-extraction-cache) for `--tv` pack stores and `--cache`.

#### Still ripgrep (and intentional differences)

The `rg` flag surface works as-is (`-i -S -F -w -v -m -o -r -l -c -q -U --files --json -g --no-ignore --max-depth -M/--max-filesize -I -A/-B/-C --files-without-match -a`, `-t`/`-T`).

- **Hidden files included by default** — unlike `rg`, `rgx` walks dotfiles (such as `.zarray`, `.zattrs`, `.gitignore`, `.env`) because container metadata frequently lives in dotfiles. VCS state directories (`.git`, `.hg`, `.svn`, `.jj`) are still excluded while respecting `.gitignore`. Pass `--no-hidden` for ripgrep's exact default.
- **`--json-path <PATH>`** — zero-DOM Venturi Tier 1 projection over `.json`, `.jsonc` (plus automatic JSONC fallback on `.json`), `.jsonl`, and `.ndjson` via dot-paths, RFC 6901 JSON Pointers, or RFC 9535 JSONPath (`$.items[*].name`).
- **`--chunk[=BYTES]`** — emits paragraph-aware match windows (default `2048` bytes) tailored for LLM RAG context (`--max-tokens` streams Top-K relevance-ranked chunks).
- **`--serve`** — persistent stdin/stdout query daemon preserving the adapter registry and page cache.
- **`--json`** — ripgrep-compatible JSON lines naming the claiming adapter and submatch spans.
- **`.rgxrc`** — loaded before CLI arguments (bypass with `--no-config`).

#### Redirecting tools that hardcode `rg` (e.g. DeepSeek Harness) &amp; scripts

```powershell
pwsh -File scripts/use-with-dsh.ps1 -Status   # inspect state
pwsh -File scripts/use-with-dsh.ps1 -Apply    # back up rg and link rgx
pwsh -File scripts/use-with-dsh.ps1 -Restore  # restore original rg
```

```sh
bash scripts/use-with-dsh.sh --status|--apply|--restore [--rgx PATH] [--harness-root DIR]
```

- Cross-platform pairs (`.ps1` + `.sh`): `compare-rg`, `bench-linkers`, `detect-ccd`, `check-vendoring`, `check-drift`, `apply-vendored-edits`, `harvest-golden`, `build-release`, `publish-release`, `smoke-serve`, `gate-and-count`.
- Release & benchmark helpers: `scripts/release-all.sh`, `scripts/build-linux.sh`, `scripts/package-linux.sh`, `scripts/push-github.sh`, `scripts/bench-status.sh`, `scripts/tv-*.sh`.

</details>

## Reading further

| Document | Contents |
|---|---|
| [`FORMATS.md`](FORMATS.md) | Complete catalogue of all 167 formats, what each reveals, filter facts, and known gaps |
| [`MANUAL.md`](MANUAL.md) | Full flag reference, environment variables, `.rgxrc`, pack stores, cache, and exit codes |
| [`skills/rgx/SKILL.md`](skills/rgx/SKILL.md) | Agent Skill guide for using `rgx` efficiently from AI coding agents |
| [`benchmark/status.md`](benchmark/status.md) | Parity-gated timings, corpus SHA-256 digests, and bare-metal benchmarks vs `ripgrep 16.0.0` |
| [`benchmark/findings.md`](benchmark/findings.md) | Engineering ledger of optimizations tried and measured |
| [`COPYING`](COPYING) | Licensing scope and third-party dependency overview |

## License

**AGPL-3.0-only** for open-source use, or a separate **commercial license** for closed-source/proprietary/SaaS deployments (starting at `v0.9.0`; enforced per-file by SPDX header checks — see [`LICENSE-AGPL-3.0`](LICENSE-AGPL-3.0), [`LICENSE-COMMERCIAL.md`](LICENSE-COMMERCIAL.md), [`NOTICE`](NOTICE), and [`COPYING`](COPYING)).

## Star history

<a href="https://star-history.com/#danalec/rgx&Date">
<picture>
<source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=danalec/rgx&type=Date&theme=dark">
<source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=danalec/rgx&type=Date">
<img alt="Star History Chart" src="https://api.star-history.com/svg?repos=danalec/rgx&type=Date">
</picture>
</a>
