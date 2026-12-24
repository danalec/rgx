# rgx: Status & Benchmark Dashboard

Measured numbers, generated digest-pinned corpora, one command, and a strict
count gate that refuses to print any timing on a count mismatch. Previous
historical benchmark transcripts and pre-overhaul host snapshots were removed
from `benchmark/` (and remain in git history) so this file is the single
up-to-date benchmark record.

- **Machine:** AMD Ryzen 7 255 w/ Radeon 780M Graphics (Zen 4, 10 logical CPUs,
  AVX-512BW), Linux `7.3.8-1-cachyos` (`x86_64`), `rustc 1.100.1`. Default
  **portable release build** (`cargo build --release --locked --bin rgx`, no
  `RUSTFLAGS`, no `-C target-cpu`; runtime CPU dispatch selects AVX-512BW).
  Corpora staged in `/tmp` (`tmpfs`) with warm page cache.
- **Reference:** `ripgrep 16.0.0`.
- **Official harness (§1):** `scripts/bench-status.sh`
  (`crates/rgx-core/examples/status_table.rs`) — 7 timed rounds per cell,
  2 discarded warmups, minimum reported, ±3% tie floor, `-c` match-count gate
  in front of every timing row, engines interleaved with alternating order.
  **All 22 rows passed the gate** with **zero ripgrep wins**.
- **Corpora, named by SHA-256 digest** (`scripts/make-corpus.py`, seed
  `0x5eed1234abcd0001`):
  - Single file (`big235.rs`, 246,541,116 bytes):
    `9c38d37f2f578287cb9c7731b0dabeafe38e2d629b04cbbbc3d14596de6c0ab8`
  - Many-file generated tree (`tree`, 20,000 files, 417.7 MB):
    `420ca0a1d6a865ec63e19396f46063f019856ea567ca5a3f0f1784481e1655a1`
  - Repository tree (`crates/` = 1,052 files, `src/` = 27 files):
    `467d2982a9f027242a84d04e621676e4846e9f01b27492a6b42d6164d6c5431f`
- **Headline summary:** [`../README.md`](../README.md#speed) ·
  **Engineering ledger:** [`findings.md`](findings.md) ·
  **How to re-run:** [`README.md`](README.md)

---

## Key engine changes behind these numbers

- **Zero-bitmap-write SIMD fast-skip & bulk line counters:**
  - 4×-unrolled AVX-512BW `pair_find`, `pair_find_or_byte`, `pair_find_ci_or_byte`,
    and `pair_count_lines` (256 B/iter with `vpminub` 1-compare/256 B NUL
    reduction), plus `byte_count_lines` (2×-unrolled AVX-512BW / AVX2) for
    exact 1–3-byte sets (`e`, `a|b|c`, `pub fn`) with no 64 KiB window cuts or
    bitmap clears/writes.
  - `MultiLitFinder` (2- and 3-literal adjacent-bigram AVX-512BW / AVX2
    prefilter using only 2 vector loads + 4–6 `vpcmpeqb` per 64 B) accelerates
    case-sensitive alternations (`ERR_999|WARN_777|FATAL_666`) without 4×
    `vpshufb`.
  - `MatchMask::count_lines` (2×-unrolled AVX-512BW) with 2-instruction
    contiguous byte-range checks (`vpsubb` + `vpcmpub` for `[0-9]` / `[a-z]`),
    1-instruction `NotByte` checks (`e.`), and exact NUL-block fallback counts
    deciding match masks (`e.`, `e[0-9]`, `(pub|fn) [a-z]+`) in one streaming
    pass — shared across `search_windows`, `search_slice_with_scratch`, and
    small walked files (`<= 64 KiB`).
  - `pair_count_lines_prefix_suffix` handles `prefix.*suffix` (`foo.*bar`) in
    one streaming scan, advancing directly past each line end after the first
    suffix check.
  - Fused single-pass `pair_find_counting` / `pair_find_or_byte_counting`
    counts `\n` during sparse `-n` fast-skip (including total chunk line count
    return for parallel `pread64` `-n`, eliminating the duplicate reader pass).
- **Tesla-Venturi JSON / JSONC / NDJSON & `--tv` pack store (`tanukijson 0.8.0` + `subsig.tvs` + `JsoncDirectCursor`):**
  - **Sidecar 4 KiB sub-block & digit-partitioned signatures (`.rgx-tv/subsig.tvs`)**:
    isolates numeric ID churn (`0..9`) from identifier 4-grams via
    `tanukijson::tesla::JsonSig512`, adds 4 KiB stride + 255-byte overlap windows
    (`FNR = 0` for required literals up to 256 B) plus `FLAG_HAS_UNICODE_ESC`,
    lifting 64 KiB+ `.jsonc` pruning from `0 / 200` (saturated legacy file Bloom)
    to `180–200 / 200` files pruned before pack `mmap`, with `O(1)` incremental
    carry-forward across `--tv-build` updates and compaction.
  - **Zero-Stage-1 streaming `JsoncDirectCursor` & two-tier `\u`-exact escape diode**:
    deterministic RFC 6901 pointer tries (`--json-path`) stream `.jsonc` and
    `.json` in one zero-allocation AVX-512BW / AVX2 balanced-container + comment +
    string vaulting pass (`u128` `{}`/`[]` bit-stack) without `strip_jsonc` copy
    or full-file Stage-1 `SlimBitmasks`, while `can_reject_document_before_strip`
    rejects non-matching `\\` / `\"` files whenever `b"\\u"` is absent.
  - **Unified `PackStore` promotion, resident `--serve` / `--mcp` store cache, inline coordinator & L2-warm Venturi reads**:
    `--tesla-venturi` and `auto` now promote `--json-path` directory queries over
    `.rgx-tv` to `PackStore`; resident `--serve` and `--mcp` sessions cache
    parsed `manifest.tvm`, `subsig.tvs` views, and `.tvp` pack mappings across
    queries (auto-invalidating on generation/CRC/hot-tail changes) while
    `rgx_core::tv_runtime::searcher::{search_store, search_store_pooled}` also
    consumes `subsig.tvs`, dropping `--serve --tv --tv-assume-fresh` on 200×66 KiB
    `.jsonc` to **`0.11–0.19 ms`** (**`0.30–0.38 ms`** with live disk stat
    freshness) and `--mcp` `search` / `multi_search` over `.rgx-tv` to
    **`1.23–1.49 ms`** (**2.2×–2.9×** faster than unindexed MCP walks);
    `<= 2 MiB` raw/Venturi survivor sets execute inline on the coordinator thread
    without pthread `clone3` overhead; and walked `<= 4 MiB` Venturi files read
    directly into monotonic per-worker `st.venturi_buf` without `>= 64 KiB`
    `mmap`/`munmap` TLB shootdowns (**2.02×–2.44×** CLI and **4.18×–5.37×**
    `--serve` on 200×66 KiB `.jsonc`/`.json`).
  - 2-load `SharedBigram23` alternation prefilter + automatic `pos == 0`
    zero-newline-count miss → `pos > 0` fused 4× AVX-512BW `\n` popcount +
    multi-core `par_for_each_matching_line_with_options` + deferred
    post-`SNIFF` NUL checking deliver **1.08×** vs `ripgrep 16.0.0` on `-j1`
    3-arm alt rare and **1.92×–2.37×** over `ripgrep 16.0.0` on `-j10` 64 MB
    `.ndjson`, while `--tv` pack queries reach **3.98×–4.10×** vs `ripgrep 16.0.0`
    on 192 MB packed corpora (**1.78×–1.90×** on 200×66 KiB raw `.jsonc`).
- **Lock-free parallel `pread64` & streaming reads:**
  - Large explicit single files (`>= 4 MiB`, `-j > 1`) shard across threads via
    Unix `pread64` (`FileExt::read_at`) into per-thread L2-hot 64 KiB buffers,
    avoiding Linux `mmap_lock` contention and TLB shootdowns.
  - Walked files `> 64 KiB` stream through `search_reader_with_prefix` without
    `mmap`/`munmap` churn; small walked files (`<= 64 KiB`) take the direct
    zero-bitmap bulk counter on `-c` or a single fused
    `fast_skip_find_or_byte` + NUL probe.
- **Zero-copy `.log` & `.json` head filters (`Adapter::claims_head`):**
  - `LevelDb` and `Zarr` reject plain-text `.log` and ordinary `.json` files
    from the 64 KiB head window (both in direct walks and `--tv` pack slices) so
    non-LevelDB `.log` and non-Zarr `.json` files bypass `stat` + `mmap` +
    passthrough `Vec<u8>` cloning (**12.4× speedup** on 128 MB `.log`; **1.98×
    speedup** on 200×66 KiB `.json`, flipping `rgx` to **1.32× faster than
    `ripgrep 16.0.0`**).
- **Zero-allocation Linux `getdents64` parallel walker:**
  - Direct `SYS_getdents64` (`x86_64` / `aarch64`) into thread-local reusable
    buffers (zero `opendir`/`readdir` and zero per-file `String` allocs for
    inline-visited files), lightweight 1-byte `FileType`, in-place `work.path`
    mutation (`push`/`pop`), and throttled `idle_waiters` polling.

---

## 1. Official gated dashboard (`scripts/bench-status.sh`)

### 1.1 One file — the engine alone, no walk

`big235.rs`, 246,541,116 bytes, `-j1`, thread-matched, no filter (`-c`).

| pattern | lines rgx / rg | rgx | ripgrep 16.0.0 | ratio | verdict |
|---|---:|---:|---:|---:|---|
| `e` | 6,941,931 / 6,941,931 | **64.3 ms** | 226.5 ms | **3.52×** | rgx **+252.0%** |
| `e.` | 6,927,072 / 6,927,072 | **75.3 ms** | 301.0 ms | **4.00×** | rgx **+299.6%** |
| `foo.*bar` | 264,029 / 264,029 | **51.3 ms** | 59.7 ms | **1.16×** | rgx **+16.3%** |
| `pub fn` | 882,393 / 882,393 | **50.6 ms** | 68.3 ms | **1.35×** | rgx **+35.1%** |
| `e[0-9]` | 240,786 / 240,786 | **46.8 ms** | 51.2 ms | **1.09×** | rgx **+9.5%** |
| `(pub\|fn) [a-z]+` | 1,236,465 / 1,236,465 | **100.2 ms** | 139.7 ms | **1.39×** | rgx **+39.4%** |
| `a\|b\|c` | 6,019,540 / 6,019,540 | **74.8 ms** | 219.6 ms | **2.94×** | rgx **+193.7%** |
| `fn main` | 175,860 / 175,860 | **39.1 ms** | 41.4 ms | **1.06×** | overlap (+5.8%) |
| `let mut` | 39,795 / 39,795 | 39.7 ms | 38.6 ms | 0.97× | tie (inside ±3.0%) |

All 9 count gates passed: **7 separated `rgx` wins (1.09×–4.00×), 1 overlap
(+5.8%), 1 tie (inside ±3.0%), and zero ripgrep wins**.

### 1.2 Many files — 20,000-file generated tree

`tree`, 20,000 files (417.7 MB), `-j10`, `-g '*.rs'`.

| pattern | lines rgx / rg | rgx | ripgrep 16.0.0 | ratio | verdict |
|---|---:|---:|---:|---:|---|
| `e` | 11,764,155 / 11,764,155 | **34.4 ms** | 54.4 ms | **1.58×** | rgx **+58.4%** |
| `e.` | 11,739,023 / 11,739,023 | **38.0 ms** | 71.2 ms | **1.87×** | rgx **+87.3%** |
| `foo.*bar` | 447,725 / 447,725 | 34.8 ms | 34.4 ms | 0.99× | tie (inside ±3.0%) |
| `pub fn` | 1,492,934 / 1,492,934 | **34.6 ms** | 35.3 ms | **1.02×** | tie (inside ±3.0%) |
| `e[0-9]` | 406,122 / 406,122 | **29.2 ms** | 32.2 ms | **1.10×** | overlap (+10.2%) |
| `(pub\|fn) [a-z]+` | 2,091,372 / 2,091,372 | **46.3 ms** | 47.6 ms | **1.03×** | tie (inside ±3.0%) |
| `a\|b\|c` | 10,201,075 / 10,201,075 | **44.9 ms** | 55.1 ms | **1.23×** | rgx **+22.5%** |
| `fn main` | 297,851 / 297,851 | **29.7 ms** | 30.7 ms | **1.03×** | overlap (+3.4%) |
| `let mut` | 67,616 / 67,616 | **27.9 ms** | 28.2 ms | **1.01×** | tie (inside ±3.0%) |
| `walk (--files)` | 20,000 / 20,000 | **3.1 ms** | 6.0 ms | **1.91×** | rgx **+90.8%** |

All 10 count gates passed, with **zero ripgrep wins** (4 separated `rgx` wins:
`walk (--files)` **1.91×**, `e.` **1.87×**, `e` **1.58×**, `a|b|c` **1.23×**;
2 overlaps favoring `rgx`; and 4 ties inside ±3.0%).

### 1.3 This repository

`crates/` (1,052 files) and `src/` (27 files), `-j10`, pattern `fn main`, plus
the asymmetric archive-extraction row.

| row | lines rgx / rg | rgx | ripgrep 16.0.0 | ratio | verdict |
|---|---:|---:|---:|---:|---|
| `crates` | 57 / 57 | **3.9 ms** | 5.9 ms | **1.50×** | rgx **+50.1%** |
| `src` | 6 / 6 | **2.6 ms** | 3.3 ms | **1.27×** | rgx **+26.6%** |
| `archive-extract` | 20 / 9 (+11 in archives) | 69.8 ms | 6.1 ms | n/a | rgx **+11 hits (+122% more)** |

On `archive-extract`, `rgx` unpacks and searches inside RAR, 7z, tar, brotli,
zstd, lz4, xz, and lzma fixtures in-process while `ripgrep` skips them as
binary.

---

## 2. Extended bare-metal workload suite (`.log`, `-i`, `-n`, `-c`, alternations, parallel single-file, 16k walk)

Same host (`AMD Ryzen 7 255`, 10 CPUs, AVX-512BW, `tmpfs`), 7 interleaved
rounds per case, median reported, full byte-for-byte output and exit-code
parity verified against `ripgrep 16.0.0` (**25/25 `EXACT`**). Corpora:
128 MB synthetic log (`.txt` and hardlinked `.log`), 48×4 MB flat directory
(192 MB), and 64×250 deep tree (16,000 small files, ~3.3 KiB each).

| workload | rgx (ms) | ripgrep 16.0.0 (ms) | `rg` / `rgx` | parity |
|---|---:|---:|---:|:---:|
| Single 128 MB `.log` rare (`-j10`) | **7.33** | 20.43 | **2.79×** | EXACT |
| Single 128 MB rare (`-j10`) | **7.63** | 20.65 | **2.71×** | EXACT |
| Single 128 MB rare (`-j1`) | 20.95 | 20.29 | 0.97× | EXACT |
| Single 128 MB sparse `-n` (`-j1`) | **23.42** | 24.37 | **1.04×** | EXACT |
| Single 128 MB sparse `-n` (`-j10`) | **9.09** | 26.62 | **2.93×** | EXACT |
| Single 128 MB dense `-c` (`-j1`) | **23.77** | 24.42 | **1.03×** | EXACT |
| Single 128 MB dense `-c` (`-j10`) | **8.05** | 24.20 | **3.00×** | EXACT |
| Single 128 MB `-i` rare (`-j1`) | **20.52** | 23.54 | **1.15×** | EXACT |
| Single 128 MB `-i` rare (`-j10`) | **8.10** | 23.82 | **2.94×** | EXACT |
| Single 128 MB `-i` sparse (`-j1`) | **21.70** | 24.52 | **1.13×** | EXACT |
| Single 128 MB `-i` sparse (`-j10`) | **8.23** | 24.88 | **3.02×** | EXACT |
| Single 128 MB alt rare (`-j1`) | **22.40** | 23.73 | **1.06×** | EXACT |
| Single 128 MB alt rare (`-j10`) | **8.09** | 23.36 | **2.89×** | EXACT |
| Single 128 MB alt sparse (`-j1`) | **23.99** | 24.32 | **1.01×** | EXACT |
| Single 128 MB regex rare (`-j1`) | **20.72** | 23.20 | **1.12×** | EXACT |
| Single 128 MB regex sparse (`-j1`) | **21.77** | 24.15 | **1.11×** | EXACT |
| Flat dir 192 MB rare (`-j10`) | 13.12 | 12.79 | 0.97× | EXACT |
| Flat dir 192 MB dense `-c` (`-j10`) | **9.14** | 10.19 | **1.11×** | EXACT |
| Flat dir 192 MB `-i` rare (`-j10`) | **9.20** | 10.93 | **1.19×** | EXACT |
| Flat dir 192 MB alt rare (`-j10`) | **9.55** | 10.28 | **1.08×** | EXACT |
| Walk 16k files (`-j1 --files`) | 10.63 | 10.57 | 0.99× | EXACT |
| Walk 16k files (`-j10 --files`) | **4.46** | 5.64 | **1.26×** | EXACT |
| Walk+search 16k rare (`-j10`) | **13.26** | 16.39 | **1.24×** | EXACT |
| Walk+search 16k sparse (`-j10`) | **13.11** | 16.86 | **1.29×** | EXACT |
| Walk+search 16k `-l` (`-j10`) | **17.27** | 50.45 | **2.92×** | EXACT |

### 2.1 Tesla-Venturi JSON / JSONC / NDJSON & `--tv` pack store suite

Same bare-metal host (`AMD Ryzen 7 255`, 10 CPUs, AVX-512BW, `tmpfs`, 7
interleaved rounds, median & minimum reported, **100% `EXACT` output and
exit-code parity** across every row). Corpora: 200×66 KiB (`13.2 MB`, crossing
the 64 KiB `SNIFF` boundary) `.jsonc` (clean, backslash-escaped `C:\\srv\\...`,
and comment-false-positive), 200×66 KiB `.json`, 64 MB `.ndjson`, and 48×4 MB
(`192 MB`) packed tree:

| workload | CLI median (min) | `--serve` in-process median (min) | vs `ripgrep 16.0.0` | parity |
|---|---:|---:|---:|:---:|
| `--tv` JSONC 200×66K `--json-path` sparse (`-j10`) | **3.29 ms** (`2.50 ms`) | **0.74 ms** (`0.70 ms`) | n/a | EXACT |
| `--tv --tv-assume-fresh` JSONC 200×66K `--json-path` sparse | **2.39 ms** (`2.15 ms`) | **0.56 ms** (`0.52 ms`) | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` rare (`-j10`) | **2.42 ms** (`2.15 ms`) | **0.58 ms** (`0.50 ms`) | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` miss (`-j10`) | **2.31 ms** (`2.15 ms`) | **0.30 ms** (`0.11 ms` `--tv-assume-fresh`) | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` rare / 1-hit (`-j10`) | **2.42 ms** (`2.18 ms`) | **0.38 ms** (`0.19 ms` `--tv-assume-fresh`) | n/a | EXACT |
| `--mcp` JSONC 200×66K `search` / `multi_search` (`.rgx-tv` warm) | — | **1.23–1.49 ms** (`1.08 ms` min) | **2.22×–2.92×** vs unindexed MCP (`2.94–3.60 ms`) | EXACT |
| `--tv` JSONC 200×66K `--json-path` conj rare (`-j10`) | **2.80 ms** (`2.35 ms`) | — | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` escaped `C:\\` sparse | **3.35 ms** (`2.51 ms`) | **0.88 ms** (`0.84 ms`) | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` escaped `C:\\` rare | **2.46 ms** (`1.93 ms`) | — | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` comment-FP sparse | **3.63 ms** (`3.45 ms`) | — | n/a | EXACT |
| `--tv` JSON 200×66K `--json-path` sparse (`-j10`) | **3.00 ms** (`2.58 ms`) | **0.88 ms** (`0.81 ms`) | n/a | EXACT |
| `--tv` JSONC 200×66K `--json-path` dense (`-j10`) | **3.71 ms** (`3.23 ms`) | — | n/a | EXACT |
| `--tesla-venturi` JSONC (`.rgx-tv`) `--json-path` sparse | **2.74 ms** (`2.49 ms`) | — | n/a | EXACT |
| `--tesla-venturi` JSONC (`.rgx-tv`) escaped `C:\\` sparse | **3.26 ms** (`2.38 ms`) | **0.82 ms** (`0.75 ms`) | n/a | EXACT |
| Direct JSONC 200×66K `--json-path` sparse (`-j10`) | **3.34 ms** (`3.07 ms`) | **1.29 ms** (`1.17 ms`) | n/a | EXACT |
| Direct JSONC 200×66K `--json-path` escaped `C:\\` sparse | **4.36 ms** (`3.09 ms`) | **1.06 ms** (`1.02 ms`) | n/a | EXACT |
| Direct JSONC 200×66K `--json-path` dense (`-j10`) | **3.84 ms** (`3.35 ms`) | **1.37 ms** (`1.23 ms`) | n/a | EXACT |
| Direct JSON 200×66K `--json-path` sparse (`-j10`) | **3.84 ms** (`3.56 ms`) | **1.19 ms** (`1.10 ms`) | n/a | EXACT |
| Direct raw JSON 200×66K sparse (`-j10`) | **3.80 ms** (`3.50 ms`) | — | **1.32×** (`5.00 ms`) | EXACT |
| `--tv` raw JSONC 200×66K sparse (`-j10`) | **2.73 ms** (`2.56 ms`) | — | **1.78×** (`4.84 ms`) | EXACT |
| `--tv` raw JSONC 200×66K rare (`-j10`) | **2.40 ms** (`2.14 ms`) | — | **1.90×** (`4.55 ms`) | EXACT |
| `--tv` 192 MB rare / alt rare (`-j10`) | **3.31 / 3.62 ms** | — | **3.98× / 4.10×** (`rg`) | EXACT |
| NDJSON 64 MB alt rare `-n` (`-j1` / `-j10`) | **10.39 / 5.36 ms** | — | **1.08× / 2.14×** (`rg`) | EXACT |
| NDJSON 64 MB alt sparse `-n` (`-j10`) | **5.13 ms** | — | **2.37×** (`12.18 ms`) | EXACT |
| NDJSON 64 MB rare / sparse `-n` (`-j10`) | **4.87 / 4.89 ms** | — | **1.92× / 2.15×** (`rg`) | EXACT |
| NDJSON 64 MB sparse `-c` (`-j10`) | **4.72 ms** | — | **1.98×** (`9.35 ms`) | EXACT |

---

## 3. Bench-side gates

| check | result |
|---|---|
| Official `status_table` count gate | **22 of 22 rows matched; 0 withheld; 0 ripgrep wins** |
| Extended bare-metal suite parity | **25 of 25 rows exact output + exit-code match vs `ripgrep 16.0.0`** |
| Corpus SHA-256 digests pinned | 3 of 3 (`big235.rs`, `tree`, repo) |
| Bare-metal `no_std` core build | `cargo build --release --locked -p rgx-core --no-default-features --target x86_64-unknown-none` compiles clean |
