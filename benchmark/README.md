# rgx: Benchmark Suite

One harness, generated digest-pinned corpora, one canonical dashboard. All
published numbers live in [`status.md`](status.md) and are not duplicated across
historical transcript files, because a number stored in two places quickly turns
into two conflicting versions.

| Path | What it is |
| :--- | :--- |
| [`status.md`](status.md) | The current parity-gated benchmark dashboard (official 22-row `status_table`, 25-case extended bare-metal Zen 4 suite, and 24-row Tesla-Venturi JSON / JSONC / NDJSON & `--tv` pack store suite vs `ripgrep 16.0.0`). |
| [`findings.md`](findings.md) | Engineering ledger of measurements and defects that shaped the code (walk cost, `--sort path`, `--files`, prefilters, line-walk bookkeeping, read modes, Unicode case folding). |
| [`extent-ab.sh`](extent-ab.sh), [`extent-ab.ps1`](extent-ab.ps1) | Count-gated pack-store extent-sparse A/B harness (Linux and Windows twins). |
| [`regress.py`](regress.py) | Cross-run log-space Kalman regression detector for `tv-cold.sh` transcripts. |
| [`diffrig/`](diffrig/) | Byte-for-byte differential harness against `rg`: `cmp.sh` for one case, `fuzz.py` for a pattern × flag matrix, `ptytest.py` / `conpty.py` for terminal output. |

---

## Running it

```bash
# 1. build the digest-pinned corpora (once; --verify checks an existing one)
python3 scripts/make-corpus.py

# 2. build the release binary + harness and run all 22 count-gated rows
bash scripts/bench-status.sh --rounds 7 --warmup 2 --jobs-one 1 --jobs-many "$(nproc)"
```

Nothing is written into the repository: the transcript goes to the system temp
directory and the path is printed at the end, so a run can be inspected or
pasted into `status.md` without dirtying the working tree.

### Asking it something else

```bash
# one extra row, through the same count gate as the nine
cargo run --release -p rgx-core --example status_table -- --pattern 'impl Trait'

# a different corpus
cargo run --release -p rgx-core --example status_table -- --tree ~/.rgx-bench/tiny

# a baseline build of rgx, timed in the same process and the same rounds
cargo run --release -p rgx-core --example status_table -- --rgx-base ./rgx-before
```

An ad-hoc pattern goes through the count gate like any other. On a corpus that
does not contain it the row is refused with `GATE FAIL, timing withheld`.

### Differential parity

```bash
cd benchmark/diffrig
bash cmp.sh "fn main" ../../src/main.rs     # one query, byte for byte
python3 fuzz.py                              # pattern × flag matrix
```

---

## Elsewhere

- **Paper:** the [`rgx-paper`](https://github.com/danalec/rgx-paper) repository —
  preprint hosted on Zenodo as
  [10.5281/zenodo.23453407](https://doi.org/10.5281/zenodo.23453407).
- **Guide and usage:** [`../README.md`](../README.md)
