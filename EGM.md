# rgx Blueprint

## System Overview

`rgx` is a line-oriented search tool that reads **inside** files: PDFs,
office documents, archives, 3D models, LLM checkpoints, databases,
e-mail and media metadata. It keeps ripgrep's interface -- the same
flags, the same exit codes (0/1/2) -- so it drops into any `rg`
workflow unchanged, and the difference from a plain `rg` is that every
adapter runs in the search process: a byte slice in, searchable text
out, with no subprocess per file and no IPC.

The tree is a workspace of twelve libraries and two binaries. The first
(`src/`) owns the command-line grammar, the walk, the sinks and the
protocol modes; the engine (`crates/rgx-core`) owns the adapter
contract, the byte-search kernels, the JSON arena and the pack store;
the adapter families own the formats. The second is `rgx-tv`, the pack
store's own CLI: a bin target of `crates/rgx-core` rather than a package
of its own, so `cargo build --release --workspace` links it and a build
of the root package alone does not. `scripts/` holds the gate and
the release pipeline, `benchmark/` the measurements and the harnesses
that produced them, and `Formula/` the Homebrew formula.

## Local Interface & Invariants

The root holds two pieces of code of its own besides the binary package:
`install.sh`, the Linux/FreeBSD installer, and `install.ps1`, its Windows
twin. The two are held to the same behaviour: download a release archive,
verify its SHA256 against a digest pinned in the script, unpack `rgx` into
an install directory and prepend that directory to the user's PATH.

- `bash install.sh [--channel gnu|musl|v2|avx2|v4|znver4|freebsd]
  [--install-dir DIR] [--base-url URL] [--version TAG] [--skip-checksum]
  [--dry-run]` -- downloads the release tarball of the channel, verifies its
  SHA256 against the digest pinned in the script, unpacks `rgx` into the
  install directory (`$HOME/.local/bin` by default) and prepends that
  directory to the user's PATH, in the rc file of the shell that is running
  (`install.sh`, `profile`).
- `powershell -File install.ps1 [--channel x64|v2|avx2|v4|znver4]
  [--install-dir DIR] [--base-url URL] [--version TAG] [--skip-checksum]
  [--dry-run]` -- the Windows twin. The options are read from `$args` and
  not from a `param` block, so an option neither installer knows is refused
  by the tree's own sentence and exit status 2 and not by PowerShell's own
  binder (`install.ps1`, `Write-RgxRefusal`).
- The option vocabulary is one and it is matched with the dashes and the
  case off: `--dry-run`, `-DryRun` and `--dryrun` are one option, and a
  switch that is given a value is a name the installer does not know
  (`install.sh`, `rgx_option_key` / `install.ps1`, `Get-RgxOptionKey`). An
  unknown option or an unknown channel is refused with exit status 2
  (`install.sh`, `rgx_refuse` / `install.ps1`, `Write-RgxRefusal`).
- `--dry-run` prints the plan -- the channel, the asset, the URL, the
  digest, the install directory and the checksum switch -- and exits
  without downloading anything (`install.sh`, the plan / `install.ps1`, the
  plan). The plan is what `scripts/check-twins.sh` compares between the
  two installers, so the twins are held to the same decisions and not only
  to the same refusals.
- A machine the installer cannot serve is refused before anything is
  downloaded: a macOS host, a host that is neither Linux nor FreeBSD, and
  an architecture that is not x86-64 (`install.sh`, the machine check /
  `install.ps1`, the machine check). The release ships builds for those
  platforms; the installer does not fetch them yet, and a build that does
  not run on the machine is worse than no build at all.
- The digest of each channel's asset is pinned in the script -- seven
  uppercase-hex SHA256 values in `install.sh` (`EXPECTED`), five in
  `install.ps1` (`$expected`) -- and `scripts/release-all.sh` rewrites
  those pins from the artifacts it has just built and refuses to finish
  when the rewrite did not move. A hand-maintained table is a table that is
  wrong the day after the release.
- The channels are the seven Unix artifacts the release carries: the glibc
  build, the static musl build, four instruction-set tuned ones and the
  FreeBSD build. `gnu` is the default everywhere except on a FreeBSD host,
  where `uname -s` selects `freebsd` (`install.sh`, `default_channel`).
- The binary is looked for wherever the archive put it: at the root of the
  staging directory, and in the tree when the release nested it under a
  directory named after the release (`install.sh`, the stage /
  `install.ps1`, the binary). An installer that looks in the wrong place
  installs nothing and says nothing, and it does it after the download and
  the checksum have both succeeded.
- The licence travels with the binary: `README.md`, `COPYING`,
  `LICENSE-AGPL-3.0`, `LICENSE-COMMERCIAL.md` and `NOTICE` are copied beside it on both platforms.
- Verification is enforced unless `--skip-checksum` is given: the digest
  is computed with `sha256sum`, `sha256 -q` or
  `shasum -a 256` on Unix and with `Get-FileHash -Algorithm SHA256` on
  Windows, and a mismatch is refused before anything is unpacked.

## Subdirectories & System Boundaries

- `src`: [src](./src/EGM.md) — `src/` is the root binary package of the rgx workspace — the `rgx` command itself. The crate is published as `rgx-search` because `rgx` is taken on crates.io; the binary it installs is `rgx`.

- `crates`: [crates](./crates/EGM.md) — `crates/` holds the workspace's twelve libraries: the engine, the RAR codec, and the ten adapter families that turn a file into searchable text.

- `scripts`: [scripts](./scripts/EGM.md) — `scripts/` holds the project's own operational tooling: the gate that decides whether a tree may be committed, the release pipeline that builds and publishes the binaries, the generators that write the tables and fixtures the Rust crates carry, the guards that keep the vendoring rules true, and the harnesses that measure the engine against `rg` and against itself.

- `benchmark`: [benchmark](./benchmark/EGM.md) — `benchmark/` holds the measurements that shaped the code and the harnesses that produce them.

- `Formula`: [Formula](./Formula/EGM.md) — `Formula/` holds the Homebrew formula that installs the project on macOS and Linux. The formula is `rgx.rb`, a single Ruby file that `brew` reads: it names the release archive to download for each OS and architecture, the digest of that archive, and the binary to install out of it. Root `flake.nix` packages the release binaries as `rgx-search` (portable, SIMD-tuned and musl variants) with NixOS app, overlay, devShell and smoke-check outputs.

- `packaging`: [packaging](./packaging/EGM.md) — `packaging/` holds native installer sources outside the crate workspace: the Windows `.msi` generator (`packaging/msi/`), the compact `moonlight-qt`-inspired WiX Burn `.exe` setup bundle (`packaging/setup/`), and optional AUR compatibility manifests (`packaging/aur/`).

## Global Invariants

- The exit codes are ripgrep's: 0 for a match, 1 for no match, 2 for an error. A file an adapter cannot read is not an error of the search.
- An adapter is a synchronous function over a byte slice: no async, no streams, no subprocess in the core model, and it never recurses itself. `rgx_core::process` owns the depth limits, the member caps and the bail semantics, so they live in one place.
- A member's path is `<the container's path>!<the member's name>`. The `!` is the member separator, and the path is logical rather than a path on disk, so a member's own name can hold a `/`.
- A hard failure renders a searchable `[rgx: adapter 'x' failed: ...]` note beside the file's own bytes, never as a replacement of them.
- A decline and a failure are not the same answer. A decline is silent and continues the chain; a failure mints a note that only becomes a unit if nothing later answers.
- A file's own bytes stay searchable. A decoder that finds nothing is not an empty decode, and a format the adapter declines falls back to the raw bytes rather than vanishing.
- The engine is `no_std` plus `alloc`. The `std` feature turns on the typed error chain, the profiler map and the `f64` JSON parser, and nothing else that matters; the vector kernels are chosen at runtime by the crate's own CPU probe, so the two configurations reach the same kernel on the same machine.
- Every crate of the workspace is a path dependency inside this tree. The external crates are not nothing: `scripts/check-vendoring.sh` enumerates the ones the tree still reaches for, refuses any external crate that is not on the list, and prints what each of them is to be replaced by.
- `rgx --version` lists the formats the build carries, read from the `format-*` features themselves, so the list cannot drift away from the binary.
- The gate is the same everywhere: `cargo fmt --all -- --check`, `cargo clippy --release --workspace --all-targets -- -D warnings` and `cargo test --release --locked --workspace`. The workflow runs the test line without `--no-fail-fast`; the local gate scripts add it, so one failing suite does not hide the rest.

## Global Side Effects

- Reads the corpus, the `.rgxrc` file, the git ignore files, and the bytes of every file it searches.
- Writes the token index (`.rgx-idx.ugi`), the facts index (`.rgx-facts.jsonl`), the cache entries and the pack store under the target directory. A cache entry is written to a temporary and renamed into place.
- Deletes cache entries on `--cache-clear` and `--cache-prune`.
- Spawns the external picker on `--pick` -- the first of `fzf`, `sk`, `peco`, `fz` found on `PATH` -- and, through the docs family, the office binary (`soffice` or `libreoffice`), `tesseract` and a rasteriser (`pdftoppm` or `pdftocairo`), but only when their binary is on `PATH` *and* a matching file was found.
- Consumes stdin in `--serve` and `--mcp` mode, one JSON document per line.
- Writes the matches to stdout, and the diagnostics, the warnings, the `--explain-engine` rationale and the engine tally to stderr.

## System Verification

- Run: `cargo test --release --locked --workspace`
