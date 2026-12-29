# Privacy Policy

`rgx` is an offline, local-only command-line search tool.

## Data Collection and Network Access

- `rgx` collects **no telemetry, analytics, crash reports, usage metrics, or personal data**.
- `rgx` makes **no outbound network connections** and does not open any listening network sockets.
- No file contents, filenames, search patterns, or metadata are transmitted to the author or any third party.

## Local Processing and Storage

- **File reading**: `rgx` only reads local files and directories explicitly targeted by the user's command invocation (and adjacent metadata/chunk files when explicitly inspecting formats such as Zarr arrays).
- **Extraction cache**: Off by default. When opted in with `--cache`, `rgx` stores LZ4-compressed extracted text locally on disk (default `$RGX_CACHE_DIR` or `~/.rgx/cache`, or a custom directory with `--cache=DIR`) to speed up repeated searches. You can clear or prune the cache anytime with `--cache-clear` or `--cache-prune`.
- **Persistent pack store (`--tv`)**: Only reads or writes index stores at paths explicitly chosen by the user or `--store`.
- **Standard I/O modes (`--mcp`, `--serve`)**: Communicate exclusively over standard input and standard output (`stdin`/`stdout`) with the local parent process that launched `rgx`.

## Contact

Questions or privacy concerns can be reported at:
https://github.com/danalec/rgx/issues
