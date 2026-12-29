#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Resilient topological crates.io publisher for the rgx 13-crate workspace.

Handles crates.io token-bucket rate limits (HTTP 429 RFC 2822 / Retry-After
windows), idempotent `already uploaded` responses, transient 5xx / network
timeouts, sparse-index propagation lag, immediate failure on fatal errors
(compile, 401/403 auth, missing files, invalid manifests), dual JSON API +
sparse index propagation confirmation, and an offline deterministic
`--self-test` gate.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import datetime
import email.utils
import json
import pathlib
import re
import subprocess
import time
import urllib.error
import urllib.request
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

EXPECTED_ORDER: Tuple[str, ...] = (
    "rgx-core",
    "rar-codec",
    "rgx-adapters-archive",
    "rgx-adapters-inspect",
    "rgx-adapters-llm",
    "rgx-adapters-mail",
    "rgx-adapters-media",
    "rgx-adapters-office",
    "rgx-adapters-pdf",
    "rgx-adapters-tabular",
    "rgx-adapters-threed",
    "rgx-adapters-docs",
    "rgx-search",
)

USER_AGENT = "rgx-publish/1.0 (https://github.com/danalec/rgx)"

_TRY_AGAIN_RE = re.compile(
    r"Please try again after\s+([A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[A-Za-z0-9+-]+)",
    re.IGNORECASE,
)
_RETRY_AFTER_NUM_RE = re.compile(r"Retry-After:\s*(\d+)", re.IGNORECASE)
_RETRY_AFTER_DATE_RE = re.compile(
    r"Retry-After:\s*([A-Za-z]{3},\s+\d{1,2}\s+[A-Za-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+[A-Za-z0-9+-]+)",
    re.IGNORECASE,
)


def sparse_index_path(crate_name: str) -> str:
    low = crate_name.strip().lower()
    if not low:
        raise ValueError("crate name must be non-empty")
    n = len(low)
    if n == 1:
        return f"1/{low}"
    if n == 2:
        return f"2/{low}"
    if n == 3:
        return f"3/{low[0]}/{low}"
    return f"{low[0:2]}/{low[2:4]}/{low}"


def sparse_index_url(crate_name: str) -> str:
    return f"https://index.crates.io/{sparse_index_path(crate_name)}"


def json_api_versions_url(crate_name: str) -> str:
    return f"https://crates.io/api/v1/crates/{crate_name}/versions"


def parse_retry_wait_seconds(
    output: str,
    now_ts: Optional[float] = None,
    safety_margin: float = 5.0,
    min_wait: float = 5.0,
    max_wait: float = 1200.0,
) -> Optional[float]:
    """Extracts wait duration (in seconds) from HTTP 429 output or headers."""
    if now_ts is None:
        now_ts = time.time()

    for rx in (_TRY_AGAIN_RE, _RETRY_AFTER_DATE_RE):
        m = rx.search(output)
        if m:
            raw_date = m.group(1).strip()
            try:
                dt = email.utils.parsedate_to_datetime(raw_date)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=datetime.timezone.utc)
                wait = (dt.timestamp() - now_ts) + safety_margin
                return max(min_wait, min(max_wait, wait))
            except (TypeError, ValueError, OverflowError):
                pass

    m_num = _RETRY_AFTER_NUM_RE.search(output)
    if m_num:
        try:
            wait = float(m_num.group(1)) + safety_margin
            return max(min_wait, min(max_wait, wait))
        except ValueError:
            pass

    return None


def classify_publish_failure(output: str) -> str:
    """Classifies `cargo publish` stderr/stdout into an actionable category.

    Returns one of:
      - `already_uploaded`: idempotent success (crate@version already exists)
      - `rate_limited`: HTTP 429 token-bucket throttle
      - `index_lag`: dependent crate version not yet visible in Cargo's index
      - `transient`: HTTP 5xx, network timeout, DNS/TLS/connection hiccup
      - `fatal`: compile failure, HTTP 401/403, missing file, manifest error
    """
    low = output.lower()

    if (
        "already uploaded" in low
        or "is already uploaded" in low
        or "crate version" in low and "already exists" in low
    ):
        return "already_uploaded"

    # Fatal errors are checked before generic HTTP/network substrings so a
    # compile error or 401/403 response never enters a retry loop.
    fatal_markers = (
        "status 401",
        "status 403",
        "401 unauthorized",
        "403 forbidden",
        "non-empty token",
        "please run `cargo login`",
        "could not compile",
        "aborting due to",
        "failed to verify package tarball",
        "failed to parse manifest",
        "invalid manifest",
        "missing required fields",
        "does not exist",
        "no such file or directory",
        "allow-dirty",
        "files in the working directory contain changes",
    )
    if any(m in low for m in fatal_markers) or re.search(r"error\[e\d{4}\]", low):
        return "fatal"

    if (
        "status 429" in low
        or "429 too many requests" in low
        or "too many requests" in low
        or "please try again after" in low
    ):
        return "rate_limited"

    index_lag_markers = (
        "failed to select a version for the requirement",
        "no matching package named",
        "version_not_found",
        "failed to query replaced source registry",
    )
    if any(m in low for m in index_lag_markers):
        return "index_lag"

    transient_markers = (
        "status 500",
        "status 502",
        "status 503",
        "status 504",
        "500 internal server error",
        "502 bad gateway",
        "503 service unavailable",
        "504 gateway timeout",
        "timed out",
        "timeout",
        "connection reset",
        "connection refused",
        "spurious network error",
        "failed to download",
        "failed to send",
        "broken pipe",
        "unexpected eof",
        "temporary failure in name resolution",
        "couldn't resolve host",
        "ssl connect error",
        "tls",
    )
    if any(m in low for m in transient_markers) or re.search(
        r"\bstatus 5\d\d\b", low
    ):
        return "transient"

    return "fatal"


def _parse_manifest_fallback(text: str) -> Tuple[str, str, bool, Set[str]]:
    section = ""
    pkg_name = ""
    pkg_version = ""
    publish = True
    deps: Set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section == "package":
            m_name = re.match(r'^name\s*=\s*"([^"]+)"', line)
            if m_name:
                pkg_name = m_name.group(1)
            m_ver = re.match(r'^version\s*=\s*"([^"]+)"', line)
            if m_ver:
                pkg_version = m_ver.group(1)
            if re.match(r"^publish\s*=\s*false\b", line):
                publish = False
        elif section in ("dependencies", "build-dependencies") or (
            section.startswith("target.")
            and (
                section.endswith(".dependencies")
                or section.endswith(".build-dependencies")
            )
        ):
            m_dep = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)", line)
            if m_dep:
                key = m_dep.group(1)
                rhs = m_dep.group(2)
                m_pkg = re.search(r'package\s*=\s*"([^"]+)"', rhs)
                deps.add(m_pkg.group(1) if m_pkg else key)
    return pkg_name, pkg_version, publish, deps


def _collect_deps_from_table(tbl: dict, out: Set[str]) -> None:
    for key, spec in tbl.items():
        if isinstance(spec, dict) and isinstance(spec.get("package"), str):
            out.add(spec["package"])
        else:
            out.add(key)


def load_workspace_plan(root: pathlib.Path) -> Tuple[str, List[str]]:
    """Loads and validates the workspace publish order and unified version."""
    root_toml = root / "Cargo.toml"
    root_text = root_toml.read_text(encoding="utf-8")

    manifest_paths: List[pathlib.Path] = [root_toml]
    if tomllib is not None:
        root_data = tomllib.loads(root_text)
        members = root_data.get("workspace", {}).get("members", [])
        for member in members:
            p = root / member / "Cargo.toml"
            if p != root_toml:
                manifest_paths.append(p)
    else:
        for sub in sorted((root / "crates").glob("*/Cargo.toml")):
            manifest_paths.append(sub)

    packages: Dict[str, Tuple[str, Set[str]]] = {}
    for mp in manifest_paths:
        txt = mp.read_text(encoding="utf-8")
        if tomllib is not None:
            data = tomllib.loads(txt)
            pkg = data.get("package")
            if not pkg:
                continue
            if pkg.get("publish") is False:
                continue
            name = pkg["name"]
            ver = pkg["version"]
            deps: Set[str] = set()
            _collect_deps_from_table(data.get("dependencies", {}), deps)
            _collect_deps_from_table(data.get("build-dependencies", {}), deps)
            for tgt in data.get("target", {}).values():
                if isinstance(tgt, dict):
                    _collect_deps_from_table(tgt.get("dependencies", {}), deps)
                    _collect_deps_from_table(
                        tgt.get("build-dependencies", {}), deps
                    )
            packages[name] = (ver, deps)
        else:
            name, ver, publish, deps = _parse_manifest_fallback(txt)
            if name and publish:
                packages[name] = (ver, deps)

    if "rgx-search" not in packages:
        raise RuntimeError("root package `rgx-search` missing from workspace")
    root_version = packages["rgx-search"][0]

    expected_set = set(EXPECTED_ORDER)
    actual_set = set(packages.keys())
    if actual_set != expected_set:
        missing = sorted(expected_set - actual_set)
        extra = sorted(actual_set - expected_set)
        raise RuntimeError(
            f"publishable workspace package set mismatch (missing={missing}, extra={extra})"
        )

    pos_of = {name: idx for idx, name in enumerate(EXPECTED_ORDER)}
    for name in EXPECTED_ORDER:
        ver, deps = packages[name]
        if ver != root_version:
            raise RuntimeError(
                f"package `{name}` has version {ver}, expected {root_version}"
            )
        for dep in sorted(deps & expected_set):
            if pos_of[dep] >= pos_of[name]:
                raise RuntimeError(
                    f"topological order violation: `{name}` depends on `{dep}` which appears later"
                )

    return root_version, list(EXPECTED_ORDER)


def _http_get_text(url: str, timeout: float = 20.0) -> Optional[str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Cache-Control": "no-cache",
            "Pragma": "no-cache",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return None
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def is_version_on_json_api(
    pkg: str,
    version: str,
    fetcher: Callable[[str], Optional[str]] = _http_get_text,
) -> bool:
    body = fetcher(json_api_versions_url(pkg))
    if not body:
        return False
    try:
        data = json.loads(body)
    except ValueError:
        return False
    for entry in data.get("versions", []):
        if isinstance(entry, dict) and entry.get("num") == version:
            return True
    return False


def is_version_on_sparse_index(
    pkg: str,
    version: str,
    fetcher: Callable[[str], Optional[str]] = _http_get_text,
) -> bool:
    body = fetcher(sparse_index_url(pkg))
    if not body:
        return False
    want_name = pkg.lower()
    for line in body.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except ValueError:
            continue
        if (
            isinstance(rec, dict)
            and str(rec.get("name", "")).lower() == want_name
            and rec.get("vers") == version
        ):
            return True
    return False


def wait_until_live(
    pkg: str,
    version: str,
    max_wait_secs: float = 300.0,
    poll_interval_secs: float = 5.0,
    json_check: Callable[[str, str], bool] = is_version_on_json_api,
    sparse_check: Callable[[str, str], bool] = is_version_on_sparse_index,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """Polls until `pkg@version` is visible on BOTH the JSON API and sparse index."""
    elapsed = 0.0
    while True:
        api_ok = json_check(pkg, version)
        idx_ok = sparse_check(pkg, version)
        if api_ok and idx_ok:
            return True
        if elapsed >= max_wait_secs:
            return False
        step = min(poll_interval_secs, max(0.01, max_wait_secs - elapsed))
        sleep_fn(step)
        elapsed += step


def run_cargo_publish(root: pathlib.Path, pkg: str) -> Tuple[int, str]:
    proc = subprocess.run(
        ["cargo", "publish", "-p", pkg, "--locked"],
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    out = proc.stdout or ""
    if out:
        sys.stdout.write(out)
        if not out.endswith("\n"):
            sys.stdout.write("\n")
        sys.stdout.flush()
    return proc.returncode, out


def publish_workspace(
    root: pathlib.Path,
    do_publish: bool,
    allow_existing: bool,
    max_attempts: int = 24,
    max_propagation_secs: float = 300.0,
    poll_interval_secs: float = 5.0,
    publish_runner: Optional[Callable[[str], Tuple[int, str]]] = None,
    json_check: Callable[[str, str], bool] = is_version_on_json_api,
    sparse_check: Callable[[str, str], bool] = is_version_on_sparse_index,
    sleep_fn: Callable[[float], None] = time.sleep,
    now_fn: Callable[[], float] = time.time,
) -> int:
    version, order = load_workspace_plan(root)
    if publish_runner is None:
        publish_runner = lambda pkg: run_cargo_publish(root, pkg)

    print(f">> rgx {version} -> crates.io, {len(order)} packages", flush=True)

    for pkg in order:
        already_api = json_check(pkg, version)
        already_idx = sparse_check(pkg, version) if already_api else False
        if already_api:
            if not allow_existing:
                print(f">> {pkg} {version} is already on crates.io.", flush=True)
                print(
                    ">> A published version cannot be edited: bump the version or pass --allow-existing.",
                    flush=True,
                )
                return 1
            if not already_idx and do_publish:
                print(
                    f">> {pkg} {version} is on crates.io API; waiting for sparse index propagation...",
                    flush=True,
                )
                if not wait_until_live(
                    pkg,
                    version,
                    max_wait_secs=max_propagation_secs,
                    poll_interval_secs=poll_interval_secs,
                    json_check=json_check,
                    sparse_check=sparse_check,
                    sleep_fn=sleep_fn,
                ):
                    print(
                        f">> {pkg} {version} did not propagate to sparse index within {max_propagation_secs:.0f}s",
                        flush=True,
                    )
                    return 1
            print(f">> {pkg} {version} is already on crates.io, skipping", flush=True)
            continue

        if not do_publish:
            print(f"[dry-run] cargo publish -p {pkg} --locked", flush=True)
            continue

        print(f">> publishing {pkg} {version}", flush=True)
        uploaded = False
        for attempt in range(1, max_attempts + 1):
            rc, output = publish_runner(pkg)
            if rc == 0:
                uploaded = True
                break

            kind = classify_publish_failure(output)
            if kind == "already_uploaded":
                print(
                    f">> {pkg} {version} reported already uploaded; treating as idempotent success",
                    flush=True,
                )
                uploaded = True
                break
            if kind == "fatal":
                print(
                    f">> fatal publish error for {pkg} on attempt {attempt}/{max_attempts}; aborting immediately",
                    file=sys.stderr,
                    flush=True,
                )
                return 1
            if attempt >= max_attempts:
                break

            if kind == "rate_limited":
                parsed_wait = parse_retry_wait_seconds(output, now_ts=now_fn())
                wait_s = parsed_wait if parsed_wait is not None else 65.0
                print(
                    f">> {pkg} hit crates.io HTTP 429 rate limit (attempt {attempt}/{max_attempts}); sleeping {wait_s:.1f}s",
                    flush=True,
                )
            elif kind == "index_lag":
                wait_s = min(60.0, 10.0 * attempt)
                print(
                    f">> {pkg} waiting for upstream crate index propagation (attempt {attempt}/{max_attempts}); sleeping {wait_s:.1f}s",
                    flush=True,
                )
            else:
                wait_s = min(120.0, 15.0 * attempt)
                print(
                    f">> {pkg} hit transient error (attempt {attempt}/{max_attempts}); sleeping {wait_s:.1f}s",
                    flush=True,
                )
            sleep_fn(wait_s)

        if not uploaded:
            print(
                f">> {pkg} could not be published after {max_attempts} attempts",
                file=sys.stderr,
                flush=True,
            )
            return 1

        if not wait_until_live(
            pkg,
            version,
            max_wait_secs=max_propagation_secs,
            poll_interval_secs=poll_interval_secs,
            json_check=json_check,
            sparse_check=sparse_check,
            sleep_fn=sleep_fn,
        ):
            print(
                f">> {pkg} {version} uploaded, but failed to appear on both crates.io JSON API and sparse index within {max_propagation_secs:.0f}s",
                file=sys.stderr,
                flush=True,
            )
            return 1
        print(
            f">> {pkg} {version} confirmed live on crates.io JSON API and sparse index",
            flush=True,
        )

    if do_publish:
        print(">> every package is on crates.io", flush=True)
    else:
        print(">> dry run: nothing was published", flush=True)
    return 0


def run_self_test(root: pathlib.Path) -> int:
    passed = 0

    def check(cond: bool, msg: str) -> None:
        nonlocal passed
        if not cond:
            raise AssertionError(msg)
        passed += 1

    # 1. Sparse-index path rules (1, 2, 3, 4+ chars, case normalization).
    check(sparse_index_path("a") == "1/a", "1-char sparse index path")
    check(sparse_index_path("ab") == "2/ab", "2-char sparse index path")
    check(sparse_index_path("abc") == "3/a/abc", "3-char sparse index path")
    check(
        sparse_index_path("rgx-core") == "rg/x-/rgx-core",
        "4+-char sparse index path",
    )
    check(
        sparse_index_url("RAR-Codec")
        == "https://index.crates.io/ra/r-/rar-codec",
        "case-normalized sparse index URL",
    )

    # 2. HTTP 429 RFC 2822 & Retry-After parsing and clamping.
    base_dt = datetime.datetime(2026, 12, 19, 22, 0, 0, tzinfo=datetime.timezone.utc)
    base_ts = base_dt.timestamp()
    msg_429 = (
        "error: failed to publish to registry at https://crates.io\n"
        "Caused by:\n"
        "  the remote server responded with an error (status 429 Too Many Requests): "
        "You have published too many versions of existing crates in a short period of time. "
        "Please try again after Sat, 19 Dec 2026 22:02:30 GMT or email help@crates.io"
    )
    w = parse_retry_wait_seconds(msg_429, now_ts=base_ts)
    check(w is not None and abs(w - 155.0) < 0.01, f"expected 155s wait, got {w}")

    past_429 = "status 429 Too Many Requests: Please try again after Sat, 19 Dec 2026 21:55:00 GMT"
    w_past = parse_retry_wait_seconds(past_429, now_ts=base_ts)
    check(w_past == 5.0, f"past retry timestamp must clamp to min_wait=5.0, got {w_past}")

    far_429 = "status 429 Too Many Requests: Please try again after Sun, 20 Dec 2026 10:00:00 GMT"
    w_far = parse_retry_wait_seconds(far_429, now_ts=base_ts)
    check(w_far == 1200.0, f"huge retry timestamp must clamp to max_wait=1200.0, got {w_far}")

    hdr_429 = "HTTP/2 429\r\nRetry-After: 42\r\n"
    w_hdr = parse_retry_wait_seconds(hdr_429, now_ts=base_ts)
    check(w_hdr == 47.0, f"numeric Retry-After + 5s margin expected 47.0, got {w_hdr}")

    # 3. Error classification coverage.
    check(
        classify_publish_failure(msg_429) == "rate_limited",
        "429 classified as rate_limited",
    )
    check(
        classify_publish_failure(
            "error: crate version `0.7.0` is already uploaded"
        )
        == "already_uploaded",
        "already uploaded classified as idempotent",
    )
    check(
        classify_publish_failure(
            "error: failed to select a version for the requirement `rgx-core = \"^0.7.0\"`"
        )
        == "index_lag",
        "missing newly uploaded dependency classified as index_lag",
    )
    check(
        classify_publish_failure("server responded with status 503 Service Unavailable")
        == "transient",
        "503 classified as transient",
    )
    check(
        classify_publish_failure("spurious network error (2 tries remaining): operation timed out")
        == "transient",
        "timeout classified as transient",
    )
    check(
        classify_publish_failure("the remote server responded with status 403 Forbidden")
        == "fatal",
        "403 classified as fatal",
    )
    check(
        classify_publish_failure("error[E0425]: cannot find value `x`\nerror: could not compile `rgx-core`")
        == "fatal",
        "compile error classified as fatal",
    )
    check(
        classify_publish_failure("error: failed to parse manifest at `/tmp/Cargo.toml`")
        == "fatal",
        "manifest error classified as fatal",
    )

    # 4. Real workspace manifest & topological dependency validation.
    ver, order = load_workspace_plan(root)
    check(bool(re.match(r"^\d+\.\d+\.\d+$", ver)), f"valid semver version: {ver}")
    check(tuple(order) == EXPECTED_ORDER, "workspace order matches EXPECTED_ORDER")

    # 5. JSON API + sparse-index parser checks.
    api_payload = json.dumps({"versions": [{"num": "0.6.0"}, {"num": ver}]})
    sparse_payload = (
        json.dumps({"name": "rgx-core", "vers": "0.6.0"})
        + "\n"
        + json.dumps({"name": "rgx-core", "vers": ver})
        + "\n"
    )
    check(
        is_version_on_json_api("rgx-core", ver, fetcher=lambda _u: api_payload),
        "JSON API version check",
    )
    check(
        is_version_on_sparse_index("rgx-core", ver, fetcher=lambda _u: sparse_payload),
        "sparse index NDJSON version check",
    )

    # 6. Simulated end-to-end workspace publish flow:
    #    - `rgx-core`: already on JSON API & sparse index (--allow-existing skip)
    #    - `rar-codec`: 429 on attempt 1 -> succeeds on attempt 2, sparse index lags 1 poll
    #    - `rgx-adapters-archive`: index_lag on attempt 1 -> `already uploaded` on attempt 2
    #    - `rgx-adapters-inspect`: 503 transient on attempt 1 -> succeeds on attempt 2
    #    - remaining crates: succeed on attempt 1
    api_live: Set[str] = {"rgx-core"}
    sparse_lag: Dict[str, int] = {}
    sparse_live: Set[str] = {"rgx-core"}
    sleeps: List[float] = []
    attempts_by_pkg: Dict[str, int] = {}

    def fake_runner(pkg: str) -> Tuple[int, str]:
        n = attempts_by_pkg.get(pkg, 0) + 1
        attempts_by_pkg[pkg] = n
        if pkg == "rar-codec" and n == 1:
            return (101, msg_429)
        if pkg == "rgx-adapters-archive" and n == 1:
            return (
                101,
                f'error: failed to select a version for the requirement `rgx-core = "^{ver}"`',
            )
        if pkg == "rgx-adapters-archive" and n == 2:
            api_live.add(pkg)
            sparse_live.add(pkg)
            return (101, f"error: crate version `{ver}` is already uploaded")
        if pkg == "rgx-adapters-inspect" and n == 1:
            return (101, "status 503 Service Unavailable")
        api_live.add(pkg)
        if pkg == "rar-codec":
            sparse_lag[pkg] = 1
        else:
            sparse_live.add(pkg)
        return (0, f"Uploaded {pkg} v{ver}")

    def fake_json(pkg: str, v: str) -> bool:
        return v == ver and pkg in api_live

    def fake_sparse(pkg: str, v: str) -> bool:
        if v != ver:
            return False
        rem = sparse_lag.get(pkg, 0)
        if rem > 0:
            sparse_lag[pkg] = rem - 1
            return False
        if pkg in api_live:
            sparse_live.add(pkg)
        return pkg in sparse_live

    rc_ok = publish_workspace(
        root,
        do_publish=True,
        allow_existing=True,
        max_attempts=5,
        max_propagation_secs=30.0,
        poll_interval_secs=2.0,
        publish_runner=fake_runner,
        json_check=fake_json,
        sparse_check=fake_sparse,
        sleep_fn=lambda s: sleeps.append(s),
        now_fn=lambda: base_ts,
    )
    check(rc_ok == 0, "simulated resilient publish must succeed")
    check("rgx-core" not in attempts_by_pkg, "already-live crate must be skipped")
    check(attempts_by_pkg["rar-codec"] == 2, "429 crate retried and succeeded")
    check(
        attempts_by_pkg["rgx-adapters-archive"] == 2,
        "index-lag + already-uploaded handled idempotently",
    )
    check(
        attempts_by_pkg["rgx-adapters-inspect"] == 2,
        "transient 503 retried and succeeded",
    )
    check(
        any(abs(s - 155.0) < 0.01 for s in sleeps),
        f"429 sleep window 155.0s must be recorded in {sleeps}",
    )

    # 7. Fatal 403 must abort on attempt 1 with zero retries.
    fatal_calls = 0

    def fatal_runner(_pkg: str) -> Tuple[int, str]:
        nonlocal fatal_calls
        fatal_calls += 1
        return (101, "the remote server responded with status 403 Forbidden")

    rc_fatal = publish_workspace(
        root,
        do_publish=True,
        allow_existing=True,
        max_attempts=5,
        publish_runner=fatal_runner,
        json_check=lambda _p, _v: False,
        sparse_check=lambda _p, _v: False,
        sleep_fn=lambda _s: None,
    )
    check(rc_fatal == 1 and fatal_calls == 1, "fatal 403 must fail immediately without retry")

    print(f"publish-plan self-test: cases={passed} failed=0", flush=True)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Resilient crates.io workspace publisher for rgx."
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        help="Execute `cargo publish` (default is dry-run).",
    )
    parser.add_argument(
        "--allow-existing",
        action="store_true",
        help="Skip crates whose version is already live on crates.io.",
    )
    parser.add_argument(
        "--attempts",
        type=int,
        default=24,
        help="Maximum publish attempts per crate on retryable errors (default: 24).",
    )
    parser.add_argument(
        "--wait-seconds",
        type=float,
        default=300.0,
        help="Maximum seconds to wait for JSON API + sparse index propagation per crate (default: 300).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run deterministic offline self-tests and exit.",
    )
    args = parser.parse_args(argv)

    root = pathlib.Path(__file__).resolve().parent.parent
    if args.self_test:
        return run_self_test(root)

    return publish_workspace(
        root=root,
        do_publish=args.publish,
        allow_existing=args.allow_existing,
        max_attempts=max(1, args.attempts),
        max_propagation_secs=max(5.0, args.wait_seconds),
    )


if __name__ == "__main__":
    sys.exit(main())
