#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# publish-cratesio.sh -- publish every package of the workspace to crates.io,
# in the order the dependency graph asks for.
#
#   ./scripts/publish-cratesio.sh                   # dry-run: print the order
#   ./scripts/publish-cratesio.sh --publish         # do it
#   ./scripts/publish-cratesio.sh --allow-existing  # skip already-live crates
#   ./scripts/publish-cratesio.sh --self-test       # offline deterministic check
#
# Thin Unix twin over `scripts/publish-plan.py` (paired with
# `scripts/publish-cratesio.ps1`).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
exec python3 -I "$ROOT/scripts/publish-plan.py" "$@"
