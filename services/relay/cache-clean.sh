#!/usr/bin/env bash
# Cap the relay cache: unused videos (any extension) older than 30 days, then least recently
# used first down to RELAY_CACHE_BUDGET_BYTES (default 8 GiB), stale unheld .lock files and
# leftover tmp* dirs from killed transcodes. The logic is in cache.py (stdlib only).
set -euo pipefail
exec "${RELAY_PYTHON:-/opt/ytdlp-venv/bin/python3}" "${RELAY_CACHE_PY:-/opt/transcoder/cache.py}" \
  "${RELAY_CACHE_DIR:-/var/cache/transcoder}"
