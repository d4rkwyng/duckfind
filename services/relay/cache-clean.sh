#!/usr/bin/env bash
# Evict transcoded videos + stale locks older than 30 days from the relay cache.
set -euo pipefail
find /var/cache/transcoder -maxdepth 1 -type f \( -name '*.mpg' -o -name '*.avi' -o -name '*.flv' -o -name '*.lock' \) -mtime +30 -delete
