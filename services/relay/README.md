# duckfind video relay (transcoder)

This is the `!watch` backend. It fetches a YouTube video with `yt-dlp`, transcodes it with `ffmpeg` into a format old machines can play, and serves it back to bespin's `watch.php`. It runs on **kamino** (VMID 1005) as `transcoder.service` (gunicorn on :8090), reached as `relay.duckfind.com` through yavin's Cloudflare Tunnel. Requests need the `X-Relay-Secret` header (`RELAY_SECRET` in `/etc/transcoder-relay-secret.env`, never in this repo).

The files here are as deployed in `/opt/transcoder/` and `/etc/systemd/system/`, imported 2026-12-12.

## Cache cap

Finished videos are cached in `/var/cache/transcoder` as `<sha256(url|profile)>.<ext>`. `cache.py` keeps the cache bounded:

- **Size budget:** least recently used videos go first, until cached videos plus in-progress transcodes fit in `RELAY_CACHE_BUDGET_BYTES` (default 8 GiB). Every extension counts.
- **Age:** a video unused for 30 days goes regardless of size.
- **Lock safety:** a request that locks a key checks that the lock file it holds is still the one at that path, and starts over if the cleaner replaced it, so one key never transcodes twice. `/status` probes locks without truncating or re-dating them.
- **Stale locks and tmp dirs:** a `.lock` older than 2 h is removed if no transcode holds it. A `tmp*` dir older than 2 h (left by a killed transcode) is removed.
- **Free-space floor:** before every new transcode, `/v` and `/queue` evict first. They refuse with **503** if the filesystem still has less than `RELAY_MIN_FREE_BYTES` (default 1 GiB) free, plus `RELAY_JOB_RESERVE_BYTES` (default 1 GiB) for each transcode already running (admission and the new transcode's `tmp*` dir happen under one `.admission` lock, so simultaneous requests cannot all pass against the same free space), and `/queue` answers `{"status":"full"}`. A transcode that fails is **502**, or 503 if the disk filled during it. Its tmp dir, with any partial file, is removed either way. `watch.php` treats a non-200 reply as "converter not answering" and retries, then gives up.

How the cap runs:
- **When:** at write time, plus `transcoder-cache-clean.timer` every hour (`cache-clean.sh` runs `cache.py`).
- **Last-use time:** serving a cached video sets its atime, which is the LRU key. Its mtime, which the HTTP validators use, is unchanged.

## Tests

    python3 -m venv /tmp/relay-venv && /tmp/relay-venv/bin/pip install flask pytest
    /tmp/relay-venv/bin/pytest -q services/relay/tests

The `test_cache.py` tests are stdlib only. `test_app_cache.py` is skipped without Flask and never runs yt-dlp or ffmpeg.

## Deploy (through HK-47)

1. Copy `app.py`, `cache.py` and `cache-clean.sh` to `/opt/transcoder/`, and the three units to `/etc/systemd/system/`.
2. Run `systemctl daemon-reload`, then `systemctl restart transcoder.service`, then `systemctl restart transcoder-cache-clean.timer`.
3. **The first `cache-clean` run (or the first new transcode) evicts the existing cache down to the budget.**
