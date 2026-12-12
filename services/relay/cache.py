"""Size and age cap for the transcoder relay's on-disk cache.

The cache directory holds, at its top level:
  - finished videos, one per (url, profile), any extension (`<sha256>.mp4`, `.mpg`, `.avi`, `.flv`, ...);
  - `<sha256>.lock` files, flocked while a transcode for that key runs;
  - `tmp*` directories, made by tempfile.TemporaryDirectory for each transcode in progress.

Eviction treats every regular file that is not a `.lock` as a cached video, whatever its extension
(the old cache-clean.sh listed extensions and never matched `.mp4`, so h264 output was never evicted).

Least recently used first: a video's last use is its atime, which the relay sets explicitly when it
serves a cached file (`touch`), so the order does not depend on the mount's atime mode.

Stdlib only: the daily/hourly timer runs this file directly with the relay venv's python.
"""

import fcntl
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

GiB = 1024 ** 3

DEFAULT_BUDGET = 8 * GiB          # total bytes of cached videos plus in-progress tmp dirs
DEFAULT_MIN_FREE = 1 * GiB        # never start a transcode with less free space than this
DEFAULT_MAX_AGE = 30 * 86400      # unused videos older than this go regardless of size
DEFAULT_LOCK_MAX_AGE = 2 * 3600   # an unheld .lock older than this is stale
DEFAULT_JOB_RESERVE = 1 * GiB     # free space held back per transcode in progress
DEFAULT_TMP_MAX_AGE = 2 * 3600    # a tmp dir older than this is a killed transcode's leftover
                                  # (yt-dlp and ffmpeg each time out at 600 s)


class CacheFull(Exception):
    """Not enough free space for a new transcode, even after eviction."""


def env_int(name, default):
    try:
        return int(os.environ.get(name, ""))
    except ValueError:
        return default


def touch(path):
    """Record a use of a cached video (sets atime only; mtime, used for HTTP validators, is kept)."""
    try:
        st = os.stat(path)
        os.utime(path, (time.time(), st.st_mtime))
    except OSError:
        pass


def _tree_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total


def _scan(cache_dir):
    videos, locks, tmps = [], [], []
    try:
        entries = list(os.scandir(cache_dir))
    except FileNotFoundError:
        return videos, locks, tmps
    for e in entries:
        try:
            if e.is_symlink():
                continue
            if e.is_dir():
                if e.name.startswith("tmp"):
                    tmps.append(e)
            elif e.is_file():
                if e.name.endswith(".lock"):
                    locks.append(e)
                elif not e.name.startswith("."):
                    videos.append(e)
        except OSError:
            pass
    return videos, locks, tmps


def _unlink(path, stats, key, size=0):
    try:
        os.unlink(path)
    except FileNotFoundError:
        return
    except OSError:
        stats["errors"] += 1
        return
    stats[key] += 1
    stats["bytes_freed"] += size


def _remove_unheld_lock(path, stats):
    # Open without truncating (mode "a" leaves mtime alone) and take the lock without
    # blocking: a held lock means a transcode is running, so it stays.
    try:
        f = open(path, "a")
    except OSError:
        return
    try:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        _unlink(path, stats, "locks")
        fcntl.flock(f, fcntl.LOCK_UN)
    finally:
        f.close()


def evict(cache_dir, budget=DEFAULT_BUDGET, *, now=None, max_age=DEFAULT_MAX_AGE,
          lock_max_age=DEFAULT_LOCK_MAX_AGE, tmp_max_age=DEFAULT_TMP_MAX_AGE,
          min_free=0, disk_free=None):
    """Bring the cache within `budget` bytes, oldest use first.

    Also removes videos unused for `max_age`, stale unheld locks, and leftover tmp dirs.
    With `min_free`, keeps evicting (oldest first) until the filesystem has that much free
    space or no video is left. `disk_free` is injectable for tests.
    Returns counts: videos, locks, tmpdirs, bytes_freed, errors, remaining_bytes.
    """
    now = time.time() if now is None else now
    disk_free = disk_free or (lambda: shutil.disk_usage(cache_dir).free)
    stats = {"videos": 0, "locks": 0, "tmpdirs": 0, "bytes_freed": 0, "errors": 0}
    videos, locks, tmps = _scan(cache_dir)

    live_tmp_bytes = 0
    for d in tmps:
        try:
            age = now - d.stat(follow_symlinks=False).st_mtime
        except OSError:
            continue
        size = _tree_size(d.path)
        if age > tmp_max_age:
            shutil.rmtree(d.path, ignore_errors=True)
            if not os.path.exists(d.path):
                stats["tmpdirs"] += 1
                stats["bytes_freed"] += size
            else:
                stats["errors"] += 1
        else:
            live_tmp_bytes += size

    for lk in locks:
        try:
            age = now - lk.stat(follow_symlinks=False).st_mtime
        except OSError:
            continue
        if age > lock_max_age:
            _remove_unheld_lock(lk.path, stats)

    items = []
    for v in videos:
        try:
            st = v.stat(follow_symlinks=False)
        except OSError:
            continue
        used = max(st.st_atime, st.st_mtime)
        items.append((used, st.st_size, v.path))
    items.sort()

    kept = []
    for used, size, path in items:
        if now - used > max_age:
            _unlink(path, stats, "videos", size)
        else:
            kept.append((used, size, path))

    total = live_tmp_bytes + sum(size for _u, size, _p in kept)
    i = 0
    while i < len(kept) and total > budget:
        _u, size, path = kept[i]
        _unlink(path, stats, "videos", size)
        total -= size
        i += 1
    while i < len(kept) and min_free and disk_free() < min_free:
        _u, size, path = kept[i]
        _unlink(path, stats, "videos", size)
        total -= size
        i += 1

    stats["remaining_bytes"] = max(total, 0)
    return stats


def running_jobs(cache_dir, now=None, tmp_max_age=DEFAULT_TMP_MAX_AGE):
    """Transcodes in progress: tmp* dirs younger than tmp_max_age."""
    now = time.time() if now is None else now
    n = 0
    for d in _scan(cache_dir)[2]:
        try:
            if now - d.stat(follow_symlinks=False).st_mtime <= tmp_max_age:
                n += 1
        except OSError:
            pass
    return n


def ensure_room(cache_dir, budget=DEFAULT_BUDGET, min_free=DEFAULT_MIN_FREE, disk_free=None,
                reserve_per_job=0):
    """Called before every new transcode: evict, then refuse if free space is still short.

    Each transcode already running may still grow by up to `reserve_per_job`, so the floor
    rises with them: concurrent admissions cannot each see the same free space.
    """
    disk_free = disk_free or (lambda: shutil.disk_usage(cache_dir).free)
    need = min_free + reserve_per_job * running_jobs(cache_dir)
    stats = evict(cache_dir, budget, min_free=need, disk_free=disk_free)
    if disk_free() < need:
        raise CacheFull(f"less than {need} bytes free after eviction")
    return stats


ADMISSION_FILE = ".admission"   # a dot name: never counted as a video or a lock


def admit(cache_dir, budget=DEFAULT_BUDGET, min_free=DEFAULT_MIN_FREE, reserve_per_job=0,
          disk_free=None):
    """Admit one transcode: make room, then create its tmp* dir, all under one admission lock.

    Holding the lock until the tmp dir exists means the next admission already counts this
    job in running_jobs(), so concurrent admissions cannot all pass against the same free
    space. Returns the tmp dir path; the caller removes it. Raises CacheFull.
    """
    os.makedirs(cache_dir, exist_ok=True)
    with open(os.path.join(cache_dir, ADMISSION_FILE), "a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            ensure_room(cache_dir, budget, min_free, disk_free=disk_free,
                        reserve_per_job=reserve_per_job)
            return tempfile.mkdtemp(dir=cache_dir)
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def main(argv):
    cache_dir = Path(argv[1]) if len(argv) > 1 else Path(
        os.environ.get("RELAY_CACHE_DIR", "/var/cache/transcoder"))
    stats = evict(cache_dir,
                  env_int("RELAY_CACHE_BUDGET_BYTES", DEFAULT_BUDGET),
                  min_free=env_int("RELAY_MIN_FREE_BYTES", DEFAULT_MIN_FREE))
    print("cache-clean: " + " ".join(f"{k}={v}" for k, v in sorted(stats.items())))
    return 1 if stats["errors"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
