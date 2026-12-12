import fcntl
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

RELAY = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RELAY))

import cache  # noqa: E402

DAY = 86400


def put(d, name, size, used_ago=0, now=None):
    now = time.time() if now is None else now
    p = d / name
    p.write_bytes(b"\0" * size)
    t = now - used_ago
    os.utime(p, (t, t))
    return p


def test_mp4_and_every_extension_are_evicted_by_age(tmp_path):
    now = time.time()
    for ext in ("mp4", "mpg", "avi", "flv", "webm"):
        put(tmp_path, f"a.{ext}", 10, used_ago=31 * DAY, now=now)
    fresh = put(tmp_path, "b.mp4", 10, used_ago=DAY, now=now)
    s = cache.evict(tmp_path, budget=10 ** 9, now=now)
    assert s["videos"] == 5
    assert sorted(p.name for p in tmp_path.iterdir()) == [fresh.name]


def test_lru_down_to_budget_oldest_use_first(tmp_path):
    now = time.time()
    a = put(tmp_path, "a.mp4", 400, used_ago=300, now=now)
    b = put(tmp_path, "b.mp4", 400, used_ago=200, now=now)
    c = put(tmp_path, "c.mpg", 400, used_ago=100, now=now)
    s = cache.evict(tmp_path, budget=850, now=now)
    assert not a.exists() and b.exists() and c.exists()
    assert s["videos"] == 1 and s["bytes_freed"] == 400 and s["remaining_bytes"] == 800


def test_touch_moves_a_video_to_most_recent_and_keeps_mtime(tmp_path):
    now = time.time()
    a = put(tmp_path, "a.mp4", 400, used_ago=300, now=now)
    b = put(tmp_path, "b.mp4", 400, used_ago=200, now=now)
    mtime = a.stat().st_mtime
    cache.touch(a)
    assert a.stat().st_mtime == mtime
    cache.evict(tmp_path, budget=500, now=time.time())
    assert a.exists() and not b.exists()


def test_in_progress_tmp_dir_counts_toward_budget_and_is_kept(tmp_path):
    now = time.time()
    a = put(tmp_path, "a.mp4", 400, used_ago=300, now=now)
    t = tmp_path / "tmpabc"
    t.mkdir()
    (t / "source.webm").write_bytes(b"\0" * 400)
    cache.evict(tmp_path, budget=500, now=now)
    assert t.exists() and not a.exists()


def test_stale_tmp_dir_is_removed(tmp_path):
    now = time.time()
    t = tmp_path / "tmpifmu07yb"
    t.mkdir()
    (t / "out.mp4").write_bytes(b"\0" * 10)
    old = now - 3 * 3600
    os.utime(t, (old, old))
    s = cache.evict(tmp_path, budget=10 ** 9, now=now)
    assert not t.exists() and s["tmpdirs"] == 1


def test_stale_unheld_lock_removed_held_lock_kept(tmp_path):
    now = time.time()
    old = now - 3 * 3600
    stale = tmp_path / "s.lock"
    held = tmp_path / "h.lock"
    fresh = tmp_path / "f.lock"
    for p in (stale, held, fresh):
        p.write_text("")
    os.utime(stale, (old, old))
    os.utime(held, (old, old))
    f = open(held, "a")
    fcntl.flock(f, fcntl.LOCK_EX)
    try:
        s = cache.evict(tmp_path, budget=10 ** 9, now=now)
    finally:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()
    assert not stale.exists() and held.exists() and fresh.exists()
    assert s["locks"] == 1


def test_locks_are_not_counted_as_videos(tmp_path):
    now = time.time()
    put(tmp_path, "k.lock", 0, used_ago=40 * DAY, now=now)
    s = cache.evict(tmp_path, budget=0, now=now, lock_max_age=10 ** 9)
    assert s["videos"] == 0 and (tmp_path / "k.lock").exists()


def test_min_free_evicts_further_then_ensure_room_refuses(tmp_path):
    now = time.time()
    a = put(tmp_path, "a.mp4", 100, used_ago=300, now=now)
    b = put(tmp_path, "b.mp4", 100, used_ago=200, now=now)
    free = {"v": 50}

    def disk_free():
        return free["v"] + sum(100 for p in (a, b) if not p.exists())

    cache.evict(tmp_path, budget=10 ** 9, now=now, min_free=150, disk_free=disk_free)
    assert not a.exists() and b.exists()
    with pytest.raises(cache.CacheFull):
        cache.ensure_room(tmp_path, budget=10 ** 9, min_free=10 ** 6, disk_free=disk_free)
    assert not b.exists()


def test_ensure_room_passes_with_space(tmp_path):
    put(tmp_path, "a.mp4", 100)
    cache.ensure_room(tmp_path, budget=10 ** 9, min_free=10, disk_free=lambda: 10 ** 9)
    assert (tmp_path / "a.mp4").exists()


def test_missing_cache_dir_is_not_an_error(tmp_path):
    s = cache.evict(tmp_path / "nope", budget=0)
    assert s["errors"] == 0 and s["videos"] == 0


def test_symlinks_are_ignored(tmp_path):
    outside = tmp_path / "outside.mp4"
    outside.write_bytes(b"\0" * 10)
    d = tmp_path / "c"
    d.mkdir()
    (d / "link.mp4").symlink_to(outside)
    cache.evict(d, budget=0, now=time.time() + 40 * DAY)
    assert outside.exists() and (d / "link.mp4").is_symlink()


def test_shipped_cache_clean_script_evicts_an_old_mp4(tmp_path):
    # The deployed script listed *.mpg|*.avi|*.flv|*.lock and never matched .mp4,
    # so h264 output (most of the cache) was never evicted.
    old = put(tmp_path, "x.mp4", 10, used_ago=40 * DAY)
    env = dict(os.environ, RELAY_CACHE_DIR=str(tmp_path), RELAY_PYTHON=sys.executable,
               RELAY_CACHE_PY=str(RELAY / "cache.py"))
    script = (RELAY / "cache-clean.sh").read_text().replace("/var/cache/transcoder", str(tmp_path))
    r = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert not old.exists()


def test_running_transcodes_raise_the_free_space_floor(tmp_path):
    # Copilot finding 1: concurrent admissions must not all see the same free space.
    for name in ("tmpa", "tmpb"):
        (tmp_path / name).mkdir()
    assert cache.running_jobs(tmp_path) == 2
    with pytest.raises(cache.CacheFull):
        cache.ensure_room(tmp_path, budget=10 ** 9, min_free=100, reserve_per_job=1000,
                          disk_free=lambda: 1500)
    cache.ensure_room(tmp_path, budget=10 ** 9, min_free=100, reserve_per_job=1000,
                      disk_free=lambda: 2100)


def test_admit_counts_its_own_tmp_dir_before_the_next_admission(tmp_path):
    # Copilot pass 2 finding 2: the tmp dir exists before the admission lock is released,
    # so a second admission against the same free space sees one running job and is refused.
    t1 = cache.admit(tmp_path, budget=10 ** 9, min_free=100, reserve_per_job=1000,
                     disk_free=lambda: 1050)
    assert Path(t1).is_dir() and Path(t1).name.startswith("tmp")
    assert cache.running_jobs(tmp_path) == 1
    with pytest.raises(cache.CacheFull):
        cache.admit(tmp_path, budget=10 ** 9, min_free=100, reserve_per_job=1000,
                    disk_free=lambda: 1050)
    assert cache.running_jobs(tmp_path) == 1


def test_admission_file_is_neither_a_video_nor_a_lock(tmp_path):
    t = cache.admit(tmp_path, budget=10 ** 9, min_free=0, disk_free=lambda: 10 ** 9)
    os.rmdir(t)
    s = cache.evict(tmp_path, budget=0, now=time.time() + 40 * DAY, lock_max_age=0)
    assert (tmp_path / cache.ADMISSION_FILE).exists() and s["videos"] == 0 and s["locks"] == 0


def test_concurrent_admissions_are_serialised(tmp_path, monkeypatch):
    import threading
    order = []
    real = cache.ensure_room

    def slow(*a, **kw):
        order.append("in")
        time.sleep(0.2)
        order.append("out")
        return real(*a, **kw)
    monkeypatch.setattr(cache, "ensure_room", slow)
    ts = [threading.Thread(target=cache.admit, args=(tmp_path,),
                           kwargs=dict(budget=10 ** 9, min_free=0, disk_free=lambda: 10 ** 9))
          for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert order == ["in", "out", "in", "out"]
