"""The relay's routes with the cache cap. Needs Flask (skipped otherwise); never runs yt-dlp/ffmpeg."""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

pytest.importorskip("flask")

RELAY = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RELAY))
os.environ.setdefault("RELAY_SECRET", "test-secret")

import app as relay  # noqa: E402
import cache  # noqa: E402

URL = "https://www.youtube.com/watch?v=abc"
H = {"X-Relay-Secret": "test-secret"}


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(relay, "SECRET", "test-secret")
    monkeypatch.setattr(relay, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(relay, "CACHE_BUDGET", 10 ** 9)
    monkeypatch.setattr(relay, "MIN_FREE", 1000)
    return relay.app.test_client()


def fake_transcode(calls):
    def run(url, width, vcodec, acodec, extra, out_path, tmp):
        calls.append(out_path)
        assert Path(tmp).is_dir() and Path(tmp).name.startswith("tmp")
        out_path.write_bytes(b"video")
        relay.shutil.rmtree(tmp)
    return run


def test_v_refuses_with_503_when_disk_is_full(client, monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(relay, "_fetch_and_transcode", fake_transcode(calls))
    monkeypatch.setattr(cache.shutil, "disk_usage", lambda p: type("U", (), {"free": 10})())
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 503 and calls == []


def test_queue_refuses_with_503_full_when_disk_is_full(client, monkeypatch):
    calls = []
    monkeypatch.setattr(relay, "_fetch_and_transcode", fake_transcode(calls))
    monkeypatch.setattr(cache.shutil, "disk_usage", lambda p: type("U", (), {"free": 10})())
    r = client.get("/queue", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 503 and r.get_json() == {"status": "full"}
    time.sleep(0.1)
    assert calls == []


def test_v_evicts_lru_before_a_new_transcode(client, monkeypatch, tmp_path):
    monkeypatch.setattr(relay, "CACHE_BUDGET", 150)
    old = tmp_path / "old.mp4"
    old.write_bytes(b"\0" * 200)
    t = time.time() - 1000
    os.utime(old, (t, t))
    calls = []
    monkeypatch.setattr(relay, "_fetch_and_transcode", fake_transcode(calls))
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 200 and len(calls) == 1 and not old.exists()


def test_v_failed_transcode_is_502_not_500(client, monkeypatch):
    def boom(*a):
        raise subprocess.CalledProcessError(1, "ffmpeg")
    monkeypatch.setattr(relay, "_fetch_and_transcode", boom)
    monkeypatch.setattr(cache.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 ** 9})())
    monkeypatch.setattr(relay.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 ** 9})())
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 502


def test_v_enospc_mid_transcode_is_503(client, monkeypatch):
    state = {"free": 10 ** 9}

    def fill_disk(*a):
        state["free"] = 10
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(relay, "_fetch_and_transcode", fill_disk)
    monkeypatch.setattr(cache.shutil, "disk_usage", lambda p: type("U", (), {"free": state["free"]})())
    monkeypatch.setattr(relay.shutil, "disk_usage", lambda p: type("U", (), {"free": state["free"]})())
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 503


def test_real_transcode_tmp_dir_and_partial_are_removed_on_failure(client, monkeypatch, tmp_path):
    # The unpatched _fetch_and_transcode: a failing yt-dlp step leaves no tmp dir behind.
    def fail_run(cmd, **kw):
        Path(cmd[cmd.index("-o") + 1].replace("%(ext)s", "webm")).write_bytes(b"partial")
        raise subprocess.CalledProcessError(1, cmd[0])
    monkeypatch.setattr(relay.subprocess, "run", fail_run)
    monkeypatch.setattr(cache.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 ** 9})())
    monkeypatch.setattr(relay.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 ** 9})())
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 502
    assert not [p for p in tmp_path.iterdir() if p.name.startswith("tmp")]


def test_serving_a_cached_video_touches_it(client, monkeypatch, tmp_path):
    out, _lock = relay._paths_for(URL, "h264")
    out.write_bytes(b"video")
    t = time.time() - 5000
    os.utime(out, (t, t))
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 200
    assert out.stat().st_atime > t + 4000 and out.stat().st_mtime == pytest.approx(t, abs=1)


def test_evicted_between_check_and_send_is_rebuilt_not_500(client, monkeypatch, tmp_path):
    # Copilot finding 2: the file vanishes after exists() and before send_file opens it.
    out, _lock = relay._paths_for(URL, "h264")
    out.write_bytes(b"video")
    calls = []
    monkeypatch.setattr(relay, "_fetch_and_transcode", fake_transcode(calls))
    monkeypatch.setattr(cache.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 ** 9})())
    real_send = relay.send_file
    state = {"first": True}

    def send(path, **kw):
        if state["first"]:
            state["first"] = False
            os.unlink(path)
        return real_send(path, **kw)
    monkeypatch.setattr(relay, "send_file", send)
    r = client.get("/v", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.status_code == 200 and len(calls) == 1


def test_acquire_retries_when_the_lock_file_was_replaced(tmp_path, monkeypatch):
    # Copilot finding 3: a lock on an unlinked inode must not count as holding the key.
    lock = tmp_path / "k.lock"
    lock.write_text("")
    real_flock = relay.fcntl.flock
    state = {"swapped": False}

    def flock(f, op):
        real_flock(f, op)
        if not state["swapped"] and op & relay.fcntl.LOCK_EX:
            state["swapped"] = True
            os.unlink(lock)          # the cleaner removed it after we opened it
            lock.write_text("")      # and the next request created a new one
    monkeypatch.setattr(relay.fcntl, "flock", flock)
    f = relay._acquire(lock, blocking=True)
    try:
        assert os.fstat(f.fileno()).st_ino == os.stat(lock).st_ino
    finally:
        real_flock(f, relay.fcntl.LOCK_UN)
        f.close()


def test_status_probe_does_not_refresh_a_lock_file(client, tmp_path):
    # Copilot finding 4: /status must not truncate or re-date lock files.
    _out, lock = relay._paths_for(URL, "h264")
    lock.write_text("x")
    t = time.time() - 9000
    os.utime(lock, (t, t))
    r = client.get("/status", query_string={"url": URL, "profile": "h264"}, headers=H)
    assert r.get_json() == {"status": "none"}
    assert lock.stat().st_mtime == pytest.approx(t, abs=1) and lock.read_text() == "x"


def test_acquire_releases_the_lock_when_stat_fails(tmp_path, monkeypatch):
    # Copilot pass 2 finding 1: a non-ENOENT stat error after flock must not leave the key locked.
    lock = tmp_path / "k.lock"
    lock.write_text("")
    real_stat = relay.os.stat

    def stat(path, *a, **kw):
        if Path(path) == lock:
            raise OSError(5, "I/O error")
        return real_stat(path, *a, **kw)
    monkeypatch.setattr(relay.os, "stat", stat)
    with pytest.raises(OSError):
        relay._acquire(lock, blocking=True)
    monkeypatch.setattr(relay.os, "stat", real_stat)
    f = relay._acquire(lock, blocking=False)
    assert f is not None
    relay.fcntl.flock(f, relay.fcntl.LOCK_UN)
    f.close()
