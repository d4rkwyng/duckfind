import hashlib
import os
import re
import shutil
import subprocess
import tempfile
import fcntl
import threading
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, request, send_file, abort, Response, jsonify

import cache

app = Flask(__name__)

CACHE_DIR = Path("/var/cache/transcoder")
SECRET = os.environ.get("RELAY_SECRET", "")
ALLOWED_HOSTS = {"www.youtube.com", "youtube.com", "m.youtube.com", "youtu.be"}

PROFILES = {
    # width, vcodec, acodec, container, mimetype, extra ffmpeg args
    # 480px wide -- G3/G4-era QuickTime handles these lightweight codecs fine
    # at this size; bitrate scaled up to match so it isn't just a blurrier 320.
    "cinepak": (480, "cinepak", "pcm_u8", "avi", "video/x-msvideo", ["-r", "12"]),
    "mpeg1": (480, "mpeg1video", "mp2", "mpg", "video/mpeg", ["-r", "25", "-b:v", "1200k"]),
    "sorenson": (480, "flv", "mp3", "flv", "video/x-flv", ["-r", "15"]),
    # For current browsers -- none of the above play natively anymore (no NPAPI
    # plugins, no MPEG-1/Cinepak/FLV1 support in <video>). 854px since modern
    # hardware has no decode-cost concern here.
    "h264": (854, "libx264", "aac", "mp4", "video/mp4",
             ["-preset", "veryfast", "-crf", "23", "-movflags", "+faststart"]),
}
DEFAULT_PROFILE = "mpeg1"

YTDLP = "/opt/ytdlp-venv/bin/yt-dlp"

# Cache cap (cache.py): total bytes of cached videos, and the free space a new transcode needs.
CACHE_BUDGET = cache.env_int("RELAY_CACHE_BUDGET_BYTES", cache.DEFAULT_BUDGET)
MIN_FREE = cache.env_int("RELAY_MIN_FREE_BYTES", cache.DEFAULT_MIN_FREE)
# Free space held back for each transcode already running (its tmp dir grows while it runs).
JOB_RESERVE = cache.env_int("RELAY_JOB_RESERVE_BYTES", cache.DEFAULT_JOB_RESERVE)


def require_secret():
    if not SECRET or request.headers.get("X-Relay-Secret") != SECRET:
        abort(403)


def valid_youtube_url(url):
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and parsed.hostname in ALLOWED_HOSTS


def cache_key(url, profile):
    return hashlib.sha256(f"{url}|{profile}".encode()).hexdigest()


@app.route("/v")
def video():
    require_secret()
    url = request.args.get("url", "")
    profile = request.args.get("profile", DEFAULT_PROFILE)

    if profile not in PROFILES:
        abort(400, "unknown profile")
    if not valid_youtube_url(url):
        abort(400, "url must be a youtube.com/youtu.be link")

    width, vcodec, acodec, ext, mimetype, extra = PROFILES[profile]
    key = cache_key(url, profile)
    out_path = CACHE_DIR / f"{key}.{ext}"
    lock_path = CACHE_DIR / f"{key}.lock"

    # Two passes: eviction can remove a cached video between the exists() check and
    # send_file opening it; the second pass rebuilds it instead of answering 500.
    for _ in range(2):
        if not out_path.exists():
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            lock_file = _acquire(lock_path, blocking=True)
            try:
                if not out_path.exists():
                    tmp = _admit_or_503()
                    try:
                        _fetch_and_transcode(url, width, vcodec, acodec, extra, out_path, tmp)
                    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
                        # The tmp dir (and any partial output) is already gone with it.
                        if _disk_free() < MIN_FREE:
                            abort(503, "relay cache is full, try again later")
                        abort(502, "fetch or transcode failed")
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)
                lock_file.close()
        cache.touch(out_path)
        try:
            return send_file(out_path, mimetype=mimetype, conditional=True)
        except FileNotFoundError:
            continue
    abort(503, "relay cache is busy, try again later")


def _acquire(lock_path, blocking=True):
    """flock `lock_path`; None if not blocking and it is held.

    The cache cleaner may unlink an old unheld lock file. A request that opened that
    file just before would then hold a lock on an unlinked inode while the next request
    creates a new one, so after locking, check the path still names the locked inode,
    and start over if not. Mode "a": opening never truncates or touches the file.
    """
    while True:
        f = open(lock_path, "a")
        try:
            fcntl.flock(f, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError:
            f.close()
            return None
        try:
            same = os.fstat(f.fileno()).st_ino == os.stat(lock_path).st_ino
        except FileNotFoundError:
            same = False
        except OSError:
            fcntl.flock(f, fcntl.LOCK_UN)
            f.close()
            raise
        if same:
            return f
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()


def _disk_free():
    try:
        return shutil.disk_usage(CACHE_DIR).free
    except OSError:
        return 0


def _admit_or_503():
    """Make room and claim a tmp dir for one transcode (see cache.admit)."""
    try:
        return cache.admit(CACHE_DIR, CACHE_BUDGET, MIN_FREE, reserve_per_job=JOB_RESERVE)
    except cache.CacheFull:
        abort(503, "relay cache is full, try again later")


def _fetch_and_transcode(url, width, vcodec, acodec, extra, out_path, tmp):
    # `tmp` comes from cache.admit; it is removed here whatever happens, with any partial output.
    try:
        src = Path(tmp) / "source.%(ext)s"
        subprocess.run(
            [YTDLP, "-f", "bv*[height<=480]+ba/b[height<=480]",
             "--no-playlist", "-o", str(src), url],
            check=True, timeout=600,
        )
        matches = list(Path(tmp).glob("source.*"))
        if not matches:
            abort(500, "download failed")
        src_file = matches[0]

        tmp_out = Path(tmp) / f"out{out_path.suffix}"
        subprocess.run(
            ["ffmpeg", "-y", "-i", str(src_file),
             "-vf", f"scale={width}:-2",
             "-c:v", vcodec, "-c:a", acodec, *extra,
             str(tmp_out)],
            check=True, timeout=600,
        )
        os.replace(tmp_out, out_path)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _locked_by_other(lock_path):
    if not lock_path.exists():
        return False
    try:
        f = open(lock_path, "a")   # "a": probing must not truncate or refresh the lock file
    except OSError:
        return False
    with f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(f, fcntl.LOCK_UN)
        return False


def _paths_for(url, profile):
    _, _, _, ext, _, _ = PROFILES[profile]
    key = cache_key(url, profile)
    return CACHE_DIR / f"{key}.{ext}", CACHE_DIR / f"{key}.lock"


def _check_request():
    url = request.args.get("url", "")
    profile = request.args.get("profile", DEFAULT_PROFILE)
    if profile not in PROFILES:
        abort(400, "unknown profile")
    if not valid_youtube_url(url):
        abort(400, "url must be a youtube.com/youtu.be link")
    return url, profile


@app.route("/status")
def status():
    require_secret()
    url, profile = _check_request()
    out_path, lock_path = _paths_for(url, profile)
    if out_path.exists():
        return jsonify(status="ready")
    return jsonify(status="processing" if _locked_by_other(lock_path) else "none")


@app.route("/queue", methods=["GET", "POST"])
def queue():
    # Kicks a transcode off in a background thread and returns immediately,
    # so a caller (duckfind's watch.php) can show a "still transcoding"
    # status page instead of tying up a request for the whole job. Guarded
    # by the same on-disk lock /v uses, so the two never double-transcode.
    require_secret()
    url, profile = _check_request()
    width, vcodec, acodec, _ext, _mime, extra = PROFILES[profile]
    out_path, lock_path = _paths_for(url, profile)

    if out_path.exists():
        return jsonify(status="ready")

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    lock_file = _acquire(lock_path, blocking=False)
    if lock_file is None:
        return jsonify(status="processing")

    if out_path.exists():
        fcntl.flock(lock_file, fcntl.LOCK_UN)
        lock_file.close()
        return jsonify(status="ready")

    try:
        tmp = cache.admit(CACHE_DIR, CACHE_BUDGET, MIN_FREE, reserve_per_job=JOB_RESERVE)
    except cache.CacheFull:
        fcntl.flock(lock_file, fcntl.LOCK_UN)
        lock_file.close()
        return jsonify(status="full"), 503

    def worker():
        try:
            _fetch_and_transcode(url, width, vcodec, acodec, extra, out_path, tmp)
        except Exception:
            pass
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)
            lock_file.close()

    threading.Thread(target=worker, daemon=True).start()
    return jsonify(status="processing")


@app.route("/healthz")
def healthz():
    return Response("ok", mimetype="text/plain")
