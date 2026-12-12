import hashlib
import os
import re
import subprocess
import tempfile
import fcntl
import threading
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, request, send_file, abort, Response, jsonify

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

    if not out_path.exists():
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "w") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            try:
                if not out_path.exists():
                    _fetch_and_transcode(url, width, vcodec, acodec, extra, out_path)
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)

    return send_file(out_path, mimetype=mimetype, conditional=True)


def _fetch_and_transcode(url, width, vcodec, acodec, extra, out_path):
    with tempfile.TemporaryDirectory(dir=CACHE_DIR) as tmp:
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


def _locked_by_other(lock_path):
    if not lock_path.exists():
        return False
    with open(lock_path, "w") as f:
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
    lock_file = open(lock_path, "w")
    try:
        fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock_file.close()
        return jsonify(status="processing")

    if out_path.exists():
        fcntl.flock(lock_file, fcntl.LOCK_UN)
        lock_file.close()
        return jsonify(status="ready")

    def worker():
        try:
            _fetch_and_transcode(url, width, vcodec, acodec, extra, out_path)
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
