"""Screen recording: timed frame bursts saved as an animated GIF or MP4.

Useful for reviewing a UI flow that a single screenshot cannot show (animations,
dialogs that flash by, multi-step input). Frames are captured from the same
backend as ``capture_screen`` and bounded in count and duration.
"""

from __future__ import annotations

import hashlib
import io
import os
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from PIL import Image

from ..core.errors import error_result
from . import screen as screen_mod

MAX_DURATION_SEC = 60
MAX_FPS = 5
MAX_FRAMES = 150
DEFAULT_SCALE = 0.5


def recordings_dir() -> Path:
    base = Path(os.environ.get("OMNILINK_RECORDINGS_DIR") or (Path.home() / ".omnilink" / "recordings"))
    base.mkdir(parents=True, exist_ok=True)
    return base


def _ffmpeg_available() -> bool:
    return shutil.which("ffmpeg") is not None


def screen_record(
    duration_sec: float = 5,
    fps: float = 2,
    scale: float = DEFAULT_SCALE,
    image_format: str = "gif",
    display_index: int = 0,
    region: dict[str, int] | None = None,
    include_preview: bool = True,
    output_path: str | None = None,
) -> dict[str, Any]:
    try:
        duration_sec = float(duration_sec)
        fps = float(fps)
        scale = float(scale)
    except (TypeError, ValueError):
        return error_result("invalid_arguments", "duration_sec, fps and scale must be numbers")
    if not (0 < duration_sec <= MAX_DURATION_SEC):
        return error_result("invalid_arguments", f"duration_sec must be within (0, {MAX_DURATION_SEC}]")
    if not (0.1 <= fps <= MAX_FPS):
        return error_result("invalid_arguments", f"fps must be within [0.1, {MAX_FPS}]")
    if not (0.1 <= scale <= 1.0):
        return error_result("invalid_arguments", "scale must be within [0.1, 1.0]")
    fmt = str(image_format or "gif").lower()
    if fmt not in ("gif", "mp4"):
        return error_result("invalid_arguments", "image_format must be gif or mp4")
    if fmt == "mp4" and not _ffmpeg_available():
        return error_result("missing_tool", "ffmpeg is required for mp4 recording; install ffmpeg or use image_format=gif")

    max_frames = min(MAX_FRAMES, max(1, int(duration_sec * fps)))
    interval = 1.0 / fps
    frames: list[Image.Image] = []
    hashes: list[str] = []
    started = time.monotonic()
    deadline = started + duration_sec
    while len(frames) < max_frames and time.monotonic() < deadline:
        frame_at = time.monotonic()
        try:
            img = screen_mod._grab(display_index).convert("RGB")
        except Exception as exc:  # capture failures end the recording with what was collected
            if not frames:
                return error_result("capture_failed", str(exc))
            break
        if region:
            x, y = int(region.get("x", 0)), int(region.get("y", 0))
            w = int(region.get("width", img.width - x))
            h = int(region.get("height", img.height - y))
            img = img.crop((x, y, min(img.width, x + w), min(img.height, y + h)))
        if scale != 1.0:
            img = img.resize((max(1, int(img.width * scale)), max(1, int(img.height * scale))), Image.Resampling.BILINEAR)
        hashes.append(hashlib.sha256(img.tobytes()).hexdigest())
        frames.append(img)
        remaining = interval - (time.monotonic() - frame_at)
        if remaining > 0:
            time.sleep(remaining)

    if not frames:
        return error_result("capture_failed", "no frames captured")
    changed = sum(1 for a, b in zip(hashes, hashes[1:]) if a != b)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    target = Path(output_path).expanduser() if output_path else recordings_dir() / f"rec_{stamp}.{fmt}"
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        if fmt == "mp4":
            _write_mp4(frames, target, fps)
        else:
            frames[0].save(target, format="GIF", save_all=True, append_images=frames[1:],
                           duration=int(1000 / fps), loop=0, optimize=False)
    except OSError as exc:
        return error_result("io_error", str(exc))

    result: dict[str, Any] = {
        "ok": True, "action": "screen_record", "path": str(target), "format": fmt,
        "frames": len(frames), "changed_frames": changed,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "fps": fps, "size": [frames[0].width, frames[0].height], "bytes": target.stat().st_size,
        "display_index": display_index, "region": region,
    }
    if include_preview:
        thumb = frames[0].copy()
        thumb.thumbnail((640, 640))
        buf = io.BytesIO()
        thumb.save(buf, format="JPEG", quality=70)
        import base64
        result["preview_base64"] = base64.b64encode(buf.getvalue()).decode("ascii")
        result["preview_mime_type"] = "image/jpeg"
    return result


def _write_mp4(frames: list[Image.Image], target: Path, fps: float) -> None:
    """Pipe raw RGB frames into ffmpeg (libx264, yuv420p) so no intermediate files are written."""
    width, height = frames[0].size
    width -= width % 2
    height -= height % 2
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "rgb24",
        "-s", f"{width}x{height}", "-r", f"{fps:g}", "-i", "-",
        "-an", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-preset", "veryfast", str(target),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    assert proc.stdin is not None
    try:
        for frame in frames:
            if frame.size != (width, height):
                frame = frame.resize((width, height))
            proc.stdin.write(frame.tobytes())
        proc.stdin.close()
        stderr = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
        code = proc.wait(timeout=120)
    except (BrokenPipeError, OSError):
        proc.kill()
        raise
    if code != 0:
        target.unlink(missing_ok=True)
        raise OSError(f"ffmpeg failed: {stderr.strip()[:400]}")


def list_recordings(limit: int = 20) -> dict[str, Any]:
    """Recent recordings with size and mtime so a GUI/CLI can open or clean them up."""
    folder = recordings_dir()
    items = []
    for path in sorted(folder.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[: max(1, min(int(limit), 200))]:
        try:
            st = path.stat()
            items.append({"path": str(path), "bytes": st.st_size, "mtime": st.st_mtime})
        except OSError:
            continue
    return {"ok": True, "action": "list_recordings", "dir": str(folder), "recordings": items, "count": len(items)}


__all__ = ["screen_record", "list_recordings", "recordings_dir"]
