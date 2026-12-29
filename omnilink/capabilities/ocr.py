"""Offline OCR: RapidOCR (Chinese+English) with pytesseract fallback."""

from __future__ import annotations

import time
from typing import Any

from PIL import Image

from . import screen as screen_mod


def ocr(region: dict[str, int] | None = None, language: str = "auto") -> dict[str, Any]:
    """Offline OCR of this host's screen."""
    img = screen_mod._grab().convert("RGB")
    if region:
        x, y = int(region.get("x", 0)), int(region.get("y", 0))
        w, h = int(region.get("width", img.width - x)), int(region.get("height", img.height - y))
        img = img.crop((x, y, min(img.width, x + w), min(img.height, y + h)))
        return ocr_image(img, language, (x, y))
    return ocr_image(img, language)


def ocr_image(img: Image.Image, language: str = "auto", offset: tuple[int, int] = (0, 0)) -> dict[str, Any]:
    """OCR an already captured image (local screen, phone screencap, window crop)."""
    started = time.monotonic()
    img = img.convert("RGB")
    offset_x, offset_y = offset

    try:
        import numpy as np
        from rapidocr_onnxruntime import RapidOCR
        # Default 'min' limit upscales small images up to 16x (e.g. 420x90 -> 3424x736)
        # and can trigger float64 allocation failures; 'max' caps the long edge instead.
        try:
            engine = RapidOCR(det_limit_type="max")
        except (TypeError, ValueError):
            engine = RapidOCR()
        raw, _ = engine(np.array(img))
        blocks = []
        for box, text, score in (raw or []):
            xs = [float(p[0]) for p in box]
            ys = [float(p[1]) for p in box]
            blocks.append({
                "text": str(text),
                "confidence": round(float(score), 4),
                "bounds": {"x": int(min(xs) + offset_x), "y": int(min(ys) + offset_y),
                           "width": int(max(xs) - min(xs)), "height": int(max(ys) - min(ys))},
            })
        return {
            "ok": True, "action": "ocr", "engine": "rapidocr",
            "language": language, "text": "\n".join(b["text"] for b in blocks),
            "blocks": blocks, "duration_ms": int((time.monotonic() - started) * 1000),
        }
    except (ImportError, MemoryError):
        pass

    try:
        import pytesseract
        from pytesseract import Output
        data = pytesseract.image_to_data(img, lang="eng" if language in ("en", "eng") else None, output_type=Output.DICT)
        blocks = []
        for i, text in enumerate(data.get("text", [])):
            if not str(text).strip():
                continue
            try:
                conf = float(data["conf"][i]) / 100.0
            except (TypeError, ValueError):
                conf = 0.0
            blocks.append({
                "text": str(text), "confidence": round(conf, 4),
                "bounds": {"x": int(data["left"][i]) + offset_x, "y": int(data["top"][i]) + offset_y,
                           "width": int(data["width"][i]), "height": int(data["height"][i])},
            })
        return {
            "ok": True, "action": "ocr", "engine": "tesseract",
            "language": language, "text": "\n".join(b["text"] for b in blocks),
            "blocks": blocks, "duration_ms": int((time.monotonic() - started) * 1000),
        }
    except Exception as exc:
        return {"ok": False, "error": {"code": "ocr_unavailable", "retryable": False,
                "message": f"install rapidocr-onnxruntime or tesseract: {exc}"}}
