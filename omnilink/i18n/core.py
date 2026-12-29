"""Minimal, dependency-free i18n core: locale detection, lookup with fallback, persistence.

Catalogs are plain Python modules (``omnilink/i18n/locales/<code>.py``) so they are
bundled by PyInstaller without data-file configuration. A catalog is complete when it
defines every key of the base catalog (``zh_CN``); ``tests/test_i18n.py`` enforces this.
"""

from __future__ import annotations

import ctypes
import importlib
import json
import locale as _locale
import os
import re
import sys
import threading
from pathlib import Path
from typing import Any

BASE_LANGUAGE = "zh_CN"
DEFAULT_LANGUAGE = "en"
FALLBACK_CHAIN = (DEFAULT_LANGUAGE, BASE_LANGUAGE)
_CODE_RE = re.compile(r"^[a-z]{2}(?:[-_][A-Za-z]{2,4})?$")

# Canonical code -> accepted spellings. Anything unknown falls back to DEFAULT_LANGUAGE.
_ALIASES: dict[str, str] = {
    "zh": "zh_CN", "zh_cn": "zh_CN", "zh_sg": "zh_CN", "zh_hans": "zh_CN",
    # No Traditional catalog yet: zh-TW/zh-HK fall back to Simplified Chinese.
    "zh_tw": "zh_CN", "zh_hk": "zh_CN", "zh_hant": "zh_CN",
    "en": "en", "en_us": "en", "en_gb": "en", "en_au": "en",
    "ja": "ja", "ja_jp": "ja",
}
SUPPORTED = ("zh_CN", "en", "ja")

_lock = threading.Lock()
_current: str = DEFAULT_LANGUAGE
_catalogs: dict[str, dict[str, str]] = {}
_names: dict[str, str] = {}


def settings_file() -> Path:
    return Path(os.environ.get("OMNILINK_SETTINGS_FILE") or (Path.home() / ".omnilink" / "settings.json"))


def normalize(code: str | None) -> str | None:
    """Map user-facing spellings (zh-CN, zh_CN, zh_Hans, en-US ...) to a catalog code."""
    if not code:
        return None
    text = str(code).strip().replace("-", "_").lower()
    if not _CODE_RE.match(text):
        return None
    return _ALIASES.get(text)


def _load(code: str) -> dict[str, str]:
    if code in _catalogs:
        return _catalogs[code]
    try:
        module = importlib.import_module(f".locales.{code}", __package__)
        data = getattr(module, "MESSAGES")
        names = getattr(module, "NAME", code)
        catalog = {str(k): str(v) for k, v in data.items() if isinstance(k, str)}
    except (ImportError, AttributeError, TypeError):
        catalog = {}
        names = code
    _catalogs[code] = catalog
    _names[code] = names
    return catalog


def available_languages() -> list[tuple[str, str]]:
    """[(code, native name)] for every bundled catalog."""
    out = []
    for code in SUPPORTED:
        _load(code)
        out.append((code, _names.get(code, code)))
    return out


def _system_language() -> str | None:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        # POSIX spellings carry charset/modifier suffixes: zh_CN.UTF-8, ja_JP.UTF-8@ modifier.
        code = normalize(os.environ.get(var, "").split(":")[0].split("@")[0].split(".")[0])
        if code:
            return code
    if sys.platform == "win32":
        try:
            lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
            name = _locale.windows_locale.get(lang_id, "")
            code = normalize(name.split("_")[0])
            if code:
                return code
        except (AttributeError, OSError):
            pass
    try:
        name, _ = _locale.getlocale()
    except ValueError:
        name = None
    return normalize(name) if name else None


def _saved_language() -> str | None:
    try:
        data = json.loads(settings_file().read_text(encoding="utf-8"))
        return normalize(data.get("language")) if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def detect_language() -> str:
    """OMNILINK_LANG > saved settings > system locale > English."""
    return (normalize(os.environ.get("OMNILINK_LANG")) or _saved_language()
            or _system_language() or DEFAULT_LANGUAGE)


def set_language(code: str | None) -> str:
    """Switch the active catalog; invalid codes fall back to the default."""
    global _current
    target = normalize(code) or DEFAULT_LANGUAGE
    _load(target)
    with _lock:
        _current = target
    return _current


def get_language() -> str:
    return _current


def save_language(code: str | None) -> str:
    """Persist the choice in ~/.omnilink/settings.json (shared by GUI, CLI, agent)."""
    target = set_language(code)
    update_settings(language=target)
    return target


def update_settings(**values: Any) -> dict[str, Any]:
    """Merge keys into the settings file atomically, preserving unknown keys."""
    path = settings_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    data: dict[str, Any] = {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            data = loaded
    except (OSError, ValueError):
        pass
    data.update(values)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    return data


def load_settings() -> dict[str, Any]:
    try:
        loaded = json.loads(settings_file().read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}
    except (OSError, ValueError):
        return {}


def init_language(explicit: str | None = None) -> str:
    """Resolve the language once at process start (explicit flag wins, nothing is persisted)."""
    return set_language(explicit or detect_language())


def t(key: str, **kwargs: Any) -> str:
    """Translate `key`; fall back English -> Chinese base -> the key itself."""
    with _lock:
        current = _current
    for code in (current, *FALLBACK_CHAIN):
        text = _load(code).get(key)
        if text is not None:
            break
    else:
        text = key
    if not kwargs:
        return text
    try:
        return text.format(**kwargs)
    except (KeyError, IndexError, ValueError):
        return text
