"""i18n infrastructure: detection, fallback, catalog completeness, CLI/GUI wiring."""

from __future__ import annotations

import re
import string
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.i18n import available_languages, detect_language, get_language, normalize, save_language, set_language, t
from omnilink.i18n import core as i18n_core

ROOT = Path(__file__).resolve().parents[1]
SOURCE_FILES = list((ROOT / "omnilink").rglob("*.py")) + [ROOT / "apps" / "wake_relay" / "server.py"]


@pytest.fixture(autouse=True)
def _reset_language(monkeypatch):
    monkeypatch.delenv("OMNILINK_LANG", raising=False)
    yield
    set_language("en")


def _catalog(code):
    return i18n_core._load(code)


def test_catalogs_are_complete_and_consistent():
    base = _catalog("zh_CN")
    assert len(base) > 150
    for code, _name in available_languages():
        missing = set(base) - set(_catalog(code))
        extra = set(_catalog(code)) - set(base)
        assert not missing and not extra, f"{code}: missing={sorted(missing)} extra={sorted(extra)}"
        for key in base:
            a = {f for _, f, _, _ in string.Formatter().parse(base[key]) if f}
            b = {f for _, f, _, _ in string.Formatter().parse(_catalog(code)[key]) if f}
            assert a == b, f"{code}:{key} placeholders differ: {a} vs {b}"


def test_every_key_used_in_source_exists():
    used = set()
    for path in SOURCE_FILES:
        src = path.read_text(encoding="utf-8")
        used |= set(m.group(1) for m in re.finditer(r'\bt\(\s*[frb]*["\']([^"\'{}]+)["\']', src))
    # dynamic key families
    used |= {f"gui.click_{m}" for m in ("left", "right", "double", "move")}
    used |= {f"gui.audit_{m}" for m in ("all", "approval", "failed", "dangerous")}
    used |= {f"gui.warn_{w}" for w in ("cpu_high", "memory_high", "swap_high", "disk_high", "battery_low")}
    undefined = sorted(k for k in used if k not in _catalog("zh_CN"))
    assert not undefined, undefined


def test_normalize_accepts_common_spellings():
    assert normalize("zh-CN") == "zh_CN" and normalize("zh_Hans") == "zh_CN" and normalize("ZH_cn") == "zh_CN"
    assert normalize("en-US") == "en" and normalize("ja-JP") == "ja" and normalize("zh-TW") == "zh_CN"
    assert normalize("klingon") is None and normalize("") is None and normalize("--lang") is None


def test_lookup_falls_back_and_formats():
    set_language("en")
    assert t("gui.title").startswith("OmniLink")
    assert t("gui.device_count", n=2, chained=1) == "2 devices (1 chained downstream)"
    assert t("gui.device_count") == "{n} devices ({chained} chained downstream)"  # missing kwargs -> raw template
    assert t("does.not.exist") == "does.not.exist"
    set_language("ja")
    assert t("cli.desc").startswith("OmniLink")
    assert t("gui.title") == "OmniLink - 統合デバイスコンソール"


def test_env_overrides_saved_language(monkeypatch, tmp_path):
    save_language("ja")
    assert get_language() == "ja"
    monkeypatch.delenv("OMNILINK_LANG", raising=False)
    assert detect_language() == "ja"
    monkeypatch.setenv("OMNILINK_LANG", "en")
    assert detect_language() == "en"
    assert i18n_core.load_settings()["language"] == "ja"  # env does not rewrite the saved choice


def test_unknown_saved_language_falls_back(tmp_path, monkeypatch):
    i18n_core.update_settings(language="xx")
    monkeypatch.delenv("OMNILINK_LANG", raising=False)
    monkeypatch.setattr(i18n_core, "_system_language", lambda: None)
    assert detect_language() == "en"


def test_system_language_detection_from_posix_locale(monkeypatch):
    monkeypatch.delenv("OMNILINK_LANG", raising=False)
    for var in ("LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(i18n_core.sys, "platform", "linux")  # skip the Windows UI-language branch
    monkeypatch.setattr(i18n_core._locale, "getlocale", lambda: (None, None))
    monkeypatch.setenv("LANG", "zh_CN.UTF-8")
    assert detect_language() == "zh_CN"
    monkeypatch.setenv("LANG", "ja_JP.UTF-8")
    assert detect_language() == "ja"
    monkeypatch.setenv("LANG", "C")
    assert detect_language() == "en"


def test_cli_help_is_localized(capsys, monkeypatch):
    from omnilink import cli
    monkeypatch.setattr(sys, "argv", ["omnilink-cli", "--lang", "ja", "--help"])
    with pytest.raises(SystemExit):
        cli.main(["--lang", "ja", "--help"])
    out = capsys.readouterr().out
    assert "OmniLink 統合デバイス制御 CLI" in out
    capsys.readouterr()
    with pytest.raises(SystemExit):
        cli.main(["--lang", "en", "--help"])
    assert "unified device control CLI" in capsys.readouterr().out


def test_cli_lang_subcommand_reports_and_rejects(capsys, monkeypatch):
    from omnilink import cli
    cli.main(["lang", "xx-not-a-language"])
    assert "unsupported_language" in capsys.readouterr().out
    cli.main(["lang", "ja"])
    out = capsys.readouterr().out
    assert '"saved": "ja"' in out
    assert get_language() == "ja"


def test_error_hints_are_localized():
    from omnilink.core.errors import error_text
    from omnilink.core.kernel import attach_hint
    set_language("en")
    res = attach_hint({"ok": False, "error": {"code": "approval_required", "message": "x"}})
    assert "Approvals" in res["error"]["hint"]
    assert res["error"]["hint"] in error_text(res)
    set_language("zh_CN")
    assert "审批中心" in attach_hint({"ok": False, "error": {"code": "approval_required", "message": "x"}})["error"]["hint"]
    # Unknown codes get no hint, existing hints are never overwritten
    assert "hint" not in attach_hint({"ok": False, "error": {"code": "weird", "message": "x"}})["error"]
    assert attach_hint({"ok": False, "error": {"code": "approval_required", "hint": "custom"}})["error"]["hint"] == "custom"


def test_doctor_runs_and_reports_language_and_missing_tools():
    from omnilink.doctor import run_doctor
    set_language("en")
    report = run_doctor()
    assert report["ok"] is True and report["language"] == "en"
    names = {c["name"] for c in report["checks"]}
    assert {"python", "platform", "config_dir", "proxy", "tkinter", "ocr", "mcp", "android", "record"} <= names
    assert "proxy" not in report["errors"]  # a desktop proxy is only a warning
    assert any(c.get("hint") for c in report["checks"] if c["status"] == "missing")
