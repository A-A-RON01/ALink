"""Shared test isolation: keep tests away from the real ~/.omnilink device registry."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("OMNILINK_DEVICE_REGISTRY", str(Path(tempfile.gettempdir()) / "omnilink-test-devices.json"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from omnilink.core import kernel as kernel_mod  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_registry(tmp_path, monkeypatch):
    monkeypatch.setattr(kernel_mod, "REGISTRY_FILE", tmp_path / "devices.json")
