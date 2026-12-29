"""Device health inspection: CPU, memory, disks, battery, uptime, network and top processes.

Produces a 0-100 health score plus human-readable warnings so an operator (or an AI
agent) can spot a struggling controlled host before a remote session misbehaves.
"""

from __future__ import annotations

import platform
import time
from typing import Any

from ..core.errors import error_result

DEFAULT_THRESHOLDS = {
    "cpu_percent": 90,
    "memory_percent": 90,
    "disk_percent": 90,
    "battery_percent": 20,
    "swap_percent": 80,
}
MAX_TOP_PROCESSES = 5


def _partition_usage(psutil: Any) -> list[dict[str, Any]]:
    out = []
    seen: set[str] = set()
    try:
        parts = psutil.disk_partitions(all=False)
    except (OSError, AttributeError):
        parts = []
    for part in parts[:16]:
        try:
            if part.mountpoint in seen:
                continue
            seen.add(part.mountpoint)
            usage = psutil.disk_usage(part.mountpoint)
            out.append({"mount": part.mountpoint, "fstype": part.fstype, "total": usage.total,
                        "used": usage.used, "free": usage.free, "percent": round(usage.percent, 1)})
        except (OSError, PermissionError):
            continue
    return out[:8]


def _top_processes(psutil: Any) -> list[dict[str, Any]]:
    rows = []
    try:
        for proc in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
            try:
                info = proc.info
                rows.append({"pid": info["pid"], "name": (info.get("name") or "")[:64],
                             "cpu_percent": round(float(info.get("cpu_percent") or 0), 1),
                             "memory_percent": round(float(info.get("memory_percent") or 0), 1)})
            except (psutil.NoSuchProcess, psutil.AccessDenied, KeyError, TypeError):
                continue
    except (OSError, AttributeError):
        pass
    top_cpu = sorted(rows, key=lambda r: r["cpu_percent"], reverse=True)[:MAX_TOP_PROCESSES]
    top_mem = sorted(rows, key=lambda r: r["memory_percent"], reverse=True)[:MAX_TOP_PROCESSES]
    return [top_cpu, top_mem]


def collect(thresholds: dict[str, Any] | None = None, top_processes: bool = True) -> dict[str, Any]:
    """Gather host metrics with psutil. Any single failing sensor is reported as null."""
    limits = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    try:
        import psutil
    except ImportError as exc:  # pragma: no cover - psutil is a hard dependency
        return error_result("missing_dependency", f"psutil is required for health checks: {exc}")

    battery = None
    try:
        bat = psutil.sensors_battery()
        if bat is not None:
            plugged = getattr(bat, "power_plugged", getattr(bat, "plugged", None))
            battery = {"percent": round(float(bat.percent), 1), "plugged": plugged,
                       "secleft": getattr(bat, "secsleft", None)}
    except (OSError, AttributeError, NotImplementedError, RuntimeError):
        battery = None

    temps: dict[str, Any] = {}
    try:
        for name, entries in (psutil.sensors_temperatures() or {}).items():
            current = getattr(entries[0], "current", None) if entries else None
            if current is not None:
                temps[name] = round(float(current), 1)
    except (OSError, AttributeError, NotImplementedError, RuntimeError):
        temps = {}

    vm = psutil.virtual_memory()
    swap = psutil.swap_memory()
    net = psutil.net_io_counters()
    cpu_percent = psutil.cpu_percent(interval=0.2)
    data: dict[str, Any] = {
        "os": platform.system(),
        "os_release": platform.release(),
        "hostname": platform.node(),
        "boot_time": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(psutil.boot_time())),
        "uptime_sec": int(time.time() - psutil.boot_time()),
        "cpu": {
            "percent": round(cpu_percent, 1),
            "count_logical": psutil.cpu_count() or 0,
            "count_physical": psutil.cpu_count(logical=False) or 0,
            "load_avg_1m": round(psutil.getloadavg()[0], 2) if hasattr(psutil, "getloadavg") else None,
        },
        "memory": {"total": vm.total, "used": vm.used, "available": vm.available, "percent": round(vm.percent, 1)},
        "swap": {"total": swap.total, "used": swap.used, "percent": round(swap.percent, 1)},
        "disks": _partition_usage(psutil),
        "battery": battery,
        "temperatures_c": temps,
        "network": {"bytes_sent": getattr(net, "bytes_sent", 0), "bytes_recv": getattr(net, "bytes_recv", 0)},
        "process_count": len(psutil.pids()),
    }
    if top_processes:
        data["top_cpu"], data["top_memory"] = _top_processes(psutil)
    return summarize(data, limits)


def summarize(data: dict[str, Any], thresholds: dict[str, Any] | None = None) -> dict[str, Any]:
    """Turn raw metrics into warnings and a score; also used by phone adapters with partial data."""
    limits = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    warnings: list[dict[str, Any]] = []

    def warn(code: str, value: Any, limit: Any) -> None:
        warnings.append({"code": code, "value": value, "limit": limit})

    cpu = (data.get("cpu") or {}).get("percent")
    if cpu is not None and float(cpu) >= limits["cpu_percent"]:
        warn("cpu_high", cpu, limits["cpu_percent"])
    mem = (data.get("memory") or {}).get("percent")
    if mem is not None and float(mem) >= limits["memory_percent"]:
        warn("memory_high", mem, limits["memory_percent"])
    swap = (data.get("swap") or {}).get("percent")
    if swap is not None and float(swap) >= limits["swap_percent"]:
        warn("swap_high", swap, limits["swap_percent"])
    battery = data.get("battery") or {}
    if isinstance(battery, dict) and battery.get("percent") is not None:
        if float(battery["percent"]) <= limits["battery_percent"] and not battery.get("plugged"):
            warn("battery_low", battery["percent"], limits["battery_percent"])
    disks = data.get("disks") or []
    if isinstance(disks, list):
        for disk in disks:
            if isinstance(disk, dict) and disk.get("percent") is not None and float(disk["percent"]) >= limits["disk_percent"]:
                warn("disk_high", {"mount": disk.get("mount"), "percent": disk["percent"]}, limits["disk_percent"])

    score = 100
    for item in warnings:
        code = item["code"]
        if code in ("cpu_high", "memory_high"):
            score -= 25
        elif code == "disk_high":
            score -= 15
        elif code == "swap_high":
            score -= 10
        elif code == "battery_low":
            score -= 20
    score = max(0, min(100, score))
    return {
        "ok": True, "action": "health_check", "health": data, "warnings": warnings,
        "warning_count": len(warnings), "score": score,
        "status": "good" if score >= 80 else ("degraded" if score >= 50 else "critical"),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
