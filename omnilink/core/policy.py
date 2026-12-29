"""Policy engine: readonly / supervised / autonomous, YAML config, capability & permission gates."""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .errors import constant_time_eq
from .models import CapabilityPermissions, PolicyLevel, Risk

# Tool risk classification (MCP tool annotations). Anything not listed defaults to WRITE.
TOOL_RISK: dict[str, Risk] = {
    "list_devices": Risk.READ,
    "refresh_devices": Risk.READ,
    "list_topology": Risk.READ,
    "device_status": Risk.READ,
    "detect_engines": Risk.READ,
    "capture_screen": Risk.READ,
    "list_windows": Risk.READ,
    "get_active_window": Risk.READ,
    "get_ui_tree": Risk.READ,
    "get_window_tree": Risk.READ,
    "ocr": Risk.READ,
    "get_clipboard": Risk.READ,
    "get_device_info": Risk.READ,
    "get_control_state": Risk.READ,
    "health_check": Risk.READ,
    "fs_fetch": Risk.READ,
    "pair_device": Risk.READ,
    "audit_recent": Risk.READ,
    "wait_for": Risk.READ,
    "assert_condition": Risk.READ,
    "assert": Risk.READ,
    "click": Risk.WRITE,
    "double_click": Risk.WRITE,
    "right_click": Risk.WRITE,
    "move": Risk.WRITE,
    "drag": Risk.WRITE,
    "scroll": Risk.WRITE,
    "type_text": Risk.WRITE,
    "key": Risk.WRITE,
    "hotkey": Risk.WRITE,
    "tap": Risk.WRITE,
    "swipe": Risk.WRITE,
    "set_clipboard": Risk.WRITE,
    "connect": Risk.WRITE,
    "disconnect": Risk.WRITE,
    "exec_command": Risk.DANGEROUS,
    "fs_list": Risk.READ,
    "fs_read": Risk.READ,
    "fs_write": Risk.DANGEROUS,
    "fs_transfer": Risk.WRITE,
    "fs_put": Risk.WRITE,
    "fs_delete": Risk.DANGEROUS,
    "wake": Risk.WRITE,
    "screen_record": Risk.WRITE,
    "clipboard_sync": Risk.WRITE,
    "notify": Risk.WRITE,
    "lock_screen": Risk.WRITE,
    "shutdown": Risk.DANGEROUS,
    "reboot": Risk.DANGEROUS,
    "sleep": Risk.DANGEROUS,
    "batch": Risk.DANGEROUS,
    "cancel_task": Risk.WRITE,
    "approve_action": Risk.DANGEROUS,
    "set_policy": Risk.DANGEROUS,
    "pause_mcp": Risk.WRITE,
    "resume_mcp": Risk.WRITE,
    "stop_mcp": Risk.WRITE,
    "reset_mcp": Risk.WRITE,
}

# Tool -> fine-grained permission switch (技术方案 §7).
TOOL_PERMISSION: dict[str, str] = {
    "capture_screen": "view", "list_windows": "view", "get_active_window": "view",
    "get_ui_tree": "view", "get_window_tree": "view", "ocr": "view", "get_device_info": "view",
    "click": "input", "double_click": "input", "right_click": "input", "move": "input",
    "drag": "input", "scroll": "input", "type_text": "input", "key": "input",
    "hotkey": "input", "tap": "input", "swipe": "input",
    "get_clipboard": "clipboard", "set_clipboard": "clipboard",
    "exec_command": "shell",
    "fs_list": "file", "fs_read": "file", "fs_write": "file", "fs_transfer": "file", "fs_delete": "file",
    "fs_put": "file", "fs_fetch": "file",
    "health_check": "view", "screen_record": "view",
    "clipboard_sync": "clipboard", "lock_screen": "power",
    "wake": "power", "shutdown": "power", "reboot": "power", "sleep": "power",
}

# Tool -> device capability declaration (iOS exec: false etc.).
TOOL_CAPABILITY: dict[str, str] = {
    "capture_screen": "capture", "ocr": "ocr", "get_ui_tree": "ui_tree", "get_window_tree": "ui_tree",
    "click": "input", "double_click": "input", "right_click": "input", "move": "input",
    "drag": "input", "scroll": "input", "type_text": "input", "key": "input", "hotkey": "input",
    "tap": "input", "swipe": "input",
    "exec_command": "exec",
    "fs_list": "fs", "fs_read": "fs", "fs_write": "fs", "fs_transfer": "fs", "fs_delete": "fs",
    "fs_put": "fs", "fs_fetch": "fs",
    "wake": "power", "shutdown": "power", "reboot": "power", "sleep": "power", "lock_screen": "power",
    "get_clipboard": "clipboard", "set_clipboard": "clipboard", "clipboard_sync": "clipboard",
    "screen_record": "capture",
}

DEFAULT_ENV_ALLOWLIST = [
    "PATH", "HOME", "USER", "USERPROFILE", "TEMP", "TMP", "LANG", "LC_ALL",
    "TERM", "SYSTEMROOT", "WINDIR", "COMSPEC", "SHELL", "PYTHONIOENCODING",
]

# Controller secrets and the shared human-control switch. These must never be
# reachable through fs_* tools or shell commands, even when no fs_roots sandbox
# is configured: reading approval_token enables AI self-approval, and writing
# control_state.json bypasses the GUI emergency stop.
SENSITIVE_BASENAMES = frozenset({
    "approval_token", "http_token", "identity.pem", "agent_pairing.json",
    "devices.json", "control_state.json", "agent_control_state.json",
    "pending_approvals.json", "agent_pending_approvals.json",
})
PENDING_APPROVALS_FILE = Path(os.environ.get("OMNILINK_PENDING_FILE") or (
    Path.home() / ".omnilink" / "pending_approvals.json"
))


def _normalize_command(command: str) -> str:
    """Collapse whitespace and strip common wrappers before pattern matching."""
    text = re.sub(r"\s+", " ", command.strip()).lower()
    wrappers = (
        "sudo ", "cmd /c ", "powershell -command ", "powershell -c ",
        "powershell -nop -c ", "bash -lc ", "sh -lc ", "zsh -lc ",
    )
    stripped = True
    while stripped:
        stripped = False
        for prefix in wrappers:
            if text.startswith(prefix):
                text = text[len(prefix):]
                stripped = True
                break
    return text


def protected_dir() -> Path:
    return (Path.home() / ".omnilink").resolve()


# Credential stores and shell startup files. fs_* tools must not touch these even
# under the default supervised policy (fs_read/fs_list execute without approval):
# reading a private key or writing a shell rc file is equivalent to shell access.
SENSITIVE_HOME_ENTRIES = frozenset({
    ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv", ".gitconfig", ".netrc",
})
# Credential directories are protected wherever they live (other users' homes included).
SENSITIVE_DIRS = frozenset({".ssh", ".gnupg", ".omnilink", ".aws", ".kube", ".docker"})


def is_protected_path(path: str | Path) -> bool:
    resolved = Path(path).expanduser().resolve()
    try:
        resolved.relative_to(protected_dir())
        return True
    except ValueError:
        return False


def is_sensitive_path(path: str | Path) -> bool:
    """True for credential stores and shell startup files (reads and writes alike)."""
    resolved = Path(path).expanduser().resolve()
    parts = resolved.parts
    if SENSITIVE_DIRS.intersection(parts):
        return True
    home = Path.home().resolve()
    try:
        relative = resolved.relative_to(home)
    except ValueError:
        return False
    parts = relative.parts
    if not parts:
        return False
    if parts[0] in SENSITIVE_HOME_ENTRIES:
        return True
    if len(parts) >= 5 and parts[:4] == ("AppData", "Roaming", "Microsoft", "Windows"):
        # PowerShell profile.ps1 and the Startup folder give code-execution persistence.
        return parts[4] in ("PowerShell", "Start Menu", "SystemPowerShell")
    return False


@dataclass
class PolicyConfig:
    level: PolicyLevel = PolicyLevel.SUPERVISED
    allowlist: list[str] = field(default_factory=lambda: [
        "git status", "git log --oneline -n *", "systemctl status *",
        "Get-Process *", "ipconfig", "hostname", "whoami", "uname -a",
    ])
    denylist: list[str] = field(default_factory=lambda: [
        "rm -rf *", "rm -rf /*", "format *", "del /S /Q *", "shutdown /s /f *",
        "*credentials*", "*.ssh*", "*id_rsa*", "*shadow*",
    ])
    fs_roots: list[str] = field(default_factory=list)
    max_output_bytes: int = 65536
    max_timeout_ms: int = 120000
    approval_ttl_sec: int = 180
    max_concurrent_calls: int = 4
    env_allowlist: list[str] = field(default_factory=lambda: list(DEFAULT_ENV_ALLOWLIST))
    fs_delete_mode: str = "deny"                 # deny | approval
    capabilities: dict[str, str] = field(default_factory=dict)  # tool or "power.*" -> allow|require_approval|deny
    permissions: CapabilityPermissions = field(default_factory=CapabilityPermissions)
    power_permissions: CapabilityPermissions = field(default_factory=CapabilityPermissions)
    audit_log_file: str | None = None
    power_audit_log_file: str | None = None
    redact: bool = True
    retention_days: int = 180

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PolicyConfig":
        import yaml
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        pol = data.get("policy", data)
        cfg = cls()
        if "default_level" in pol:
            cfg.level = PolicyLevel(str(pol["default_level"]).lower())
        if "capabilities" in pol:
            cfg.capabilities = {str(k): str(v) for k, v in pol["capabilities"].items()}
        if "exec_allowlist" in pol:
            cfg.allowlist = list(pol["exec_allowlist"])
        if "exec_deny_patterns" in pol:
            cfg.denylist = list(pol["exec_deny_patterns"])
        if "fs_roots" in pol:
            cfg.fs_roots = list(pol["fs_roots"])
        if "env_allowlist" in pol:
            cfg.env_allowlist = list(pol["env_allowlist"])
        if "fs_delete_mode" in pol:
            cfg.fs_delete_mode = str(pol["fs_delete_mode"])
        limits = pol.get("limits", {})
        cfg.max_output_bytes = int(limits.get("max_output_bytes", cfg.max_output_bytes))
        cfg.max_timeout_ms = int(limits.get("max_timeout_ms", cfg.max_timeout_ms))
        cfg.max_concurrent_calls = int(limits.get("max_concurrent_calls", cfg.max_concurrent_calls))
        cfg.approval_ttl_sec = int(limits.get("approval_ttl_sec", cfg.approval_ttl_sec))
        audit = pol.get("audit", {})
        cfg.audit_log_file = audit.get("log_file")
        cfg.power_audit_log_file = audit.get("power_log_file")
        cfg.redact = bool(audit.get("redact", True))
        cfg.retention_days = int(audit.get("retention_days", 180))
        perms = pol.get("permissions", {})
        if perms:
            cfg.permissions = CapabilityPermissions(**{
                k: bool(v) for k, v in perms.items() if k in CapabilityPermissions().as_dict()
            })
        power_perms = pol.get("power_permissions", {})
        if power_perms:
            cfg.power_permissions = CapabilityPermissions(**{
                k: bool(v) for k, v in power_perms.items() if k in CapabilityPermissions().as_dict()
            })
        return cfg

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value,
            "allowlist": self.allowlist,
            "denylist": self.denylist,
            "fs_roots": self.fs_roots,
            "max_output_bytes": self.max_output_bytes,
            "max_timeout_ms": self.max_timeout_ms,
            "approval_ttl_sec": self.approval_ttl_sec,
            "max_concurrent_calls": self.max_concurrent_calls,
            "env_allowlist": self.env_allowlist,
            "fs_delete_mode": self.fs_delete_mode,
            "capabilities": self.capabilities,
            "permissions": self.permissions.as_dict(),
            "power_permissions": self.power_permissions.as_dict(),
            "redact": self.redact,
            "retention_days": self.retention_days,
        }

    def capability_decision(self, tool: str) -> str | None:
        if tool in self.capabilities:
            return self.capabilities[tool]
        if TOOL_PERMISSION.get(tool) == "power" and "power.*" in self.capabilities:
            return self.capabilities["power.*"]
        for pattern, decision in self.capabilities.items():
            if "*" in pattern and fnmatch.fnmatch(tool, pattern):
                return decision
        return None

    def allows_command(self, command: str, explicit_allow: bool = False) -> tuple[bool, str]:
        cmd = command.strip()
        normalized = _normalize_command(cmd)
        candidates = {cmd.lower(), normalized}
        for pattern in self.denylist:
            pat = pattern.lower()
            if any(fnmatch.fnmatch(candidate, pat) for candidate in candidates):
                return False, f"command matches deny pattern: {pattern}"
        if self.level == PolicyLevel.AUTONOMOUS and not explicit_allow:
            for pattern in self.allowlist:
                pat = pattern.lower()
                if any(fnmatch.fnmatch(candidate, pat) for candidate in candidates):
                    return True, "allowlist match"
            return False, "command not in autonomous allowlist"
        return True, "policy supervised"

    def filter_env(self, env: dict[str, str] | None) -> dict[str, str]:
        """Environment variable whitelist to prevent secret injection into child processes."""
        if not env:
            return {}
        allowed = {}
        for key, value in env.items():
            if any(fnmatch.fnmatch(key.upper(), pat.upper()) for pat in self.env_allowlist):
                allowed[str(key)] = str(value)
        return allowed

    def allows_path(self, path: str) -> tuple[bool, str]:
        resolved = Path(path).expanduser().resolve()
        if is_protected_path(resolved):
            return False, "access to OmniLink secret/control directory is forbidden"
        if is_sensitive_path(resolved):
            return False, "access to credential stores and shell startup files is forbidden"
        if not self.fs_roots:
            return True, "no path sandbox configured"
        for root in self.fs_roots:
            try:
                resolved.relative_to(Path(root).expanduser().resolve())
                return True, "within sandbox"
            except ValueError:
                continue
        return False, f"path outside sandbox roots: {self.fs_roots}"

    @staticmethod
    def command_touches_protected(command: str) -> bool:
        """Block shell/argv invocations that reference controller secrets.

        Check both POSIX and Windows separators so the guard works on every host,
        not only when the protected directory itself uses backslashes.
        """
        base = str(protected_dir()).lower()
        lowered = command.lower()
        variants = {
            base, base.replace("/", "\\"), base.replace("\\", "/"),
            "~/.omnilink", "~\\.omnilink", ".omnilink/", ".omnilink\\",
        }
        if any(v in lowered for v in variants):
            return True
        return any(name in lowered for name in SENSITIVE_BASENAMES)


@dataclass
class PendingApproval:
    approval_id: str
    tool: str
    device_id: str
    summary: str
    signature: str
    expires_at: float
    decision: str | None = None


@dataclass
class PolicyDecision:
    decision: str                    # allow | deny | approval_required
    reason: str
    risk: Risk
    error_code: str | None = None    # policy_denied | unsupported | permission_denied | ...


def action_signature(tool: str, device_id: str, arguments: dict[str, Any]) -> str:
    payload = json.dumps({"tool": tool, "device": device_id, "args": arguments}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class PolicyEngine:
    _SHARED_LOCK = threading.Lock()

    def __init__(
        self, config: PolicyConfig | None = None, approval_token: str | None = None,
        pending_file: str | Path | None = None,
    ) -> None:
        self.config = config or PolicyConfig()
        # Human-held token; never exposed through MCP tools.
        self.approval_token = approval_token or secrets.token_urlsafe(32)
        self.pending: dict[str, PendingApproval] = {}
        # Approved action signatures allow a single retry of the exact same action.
        self.approved: dict[str, float] = {}
        # Shared approval queue in the protected ~/.omnilink directory so GUI/CLI
        # humans can approve actions requested by an MCP server in another process.
        self.pending_file = Path(pending_file) if pending_file is not None else PENDING_APPROVALS_FILE

    @contextlib.contextmanager
    def _shared_lock(self):
        """Best-effort cross-process advisory lock; atomic replace still protects readers."""
        lock_path = self.pending_file.with_name(self.pending_file.name + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(lock_path),
                     os.O_CREAT | os.O_RDWR | getattr(os, "O_BINARY", 0), 0o600)
        locked = False
        try:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_EX)
                locked = True
            except OSError:
                # Lock acquisition failed (e.g. unsupported filesystem); atomic
                # write still avoids torn reads, so continue with the in-process lock.
                pass
            yield
        finally:
            if locked:
                try:
                    if os.name == "nt":
                        import msvcrt
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)

    def _read_shared(self) -> dict[str, Any]:
        try:
            data = json.loads(self.pending_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {"pending": data.get("pending") or {}, "approved": data.get("approved") or {}}
        except (OSError, ValueError):
            pass
        return {"pending": {}, "approved": {}}

    def _write_shared_unlocked(self, data: dict[str, Any]) -> None:
        self.pending_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.pending_file.with_name(
            f"{self.pending_file.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        payload = json.dumps(data, ensure_ascii=False)
        try:
            tmp.write_text(payload, encoding="utf-8")
            for attempt in range(5):
                try:
                    os.replace(tmp, self.pending_file)
                    return
                except PermissionError:
                    if attempt == 4:
                        break
                    time.sleep(0.02)
            self.pending_file.write_text(payload, encoding="utf-8")
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def _write_shared(self, data: dict[str, Any]) -> None:
        with self._SHARED_LOCK, self._shared_lock():
            self._write_shared_unlocked(data)

    def _mutate_shared(self, apply) -> Any:
        """Read-modify-write under both in-process and cross-process locks."""
        with self._SHARED_LOCK, self._shared_lock():
            data = self._read_shared()
            result = apply(data)
            self._write_shared_unlocked(data)
            return result

    def _sync_shared(self) -> dict[str, Any]:
        """Refresh from the shared file; it is authoritative for one-time approvals."""
        data = self._read_shared()
        now = time.time()
        valid: dict[str, float] = {}
        for sig, exp in (data.get("approved") or {}).items():
            try:
                value = float(exp)
                if value > now:
                    valid[str(sig)] = value
            except (TypeError, ValueError):
                continue
        # Replacing (rather than merging) ensures an approval consumed in another
        # process cannot be replayed from this process's stale cache.
        self.approved = valid
        return data

    def pending_approvals(self) -> list[PendingApproval]:
        """Live, non-expired approvals visible to GUI and CLI in any process."""
        data = self._read_shared()
        now = time.time()
        out: list[PendingApproval] = []
        for aid, raw in list(data["pending"].items()):
            try:
                if float(raw.get("expires_at", 0)) <= now:
                    continue
                out.append(PendingApproval(
                    approval_id=str(raw["approval_id"]), tool=str(raw["tool"]),
                    device_id=str(raw["device_id"]), summary=str(raw.get("summary", "")),
                    signature=str(raw["signature"]), expires_at=float(raw["expires_at"]),
                ))
            except (KeyError, TypeError, ValueError):
                continue
        return sorted(out, key=lambda p: p.expires_at)

    def evaluate(self, tool: str, device_id: str, arguments: dict[str, Any]) -> tuple[str, str, Risk]:
        """Compatibility 3-tuple interface: (decision, reason, risk)."""
        d = self.evaluate_detailed(tool, device_id, arguments)
        return d.decision, d.reason, d.risk

    def evaluate_detailed(
        self,
        tool: str,
        device_id: str,
        arguments: dict[str, Any],
        device_capabilities: Any = None,
        device_permissions: Any = None,
    ) -> PolicyDecision:
        self._sync_shared()
        risk = TOOL_RISK.get(tool, Risk.WRITE)
        # batch risk = highest risk among its steps (MCP §2.5).
        if tool == "batch":
            step_risks = [TOOL_RISK.get(str((s or {}).get("tool") or (s or {}).get("name") or ""), Risk.WRITE)
                          for s in (arguments.get("steps") or [])]
            if step_risks:
                risk = max(step_risks, key=lambda r: {"read": 0, "write": 1, "dangerous": 2}[r.value])
        sig = action_signature(tool, device_id, arguments)
        # A prior human approval only waives the approval prompt for the exact same
        # action; it must never bypass a subsequent policy downgrade, permission
        # switch, deny pattern or path sandbox.
        previously_approved = False
        if sig in self.approved:
            if time.time() <= self.approved[sig]:
                previously_approved = True
            else:
                self.approved.pop(sig, None)

        # Device capability declaration & per-device permissions (技术方案 6.7 / §7).
        cap_name = TOOL_CAPABILITY.get(tool)
        if cap_name and device_capabilities is not None:
            if not getattr(device_capabilities, cap_name, True):
                return PolicyDecision("deny", f"device capability '{cap_name}' is false", risk, "unsupported")
        perm_name = TOOL_PERMISSION.get(tool)
        if perm_name:
            # Power operations have their own authorization switch (技术方案 §5.3).
            perm_source = self.config.power_permissions if perm_name == "power" else self.config.permissions
            if not getattr(perm_source, perm_name, True):
                return PolicyDecision("deny", f"policy permission '{perm_name}' is disabled", risk, "permission_denied")
            if device_permissions is not None and not getattr(device_permissions, perm_name, True):
                return PolicyDecision("deny", f"device permission '{perm_name}' is not granted", risk, "permission_denied")

        override = self.config.capability_decision(tool)
        if override == "deny":
            return PolicyDecision("deny", f"capability policy denies {tool}", risk, "policy_denied")
        if self.config.level == PolicyLevel.READONLY and risk != Risk.READ:
            return PolicyDecision("deny", f"readonly policy blocks {tool}", risk, "policy_denied")
        if tool == "fs_delete":
            if self.config.fs_delete_mode != "approval":
                return PolicyDecision("deny", "fs_delete is disabled by default", risk, "policy_denied")
        if tool == "exec_command":
            cmd = arguments.get("command", "")
            cmd_str = " ".join(str(x) for x in cmd) if isinstance(cmd, list) else str(cmd)
            if self.config.command_touches_protected(cmd_str):
                return PolicyDecision("deny", "command references protected OmniLink secrets", risk, "policy_denied")
            # An explicit `capabilities.exec_command: allow` overrides the autonomous allowlist
            # (but never the deny patterns) so the YAML capability switch stays authoritative.
            ok, reason = self.config.allows_command(cmd_str, explicit_allow=(override == "allow"))
            if not ok:
                return PolicyDecision("deny", reason, risk, "policy_denied")
            env = arguments.get("env")
            if isinstance(env, dict):
                filtered = self.config.filter_env(env)
                if set(filtered) != set(env):
                    return PolicyDecision("deny", "env contains non-whitelisted variables", risk, "policy_denied")
        for key in ("path", "src_path", "dst_path"):
            if tool.startswith("fs_") and arguments.get(key):
                ok, reason = self.config.allows_path(str(arguments[key]))
                if not ok:
                    return PolicyDecision("deny", reason, risk, "policy_denied")
        if tool == "clipboard_sync":
            # Pulling a clipboard from one device and pushing it to another exercises
            # two clipboard permissions; check both ends before any data moves.
            for side in ("src_device", "dst_device"):
                if arguments.get(side) is not None and not isinstance(arguments[side], str):
                    return PolicyDecision("deny", f"{side} must be a device_id string", risk, "policy_denied")
        # Power operations always require a second confirmation, even under `autonomous`
        # or an explicit `capabilities.shutdown: allow` (MCP §2.5 / 技术方案 §5.3).
        if previously_approved:
            # One-time approval for the exact action, still subject to every
            # deny check above (readonly, permissions, deny patterns, path sandbox).
            return PolicyDecision("allow", "previously approved by human", risk)
        if tool in ("shutdown", "reboot", "sleep"):
            return PolicyDecision("approval_required", "power operations always require secondary confirmation", risk)
        if override == "require_approval":
            return PolicyDecision("approval_required", "capability policy requires approval", risk)
        if override == "allow":
            return PolicyDecision("allow", "capability policy allow", risk)
        if risk == Risk.DANGEROUS and self.config.level == PolicyLevel.SUPERVISED:
            return PolicyDecision("approval_required", "human approval required under supervised policy", risk)
        return PolicyDecision("allow", f"policy {self.config.level.value}", risk)

    def create_approval(self, tool: str, device_id: str, summary: str, signature: str) -> PendingApproval:
        approval_id = "apr_" + secrets.token_urlsafe(12)
        item = PendingApproval(
            approval_id=approval_id,
            tool=tool,
            device_id=device_id,
            summary=summary,
            signature=signature,
            expires_at=time.time() + self.config.approval_ttl_sec,
        )
        def apply(data: dict[str, Any]) -> None:
            now = time.time()
            for aid, raw in list(data["pending"].items()):
                try:
                    if float(raw.get("expires_at", 0)) <= now:
                        data["pending"].pop(aid, None)
                except (TypeError, ValueError):
                    data["pending"].pop(aid, None)
            data["pending"][approval_id] = {
                "approval_id": approval_id, "tool": tool, "device_id": device_id,
                "summary": summary, "signature": signature, "expires_at": item.expires_at,
            }
        self._mutate_shared(apply)
        self.pending[approval_id] = item
        return item

    def resolve_approval(self, approval_id: str, decision: str, token: str) -> tuple[bool, str]:
        if not constant_time_eq(token, self.approval_token):
            return False, "invalid approval token"
        if decision not in ("approve", "deny"):
            return False, "decision must be approve or deny"
        outcome: list[str] = []

        def apply(data: dict[str, Any]) -> None:
            pend = data["pending"]
            raw = pend.get(approval_id)
            if raw is None and approval_id in self.pending:
                item = self.pending[approval_id]
                raw = {
                    "approval_id": item.approval_id, "tool": item.tool, "device_id": item.device_id,
                    "summary": item.summary, "signature": item.signature, "expires_at": item.expires_at,
                }
                pend[approval_id] = raw
            if not isinstance(raw, dict):
                outcome.append("unknown approval_id")
                return
            try:
                expires_at = float(raw.get("expires_at", 0))
            except (TypeError, ValueError):
                expires_at = 0.0
            if time.time() > expires_at:
                pend.pop(approval_id, None)
                outcome.append("approval expired")
                return
            pend.pop(approval_id, None)
            if decision == "approve":
                # One-time approval for the exact action; consumed on first successful retry.
                exp = time.time() + 60
                data["approved"][str(raw["signature"])] = exp
                self.approved[str(raw["signature"])] = exp
            outcome.append(decision)

        self._mutate_shared(apply)
        msg = outcome[0] if outcome else "unknown approval_id"
        if msg == decision:
            self.pending.pop(approval_id, None)
            return True, msg
        return False, msg

    def approve_signature(self, tool: str, device_id: str, arguments: dict[str, Any]) -> None:
        """Used by MRTR flow after verified human inputResponses."""
        sig = action_signature(tool, device_id, arguments)
        exp = time.time() + 60
        self.approved[sig] = exp
        self._mutate_shared(lambda data: data["approved"].__setitem__(sig, exp))

    def consume_approval(self, tool: str, device_id: str, arguments: dict[str, Any]) -> None:
        sig = action_signature(tool, device_id, arguments)
        self.approved.pop(sig, None)
        self._mutate_shared(lambda data: data["approved"].pop(sig, None))
