# OmniLink MCP 工具与权限设计（v0.2）

> 配套主方案 `docs/技术方案.md`。目标：让 AI Agent 通过 MCP 对 Win/macOS/Linux 电脑、Android/iOS 手机实现**真实完全控制**（OS 级模拟点击、Unicode 输入、受控命令执行、文件、电源），同时保持可审计、可审批、可撤销。
> 协议基线：**MCP 2026-07-28**（无状态 Streamable HTTP、MRTR 多轮请求、`elicitation/create` 表单审批），兼容 2025-11-25；使用官方 Rust SDK `rmcp`。

---

## 1. 统一约定

### 1.1 会话与句柄

- 无状态 HTTP 下，跨调用状态通过**显式句柄参数**传递（如 `session_id`、`task_id`），不依赖协议级 `Mcp-Session-Id`。
- 所有工具参数带 `device_id`；省略时取默认设备，但写操作必须解析到唯一设备，歧义时返回 `ambiguous_device`。
- 风险注解遵循 MCP 工具注解：`readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`。

### 1.2 坐标系统

| 参数 | 含义 |
|---|---|
| `x`, `y` | 逻辑像素坐标，原点为被控端主屏左上角；多屏时以 `display_index` 指定 |
| `x_norm`, `y_norm` | 归一化坐标 `0.0–1.0`，跨分辨率/DPI 稳定，推荐 AI 优先使用 |
| `scope` | `screen`（全屏）或 `window`（相对窗口客户区，配合 `window_id`） |

截图返回时附带 `viewport: {width, height, display_index, scale_factor}`，使模型可正确换算坐标。

### 1.3 标准返回结构

```json
{
  "ok": true,
  "device_id": "dev-win-01",
  "action": "click",
  "result": { "x": 412, "y": 288, "button": "left" },
  "evidence": {
    "focus_changed": true,
    "active_window": "Notepad",
    "ui_tree_diff": "Edit control focused",
    "screenshot": { "type": "image", "mimeType": "image/jpeg", "data": "..." }
  },
  "audit_id": "aud_01J...",
  "policy": "supervised",
  "duration_ms": 63
}
```

错误统一为 `{ok:false, error:{code, message, retryable, requires_approval}}`，常见码：`device_offline` / `unsupported` / `permission_denied` / `approval_required` / `timeout` / `uip_blocked` / `ambiguous_device`。

---

## 2. 工具清单

### 2.1 发现与连接

| 工具 | 关键参数 | 返回 | 注解 |
|---|---|---|---|
| `list_devices` | `filter`、`include_offline` | 设备数组：`id/name/os/link/online/capabilities`；链式下游带 `parent_id`/`chained` | readOnly |
| `refresh_devices` | `timeout_ms`、`include_offline`、`include_chained`、`max_depth` | 本机发现 + 级联刷新直接 Agent 及下游设备（深度默认 3、硬上限 4 跳） | readOnly |
| `list_topology` | — | 树形层级：主控端 → 直接 Agent → 其连接/下游的电脑与手机 | readOnly |
| `device_status` | `device_id` | 链路、延迟、电量、CPU/内存、当前权限、能力集（链式设备递归获取真实信息） | readOnly |
| `connect` | `device_id`、`prefer_link` | 会话句柄、实际链路、权限协商结果 | 非破坏 |
| `disconnect` | `session_id` | 断开结果 | 非破坏 |

**链式设备约定**：下游设备 ID 采用层级路径 `<agent_id>/<remote_device_id>`（可继续递归，如 `dev-B/dev-C/android-<serial>`）。调用任意工具时传完整 `device_id`，主控内核只把后半段路径交给第一跳已配对 Agent，再由其本机内核按同样规则逐跳转发；每一跳独立执行本机策略/能力检查与审计，远端的 `agent_url` 与令牌不会复制到上游。链式设备不持久化，重新 `refresh_devices` 会按上游报告增删；上游缺失返回 `chain_broken`，超过 6 段返回 `chain_too_deep`。

### 2.2 感知（让 AI 看得见、读得懂）

| 工具 | 关键参数 | 返回 | 平台底层 |
|---|---|---|---|
| `capture_screen` | `device_id`, `region`, `window_id`, `scale`, `format`(png/jpeg), `diff_from`(audit_id), `include_image` | MCP `ImageContent` + `viewport` + `sha256`；`diff_from` 时仅返回变化区域 | Win DXGI/WGC · macOS ScreenCaptureKit · Linux X11/PipeWire · Android MediaProjection/scrcpy · iOS CoreDevice |
| `get_ui_tree` | `device_id`, `window_id`, `max_depth`, `selector` | 结构化控件树：`{role, name, value, bounds, enabled, focused}` | Win UIAutomation · macOS AXUIElement · Linux AT-SPI/DBus · Android Accessibility · iOS 无（返回 `unsupported`） |
| `list_windows` | `device_id` | 窗口列表：`id/title/app/bounds/visible` | 各平台窗口枚举 API |
| `ocr` | `device_id`, `region`, `language` | 文本块 + 置信度 + 坐标框 | 本地 OCR（PaddleOCR/Tesseract），可离线运行 |
| `get_clipboard` | `device_id` | 文本/图片摘要 | 平台剪贴板 API |
| `get_device_info` | `device_id` | OS 版本、分辨率、DPI、网络、电池、进程数 | 平台系统信息 |

> **设计要点**：纯文本模型可以只用 `get_ui_tree` + `ocr` 完成定位，不需要视觉；多模态模型用 `capture_screen` 做视觉定位；`diff_from` 与 `scale` 控制 token 消耗。

### 2.3 输入（真实 OS 级模拟点击/输入）

| 工具 | 关键参数 | 返回证据 | 平台底层 |
|---|---|---|---|
| `click` | `device_id`, `x`/`x_norm`, `y`/`y_norm`, `button`(left/right/middle), `click_count`, `display_index`, `window_id` | 焦点变化、窗口标题、可选 UI 树差异 | Win `SendInput` · macOS `CGEventPost` · Linux `XTest`/`uinput` · Android `adb input`/HID · iOS CoreDevice HID |
| `move` | `device_id`, `x`, `y`, `absolute` | 指针位置 | 同上 |
| `drag` | `device_id`, `from`, `to`, `duration_ms`, `button` | 起点/终点、耗时 | 同上 |
| `scroll` | `device_id`, `x`, `y`, `delta_x`, `delta_y`, `steps` | 滚动量 | 同上 |
| `type_text` | `device_id`, `text`, `mode`(unicode/paste), `delay_ms` | 实际输入长度、目标控件 | Win `KEYEVENTF_UNICODE`/剪贴板粘贴 · macOS `CGEventKeyboardSetUnicodeString` · Linux `uinput`/XTest · Android `adb input text`/HID · iOS HID |
| `key` | `device_id`, `keys`(如 `["Ctrl","Shift","P"]`), `hold_ms` | 按键序列 | 同上，跨平台键名映射表 |
| `hotkey` | `device_id`, `combo`(如 `Alt+Tab`, `Cmd+Space`) | 组合键结果 | 同上 |
| `tap` / `swipe` | `device_id`, `x`, `y`, `end_x`, `end_y`, `duration_ms` | 手势结果 | Android/iOS 触控注入；桌面端映射为点击/拖拽 |
| `set_clipboard` | `device_id`, `text` 或 `image` | 写入确认 | 平台剪贴板 API |

**关键工程问题与处理**：
- **中文/Unicode**：不走虚拟键码映射，优先 Unicode 事件或剪贴板粘贴，避免键盘布局差异导致乱码。
- **Windows UIPI / UAC**：Agent 以系统服务运行；对高完整性窗口需同权限级别或 UIAccess；安全桌面（UAC 弹窗）需服务会话注入，失败返回 `uip_blocked` 而非静默失败。
- **macOS TCC**：辅助功能与屏幕录制权限分开检测，缺权限返回明确引导提示。
- **Wayland**：不能注入 X11 事件，统一通过 `uinput` 虚拟输入设备；需用户在 `input` 组。
- **焦点与多屏**：每次点击前可选 `activate_window`，避免窗口失焦导致点错；返回 `active_window` 供模型校验。

### 2.4 命令与文件

| 工具 | 关键参数 | 返回 | 风险 |
|---|---|---|---|
| `exec_command` | `device_id`, `command`(argv 数组或 shell 字符串), `shell`(powershell/bash/zsh/cmd), `cwd`, `timeout_ms`, `env`, `capture_output` | `{exit_code, stdout, stderr, duration_ms, timed_out, audit_id}` | 高危，受策略+审批 |
| `fs_list` | `device_id`, `path`, `recursive` | 条目列表 | readOnly（受路径白名单） |
| `fs_read` | `device_id`, `path`, `max_bytes`, `encoding` | 文本或 base64 | readOnly，输出脱敏 |
| `fs_write` | `device_id`, `path`, `content`, `create_backup` | 写入字节数、备份路径 | 破坏性，审批 |
| `fs_transfer` | `src_device`, `dst_device`, `src_path`, `dst_path`, `direction` | 传输进度/校验和 | 非破坏，受路径策略 |
| `fs_delete` | `device_id`, `path`, `recursive` | 删除清单 | 破坏性，始终审批 |

**命令执行安全管线**：
1. 策略检查：`readonly` 拒绝；`supervised` 走审批；`autonomous` 检查白名单与危险模式黑名单（`rm -rf /`、`format`、`del /S /Q`、凭据读取等，注意与本项目的个人文件安全规则一致）。
2. 参数化执行：优先 argv 数组，避免字符串拼接注入；shell 模式需要显式开关。
3. 资源约束：作业对象 / cgroup / 子进程树终止、`timeout_ms` 上限、输出大小上限、环境变量白名单。
4. 输出脱敏：匹配并遮蔽 API Key、Token、密码、私钥片段后再进入模型上下文。
5. 审计：完整记录命令、退出码、耗时、Agent 身份，支持按 `audit_id` 撤销会话链。

**平台限制**：iOS 非越狱设备不提供 `exec_command`，`device_status.capabilities` 中声明 `exec: false`，调用直接返回结构化 `unsupported`。

### 2.5 电源与编排

| 工具 | 关键参数 | 返回 | 风险 |
|---|---|---|---|
| `wake` | `device_id`, `verify_timeout_ms` | 发送结果 + 心跳确认结果（不谎报成功） | 中 |
| `shutdown` / `reboot` / `sleep` | `device_id`, `delay_sec`, `reason` | 命令已送达 + 延迟取消句柄 | 高危，始终审批 |
| `wait_for` | `device_id`, `condition`(`window`/`ocr_text`/`process`/`pixel`/`ui_element`), `timeout_ms`, `interval_ms` | 命中结果或结构化超时 | readOnly |
| `assert` | `device_id`, `condition` | 断言通过/失败详情 | readOnly |
| `batch` | `device_id`, `steps`(工具调用数组), `stop_on_error` | 每步结果 + 已完成步骤 | 按步骤最高风险 |
| `cancel_task` | `task_id` | 取消状态 | 非破坏 |

---

## 3. 策略配置示例

```yaml
policy:
  default_level: supervised          # readonly | supervised | autonomous
  capabilities:
    capture_screen: allow
    ui_tree: allow
    click: allow                      # 自动放行（受设备授权范围限制）
    type_text: allow
    key: allow
    exec_command: require_approval    # 需 MRTR elicitation 人工确认
    fs_write: require_approval
    fs_delete: deny                   # 默认禁止
    power.*: require_approval
  exec_allowlist:                     # autonomous 模式下才生效
    - "git status"
    - "git log --oneline -n *"
    - "systemctl status *"
    - "Get-Process *"
  exec_deny_patterns:
    - "rm -rf /*"
    - "format *"
    - "*\\.ssh\\*"
    - "*credentials*"
  limits:
    max_output_bytes: 65536
    max_timeout_ms: 120000
    max_concurrent_calls: 4
  audit:
    log_file: "~/.omnilink/audit.jsonl"
    redact: true
    retention_days: 180
```

---

## 4. 审批流程（MCP MRTR）

`supervised` 或 `autonomous` 命中需审批操作时，服务端**不直接执行**，而是返回 `resultType: "input_required"`：

```json
{
  "resultType": "input_required",
  "requestState": "<HMAC 签名的有状态句柄>",
  "inputRequests": {
    "approval": {
      "method": "elicitation/create",
      "params": {
        "mode": "form",
        "message": "AI 请求在 dev-win-01 执行命令：Get-Process | Stop-Process -Name foo",
        "requestedSchema": {
          "type": "object",
          "properties": {
            "decision": { "type": "string", "enum": ["approve", "deny"] }
          },
          "required": ["decision"]
        }
      }
    }
  }
}
```

客户端携 `inputResponses` 重试原请求后执行；**客户端未声明 `elicitation.form` 能力时直接拒绝（fail-closed）**。`requestState` 使用 HMAC 签名并绑定 `audit_id` 与短过期时间，防止篡改与重放。

---

## 5. AI 使用示例（一次完整闭环）

用户："帮我检查 dev-win-01 上的 notepad 是否打开，把当前内容改成 Hello，然后告诉我进程数"

1. `list_windows(device_id="dev-win-01")` → 找到 `Notepad` 窗口 `win_42`
2. `get_ui_tree(device_id="dev-win-01", window_id="win_42")` → 定位 `Edit` 控件 `bounds`
3. `click(device_id="dev-win-01", x_norm=..., y_norm=..., window_id="win_42")` → 返回 `focus_changed: true`
4. `hotkey(device_id="dev-win-01", combo="Ctrl+A")`
5. `type_text(device_id="dev-win-01", text="Hello", mode="unicode")`
6. `capture_screen(device_id="dev-win-01", window_id="win_42", diff_from=<上一步 audit_id>)` → 验证画面
7. `exec_command(device_id="dev-win-01", command="Get-Process | Measure-Object")` → 触发 MRTR 审批 → 人确认 → 返回进程数

全程写入同一 `task_id`，任一失败可由 `cancel_task` 停止并回放审计日志。

---

## 6. 部署与客户端配置

**本机 stdio（Claude Desktop / Codex / Cursor 等）**：
```json
{
  "mcpServers": {
    "omnilink": {
      "command": "omnilink-mcp",
      "args": ["--stdio", "--device", "dev-win-01"]
    }
  }
}
```

**远程 Streamable HTTP（无头守护进程）**：
- 端点 `POST /mcp`，必须带 `MCP-Protocol-Version: 2026-07-28`、`Mcp-Method`、`Mcp-Name`、`Accept: application/json, text/event-stream` 与 `Authorization: Bearer <token>`；
- 本地默认只绑 `127.0.0.1`；跨网访问需显式开启 + TLS 反向代理 + 网络 ACL；
- 校验 `Origin` 防 DNS rebinding，限制请求体 ≤1 MiB、并发 ≤4。
