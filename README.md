# OmniLink

[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#平台交付形态)

跨设备统一控制平台：**一台 Win/macOS/Linux 电脑 → 控制 Win/macOS/Linux 电脑 + Android/iOS 手机**，覆盖有网、远程、离线直连，提供 **GUI 图形界面**、**AI MCP 无界面** 与 **`omnilink-cli` 命令行**三种前端，共用同一套 `CapabilityKernel`（能力不分叉）。

当前版本 0.3.0，仓库地址 <https://github.com/A-A-RON01/ALink>。**已提供 Windows x64 独立 exe（`dist/`），Linux 与 macOS 需在各自系统上打包运行。** 详细设计见 `docs/技术方案.md`、`docs/MCP工具与权限设计.md`，逐项需求对照见 `docs/需求核对清单.md`，安全审计见 `docs/安全审计与功能说明.md`。

### 多语言支持

界面与提示支持 **简体中文（zh-CN）、English（en）、日本語（ja）**，覆盖 GUI 全部文案、CLI 帮助、Agent / Relay / MCP 启动信息、错误处理建议与诊断提示。语言按以下优先级自动选择：

1. `--lang zh-CN|en|ja`（GUI / CLI / MCP / Agent / Relay 均支持）
2. 环境变量 `OMNILINK_LANG`
3. `~/.omnilink/settings.json` 中保存的选择（GUI 右上角语言菜单实时切换并持久化；CLI：`omnilink-cli lang en`）
4. 系统区域设置；无法识别时回退英文

新增语言只需在 `omnilink/i18n/locales/` 下添加一个定义 `NAME` 与 `MESSAGES` 的词典模块并登记到 `SUPPORTED`，测试会强制校验词典完整性。

### 实用功能

| 功能 | MCP 工具 | CLI | 说明 |
|---|---|---|---|
| 健康巡检 | `health_check` | `omnilink-cli health [--no-procs]` | CPU / 内存 / 交换 / 磁盘 / 电量 / 温度 / 运行时长与占用最高的进程，输出告警与 0–100 健康评分；Android 走 `dumpsys` |
| 屏幕录制 | `screen_record` | `omnilink-cli record --duration 5 --fps 2 --scale 0.5 [--format gif\|mp4]` | 最长 60 秒、≤5 fps、≤150 帧，保存到 `~/.omnilink/recordings/`；GIF 内置，MP4 需 ffmpeg；返回变化帧数与首帧预览 |
| 桌面通知 | `notify` | `omnilink-cli notify "编译完成"` | 在被控设备上弹出系统原生通知（自动消失），用于提醒现场的人 |
| 锁定屏幕 | `lock_screen` | `omnilink-cli lock` | 锁定被控工作站（不注销、不休眠），受 `power` 权限开关控制 |
| 剪贴板同步 | `clipboard_sync` | `omnilink-cli clip-sync <src_device> <dst_device>` | 一次调用把剪贴板文本从一台设备送到另一台，两端分别做权限检查 |
| 跨设备文件传输 | `fs_transfer`（新增 `src_device/dst_device/direction`） | `omnilink-cli fs transfer <本地路径> --dst <远端路径> --dst-device <id> [--direction download]` | 控制端与 Agent 之间上传 / 下载，SHA-256 校验，单文件上限 12 MiB；内部原语 `fs_put/fs_fetch` 仅允许已配对 Agent 经签名 RPC 调用，不暴露给 MCP |
| 环境诊断 | — | `omnilink-cli doctor` | 检查 Python / tkinter / OCR / mcp / adb / scrcpy / ffmpeg / iOS 工具、配置目录可写性、系统代理与 `OMNILINK_*` 开关，并给出本地化的修复建议（GUI：「环境诊断」按钮） |

其它体验改进：错误结果附带本地化 `hint`（“下一步该怎么做”）；命令输出自动识别 UTF-8 / 本地代码页，中文 Windows 下 cmd 输出不再乱码；Agent RPC、配对与 Wake Relay 请求**绕过系统代理直连**（桌面代理不会截获局域网令牌）；GUI 首次启动显示三步上手引导，并提供可滚动的结果查看器。

### 平台交付形态

PyInstaller 不支持跨操作系统交叉编译，Windows 的 `.exe` 无法在 Linux/macOS 直接运行。三个平台的原生交付方式：

| 平台 | 当前交付 | 运行时是否需要 Python | 如何获得 |
|---|---|---|---|
| **Windows x64** | `dist/*.exe`（已构建并实测） | **不需要** | 直接复制运行五个 exe |
| **Linux x86_64 / ARM64** | 源码已跨平台；本机 WSL 被安全策略禁用，未在本机生成 ELF 二进制 | 用 `build_unix.sh` 打包为原生二进制后**不需要**系统 Python；直接跑源码才需要 | 在目标 Linux 执行 `./build_unix.sh`；或直接源码运行（需系统 Python 3.10+） |
| **macOS Intel / Apple Silicon** | 源码跨平台；未在 macOS 环境构建 `.app`/二进制 | 同上：打包为原生文件后**不需要** Python | 在 macOS 执行 `./build_unix.sh`；或直接源码运行 |

关键规则：**在哪个系统上打包，产物就只能在哪个系统运行**（Linux 还会受 glibc 版本影响，建议在目标发行版或用容器打包）。

## 安装 / 运行文件

独立 exe（`dist/`，双击或命令行直接运行）：

| 文件 | 用途 |
|---|---|
| `dist/OmniLinkGUI.exe` | GUI 图形界面（无控制台窗口） |
| `dist/omnilink-cli.exe` | 命令行控制 |
| `dist/omnilink-mcp.exe` | MCP stdio / Streamable HTTP 服务 |
| `dist/omnilink-agent.exe` | 被控端 Agent |
| `dist/omnilink-wake-relay.exe` | 常开 WoL Relay |

所有 exe 均为 onefile，约 123 MB，Windows x64，内置 Python 3.12 + Tk 8.6 + 全部依赖。**使用这些 exe 不需要 Python。**
onefile 首次启动需要将内置运行时解压到临时目录（实测 GUI 约 11 秒出现窗口），属正常现象，请勿误判为无响应。

仅在需要重新构建 Windows exe 时才需要 Python 3.12 与 PyInstaller：

```powershell
py -3 -m pip install -e . pyinstaller -i https://mirrors.aliyun.com/pypi/simple/
py -3 build_exe.py
```

Linux / macOS 原生二进制构建（在目标系统上执行；`build_unix.sh` 会自动建隔离虚拟环境）：

```bash
# Linux（先装 tkinter 与基础编译/系统包）
sudo apt-get update && sudo apt-get install -y python3-tk python3-venv build-essential
chmod +x build_unix.sh
./build_unix.sh
# 产物：dist/OmniLinkGUI、dist/omnilink-cli、dist/omnilink-mcp、dist/omnilink-agent、dist/omnilink-wake-relay

# macOS（官方 Python 3 已自带 Tk）
chmod +x build_unix.sh
./build_unix.sh
# 产物：dist/ 下的原生可执行文件；GUI 使用 windowed 模式时会生成 .app
```

也可以直接源码运行（Linux/macOS 需系统 Python 3.10+，依赖已包含在 `pyproject.toml`）：

```bash
python3 -m pip install -e .
python3 -m omnilink.gui            # GUI（Linux 需 python3-tk；macOS 需屏幕录制/辅助功能权限）
python3 -m omnilink.mcp_server --transport stdio
```

## 快速开始

### 模式 A：GUI 图形界面

GUI 已打包为独立 exe，无需 Python：

```powershell
# 方式一：双击项目根目录的 start-gui.cmd
# 方式二：直接运行
.\dist\OmniLinkGUI.exe
```

- **设备与链式拓扑树**：按父子层级展示本地/局域网/USB/链式下游设备（在线离线着色、搜索筛选、链式深度 1–5 可调），右侧显示设备 ID / 链路 / 地址 / 延迟 / 能力 / 权限；按设备 ID 选中，不会因刷新顺序变化而错位
- **画面与输入**：实时截图预览（预览上点击即注入真实 OS 鼠标点击，支持左键/右键/双击/仅移动、实时坐标换算）、OCR、窗口列表、UI 树、文字输入与快捷键
- **快捷操作**：受策略约束的命令执行与输出、剪贴板读写、文件列出/读取、WoL 唤醒与重启/关机/休眠/取消排程
- **审批中心**：与 MCP / CLI 共享 `~/.omnilink/pending_approvals.json` 待审批队列，显示工具、设备、摘要与剩余有效期，支持单选/多选批准、拒绝、全部拒绝；令牌默认读取本机 `~/.omnilink/approval_token`
- **PIN 配对**：生成一次性配对码，或填写被控端 Agent URL / `pairing_token` / PIN 完成配对并直接刷新设备列表
- 顶部 AI 状态条：**AI 空闲 / AI 控制中 / 已暂停 / 已被人工终止**；按钮 **暂停 MCP / 恢复 MCP / 终止 MCP**（与 MCP 进程共享状态）
- **审计流水**页：支持按「全部 / 需审批 / 失败 / 危险操作」筛选；耗时操作全部在后台线程执行，结果经主线程队列渲染

### 模式 B：MCP 无界面（AI 完全控制）

```powershell
.\dist\omnilink-mcp.exe --transport stdio                         # 默认 supervised
.\dist\omnilink-mcp.exe --transport streamable-http --host 127.0.0.1 --port 8765
.\dist\omnilink-mcp.exe --stdio --device dev-win-01 --policy-file config\policy.example.yaml
```

MCP 客户端配置（Claude Desktop / Codex / Cursor 等）：

```json
{
  "mcpServers": {
    "omnilink": {
      "command": "C:\\path\\to\\dist\\omnilink-mcp.exe",
      "args": ["--transport", "stdio"]
    }
  }
}
```

> 把 `command` 改为本机实际路径（Windows 下注意反斜杠转义）；已经 `pip install -e .` 的环境可直接写 `"command": "omnilink-mcp"`。

**审批令牌**：启动时打印到 stderr 并写入 `~/.omnilink/approval_token`（仅人类持有，不通过任何 MCP 工具暴露）。

**审批流程（MRTR）**：

- 连接协商为 `2026-07-28` 且客户端声明 `elicitation.form` 时，`exec_command`、`fs_write`、`fs_delete`(需开启)、`shutdown`/`reboot`/`sleep` 返回 `InputRequiredResult(input_requests={"approval": elicitation/create}, request_state=HMAC)`；客户端带 `inputResponses` 重试即放行，篡改 `requestState` 直接拒绝。
- 旧版客户端（如仅协商到 `2025-11-25`）**fail-closed**：返回 `permission_denied` + `requires_approval: true` + `approval_id`，不会返回其无法解析的 `input_required`。人用本地令牌 `approve_action(approval_id, "approve", token)` 或 `.\dist\omnilink-cli.exe approve <id> approve` 批准后 AI 重试即可（一次性动作签名）。
- 需要无人值守时由人显式 `set_policy("autonomous", approval_token)`；`autonomous` 下命令仍受 `exec_allowlist` 与 `exec_deny_patterns` 约束，电源操作仍需二次确认。

**HTTP 安全基线**（`--transport streamable-http`）：Bearer Token（256-bit，来自 `OMNILINK_MCP_TOKEN` 或 `~/.omnilink/http_token`，删除文件即轮换）、`Origin` 同源校验防 DNS rebinding、请求体 ≤1 MiB（分块请求直接拒绝）、并发 ≤4、`MCP-Protocol-Version` 白名单校验；默认只监听 `127.0.0.1`，跨网请加 TLS 反向代理 + VPN。

### 模式 C：CLI 命令行

以下命令在项目根目录执行，`.\dist\omnilink-cli.exe` 即独立 exe（可用 PowerShell 变量 `$CLI = ".\dist\omnilink-cli.exe"` 简写）：

```powershell
.\dist\omnilink-cli.exe devices                       # 列出设备
.\dist\omnilink-cli.exe connect dev-win-01 --prefer-link lan
.\dist\omnilink-cli.exe status --device dev-win-01
.\dist\omnilink-cli.exe capture --out shot.jpg --scale 0.5
.\dist\omnilink-cli.exe ocr --language auto
.\dist\omnilink-cli.exe click --x-norm 0.5 --y-norm 0.3
.\dist\omnilink-cli.exe type "你好，世界" --mode paste
.\dist\omnilink-cli.exe exec "echo hi" --shell cmd
.\dist\omnilink-cli.exe fs list . --recursive
.\dist\omnilink-cli.exe wake --mac AA:BB:CC:DD:EE:FF --relay-url http://relay:8766 --relay-token "$TOKEN"
.\dist\omnilink-cli.exe power shutdown --delay 60
.\dist\omnilink-cli.exe approve apr_xxx approve --token "$TOKEN"
.\dist\omnilink-cli.exe policy readonly
.\dist\omnilink-cli.exe engine detect
.\dist\omnilink-cli.exe audit
```

被控端与 Relay 推荐直接用专用 exe：

```powershell
.\dist\omnilink-agent.exe --port 8767
.\dist\omnilink-wake-relay.exe --token "relay-secret" --host 127.0.0.1 --port 8766
```

### 被控端 Agent（跨设备 / 远程控制）

在被控端运行独立 exe（复制到目标机器即可，无需 Python）：

```powershell
.\dist\omnilink-agent.exe --port 8767 --level supervised --policy-file config\policy.example.yaml
```

跨网需要监听所有网卡时追加 `--expose`，并配合 VPN/Tailscale/WireGuard 与网络 ACL，不要直接暴露公网。

- 首次启动用 Ed25519 生成设备身份（`~/.omnilink/identity.pem`），`device_id = dev-<sha256(公钥)前12位>`，并打印 6 位一次性配对 PIN
- 控制端：`.\dist\omnilink-cli.exe pair http://127.0.0.1:8767 PAIRING_TOKEN PIN --name remote-pc`（`PAIRING_TOKEN`/`PIN` 为被控端控制台打印的两个值），或 MCP `pair_device(agent_url=..., pairing_token=..., pin=..., peer_hint=...)`；成功后写入 `~/.omnilink/devices.json`，通道令牌仅保存在本地注册表，不返回给 AI
- Agent 端点：`GET /health`（设备/公钥/策略/能力/主机指标）、`POST /pair`（PIN 换通道密钥）、`POST /rpc`（Bearer + 时间戳/一次性 nonce 的 HMAC-SHA256 签名，5 分钟时间窗、10 分钟重放缓存，重放直接 401）
- PIN 配对同一令牌最多 5 次错误尝试，超出即失效，防止暴力枚举 6 位 PIN
- Agent 请求体上限 20 MiB，非法/分块 `Content-Length` 直接拒绝（400/413）
- 远端**禁止**调用控制端专属工具：`set_policy / approve_action / pause_mcp / resume_mcp / stop_mcp / reset_mcp / pair_device / register_device` 等，返回 `permission_denied`
- 鉴权失败返回 `unauthorized`；链路优选 `USB → LAN/VPN（ts.net、100.64-127.x 等）→ P2P → Relay`

## 完全控制能力（53 个 MCP 工具）

- **发现与连接**：`list_devices`、`refresh_devices`（支持 `include_chained/max_depth` 级联发现）、`list_topology`、`device_status`、`connect`、`disconnect`、`pair_device`（传 `agent_url/pairing_token/pin` 完成配对；不传则签发本地 PIN）
- **感知**：`capture_screen`（区域/窗口/缩放/差异帧 `diff_from`）、`screen_record`、`list_windows`、`get_active_window`、`get_ui_tree`、`get_window_tree`、`ocr`（离线 RapidOCR，回退 Tesseract）、`get_clipboard`、`get_device_info`、`health_check`
- **输入**：`click`、`double_click`、`right_click`、`move`、`drag`、`scroll`、`type_text`（Unicode / 剪贴板粘贴）、`key`、`hotkey`、`tap`、`swipe`、`set_clipboard`（文本/图片）、`clipboard_sync`
- **命令与文件**：`exec_command`（argv 或 shell，白/黑名单、env 白名单、超时、进程树终止、输出截断脱敏）、`fs_list`、`fs_read`、`fs_write`、`fs_transfer`（本地或跨设备，sha256 校验）、`fs_delete`
- **现场交互与电源**：`notify`、`lock_screen`、`wake`（WoL + Wake Relay + 心跳诚实确认）、`shutdown`、`reboot`、`sleep`（延迟取消句柄）
- **编排**：`get_control_state`、`wait_for`、`assert`、`assert_condition`、`batch`、`cancel_task`、`audit_recent`
- **策略与引擎**：`approve_action`、`set_policy`、`detect_engines`、`launch_engine`

> `pause_mcp / resume_mcp / stop_mcp / reset_mcp` 由 GUI 直接调用共享的 `ControlState`，**不暴露给 AI 的 MCP 工具集**，避免 AI 自我恢复被人工终止的控制。`get_control_state` 在被暂停/终止后仍可读取，便于客户端解释失败原因。

所有工具统一返回 `{ok, device_id, action, result, evidence, audit_id, policy, duration_ms}`，错误为 `{ok:false, error:{code, message, retryable, requires_approval, hint}}`（`device_offline / unsupported / permission_denied / approval_required / timeout / uip_blocked / ambiguous_device / policy_denied` 等；`hint` 为当前语言的下一步建议）。

## 策略配置

见 `config/policy.example.yaml`，支持 `default_level`、`capabilities`（`allow / require_approval / deny`，支持 `power.*` 通配）、`permissions`（`view/input/clipboard/file/audio/shell/power`）、`exec_allowlist`、`exec_deny_patterns`、`env_allowlist`、`fs_roots`、`fs_delete_mode`、`limits`、`audit`：

```bash
.\dist\omnilink-mcp.exe --stdio --policy-file config\policy.example.yaml
```

- 显式 `capabilities.<tool>: allow` 优先于 `autonomous` 命令白名单，但**永不超过** `exec_deny_patterns`、只读策略与设备能力/权限检查
- `fs_delete` 默认禁用，`fs_delete_mode: approval` 后才走人工审批；另对用户主目录/桌面/下载/文档根目录做额外保护
- `fs_*` 工具对凭据目录（`.ssh / .gnupg / .omnilink / .aws / .kube / .docker`，任意位置）与用户主目录下的 shell 启动文件、`.gitconfig / .netrc` 一律拒绝读写，即使未配置 `fs_roots`
- Agent 的 `/health` 未签名时只返回配对所需的 `device_id / public_key`；主机信息、策略与权限仅在签名请求下返回；MCP 启动时默认不再把人类审批令牌打印到 stderr（需 `--show-token`）

## 集成的开源引擎

| 引擎 | 用途 | 许可证 | 安装 |
|---|---|---|---|
| RustDesk | 桌面/Android 远程控制 + 自托管 `hbbs/hbbr` + LAN 发现 + WoL | AGPL-3.0 | https://rustdeskapp.com/download/ |
| scrcpy | Android USB/TCP 镜像与 HID 控制，免 root 免装 App | Apache-2.0 | https://github.com/Genymobile/scrcpy |
| MirrOS | iOS 17.4+ USB/局域网 CoreDevice 镜像与 HID 控制 | MIT | https://github.com/Cristiant2608/MirrOS |
| Sunshine | 可选 4K120 低延迟串流 | GPL-3.0 | https://sunshine.lizardbyte.dev/ |
| Wake Relay | 常开二层 WoL 中继 + 心跳确认 | MIT（内置） | `dist\omnilink-wake-relay.exe`（环境变量 `OMNILINK_RELAY_TOKEN/HOST/PORT`） |

在目标每个局域网部署一台常开 Wake Relay（树莓派/NAS/路由器），加入 Tailscale/WireGuard，即可实现跨互联网开机。Relay 与 Agent 均支持 Bearer 鉴权。

## 离线直连（无路由器、无外网）

- **PC↔PC**：雷电/USB4 直连（OS 原生 P2P 网卡，20–40Gbps）、网线直连、USB-C 转 RJ45 + 网线、双 USB-A 专用联网线（带桥接芯片，约 100Mbps，需驱动）
- **PC↔手机**：Android 走 ADB/scrcpy；iPhone 17.4+ 走 usbmuxd/CoreDevice
- 上述网卡类链路统一通过 `refresh_devices()` 的 UDP 广播发现（端口 `21120/UDP`），复用同一套 LAN 协议栈

## 链式管理（多跳控制：电脑 → 被控电脑 → 其手机 / 下游 Agent）

主控端不仅可以控制直接配对的电脑，还能控制**被控电脑上连接的手机**，或继续控制被控电脑下游的其它电脑，形成任意层级的链式管理（默认自动发现深度 3，硬上限 4 跳）：

- **级联发现**：`refresh_devices`（CLI：`omnilink-cli devices --refresh`，可加 `--no-chain`/`--max-depth N`）会请每个直接 Agent 先刷新本机 LAN/USB 设备，再递归同步其下游设备；设备以路径 ID 出现在列表中，例如：
  - `dev-B`：被控电脑 B 本身
  - `dev-B/android-<serial>`：B 的 USB 安卓手机
  - `dev-C` 为 B 的下游 Agent 时：`dev-B/dev-C`、`dev-B/dev-C/android-<serial>`
- **层级字段**：`list_devices` 中下游设备带 `parent_id`（紧邻上游的完整 ID）与 `chained: true`；`list_topology`（CLI：`omnilink-cli topology`）返回树形结构；GUI 以真实父子树形 `Treeview` 展示层级（可直接折叠/展开、按 ID 选中）。下游设备条目是**临时镜像**（不落盘，不保存下游 Agent 的凭据），由上游 Agent 拥有发现权，重新刷新会增删对齐
- **透明控制**：对任意链式设备直接用完整 `device_id` 调用全部工具（截图、点击、输入、ADB/CoreDevice 工具、`device_status` 等），主控端按路径 `A → B → C → 手机` 逐跳转发；`device_status` 也支持递归获取下游真实信息
- **安全**：每一跳都会执行本机日志、自己的策略与权限（如 B 设为 `readonly` 时，即使主控端允许，对 B 手机的点击也会被 B 拒绝为 `policy_denied`）；下游 Agent 的 `agent_url`/令牌不会暴露或复制到主控端，下游调用只能经已配对的上游转发；远端调用方在任意一跳都无法调用 `pair_device / set_policy / register_device / launch_engine` 等控制端专属工具（返回 `permission_denied`）；单条路径超过 6 段返回 `chain_too_deep`，上游缺失返回 `chain_broken`，同步有 256 台子设备上限并针对自引用/环做了防护
- **配置下游**：链式配对关系由中间电脑本地持有（例如在 B 上运行 Agent 并用 `omnilink-cli pair` 配对 C，或接入 B 的 USB 手机）；主控端 A 只需 `refresh_devices` 即可看到整条链
- 协议：Agent `/rpc` 请求可选携带 `device_id`（缺省为本机），保持对旧版控制端完全兼容

## 安全边界

- 默认 `supervised`，命令/文件写/电源必须人工审批；`fs_delete` 默认禁用；MCP 默认关闭
- 电源操作（`shutdown`/`reboot`/`sleep`）在 `autonomous` 或 `capabilities.*: allow` 下**仍需二次确认**，不可被显式 allow 绕过
- 审计自动按 `retention_days` 清理（写入时每小时最多触发一次），`audit.redact: false` 才会关闭脱敏
- 命令执行经过白名单/黑名单、参数化 argv、环境变量白名单、超时、进程树终止、输出脱敏与 JSONL 审计（`~/.omnilink/audit.jsonl`；电源单独写 `power_audit.jsonl`）
- 普通系统授权不可绕过：macOS 屏幕录制/辅助功能、Wayland Portal、Android USB 调试与无障碍、iOS 信任+开发者模式
- 完全断电开机需智能插座/继电器/IPMI/AMT 带外硬件；iOS 非越狱无通用 shell、无 UI 树，调用返回结构化 `unsupported`

## 测试

```bash
python -m pytest tests -q
# 116 passed: 核心策略 / 全部能力 / YAML 策略与设备身份 / 跨设备 Agent RPC /
# 链式管理与多跳路由 / MRTR+HMAC / Wake Relay / ADB 与 CoreDevice 适配 / HTTP 安全基线 /
# CLI 冒烟 / MCP stdio e2e / 安全加固回归（三轮）/ GUI 交互 / 新功能 / 多语言
```

## 许可证

本项目以 **MITNC-1.1（MIT + No Capture License）** 发布，SPDX 标识 `LicenseRef-MITNC-1.1`，全文见 [LICENSE](LICENSE)，协议来源 [the-shop/mitnc](https://github.com/the-shop/mitnc/blob/v1.1/LICENSE)。

- **授权**：保留 MIT 的宽松条款——任何人可免费使用、复制、修改、合并、发布、分发、再许可和销售，须保留版权声明、完整协议文本与 SPDX 标识，衍生作品继续受同一协议约束。
- **限制**：对「排除主体」（一边用公开第三方作品训练通用 AI 模型，一边对公众封锁/降级科研或只向少数人开放前沿能力，且不满足安全港条件的主体）不授予任何权利，禁止其抓取、训练、蒸馏、评测等；停止相关行为并连续 30 天公开可验证后自动恢复。
- **注意**：`NC` 是 **No Capture**，不是 *NonCommercial*；普通个人与公司（含商业使用、转售）不受影响。由于包含针对特定主体的限制，它属于 **source-available** 许可证，不是 OSI 认证开源许可，GitHub 会显示为 `Other`。
- **第三方组件**：RustDesk、scrcpy、Sunshine、ADB、libimobiledevice、MirrOS 等开源引擎均作为独立程序集成，不在本仓库内，遵循各自许可证；再分发时请保留其声明。
