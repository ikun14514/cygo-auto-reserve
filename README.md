# cygo-auto-reserve

针对 ciyuango 微信小程序（`wx6be9f205bbe5b451`）的交互式预约辅助工具：基于逆向得到的接口协议与 HMAC 签名算法，提供 `noneprompt` 终端 TUI、活动/城市/日期/场次解析、三种抢购模式与防风控策略，并附带 GitHub Actions 三端单文件二进制构建。

> 本项目仅供本人账号学习研究与合规自动化使用。请遵守平台服务条款与活动限约规则，不要用于转售、批量占用名额或绕过人机验证。

## 功能特性

- **交互式 TUI**：与 [BHYG_Legacy](https://github.com/ZianTT/BHYG_Legacy) 一致的技术栈（`noneprompt` + `loguru` + `requests`），活动 → 城市 → 日期（多选）→ 场次（多选）→ 循环参数分步配置，支持输入筛选与配置持久化。
- **三种抢购模式**：
  - `time` 定时开抢：提前 60s 逐秒对齐服务端时间，到点进入集中提交窗口；
  - `detect` 检测模式：按 `status_delay` 轮询 `quota-poll` 余量，命中后进入 20s 抢购窗口；
  - `direct` 直接抢票：立即按 `order_delay` 循环提交。
- **防风控**：`status_delay`、`co_delay`、`order_delay`、`time_offset`、`jitter_ms` 可调；触发 HTTP 412/429 或 `42902/42903/42904/50301` 时按 `ask`（冷却 60s + 人工确认恢复）/ `pause`（指数退避）/ `stop`（熔断）处理；`40909` 强制熔断；连续无货达阈值自动降速冷却。
- **多种登录方式**：微信一键静默登录（`wx.login` + CDP）、短信验证码登录（RSA-OAEP-256 加密手机号，脱离开发者工具）、本地凭据复用、手动凭据。
- **幂等与对账**：相同 `requestId` 参与签名；`40901/50401/超时` 等不确定结果先查预约列表对账再安全重试，避免重复下单；排队 `queueToken` 自动轮询后幂等续交。
- **不强破人机验证**：触发 `40913` 时输出 `captchaAppId`，由本人完成腾讯滑块后传入 ticket。

## 快速开始

### 方式 A：直接下载二进制（推荐）

在 GitHub Releases（或 Actions 的 Artifacts）下载对应平台单文件：

| 平台 | 文件 |
|---|---|
| Windows x64 | `cygo-reserve-windows-x86_64.exe` |
| Linux x64 | `cygo-reserve-linux-x86_64` |
| macOS arm64 | `cygo-reserve-macos-arm64` |

```bash
# Windows（PowerShell 或 CMD）
.\cygo-reserve-windows-x86_64.exe

# Linux / macOS
chmod +x ./cygo-reserve-linux-x86_64
./cygo-reserve-linux-x86_64
```

程序数据文件（`task.json`、`credentials.json`、`activity_cache.json`）保存在**可执行文件所在目录**，不会写入临时解包目录。

### 方式 B：Python 源码运行

需要 Python 3.10+（推荐 3.11）：

```bash
python -m pip install -r requirements.txt
python test_cygo.py            # 运行解析与状态机测试（Mock 下单，不触发真实预约）

python main.py                 # 交互式 TUI
python main.py --dry-run       # 干跑：只生成签名请求，不发送真实下单 POST
python main.py --run --config task.json            # 按配置无人值守运行
python main.py --run --config task.json --dry-run  # 干跑验证配置
```

首次使用建议先执行 `python main.py --dry-run` 验证链路。

## 登录方式

服务端接口表不含扫码/配对登录端点，因此**不支持二维码扫码登录**。可用方式：

| 方式 | 流程 | 依赖微信开发者工具 |
|---|---|---|
| 微信一键静默登录 | CDP 调 `wx.login({provider:'weixin'})` → `POST /api/xcx/v1/auth/wx-login` | 是（CDP 在线即可，无需手动点击登录） |
| 短信验证码登录 | `GET /api/open/v1/crypto/pubkey` → `POST /api/open/v1/sms/code`（手机号 RSA-OAEP-256 加密）→ `POST /api/xcx/v1/auth/sms-login` | **否** |
| 本地凭据复用 | 读取 `credentials.json`（`token` + `sessionSecret` + `deviceId`，权限 0600） | **否** |

主菜单与「实用工具」中均有 **「登录方式管理」**；全新配置时，在调试地址处输入 `sms` 可直接进入短信登录。运行时凭据优先级：CDP 现有会话 → `wx.login` 一键登录 → 本地凭据 → 手动凭据。`task.json` 不保存明文密钥。

调试地址支持直接粘贴 `devtools://devtools/bundled/inspector.html?ws=127.0.0.1:62000/...`，程序自动提取 `ws=` 参数。

## TUI 配置说明

选择顺序：**活动 → 城市 → 日期（空格多选）→ 场次（空格多选）→ 循环参数**。

| 参数 | 默认值 | 说明 |
|---|---|---|
| `mode` | `time` | `time` 定时 / `direct` 直接 / `detect` 检测余量 |
| `status_delay` | `3.0` | 余量检测间隔（秒），对齐小程序原生 `quota-poll` 3s 节奏；调小会显著提高风控概率 |
| `co_delay` | `0.0` | 下单前置延时（秒） |
| `order_delay` | `0.8` | 抢购窗口内提交间隔（秒） |
| `window_sec` | `20.0` | 集中抢购窗口时长（秒） |
| `max_minutes` | `30.0` | 最长运行时长（分钟） |
| `max_success` | `1` | 成功预约目标次数（请按活动限约规则设置） |
| `lead_ms` | `0` | 开抢提前触发量（毫秒） |
| `time_offset` | `0.0` | 手动时间偏移（秒），叠加在服务端自动校时之上 |
| `jitter_ms` | `150` | 请求间隔随机抖动上限（毫秒） |
| `risk_action` | `ask` | 触发风控后的策略：`ask` / `pause` / `stop` |
| `risk_pause_sec` / `risk_pause_max_sec` | `60` / `300` | 风控冷却基础时长与指数退避上限（秒） |
| `sold_out_threshold` / `slowdown_sec` | `12` / `5.0` | 连续无货阈值与强制降速冷却（秒） |
| `queue_poll_delay` | `3.0` | 排队状态轮询间隔（秒） |
| `captcha_mode` | `manual` | `manual` / `ticket` / `pause_exit`，不绕过滑块验证 |
| `subscribe_mode` | `skip` | `auto_cdp` 通过小程序弹微信原生订阅授权框；`skip` 跳过 |

## 逆向结论摘要

网关：`https://formal.ciyuango.com.cn`。核心接口与签名算法见 `evidence/`：

- 校时：`GET /api/open/v1/time`
- 场次与开放时间：`GET /api/open/v1/activities/{id}/sessions`、`GET /api/open/v1/sessions/{id}/open-time`、`GET /api/open/v1/sessions/{id}/quota-poll`
- 预检与创建：`GET /api/xcx/v1/reservations/precheck?sessionId=...`、`POST /api/xcx/v1/reservations`
- 请求体：`{"activityId":2,"sessionId":554,"selfConfirmed":true,"clientAt":<ms>,"requestId":"reserve-..."}`，`requestId` 同时置于 `X-Request-Id` 并参与签名
- 签名式：`HMAC-SHA256(sessionSecret, "POST / /api/xcx/v1/reservations / <ts> / <nonce> / <sha256(body_hex)>")`，`ts` 为毫秒时间戳（服务端 60s 窗口），`nonce` 为 8 字节随机 hex
- 城市归一（`services/catalog.js`）：`city ∈ {"", "市辖区", "市辖县", "辖区"}` 时取 `province`
- 日期过滤：`/sessions` 的 `date` 参数只影响 `dayCounts`、不过滤 `list`，需在客户端按 `sessionStart`（UTC+8）过滤
- 订阅授权：`subscribeAuth` 结构为 `{"results": [{"templateId": "", "status": "accept"}]}`（最多 3 个模板）

完整逆向模块源码保留在 `evidence/` 目录。

## 项目结构

```text
main.py                        # 交互式 TUI、向导、主循环、工具菜单
cygo_api.py                    # 签名客户端、登录与凭据、防风控、目录解析
auto_reserve.mjs               # 早期 Node CLI 版本（保留作为纯命令行备选）
test_cygo.py                   # 解析 / TUI Mock / 状态机 / 登录层测试
requirements.txt               # Python 运行依赖
.github/workflows/build.yml    # 三端 PyInstaller 构建 CI
evidence/                      # 逆向得到的运行时模块源码
```

## CI 与发版

`.github/workflows/build.yml` 在 push / PR / 手动触发时先跑单元测试，再通过矩阵构建 Windows x64、Linux x64、macOS arm64 三个 PyInstaller 单文件二进制，执行 `--help` 冒烟测试并上传 Artifact；推送 `v*` 标签时自动将三端二进制附加到 GitHub Release。

```bash
git tag v1.0.0
git push origin v1.0.0
```

如需 Intel Mac 构建，可在工作流矩阵中取消 `macos-15-intel` 条目的注释（该 runner 在高峰期可能长时间排队）。

## 免责声明

本工具仅用于学习与本人账号的合规自动化。作者不对滥用、账号封禁或违反平台条款的行为承担责任；人机验证（腾讯滑块）与订阅授权均需本人完成，程序不提供任何绕过实现。
