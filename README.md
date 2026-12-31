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
- **腾讯人机验证（40913）**：参考 [CapchaBot](https://github.com/ffantasy/CapchaBot)、[mirai-login-solver-sakura](https://github.com/KasukuSakura/mirai-login-solver-sakura)、[captcha_detection](https://github.com/AaronJny/captcha_detection) 与 [Text_select_captcha](https://github.com/MgArcher/Text_select_captcha) 实现六种策略，并支持 **滑块拼图（2402）**、**文字点选（2404）**、**图标点选（2408）** 三类验证码的自动识别；`auto` 失败或遇其他类型时自动降级 `cdp`/`relay`/人工。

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
| `max_minutes` | `30.0` | 最长运行时长（分钟）；**定时模式从开抢时刻起算**，若开抢时间更晚会自动延长截止时间（开抢 + `max_minutes` + 窗口时长），不会在开抢前被截断 |
| `max_success` | `1` | 成功预约目标次数（请按活动限约规则设置） |
| `lead_ms` | `0` | 开抢提前触发量（毫秒） |
| `time_offset` | `0.0` | 手动时间偏移（秒），叠加在自动校时之上 |
| `time_sync` | `auto` | `auto`（后端为准 + NTP 交叉校验，后端失败用 NTP）/ `backend`（仅后端）/ `ntp`（优先 NTP，失败回退后端） |
| `ntp_auto_select` | `true` | 自动探测选源：并发探测候选池，剔除不可达/高 RTT/离群源，选出最优源并复用（适合境内 Cloudflare 不可达场景） |
| `ntp_servers` | 阿里/腾讯/Cloudflare/pool | 静态 NTP 源列表，支持 `host` 或 `host:port`；`ntp_auto_select=true` 时作为首选候选 |
| `ntp_candidates` | 境内优先候选池（`cygo_api.NTP_CANDIDATE_POOL`） | 自动选源候选池：阿里/腾讯/国家授时中心/交大/清华/中科大/cn.pool + 国际源兜底 |
| `ntp_timeout` | `1.5` | 单个 NTP 查询超时（秒） |
| `ntp_check_interval` | `600` | `auto` 模式下 NTP 交叉校验间隔（秒） |
| `ntp_reselect_interval` | `1800` | 自动选源结果复用时长（秒）；到期或已选源失效时重新探测候选池 |
| `ntp_max_rtt_ms` | `1500` | 自动选源：RTT 超过此值的源不采用（全部超限时兜底保留） |
| `ntp_max_offset_diff_ms` | `300` | 自动选源：与中位偏差相差超过此值的离群源剔除 |
| `ntp_pick_count` | `3` | 自动选源：最终保留的源数量（最终偏差取这些源的中位数） |
| `idle_sync_sec` / `wait_sync_sec` / `near_sync_sec` | `600` / `120` / `30` | 等待期后台校时基础间隔（秒，±15% 抖动）：距开抢 >1h / 5–60min / <5min 三档 |
| `open_time_ttl` | `120` | `open-time` 查询结果缓存秒数（开抢时间未公布时不每轮重复请求） |
| `detect_max_delay` | `15` | 检测模式余量无变化时指数退避上限（秒） |
| `jitter_ms` | `150` | 请求间隔随机抖动上限（毫秒） |
| `risk_action` | `ask` | 触发风控后的策略：`ask` / `pause` / `stop` |
| `risk_pause_sec` / `risk_pause_max_sec` | `60` / `300` | 风控冷却基础时长与指数退避上限（秒） |
| `sold_out_threshold` / `slowdown_sec` | `12` / `5.0` | 连续无货阈值与强制降速冷却（秒） |
| `queue_poll_delay` | `3.0` | 排队状态轮询间隔（秒） |
| `captcha_mode` | `auto` | `auto` / `cdp` / `relay` / `manual` / `ticket` / `pause_exit` |
| `captcha_auto_retries` | `3` | `auto` 模式刷新重试次数 |
| `captcha_min_confidence` | `0.55` | 缺口识别最低置信度，低于此值不提交 |
| `captcha_relay_timeout` / `captcha_relay_port` | `180` / `0` | `relay` 扫码协同等待超时与本地端口（0 自动分配） |
| `subscribe_mode` | `skip` | `auto_cdp` 通过小程序弹微信原生订阅授权框；`skip` 跳过 |
| `push_webhook` / `push_scmax_key` | 空 | 预约成功推送：企业微信 Webhook URL 或 Server酱 Max SendKey（`scx-...`）；也支持环境变量 `SERVERCHAN_SENDKEY`（优先） |

### 成功推送（Server酱 Max）

预约成功时触发 `_notify()`：

- **Server酱 Max（推荐）**：在「实用工具 → 设置成功推送」粘贴 SendKey（`scx-<uid>-<24位base62>`），或设置环境变量 `SERVERCHAN_SENDKEY`（优先级更高）。程序从 SendKey 解析 `<uid>`，调用 `POST https://<uid>.max.ft07.com/v1/send`（`Authorization: Bearer <SendKey>`；首行作 `title`、其余行作 `desp` Markdown、`tags: ["cygo"]`），10s 超时；失败只记录 HTTP 状态 / `Retry-After` / `X-Request-ID`，不会打印或记录 SendKey。文档：<https://doc.max.ft07.com/api/send.md>
- **企业微信/自定义 Webhook**：`push_webhook` 填 URL 时继续 POST `{"msgtype":"text","text":{"content":"..."}}`。
- 两者可同时配置、互不影响；推送失败不会中断抢购主流程。

## 人机验证（滑块 / 文字点选 / 图标点选）

小程序验证码由官方插件 `wx1fe8d9a3cb067a75` 提供，网关 `https://turing.captcha.qcloud.com`：

1. `GET /cap_union_prehandle?aid=<captchaId>&customize_aid=<captchaId>&lang=zh-cn&userLanguage=zh-cn&pluginVersion=3` 返回 JSONP，含 `sess` 与 `data.dyn_show_info`。按 `subcapclass` 分三类：
   - `2402` 滑块拼图：`fg_elem_list` + `bg_elem_cfg.img_url` + `sprite_url`；
   - `2404` 文字点选：`instruction = "请依次点击：倍 薄 安"` + `bg_elem_cfg.click_cfg`；
   - `2408` 图标点选：`instruction = "请依次点击："` + `ins_elem_cfg`（精灵图内 3 个目标图标）+ `bg_elem_cfg.click_cfg`。
2. `GET <domain + img_url / sprite_url>` 下载背景图与精灵图。
3. **自动识别**（`captcha_solver.py`，不依赖训练，参考 4 个开源项目思路）：
   - **滑块（2402，CapchaBot 思路）**：从精灵图裁出拼图块，多组内边距对背景图做 NCC，并叠加白描边对齐分消除多缺口歧义；`move_factor=[1,0]` 固定 y，`track_limit` 约束 x。`simulate_drag_trajectory()` 提供拟人拖拽轨迹：参考看雪《[原创]验证码风控轨迹详解》的贝塞尔曲线 + easeInOutSine 加减速 + 终点越界回摆（cbb）+ 松手前微抖（`[-1, -0.5, -1]`），并保留 CapchaBot 的按下 ~500ms 停顿与 ~50ms 松手节奏。
     - 取舍说明：小程序原生插件的 `cap_union_new_verify` 只校验 `sess` / `ans` / PoW（已线上实测 `errorCode=0` 多次拿票），不提交鼠标轨迹，因此轨迹生成不影响本工具主链路成绩；它用于 CDP/真实 UI 自动化及带 TDC 行为采集的 Web 场景。
     - 参考帖子中的 `ddddocr.slide_match` 与网页缩放系数（`distance/1.97-30`）属于 Web 版 TCaptcha 适配，本项目的背景图/精灵图模板匹配直接输出原图坐标，不需要缩放换算。
   - **文字点选（2404，captcha_detection 两阶段思路）**：HSV 暖色掩膜 + 形态学合并定位汉字块 → 二值掩膜裁剪送 `ddddocr` 识别（多尺度/多票）→ 与指令文字做最优一一分配。
  - **图标点选（2408）**：精灵图取目标图标墨迹模板，对背景暗度图做粗到细的多尺度 + 多角度（±24°）FFT 归一化互相关（NCC）搜索，取局部峰值聚类后最优一一分配。该方案不依赖背景分割，照片含暗色干扰（如猫、阴影）时仍稳定（置信度 0.90+）。
  - **最优分配与置信度（Text_select_captcha 思路）**：`optimal_assignment()` 对目标×候选相似度矩阵穷举最优排列（>6 退化贪心），输出 `margin` 作为拒识依据；匹配低于阈值时直接返回失败转人工，避免乱点。
4. **PoW 工作量证明（`errorCode=12` 的根因）**：`prehandle` 的 `data.comm_captcha_cfg.pow_cfg` 含 `prefix` 与目标 `md5`，`verify` 必须附带 `pow_answer = prefix + suffix`（满足 `md5(pow_answer) == md5`，suffix 暴力搜索通常 < 0.2s）与 `pow_calc_time`（毫秒）。缺少这两个字段时，**即使坐标答案完全正确也会返回 `errorCode=12`**；实测对照：错答 → `50`，答对但无 PoW → `12`，答对且带 PoW → `0` + 144 字符 `ticket`。注意不要附带空的 `collect/eks`（会返回 `206`）。
5. `POST /cap_union_new_verify`（`application/x-www-form-urlencoded`）提交 `{sess, ans, pow_answer, pow_calc_time}`，其中 `ans = [{"elem_id":1,"type":"DynAnswerType_POS","data":"x,y"}, ...]`。滑块只有 1 项（拼图块左上角坐标）；点选按指令顺序排列，`elem_id` 为序号、`data` 为点击中心坐标。`errorCode=0` 返回 `ticket` 作为 `captchaToken`；`50` 为答案错误，`12` 为答案正确但环境/工作量校验未通过，`206` 为 collect 参数异常。

六种策略：

| `captcha_mode` | 说明 |
|---|---|
| `auto`（默认） | 自动识别并提交（滑块/文字点选/图标点选）；失败自动降级到 `cdp` 弹窗人工完成 |
| `cdp` | 通过 CDP 唤起小程序 `#reservation-captcha` 组件，本人完成后拦截 `triggerVerify` 回传 ticket |
| `relay` | Sakura 兼容本地 HTTP 服务（`/request/request/$id`、`/request/complete/$id`）+ 二维码，手机完成后自动回传 ticket |
| `manual` / `ticket` / `pause_exit` | 终端手输 ticket / 使用预填 ticket / 立即停止 |

测试用例与真实样本（`evidence/captcha/`）离线验证了：滑块缺口（两张样本精确到 ±3px）、文字点选（`倍 薄 安` 识别与顺序正确）、图标点选（三张样本含困难背景）、最优分配、拟人轨迹、PoW、Sakura 协议闭环与完整求解链路。`ddddocr` 缺失时仅文字点选会降级人工，其余功能不受影响。

**线上实测**：接入 PoW 后，同一出口 IP 连续多轮自动求解均返回 `errorCode=0` 并取得 144 字符 `ticket`，覆盖滑块拼图、文字点选、图标点选三类验证码；点选偶发识别失败会自动刷新重试（`max_rounds` 次）再降级 `cdp`/人工。

## 校时机制（后端 `/time` 与 NTP）

- **默认 `time_sync=auto`**：`基准 = 小程序后端 GET /api/open/v1/time`。等待开抢期间不再固定每 30s 请求，而是按剩余时间分级 + ±15% 抖动：>1h 每约 600s、5–60min 每约 120s、<5min 每约 30s，进入最后 60s 做一次最终校时后按本地时钟对齐到点；所有携带 `serverTime` 的业务响应也会顺带更新偏差（因此实际漂移远小于间隔）。NTP 仅在启动时、之后每 10 分钟做交叉校验；若后端 `/time` 不可用则自动改用 NTP。
- **`time_sync=ntp`**：按同样分级节奏优先走公共 NTP（纯标准库 UDP/123，4 时间戳法：`offset=((t1-t0)+(t2-t3))/2`），不产生任何后端请求；失败回退后端。
- **NTP 自动选源（`ntp_auto_select=true`，默认开启）**：把 `ntp_servers`（首选）+ `ntp_candidates`（候选池，境内源优先）去重后**并发探测**（每源 1 次，整体耗时≈单次 `ntp_timeout`），自动跳过不可达的源（如境内连不上的 `time.cloudflare.com`）、RTT 超过 `ntp_max_rtt_ms` 的慢源、偏差偏离中位数超过 `ntp_max_offset_diff_ms` 的离群源；按 (RTT, stratum) 选出最优 `ntp_pick_count` 个源后再复测 `samples` 次，最终偏差取选中源中位数。选中的源在 `ntp_reselect_interval`（默认 30 分钟）内复用，到期或全部失效时自动重新探测；设为 `false` 则退回旧版固定 `ntp_servers` 列表。
- **`time_sync=backend`**：仅使用后端 `/time`。
- 后端校时已从「响应到达时刻」改为 **HTTP RTT 中点**估算（`serverTime - (t_req+t_resp)/2`），抵消约一半往返延迟误差。
- 为什么 `auto` 以后端为准：`X-Ts` 签名由后端按自己的时钟校验（偏差过大报 `40103`），场次 `signupStart` 也是后端时钟的 epoch，因此开抢与签名都必须对齐后端；NTP 用于交叉校验/兜底。
- 本机实测：NTP 4 源成功（中位偏差 +353ms，最小 RTT 26.7ms）；同期经本地 HTTP 代理访问后端 `/time` 得 +668ms（RTT 1019ms），两者相差约 315ms，提示代理路径会放大后端校时误差——服务器直连时 RTT 更小、偏差会更接近。

### 无人值守请求节流（降低风控暴露）

后端会按账号/设备/IP 统计请求频率（实测已见 `42902/42903/42904/50301` 与 HTTP `412`），无人值守运行数天时需控制请求量与规律性：

| 场景 | 调整前 | 调整后 |
|---|---|---|
| 定时模式等待（2 天，2 个场次） | 每 30s 固定 1 次 `/time`（~2,900 次/天）+ 开抢时间未知时每轮每场次 1 次 `open-time`（最多 ~5,800 次/天） | `/time` 按分级间隔 + 抖动约 330 次/2 天；`open-time` 带 `open_time_ttl` 缓存（已知后长期缓存） |
| 检测模式轮询（2 场次，`status_delay=3`） | 每轮 ~3.4s → 约 2,100 次/小时 | 余量无变化时指数退避至 15s 上限 → 稳态约 470 次/小时；余量变化或临近开抢（60s 内）立即恢复 3s |
| 抢购窗口提交 | 不变：`order_delay` + 抖动逐次 POST | 不变；这是频率最高、最敏感的接口，无人值守建议用较长 `order_delay`（≥0.8s）、短 `window_sec` 或精确对点提交 |

其他要点：

- 任务结束会输出「本次共向小程序后端发起 N 次 HTTP 请求」，便于评估节流效果。
- 定时模式启动时会解析开抢时间并**自动延长截止时间**为「开抢 + `max_minutes` + 窗口时长」（日志会打印原截止与延长后的截止），所以即使 `max_minutes=30`、开抢在 2 天后也能正常等待到点抢购，不再需要在开抢前手动调大 `max_minutes`；等待期间若后端才公布开抢时间，下一轮循环同样会重新校准。
- 仍建议：`risk_action=pause` 无人值守自动退避、`captcha_mode=auto` 避免 40913 阻塞、避免多开并行。

## 启动横幅

启动时在 TUI 顶部输出 **CYGO 字符艺术**（内嵌 block 字体静态字模，免第三方依赖）：5 行、宽 42 列居中于 68 列横幅内，按终端支持情况施加「青 → 蓝 → 紫」纵向 256 色渐变。设置环境变量 `NO_COLOR=1` 可关闭颜色；管道/重定向到文件时自动回退纯文本（`_supports_color()` 判断 TTY 与 `FORCE_COLOR`）。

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
captcha_solver.py              # 腾讯滑块/文字点选/图标点选识别 + CDP/Sakura 人工协同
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

本工具仅用于学习与本人账号的合规自动化。作者不对滥用、账号封禁或违反平台条款的行为承担责任；`auto` 模式仅用于本人账号遇到滑块时的辅助识别，平台可能随时调整风控策略并要求人工完成，非滑块类型及 `cdp`/`relay`/`manual` 模式均由本人完成验证；订阅授权也需本人确认。

## 许可证

本项目采用 [GNU Affero General Public License v3.0（AGPL-3.0）](./LICENSE) 许可协议。
