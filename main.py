# -*- coding: utf-8 -*-
"""
main.py —— 预约自动抢购 TUI（技术栈与交互范式参考 BHYG_Legacy：noneprompt + loguru）

运行：
  交互式 TUI：python main.py
  无交互执行已保存任务：python main.py --run --config task.json
  干跑验证（只走解析/预检/校时，不发送真实下单 POST）：python main.py --run --config task.json --dry-run
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import random
import re
import sys
import time
from pathlib import Path

from loguru import logger
import requests
import noneprompt
from noneprompt import Choice, ListPrompt, CheckboxPrompt, InputPrompt, ConfirmPrompt, CancelledError

# Windows 控制台默认 cp1252/gbk 无法输出中文帮助与日志，统一切换到 UTF-8
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

from cygo_api import (
    BASE, DEFAULT_CDP, APPID, CN_TZ, CygoAPI, RiskGuard, ApiException,
    ERR_TEXT, normalize_cdp_url, date_key_cn, fmt_cn, op_id, parse_ms,
    parse_cities, parse_dates, filter_sessions, fetch_subscribe_auth,
    save_credential, load_credential, CREDENTIAL_FILE, app_data_dir,
    NTP_CANDIDATE_POOL, scmax_send, is_scmax_sendkey,
)
from captcha_solver import TencentCaptchaSolver, SakuraRelay, solve_via_cdp

ROOT = app_data_dir()
TASK_FILE = ROOT / "task.json"
CACHE_FILE = ROOT / "activity_cache.json"

DEFAULT_CONFIG = {
    "cdp_url": DEFAULT_CDP,
    "login_method": "auto",          # auto / cdp / credential / sms / manual
    "credential_file": str(CREDENTIAL_FILE),
    "activity_id": "",
    "activity_title": "",
    "city": "",
    "venue_ids": [],
    "dates": [],
    "session_ids": [],
    "mode": "time",                  # time / direct / detect （对应 BHYG mode_time / mode_direct / mode_detect）
    "status_delay": 3.0,             # 状态/余量检测间隔（秒），影响风控概率，小程序原生为 3s
    "co_delay": 0.0,                 # 创建订单请求前置延时（秒）
    "order_delay": 0.8,              # 抢购窗口内每次提交间隔（秒）
    "window_sec": 20.0,              # 单次集中抢购窗口时长（秒，对应 BHYG detect 20s 窗口）
    "max_minutes": 30.0,             # 最长运行时间（分钟）；定时模式下从开抢时刻起算，自动延长截止时间避免开抢前被截断
    "max_success": 1,                # 成功预约目标次数
    "lead_ms": 0,                    # 开抢提前触发量（毫秒）
    "time_offset": 0.0,              # 手动时间偏移（秒），叠加在自动校时之上
    "time_sync": "auto",             # auto（后端为准+NTP交叉校验）/ backend / ntp
    "ntp_auto_select": True,         # 自动探测选源（跳过不可达/高延迟/离群源；适合境内 Cloudflare 不可达场景）
    "ntp_servers": ["ntp.aliyun.com", "ntp.tencent.com", "time.cloudflare.com", "pool.ntp.org"],  # 静态源；auto_select 时作为首选候选
    "ntp_candidates": list(NTP_CANDIDATE_POOL),  # 自动选源候选池（境内源优先，实际用哪些由探测决定）
    "ntp_timeout": 1.5,              # 单个 NTP 请求超时（秒）
    "ntp_check_interval": 600.0,     # auto 模式下 NTP 交叉校验间隔（秒）
    "ntp_reselect_interval": 1800.0, # 自动选源结果复用时长（秒，到期或已选源失效后重新探测）
    "ntp_max_rtt_ms": 1500.0,        # 自动选源：RTT 超过此值的源不采用
    "ntp_max_offset_diff_ms": 300.0, # 自动选源：偏差离中位数超过此值的离群源剔除
    "ntp_pick_count": 3,             # 自动选源：最终保留的源数量（偏差取中位数）
    "idle_sync_sec": 600.0,          # 距开抢 >1h 时等待期后台校时基础间隔（秒，±15% 抖动）
    "wait_sync_sec": 120.0,          # 距开抢 5~60min 时后台校时基础间隔（秒）
    "near_sync_sec": 30.0,           # 距开抢 <5min 时后台校时基础间隔（秒）
    "open_time_ttl": 120.0,          # open-time 查询缓存 TTL（秒），避免开抢时间未知时每轮重复请求
    "detect_max_delay": 15.0,        # 检测模式余量无变化时的指数退避上限（秒）
    "order_timeout": 10.0,
    # ---- 防风控参数（BHYG 412 -> pause 60s -> ConfirmPrompt 思路） ----
    "jitter_ms": 150,                # 请求间隔随机抖动（毫秒）
    "risk_action": "ask",            # ask / pause / stop
    "risk_pause_sec": 60.0,          # 风控冷却基础秒数
    "risk_pause_max_sec": 300.0,     # pause 模式指数退避上限
    "sold_out_threshold": 12,        # 连续无货次数阈值
    "slowdown_sec": 5.0,             # 触发后的强制慢速冷却（秒）
    "queue_poll_delay": 3.0,
    "captcha_mode": "auto",          # auto（CapchaBot 式模板匹配）/ cdp（小程序原生弹窗）/ relay（Sakura 扫码）/ manual / ticket / pause_exit
    "captcha_ticket": "",
    "captcha_auto_retries": 3,
    "captcha_min_confidence": 0.55,
    "captcha_relay_timeout": 180.0,
    "captcha_relay_port": 0,
    "subscribe_mode": "skip",        # auto_cdp（小程序弹窗授权）/ skip
    "push_webhook": "",
    "push_scmax_key": "",          # Server酱 Max SendKey（scx-...，也可用环境变量 SERVERCHAN_SENDKEY）
}

MODE_LABELS = {
    "time": "定时开抢（按场次报名时间等到点后集中提交）",
    "direct": "直接抢票（立即循环提交直到成功/超时/达上限）",
    "detect": "检测模式（轮询余量/可报名状态，有余量或开放后进入抢购窗口）",
}


# ---------------- 日志与持久化 ----------------
logger.remove()
logger.add(sys.stderr, format="<green>{time:HH:mm:ss}</green> | <level>{level: <7}</level> | {message}")


def save_task(cfg: dict):
    clean = {k: v for k, v in cfg.items() if k not in ("token", "session_secret")}
    if str(clean.get("credential_file", "")) == str(CREDENTIAL_FILE):
        clean.pop("credential_file", None)  # 默认路径不落盘，保证跨机器/打包后可用
    TASK_FILE.write_text(json.dumps(clean, ensure_ascii=False, indent=2), encoding="utf-8")


def load_task() -> dict | None:
    if TASK_FILE.exists():
        try:
            data = json.loads(TASK_FILE.read_text(encoding="utf-8"))
            merged = copy.deepcopy(DEFAULT_CONFIG)
            merged.update(data)
            return merged
        except Exception as e:
            logger.error(f"配置文件损坏：{e}")
    return None


def load_cache() -> dict:
    if CACHE_FILE.exists():
        try:
            return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"activities": {}, "sessions": {}}


def save_cache(cache: dict):
    CACHE_FILE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")


# ---------------- noneprompt 封装（非交互测试时可替换 PROMPT_BACKEND） ----------------
class PromptBackend:
    def list_prompt(self, question, choices, default_select=None):
        p = ListPrompt(
            question=question, choices=choices, default_select=default_select,
            allow_filter=True, annotation="(↑↓选择, 输入可筛选, 回车确认)",
            custom_filter=lambda text, c: (text.lower() in c.name.lower()) or (bool(text) and text.lower() in str(c.data).lower()),
            max_height=20,
        )
        return p.prompt().data

    def checkbox_prompt(self, question, choices, default_select=None, validator=None, error_message="请至少选择一项"):
        p = CheckboxPrompt(
            question=question, choices=choices, default_select=default_select,
            validator=validator, error_message=error_message,
            annotation="(↑↓移动, 空格勾选, 回车确认)",
            max_height=20,
        )
        ans = p.prompt()
        return [c.data for c in ans]

    def input_prompt(self, question, default="", validator=None):
        default_str = "" if default is None else str(default)
        q = question
        if default_str != "":
            q = f"{question}（默认 {default_str}，直接回车采用默认）"
        # 留空输入框避免 default_text 预填与光标位置冲突；空输入在校验器中放行并回退到默认值
        wrapped_validator = None
        if validator is not None:
            wrapped_validator = (lambda x: (x == "" and default_str != "") or bool(validator(x)))
        p = InputPrompt(question=q, validator=wrapped_validator)
        ans = p.prompt()
        return default_str if ans == "" else ans

    def confirm_prompt(self, question, default=True):
        return ConfirmPrompt(question=question, default_choice=default).prompt()


PB = PromptBackend()


def is_float_str(s: str) -> bool:
    try:
        float(s)
        return True
    except (ValueError, TypeError):
        return False


def ask_float(question: str, default: float, minimum: float = 0.0) -> float:
    while True:
        raw = PB.input_prompt(question, str(default), validator=lambda x: is_float_str(x) and float(x) >= minimum)
        try:
            v = float(raw)
            if v >= minimum:
                return v
        except (ValueError, TypeError):
            pass
        logger.error("输入不正确，请重试")


def ask_int(question: str, default: int, minimum: int = 1) -> int:
    while True:
        raw = PB.input_prompt(question, str(default), validator=lambda x: str(x).isdigit() and int(x) >= minimum)
        if str(raw).isdigit() and int(raw) >= minimum:
            return int(raw)
        logger.error("请输入不小于 {} 的整数".format(minimum))


# ---------------- 选择器流程：活动 -> 城市 -> 日期 -> 场次 -> 循环参数 ----------------
def wizard_target(api: CygoAPI, cfg: dict) -> bool:
    # 1. 活动来源
    while True:
        scan_yn = PB.confirm_prompt("是否联网拉取活动列表并扫描候选活动 ID（范围 1-20，限速）？", True)
        scan_from, scan_to = (1, 20)
        if scan_yn:
            ids_str = PB.input_prompt("扫描 ID 范围（格式 起始-结束，默认 1-20）", "1-20")
            parts = ids_str.replace("～", "-").split("-")
            if len(parts) == 2 and parts[0].strip().isdigit() and parts[1].strip().isdigit():
                scan_from, scan_to = int(parts[0]), int(parts[1])
        manual_ids_raw = PB.input_prompt("可手动输入已知活动 ID（多个用逗号分隔，无则直接回车）", "")

        extra_ids = [x.strip() for x in manual_ids_raw.split(",") if x.strip().isdigit()] if manual_ids_raw else []
        cache = load_cache()

        logger.info("正在拉取活动信息……")
        acts = api.discover_activities(
            scan_from=scan_from if scan_yn else 0,
            scan_to=scan_to if scan_yn else -1,
            extra_ids=extra_ids,
            scan_delay=0.2 if scan_yn else 0.0,
            progress_cb=lambda m: logger.info(m),
        )
        found_ids = {a["id"] for a in acts}
        # 把缓存中本次活动未查到的记录也列为候选（标记缓存，方便维护期间选择）
        stale_cached = [v for k, v in (cache.get("activities") or {}).items() if k not in found_ids]
        for s in stale_cached:
            s = dict(s)
            s["_cached"] = True
            acts.append(s)

        choices = [
            Choice(
                f"#{a['id']} {a['title']} | 开抢 {a.get('signup_start') or '未知'} | {a.get('status_text') or ''}{' [缓存]' if a.get('_cached') else ''}",
                data=a,
            )
            for a in acts
        ]
        choices.append(Choice("手动输入活动 ID 与标题", data="__manual__"))
        choices.append(Choice("重新扫描活动列表", data="__refresh__"))

        sel = PB.list_prompt("请选择活动", choices, default_select=0)
        if sel == "__refresh__":
            continue
        if sel == "__manual__":
            aid = PB.input_prompt("活动 ID（纯数字）", str(cfg.get("activity_id") or ""), validator=lambda x: str(x).isdigit() and int(x) > 0)
            title = PB.input_prompt("活动名称（备注用）", cfg.get("activity_title") or "手动指定活动")
            act = api.get_activity_detail(aid) or {
                "id": str(aid), "title": title, "signup_start": "", "signup_start_ms": 0,
                "status_text": "未拉取到详情(可能维护中)",
            }
        else:
            act = sel

        cfg["activity_id"] = str(act["id"])
        cfg["activity_title"] = act["title"]
        cfg["activity_signup_start_ms"] = act.get("signup_start_ms") or parse_ms(act.get("signup_start"))
        logger.info(f"已选活动：#{act['id']} {act['title']}（开抢时间参考：{act.get('signup_start') or '未知'}）")

        # 拉场次与门店
        sessions, day_counts, vmap = [], {}, {}
        try:
            sessions, day_counts = api.get_sessions(act["id"])
        except Exception as e:
            logger.warning(f"获取场次接口异常：{e}")
        if not sessions and cache.get("sessions", {}).get(str(act["id"])):
            cached_s = cache["sessions"][str(act["id"])]
            if PB.confirm_prompt(f"实时场次为空（可能维护/下架），检测到缓存的 {len(cached_s['list'])} 条场次，是否使用缓存解析？", True):
                sessions = cached_s["list"]
                vmap = cached_s.get("vmap") or {}
                day_counts = cached_s.get("day_counts") or {}

        if sessions:
            vmap = vmap or api.get_venues(act["id"], sessions)
            # 缓存这次解析结果
            cache.setdefault("activities", {})[str(act["id"])] = act
            cache.setdefault("sessions", {})[str(act["id"])] = {
                "list": sessions, "vmap": vmap, "day_counts": day_counts,
            }
            save_cache(cache)
        else:
            if PB.confirm_prompt("当前未获取到任何场次（活动可能处于维护/未上架）。是否手动输入场次 ID 继续？", True):
                sids = PB.input_prompt("场次 ID 列表（逗号分隔）", ",".join(cfg.get("session_ids") or []) or "221", validator=lambda x: bool(x.strip()))
                cfg["session_ids"] = [x.strip() for x in sids.split(",") if x.strip().isdigit()]
                cfg["city"] = cfg.get("city") or "手动指定"
                cfg["dates"] = cfg.get("dates") or []
                cfg["venue_ids"] = []
                open_ms = int(act.get("signup_start_ms") or 0)
                cfg["target_info"] = [
                    {"id": sid, "activity_id": str(act["id"]), "date": "", "time_text": "",
                     "venue_name": "", "signup_start_at": open_ms, "type": "普通预约"}
                    for sid in cfg["session_ids"]
                ]
                return True
            continue

        # 2. 城市选择（displayCity 规则归一）
        cities = parse_cities(sessions, vmap)
        city_choices = [
            Choice(
                f"{c['city']} | 门店 {'、'.join(c['venue_names'][:2])}{'等' if len(c['venue_names']) > 2 else ''} | {c['count']} 个场次",
                data=c,
            )
            for c in cities
        ]
        city_choices.append(Choice("全部城市（不限城市）", data={"city": "", "venue_ids": [], "count": len(sessions)}))
        default_city_idx = 0
        for i, c in enumerate(cities):
            if c["city"] == cfg.get("city"):
                default_city_idx = i
                break
        city_sel = PB.list_prompt("请选择城市（已按 displayCity 规则归一，直辖市自动取省名）", city_choices, default_city_idx)
        cfg["city"] = city_sel["city"]
        cfg["venue_ids"] = city_sel["venue_ids"]
        logger.info(f"已选城市：{cfg['city'] or '全部城市'}（门店 ID：{cfg['venue_ids'] or '不限'}）")

        # 3. 日期选择（多选）
        dates = parse_dates(sessions, cfg["venue_ids"] or None, day_counts if cfg["venue_ids"] and len(cfg["venue_ids"]) == 1 else None)
        if dates:
            date_choices = [Choice(f"{d['date']} {d['week']}（{d['count']} 场）", data=d["date"]) for d in dates]
            picked_dates = PB.checkbox_prompt(
                "请选择日期（可多选）", date_choices, default_select=[0],
                validator=lambda arr: len(arr) >= 1, error_message="请至少选择一个日期",
            )
        else:
            raw_d = PB.input_prompt("未解析到今天之后的场次日期，请手动输入日期（YYYY-MM-DD，多个逗号分隔）", date_key_cn())
            picked_dates = [x.strip() for x in raw_d.split(",") if x.strip()]
        cfg["dates"] = picked_dates
        logger.info(f"已选日期：{picked_dates}")

        # 4. 场次选择（多选，按时间排序）
        matched = filter_sessions(sessions, cfg["venue_ids"] or None, picked_dates)
        if not matched:
            logger.warning("所选条件下没有场次，请重新选择")
            continue
        s_choices = [
            Choice(
                f"{s['date'][5:]} {s['time_text']} | #{s['id']} {s['venue_name'] or ''} | 余 {s['remaining']} | {s['status_text'] or ''} | 开抢 {fmt_cn(s['signup_start_at'], '%m-%d %H:%M')}",
                data=s,
            )
            for s in matched
        ]
        default_sel = [i for i, s in enumerate(matched) if s["id"] in set(cfg.get("session_ids") or [])]
        if not default_sel:
            default_sel = [0]
        picked_sessions = PB.checkbox_prompt(
            "请选择目标场次（多选时按优先级/轮流提交）", s_choices, default_select=default_sel,
            validator=lambda arr: 1 <= len(arr) <= 30, error_message="请选择 1-30 个场次",
        )
        # 按用户关注顺序排：先按选择里的时间自然排序
        picked_sessions.sort(key=lambda s: (s["date"], s["time_text"], int(s["id"])))
        cfg["session_ids"] = [s["id"] for s in picked_sessions]
        cfg["target_info"] = [
            {"id": s["id"], "activity_id": str(s["activity_id"] or act["id"]), "date": s["date"],
             "time_text": s["time_text"], "venue_name": s["venue_name"],
             "signup_start_at": s["signup_start_at"], "type": s["type"]}
            for s in picked_sessions
        ]
        return True


def wizard_loop_params(cfg: dict):
    mode_sel = PB.list_prompt(
        "请选择抢购模式",
        [Choice(label, data=k) for k, label in MODE_LABELS.items()],
        default_select=["time", "detect", "direct"].index(cfg.get("mode", "time")),
    )
    cfg["mode"] = mode_sel

    cfg["status_delay"] = ask_float("状态/余量检测间隔 status_delay（秒）【影响风控概率，小程序原生为 3s】", cfg.get("status_delay", 3.0), 0.0)
    if cfg["status_delay"] < 1.0:
        if not PB.confirm_prompt("警告：间隔 <1s 极易触发 429 风控！确认坚持使用该间隔吗？", False):
            cfg["status_delay"] = 3.0

    cfg["co_delay"] = ask_float("下单请求前置延时 co_delay（秒）", cfg.get("co_delay", 0.0), 0.0)
    cfg["order_delay"] = ask_float("抢购窗口内每次提交间隔（秒）", cfg.get("order_delay", 0.8), 0.05)
    cfg["window_sec"] = ask_float("单次集中抢购窗口时长（秒）", cfg.get("window_sec", 20.0), 1.0)
    cfg["max_minutes"] = ask_float("任务最长运行时间（分钟）", cfg.get("max_minutes", 30.0), 0.2)
    cfg["max_success"] = ask_int("目标成功预约次数（单账号，注意活动限约规则）", cfg.get("max_success", 1), 1)
    cfg["time_offset"] = ask_float("手动时间偏移 time_offset（秒，在自动校时基础上叠加）", cfg.get("time_offset", 0.0), -30.0)
    ts_choices = [
        Choice("auto - 小程序后端 /time 为准（RTT 中点校正）+ NTP 交叉校验；后端不可用时自动用 NTP", data="auto"),
        Choice("ntp - 自动探测并选择可用公共 NTP（境内源优先，UDP 123；Cloudflare 等不可达源自动跳过），失败回退后端", data="ntp"),
        Choice("backend - 仅使用小程序后端 /api/open/v1/time", data="backend"),
    ]
    ts_keys = [c.data for c in ts_choices]
    cfg["time_sync"] = PB.list_prompt("校时来源 time_sync", ts_choices,
                                      default_select=max(0, ts_keys.index(cfg.get("time_sync", "auto"))))
    cfg["lead_ms"] = ask_int("开抢触发提前量 lead_ms（毫秒，提前发请求打提前量）", cfg.get("lead_ms", 0), 0)

    if PB.confirm_prompt("是否自定义防风控高级参数（默认已按保守策略配置）？", False):
        cfg["jitter_ms"] = ask_int("请求间隔随机抖动 jitter_ms（毫秒）", cfg.get("jitter_ms", 150), 0)
        ra = PB.list_prompt("触发风控/限流时的处理方式（对应 BHYG 412 策略）", [
            Choice("ask - 冷却并弹窗请用户确认排除后恢复（BHYG 默认风格）", data="ask"),
            Choice("pause - 无人值守自动指数退避冷却后恢复", data="pause"),
            Choice("stop - 立即熔断停止任务（最保守）", data="stop"),
        ], default_select=["ask", "pause", "stop"].index(cfg.get("risk_action", "ask")))
        cfg["risk_action"] = ra
        cfg["risk_pause_sec"] = ask_float("风控冷却基础时长（秒，BHYG 默认 60）", cfg.get("risk_pause_sec", 60.0), 5.0)
        cfg["sold_out_threshold"] = ask_int("连续多少次未抢到触发强制降速", cfg.get("sold_out_threshold", 12), 1)
        cfg["slowdown_sec"] = ask_float("触发降速后休眠秒数（BHYG 思路为 5s）", cfg.get("slowdown_sec", 5.0), 1.0)

    cap_choices = [
        Choice("auto - 自动识别滑块拼图 / 文字点选 / 图标点选并提交（失败自动转人工）", data="auto"),
        Choice("cdp - 唤起小程序原生验证码弹窗，本人滑动后自动回传 ticket", data="cdp"),
        Choice("relay - Sakura 式扫码/链接协同，手机完成后回传 ticket", data="relay"),
        Choice("manual - 暂停并在终端提示输入 ticket", data="manual"),
        Choice("ticket - 使用预填的 captcha_ticket", data="ticket"),
        Choice("pause_exit - 触发即停止任务，到小程序手动操作", data="pause_exit"),
    ]
    cap_keys = [c.data for c in cap_choices]
    cap = PB.list_prompt("人机验证（40913 腾讯滑块）处理方式", cap_choices,
                         default_select=max(0, cap_keys.index(cfg.get("captcha_mode", "auto"))))
    cfg["captcha_mode"] = cap
    if cap == "ticket":
        cfg["captcha_ticket"] = PB.input_prompt("预填的 captcha_ticket", cfg.get("captcha_ticket", ""))
    elif cap == "auto":
        cfg["captcha_auto_retries"] = ask_int("自动识别失败时的刷新重试次数", cfg.get("captcha_auto_retries", 3), 1)
        cfg["captcha_min_confidence"] = ask_float("缺口识别最低置信度（低于此值不提交）", cfg.get("captcha_min_confidence", 0.55), 0.2)
    elif cap == "relay":
        cfg["captcha_relay_timeout"] = ask_float("扫码协同等待超时（秒）", cfg.get("captcha_relay_timeout", 180.0), 10.0)

    sub = PB.list_prompt("订阅消息授权（precheck 显示 needSubscribe=true 时服务端可能要求 subscribeAuth）", [
        Choice("skip - 不附带 subscribeAuth（默认）", data="skip"),
        Choice("auto_cdp - 开始前在小程序弹出微信原生授权框，用户确认后附带 subscribeAuth", data="auto_cdp"),
    ], default_select=0 if cfg.get("subscribe_mode", "skip") == "skip" else 1)
    cfg["subscribe_mode"] = sub

    logger.info(f"配置完成：模式={cfg['mode']} status_delay={cfg['status_delay']}s co_delay={cfg['co_delay']}s "
                f"order_delay={cfg['order_delay']}s window={cfg['window_sec']}s 最长={cfg['max_minutes']}min")


# ---------------- 核心运行器（参考 BHYG main.run + api.try_create_order） ----------------
class CygoHunter:
    def __init__(self, cfg: dict, dry_run: bool = False):
        self.cfg = cfg
        self.dry_run = dry_run
        self.risk_guard = RiskGuard(cfg, logger, confirm_cb=self._confirm, ask_ticket_cb=self._ask_ticket)
        self.api = CygoAPI(cfg, logger=logger, risk_guard=self.risk_guard)
        self.success_count = 0
        self.targets: list[dict] = []
        self.subscribe_auth = None
        self.captcha_ticket = cfg.get("captcha_ticket") or None
        self._stop = False
        self.session_fail_counts: dict[str, int] = {}
        self._open_time_cache: dict[str, tuple[int, float]] = {}

    def _confirm(self, question: str) -> bool:
        try:
            return PB.confirm_prompt(question, True)
        except (CancelledError, KeyboardInterrupt, EOFError):
            return False

    def _ask_ticket(self, captcha_id: str):
        try:
            t = PB.input_prompt(f"人机验证 captchaId={captcha_id}，请输入 ticket（输入 cancel 跳过本场次）", "")
            return None if t.strip().lower() in ("cancel", "") else t.strip()
        except Exception:
            return None

    # ---- 凭据与目标准备 ----
    def ensure_credentials(self) -> bool:
        method = self.cfg.get("login_method", "auto")
        cdp_url = self.cfg.get("cdp_url") or DEFAULT_CDP
        cred_file = self.cfg.get("credential_file") or CREDENTIAL_FILE

        def ok(info, src):
            exp = int(info.get("tokenExpireAt") or 0)
            logger.info(f"登录会话就绪（{src}）：userId={info.get('userId')} "
                        f"tokenExpireAt={fmt_cn(exp) if exp else '未知'}")
            return True

        if method == "credential":
            try:
                return ok(self.api.load_from_credential(cred_file), "本地凭据")
            except Exception as e:
                logger.error(f"加载本地凭据失败：{e}")
                return False

        if method != "manual":
            # 1) 优先沿用开发者工具中已登录的会话（不刷新 token）
            try:
                return ok(self.api.load_from_cdp(cdp_url), "CDP 现有会话")
            except Exception as e:
                logger.debug(f"CDP 现有会话不可用：{e}")
            # 2) 开发者工具在线但未登录：通过 wx.login 静默一键登录（免扫码/免授权框）
            if method in ("auto", "cdp"):
                try:
                    logger.info("尝试通过 wx.login 一键静默登录（无需扫码/授权框）……")
                    return ok(self.api.login_by_wx_cdp(cdp_url, persist=True), "wx.login 一键登录")
                except Exception as e:
                    logger.warning(f"wx.login 一键登录未成功：{e}")

        # 3) 本地凭据文件（短信验证码登录或上次一键登录保存的凭据，可脱离开发者工具）
        try:
            return ok(self.api.load_from_credential(cred_file), "本地凭据")
        except Exception:
            pass

        # 4) 命令行/配置手动凭据
        if self.cfg.get("token") and self.cfg.get("session_secret"):
            self.api.load_manual(self.cfg["token"], self.cfg["session_secret"],
                                 self.cfg.get("device_id", ""))
            logger.info("登录会话就绪（手动凭据）")
            return True

        logger.error("未获取到登录凭据。请在 TUI 的「登录方式管理」中选择微信一键登录或短信验证码登录。")
        return False

    def prepare_targets(self):
        aid = str(self.cfg["activity_id"])
        targets = []
        try:
            sessions, _ = self.api.get_sessions(aid)
        except Exception as e:
            logger.warning(f"拉取实时场次失败：{e}")
            sessions = []
        wanted = [str(x) for x in self.cfg.get("session_ids") or []]
        for sid in wanted:
            hit = next((s for s in sessions if s["id"] == sid), None)
            if hit:
                targets.append(hit)
            else:
                # 场次接口维护/未开放时，用已保存的目标信息构造占位（到点后服务端返回真实状态）
                tinfo = next((t for t in self.cfg.get("target_info") or [] if str(t["id"]) == sid), None) or {}
                targets.append({
                    "id": sid, "activity_id": aid, "name": f"场次 #{sid}",
                    "date": tinfo.get("date", ""), "time_text": tinfo.get("time_text", ""),
                    "venue_name": tinfo.get("venue_name", ""), "venue_id": "",
                    "signup_start_at": tinfo.get("signup_start_at") or self.cfg.get("activity_signup_start_ms") or 0,
                    "type": tinfo.get("type", "普通预约"), "stub": True,
                })
        # 按开抢时间、日期排序，保证优先场在前
        targets.sort(key=lambda s: (s.get("signup_start_at") or 0, s.get("date", ""), int(s["id"])))
        self.targets = targets
        for t in self.targets:
            logger.info(f"目标场次 #{t['id']} {t.get('date','')} {t.get('time_text','')} {t.get('venue_name','')} "
                        f"开抢={fmt_cn(t.get('signup_start_at') or 0)}")

    def precheck_targets(self):
        if not self.targets:
            return True
        r = self.api.precheck(self.targets[0]["id"])
        if r.get("code") != 0:
            logger.warning(f"预检接口返回 {r.get('code')} {r.get('msg')}（非致命，将在下单时由服务端最终校验）")
            return True
        d = r.get("data") or {}
        logger.info(f"预检结果：实名={d.get('realName')} 手机={d.get('phoneMasked')} 需订阅={d.get('needSubscribe')} "
                    f"需实名资料={d.get('needRealName')}")
        if d.get("needRealName"):
            logger.error("账号尚未完成实名资料填写，请先在小程序内完成后再运行。")
            return False
        if d.get("enrollConflict"):
            logger.warning(f"检测到时间冲突提示：{d['enrollConflict'].get('message') or d['enrollConflict']}")
        return True

    # ---- 防风控关联结果处理 ----
    def poll_queue_until_passed(self, queue_token: str, request_id: str, deadline: float) -> str:
        step = max(2.0, float(self.cfg.get("queue_poll_delay", 3.0)))
        while time.time() < deadline and not self._stop:
            r = self.api.queue_status(queue_token)
            d = r.get("data") or {}
            state = d.get("state")
            logger.info(f"排队状态：{state} 位置={d.get('position')} 预计等待={d.get('etaSec')}s code={r.get('code')}")
            if r.get("requestId") and r.get("requestId") != request_id:
                pass
            if state == "passed":
                return "passed"
            if state == "expired":
                return "expired"
            time.sleep(self.risk_guard.jitter_sec(step))
        return "timeout"

    def handle_captcha(self) -> str:
        """返回新的 captchaToken（ticket）或 None（取消/停止）。"""
        cap = self.api.captcha_info()
        cid = str(cap.get("captchaId") or "")
        mode = self.cfg.get("captcha_mode", "auto")
        logger.warning(f"触发腾讯人机验证（captchaId={cid or '未知'}, mode={cap.get('mode')}, "
                       f"riskLevel={cap.get('riskLevel')}），当前策略={mode}。")
        if mode == "ticket" and self.captcha_ticket:
            return self.captcha_ticket
        if mode == "pause_exit":
            self._stop = True
            return None

        if mode == "auto" and cid:
            def on_unsupported(d, dyn):
                logger.warning(f"验证码类型非滑块（subcapclass={d.get('subcapclass')}，"
                               f"提示={dyn.get('instruction')}），自动模板匹配不适用，转人工协同")

            solver = TencentCaptchaSolver(
                cid, logger=logger,
                min_confidence=float(self.cfg.get("captcha_min_confidence", 0.55)),
            )
            ticket = solver.solve(
                max_rounds=int(self.cfg.get("captcha_auto_retries", 3)),
                on_unsupported=on_unsupported,
            )
            if ticket:
                return ticket
            logger.warning("自动识别未通过，尝试唤起小程序原生验证码弹窗（本人手动滑动）")
            return self._try_cdp_captcha(cid)

        if mode == "cdp":
            return self._try_cdp_captcha(cid)

        if mode == "relay" and cid:
            relay = SakuraRelay(cid, logger=logger,
                                timeout=float(self.cfg.get("captcha_relay_timeout", 180.0)),
                                port=int(self.cfg.get("captcha_relay_port", 0))).start()
            qr = relay.qr_terminal()
            logger.warning(f"请用 Sakura 客户端扫码，或打开 {relay.url} 完成滑块；ID={relay.req_id}")
            if qr:
                print(qr)
            ticket = relay.wait()
            if ticket:
                logger.success("扫码协同已收到 ticket")
                return ticket
            logger.warning("扫码协同超时，可在终端手动输入 ticket")
            return self._ask_ticket(cid)

        return self._ask_ticket(cid)

    def _try_cdp_captcha(self, cid: str) -> str | None:
        cdp_url = normalize_cdp_url(self.cfg.get("cdp_url") or DEFAULT_CDP)
        ticket = solve_via_cdp(cdp_url, logger=logger)
        if ticket:
            return ticket
        return self._ask_ticket(cid)

    def try_reserve(self, t: dict, request_id: str, deadline: float, can_ask_captcha: bool = True) -> str:
        """
        对单个场次执行一次（含幂等重试/排队续交/人机验证重试）提交。
        返回值：
          success / dry / next（跳过该场次）/ stop（终止任务）
          retry_same（结果不确定，必须复用同一 requestId 重试）
          retry_new（确定性业务失败，下一次换新的 requestId）
        """
        sid = str(t["id"])
        aid = str(t.get("activity_id") or self.cfg["activity_id"])
        if self.dry_run:
            payload = {"activityId": int(aid), "sessionId": int(sid), "selfConfirmed": True,
                       "clientAt": self.api.server_now_ms(), "requestId": request_id}
            logger.success(f"[DRY-RUN] 已生成签名下单请求（未发送 POST）：requestId={request_id} payload={json.dumps(payload, ensure_ascii=False)}")
            return "dry"

        self.risk_guard.co_delay()
        r = self.api.create_reservation(aid, sid, request_id, self.subscribe_auth, self.captcha_ticket)
        code = r.get("code")
        http_status = r.get("http_status") or 200
        msg = r.get("msg") or ERR_TEXT.get(code, "")

        # 1. 业务成功
        if code == 0:
            data = r.get("data") or {}
            if data.get("reservationId"):
                self.success_count += 1
                self.risk_guard.note_success()
                logger.success(f"预约成功！session={sid} reservationId={data['reservationId']} "
                               f"no={data.get('reservationNo') or ''} idempotent={data.get('idempotentHit')}")
                self._notify(f"预约成功 #{data['reservationId']}\n活动：{self.cfg.get('activity_title')}\n场次：{t.get('date')} {t.get('time_text')}")
                print("\a", end="", flush=True)
                return "success"
            qt = (data.get("queue") or {}).get("queueToken") or data.get("queueToken")
            if qt:
                logger.warning(f"进入排队 queueToken={qt}")
                st = self.poll_queue_until_passed(qt, request_id, deadline)
                if st == "passed":
                    # 幂等续交（复用同一 requestId）
                    return self.try_reserve(t, request_id, deadline, can_ask_captcha=False)
                hit = self.api.find_by_request_id(request_id)
                if hit:
                    self.success_count += 1
                    self.risk_guard.note_success()
                    logger.success(f"对账确认预约成功：{hit.get('id') or hit.get('reservationId')}")
                    return "success"
                return "retry_same"
            logger.warning(f"返回 code=0 但无 reservationId，对账确认中：{str(data)[:200]}")
            hit = self.api.find_by_request_id(request_id)
            if hit:
                self.success_count += 1
                return "success"
            return "retry_same"

        # 2. 严重风控：黑名单/限制报名
        if code in (40909,) or http_status in (412,):
            if self.risk_guard.handle_risk(f"HTTP={http_status} code={code} {msg}", severe=(code == 40909)):
                return "retry_new"
            self._stop = True
            return "stop"

        # 3. 人机验证 40913
        if code == 40913:
            if not can_ask_captcha:
                self.captcha_ticket = None
                return "next" if self.cfg.get("captcha_mode") == "pause_exit" else "retry_new"
            tok = self.handle_captcha()
            if tok:
                self.captcha_ticket = tok
                return self.try_reserve(t, request_id, deadline, can_ask_captcha=False)
            return "next"

        # 4. 登录失效：重读 CDP 会话重试
        if code in (40101, 40106, 40107):
            logger.warning(f"登录态失效（{code}），尝试从开发者工具重新读取会话")
            if self.ensure_credentials():
                return "retry_new"
            self._stop = True
            return "stop"

        # 5. 时间偏差：重新校时
        if code == 40103:
            self.api.sync_clock()
            logger.warning("触发时间戳偏差（40103），已重新同步服务端时间")
            return "retry_new"

        # 6. 限流/繁忙/排队频控 -> 防风控处理（BHYG 412 逻辑）
        if code in (42902, 42903, 42904, 50301) or http_status == 429:
            ok = self.risk_guard.handle_risk(f"code={code} {msg}", severe=False)
            if not ok:
                self._stop = True
                return "stop"
            return "retry_new"
        if code == 42901:
            logger.info(f"当前正在排队（42901），按 {self.cfg.get('queue_poll_delay', 3.0)}s 间隔重试同一 requestId")
            time.sleep(self.risk_guard.jitter_sec(float(self.cfg.get("queue_poll_delay", 3.0))))
            return "retry_same"

        # 7. 结果不确定类（50401/超时/网络/40901）-> 先对账再重试同一 requestId
        if code in (40901, 50401, 50001) or code in ("TIMEOUT", "NETWORK"):
            hit = self.api.find_by_request_id(request_id)
            if hit:
                self.success_count += 1
                self.risk_guard.note_success()
                logger.success(f"对账确认本次 requestId 已成功预约：{hit.get('id') or hit.get('reservationId')}")
                return "success"
            logger.warning(f"请求结果未确认（{code} {msg}），1.2s 后按同一 requestId 安全重试")
            time.sleep(self.risk_guard.jitter_sec(1.2))
            return "retry_same"

        # 8. 正常业务拒绝
        self.risk_guard.note_normal_fail(sold_out=(code == 40902))
        if code == 40902:
            logger.warning(f"场次 #{sid} 名额已满（40902）")
            return "retry_new"
        if code == 40904:
            logger.info(f"场次 #{sid} 当前不可报/未开放（40904 {msg}）")
            return "retry_new"
        if code == 40903:
            logger.success(f"场次 #{sid} 提示已报名（40903，视为已达成）：{msg}")
            self.success_count += 1
            self.risk_guard.note_success()
            return "next"
        if code == 40914:
            # 本活动报名后不可再约（跨场次限约）：说明账号已有本活动预约，直接按已达成并停止重试
            logger.success(f"场次 #{sid} 提示本活动已报名过（40914，视为已达成，停止重试）：{msg}")
            self.success_count += 1
            self.risk_guard.note_success()
            self._stop = True
            return "next"
        if code in (40907, 40911, 40916):
            logger.error(f"不可继续错误（{code} {msg}）：请在小程序内检查实名/限约次数/协议状态。已停止该任务。")
            self._stop = True
            return "stop"

        logger.warning(f"未知响应（code={code} http={http_status} msg={msg} traceId={r.get('traceId')}）")
        self.risk_guard.consecutive_errors += 1
        if self.risk_guard.consecutive_errors >= 30:
            self._stop = True
            return "stop"
        return "retry_new"

    def _notify(self, text: str):
        lines = [ln.rstrip() for ln in str(text or "").strip().splitlines()]
        title = (lines[0].strip() if lines else "") or "cygo 通知"
        desp = "\n".join(lines[1:]).strip()
        # Server酱 Max：环境变量 SERVERCHAN_SENDKEY 优先，其次 push_scmax_key；也兼容把 scx-... 直接填在 push_webhook
        scmax_key = (os.environ.get("SERVERCHAN_SENDKEY") or self.cfg.get("push_scmax_key") or "").strip()
        webhook = str(self.cfg.get("push_webhook") or "").strip()
        if not scmax_key and is_scmax_sendkey(webhook):
            scmax_key, webhook = webhook, ""
        if scmax_key:
            try:
                data = scmax_send(scmax_key, title, desp, tags=["cygo"])
                logger.info(f"Server酱 Max 推送已受理：pushid={data.get('pushid') or data.get('message_id') or ''}")
            except Exception as e:
                logger.warning(f"Server酱 Max 推送失败：{e}")
        if webhook:
            try:
                requests.post(webhook, json={"msgtype": "text", "text": {"content": text}}, timeout=5)
            except Exception as e:
                logger.warning(f"推送通知失败：{e}")

    # ---- 模式循环 ----
    def _lookup_open_time(self, t: dict) -> int:
        """带 TTL 缓存地查询场次开抢时间（ms），查询失败或为空返回 0。
        避免开抢时间尚未公布时，等待期的每一轮循环都重复请求 open-time 接口。"""
        sid = str(t["id"])
        ttl = float(self.cfg.get("open_time_ttl", 120.0))
        hit = self._open_time_cache.get(sid)
        if hit is not None and time.time() - hit[1] < ttl:
            return hit[0]
        open_at = 0
        try:
            ot = self.api.open_time(t["id"])
            open_str = ot.get("openAt")
            open_at = parse_ms(open_str) if open_str else 0
        except Exception:
            open_at = 0
        self._open_time_cache[sid] = (open_at, time.time())
        if open_at:
            t["signup_start_at"] = open_at
            self._open_time_cache[sid] = (open_at, time.time() + 86400)  # 已知开抢时间后长期有效
        return open_at

    def _wait_sync_interval(self, remain_sec: float) -> float:
        """等待期后台校时间隔：离得越远越稀疏（避免无人值守数天持续 30s 一次机械请求），
        越临近开抢越密集，并叠加 ±15% 随机抖动。"""
        if remain_sec > 3600:
            base = float(self.cfg.get("idle_sync_sec", 600.0))
        elif remain_sec > 300:
            base = float(self.cfg.get("wait_sync_sec", 120.0))
        else:
            base = float(self.cfg.get("near_sync_sec", 30.0))
        return max(5.0, base * random.uniform(0.85, 1.15))

    def _extend_deadline_for_open(self, deadline: float, next_open_ms: int) -> float:
        """定时模式截止时间自适应：max_minutes 以「开抢时刻」为起点计算，
        若已知开抢时间晚于当前截止时间，自动延长到 开抢 + max_minutes + 窗口时长，
        避免无人值守时任务在开抢前被 max_minutes 截断。"""
        if next_open_ms <= 0:
            return deadline
        budget = float(self.cfg.get("max_minutes", 30.0)) * 60.0
        need = next_open_ms / 1000.0 + budget + float(self.cfg.get("window_sec", 20.0))
        if need > deadline + 1.0:
            logger.info(f"定时模式自动延长任务截止时间：开抢 {fmt_cn(next_open_ms)} + max_minutes="
                        f"{self.cfg.get('max_minutes', 30.0)} 分钟 → 截止 {fmt_cn(int(need * 1000))}"
                        f"（原截止 {fmt_cn(int(deadline * 1000))}）")
            return need
        return deadline

    def _targets_ready_now(self) -> list[tuple[dict, float]]:
        """返回 (目标, 该目标的开抢时间ms) 列表，开抢时间未知时视为立即可抢。"""
        now = self.api.server_now_ms()
        out = []
        for t in self.targets:
            open_at = int(t.get("signup_start_at") or self.cfg.get("activity_signup_start_ms") or 0)
            if not open_at:
                open_at = self._lookup_open_time(t)
            out.append((t, open_at if open_at else now))
        return out

    def burst(self, deadline: float, candidates: list[dict]) -> bool:
        """集中抢购窗口：窗口内循环尝试候选场次，成功或达到目标次数提前结束。"""
        window_end = min(deadline, time.time() + float(self.cfg.get("window_sec", 20.0)))
        order_delay = float(self.cfg.get("order_delay", 0.8))
        rids = {str(t["id"]): op_id("reserve") for t in candidates}
        idx = 0
        logger.info(f"进入抢购窗口，持续 {max(0, window_end - time.time()):.1f}s，候选 {len(candidates)} 个场次")
        while time.time() < window_end and time.time() < deadline and not self._stop:
            if self.success_count >= int(self.cfg.get("max_success", 1)):
                return True
            t = candidates[idx % len(candidates)]
            idx += 1
            sid = str(t["id"])
            res = self.try_reserve(t, rids[sid], deadline)
            if res == "dry":
                return True
            if res == "success" and self.success_count >= int(self.cfg.get("max_success", 1)):
                return True
            if res == "next":
                candidates = [x for x in candidates if x is not t]
                if not candidates:
                    return False
                continue
            if res == "retry_new":
                # 确定性业务失败（满/未开放等），下一次用新幂等键
                rids[sid] = op_id("reserve")
            # retry_same 保持 rids[sid] 不变，确保服务端幂等去重
            self.risk_guard.maybe_slowdown()
            if order_delay > 0:
                time.sleep(self.risk_guard.jitter_sec(order_delay))
        return self.success_count >= int(self.cfg.get("max_success", 1))

    def run(self):
        if not self.ensure_credentials():
            raise RuntimeError("未能获取登录凭据，请确认微信开发者工具已打开且小程序已登录，调试端口可访问。")

        off = self.api.sync_clock()
        src_label = {"backend": "小程序后端 /api/open/v1/time", "ntp": "NTP", "init": "未同步"}.get(
            self.api.time_source, self.api.time_source)
        logger.info(f"时间校时完成（time_sync={self.cfg.get('time_sync', 'auto')}，生效来源={src_label}）："
                    f"相对本机偏差 {off}ms，另叠加手动 time_offset={self.cfg.get('time_offset', 0.0)}s")

        self.prepare_targets()
        if not self.targets:
            raise RuntimeError("没有可用的目标场次")
        if not self.precheck_targets():
            return

        if self.cfg.get("subscribe_mode") == "auto_cdp" and not self.dry_run:
            logger.info("请在微信开发者工具的小程序弹窗中确认订阅授权（120s 内）……")
            try:
                self.subscribe_auth = fetch_subscribe_auth(self.api, self.cfg.get("cdp_url") or DEFAULT_CDP, logger)
                if self.subscribe_auth:
                    logger.success("订阅授权成功，将随下单参数提交 subscribeAuth")
            except Exception as e:
                logger.warning(f"订阅授权未完成：{e}，将继续（不带 subscribeAuth）")

        deadline = time.time() + float(self.cfg.get("max_minutes", 30.0)) * 60.0
        mode = self.cfg.get("mode", "time")
        status_delay = float(self.cfg.get("status_delay", 3.0))

        if self.dry_run:
            logger.warning("[DRY-RUN] 跳过开抢等待，直接对每个目标场次生成一次下单请求")
            self.burst(deadline, list(self.targets))
            logger.info(f"DRY-RUN 结束，生成 {len(self.targets)} 个场次的签名请求（未发送任何下单 POST）")
            return

        if mode == "direct":
            logger.info("【直接抢票】模式启动")
            self.burst(deadline, list(self.targets))
        elif mode == "detect":
            logger.info("【检测模式】启动：检测到可报名或余量大于 0 后进入抢购窗口")
            quota_vers = {}
            last_rem: dict[str, object] = {}
            poll_round = 0
            max_delay = float(self.cfg.get("detect_max_delay", 15.0))
            while time.time() < deadline and self.success_count < int(self.cfg.get("max_success", 1)) and not self._stop:
                open_list = []
                changed = False
                for t in self.targets:
                    q = self.api.quota_poll(t["id"], quota_vers.get(t["id"]))
                    if q.get("code") in (42902, 42903, 42904):
                        if not self.risk_guard.handle_risk(f"quota-poll {q.get('code')}"):
                            return
                        break
                    if q.get("code") == 0:
                        quota_vers[t["id"]] = q.get("quotaVer")
                    rem = q.get("remaining") if isinstance(q.get("remaining"), int) else None
                    if last_rem.get(t["id"], "__init__") != rem:
                        changed = True
                        last_rem[t["id"]] = rem
                    logger.info(f"检测 #{t['id']}：余量={rem} canEnroll_cached={t.get('can_enroll')}")
                    if (rem is not None and rem > 0) or t.get("can_enroll") is True:
                        # 进一步确认开放时间
                        open_at = int(t.get("signup_start_at") or 0)
                        if not open_at or self.api.server_now_ms() >= open_at - 2000:
                            open_list.append(t)
                    time.sleep(self.risk_guard.jitter_sec(0.2))
                if open_list:
                    done = self.burst(deadline, open_list)
                    poll_round = 0
                    if done or self._stop:
                        break
                    logger.info("本轮抢购窗口结束未达成，回到余量检测模式")
                # 余量无变化且距已知开抢时间尚远时，指数退避降低轮询频率（上限 detect_max_delay）
                known_open = min([int(t.get("signup_start_at") or 0) for t in self.targets
                                  if int(t.get("signup_start_at") or 0)] or [0])
                near_open = bool(known_open and self.api.server_now_ms() >= known_open - 60000)
                if changed or near_open:
                    poll_round = 0
                else:
                    poll_round = min(poll_round + 1, 8)
                delay = min(max_delay, status_delay * (1.5 ** poll_round)) if poll_round else status_delay
                time.sleep(self.risk_guard.jitter_sec(delay))
        else:
            # 定时模式（BHYG mode_time 思路：提前 60s 粗等 -> 到点触发窗口 -> 窗口外持续窗口重试直到 deadline）
            logger.info("【定时模式】启动")
            if not any(int(t.get("signup_start_at") or 0) for t in self.targets):
                for t, _oa in self._targets_ready_now():  # 预先解析开抢时间（带缓存）用于截止时间计算
                    if t.get("signup_start_at"):
                        break
            known_opens = [int(t.get("signup_start_at") or 0) for t in self.targets if int(t.get("signup_start_at") or 0)]
            if known_opens:
                deadline = self._extend_deadline_for_open(deadline, min(known_opens))
            final_synced = False
            while time.time() < deadline and self.success_count < int(self.cfg.get("max_success", 1)) and not self._stop:
                now_ms = self.api.server_now_ms()
                upcoming = [(t, oa) for t, oa in self._targets_ready_now() if oa > 0]
                if not upcoming:
                    self.burst(deadline, list(self.targets))
                    time.sleep(self.risk_guard.jitter_sec(min(status_delay, 3.0)))
                    continue
                # 开抢时间可能在等待期间才被后端公布：每次拿到已知开抢时间都重新校准截止时间
                known_opens = [oa for t, oa in upcoming if int(t.get("signup_start_at") or 0)]
                if known_opens:
                    deadline = self._extend_deadline_for_open(deadline, min(known_opens))
                next_open = min(oa for _, oa in upcoming)
                diff_ms = next_open - now_ms - int(self.cfg.get("lead_ms", 0))
                if diff_ms > 60000:
                    # 等待期按剩余时间分级校时（远→稀疏、近→密集）+ 随机抖动，避免数天固定 30s 机械请求后端
                    final_synced = False
                    remain = diff_ms / 1000.0
                    chunk = max(1.0, min(self._wait_sync_interval(remain), remain - 60.0))
                    logger.info(f"距离开抢还有 {remain:.0f} 秒（下次校时约 {chunk:.0f}s 后，"
                                f"time_sync={self.cfg.get('time_sync', 'auto')}）")
                    time.sleep(chunk)
                    self.api.sync_clock()
                    continue
                if diff_ms > 5000:
                    if not final_synced:
                        # 进入最后 60s 做一次最终校时，之后按本机时钟按毫秒对齐到点
                        self.api.sync_clock()
                        final_synced = True
                        logger.info("进入开抢前最后 60s，完成最终校时，按本地时钟对齐到点")
                    time.sleep(min(1.0, diff_ms / 1000.0))
                    continue
                if diff_ms > 0:
                    time.sleep(diff_ms / 1000.0)
                    continue
                ready = [t for t, oa in self._targets_ready_now() if oa <= self.api.server_now_ms() + 200]
                if not ready:
                    ready = [u for u, _ in upcoming]
                done = self.burst(deadline, ready)
                if done or self._stop:
                    break
                logger.info("本轮窗口未达成，短暂停顿后继续下一轮窗口（按 order_delay 限速）")
                time.sleep(self.risk_guard.jitter_sec(min(status_delay, 2.0)))

        req_total = getattr(self.api, "req_count", None)
        if isinstance(req_total, int):
            logger.info(f"本次共向小程序后端发起 {req_total} 次 HTTP 请求")
        logger.info(f"任务结束。成功次数：{self.success_count} / 目标 {self.cfg.get('max_success')}")


# ---------------- 登录方式管理 ----------------
def do_wx_login(api: CygoAPI):
    raw = PB.input_prompt("调试地址（支持粘贴 devtools:// 链接）", api.cdp_url)
    api.cdp_url = normalize_cdp_url(raw)
    api.cfg["cdp_url"] = raw
    info = api.login_by_wx_cdp(api.cdp_url, persist=True)
    api.cfg["login_method"] = "cdp"
    logger.success(f"微信一键登录成功：userId={info['userId']}，有效期至 {fmt_cn(int(info['tokenExpireAt']))}")
    logger.info(f"凭据已保存至 {api.cfg.get('credential_file') or CREDENTIAL_FILE}（后续可脱离开发者工具运行）")


def do_sms_login(api: CygoAPI):
    phone = PB.input_prompt("请输入手机号", "", validator=lambda x: bool(re.fullmatch(r"1[3-9]\d{9}", x.strip())))
    logger.info("正在发送登录短信验证码……")
    d = api.send_login_sms(phone.strip())
    logger.info(f"验证码已发送（{d.get('ttlSec', 60)}s 有效，重发间隔 {d.get('retryAfterSec', 0)}s）")
    code = PB.input_prompt("请输入短信验证码", "", validator=lambda x: bool(re.fullmatch(r"\d{4,12}", x.strip())))
    info = api.login_by_sms(d["sendId"], code.strip(), persist=True)
    api.cfg["login_method"] = "credential"
    logger.success(f"短信登录成功：userId={info['userId']}，有效期至 {fmt_cn(int(info['tokenExpireAt']))}")
    logger.info(f"凭据已保存至 {api.cfg.get('credential_file') or CREDENTIAL_FILE}（后续无需开发者工具）")


def login_menu(api: CygoAPI):
    """
    小程序服务端仅提供 wx.login 静默登录与短信验证码登录，无扫码登录端点；
    本菜单提供两种直登方式 + 本地凭据持久化，无需二维码扫码或手动打开小程序点授权。
    """
    while True:
        sel = PB.list_prompt("请选择登录方式", [
            Choice("微信一键登录（CDP wx.login 静默登录，免扫码免授权框，自动保存凭据）", data="wx"),
            Choice("短信验证码登录（无需开发者工具，手机号 + 验证码）", data="sms"),
            Choice("从本地凭据文件加载（脱离开发者工具运行）", data="file"),
            Choice("读取开发者工具当前会话", data="cdp"),
            Choice("手动输入 token / sessionSecret / deviceId", data="manual"),
            Choice("返回", data="back"),
        ])
        if sel == "back":
            return
        cred_file = api.cfg.get("credential_file") or CREDENTIAL_FILE
        try:
            if sel == "wx":
                do_wx_login(api)
            elif sel == "sms":
                do_sms_login(api)
            elif sel == "file":
                raw = PB.input_prompt("凭据文件路径（直接回车使用默认）", str(cred_file))
                d = load_credential(raw.strip() or cred_file)
                api.load_from_credential(raw.strip() or cred_file)
                api.cfg["credential_file"] = str(raw.strip() or cred_file)
                api.cfg["login_method"] = "credential"
                logger.success(f"本地凭据已加载：userId={d.get('userId')}，登录方式={d.get('loginMethod') or '未知'}")
            elif sel == "cdp":
                raw = PB.input_prompt("调试地址（支持粘贴 devtools:// 链接）", api.cdp_url)
                api.cdp_url = normalize_cdp_url(raw)
                info = api.load_from_cdp(api.cdp_url)
                api.cfg["login_method"] = "cdp"
                logger.success(f"会话读取成功：userId={info['userId']}，有效期至 {fmt_cn(int(info['tokenExpireAt']))}")
            elif sel == "manual":
                tok = PB.input_prompt("X-Token", "", validator=lambda x: bool(x.strip()))
                sec = PB.input_prompt("sessionSecret（64 位 hex）", "",
                                      validator=lambda x: bool(re.fullmatch(r"[0-9a-fA-F]{64}", x.strip())))
                dev = PB.input_prompt("X-Device-Id（留空自动生成）", api.device_id)
                api.load_manual(tok.strip(), sec.strip(), dev.strip())
                save_credential({"token": api.token, "sessionSecret": api.session_secret,
                                 "deviceId": api.device_id, "loginMethod": "manual"}, cred_file)
                api.cfg["login_method"] = "credential"
                logger.success("手动凭据已设置并保存")
        except (CancelledError, KeyboardInterrupt):
            logger.warning("已取消登录操作")
            return
        except Exception as e:
            logger.error(str(e))


# ---------------- 实用工具菜单（参考 BHYG utility） ----------------
def tools_menu(api: CygoAPI):
    while True:
        sel = PB.list_prompt("请选择实用工具", [
            Choice("登录方式管理（微信一键登录 / 短信验证码 / 本地凭据）", data="login"),
            Choice("从微信开发者工具重新读取登录会话", data="relogin"),
            Choice("手动设置时间偏移 time_offset", data="offset"),
            Choice("查看我的预约列表", data="my_res"),
            Choice("设置成功推送（企业微信 Webhook URL / Server酱 Max SendKey scx-...）", data="webhook"),
            Choice("恢复初始设置（删除 task.json）", data="reset"),
            Choice("返回", data="back"),
        ])
        if sel == "back":
            return
        if sel == "login":
            login_menu(api)
        elif sel == "relogin":
            raw = PB.input_prompt("调试地址（支持粘贴 devtools:// 链接）", api.cdp_url)
            api.cdp_url = normalize_cdp_url(raw)
            try:
                info = api.load_from_cdp(api.cdp_url)
                logger.success(f"会话读取成功：userId={info['userId']}，token 有效期至 {fmt_cn(int(info['tokenExpireAt']))}")
            except Exception as e:
                logger.error(str(e))
        elif sel == "offset":
            v = ask_float("时间偏移（秒，叠加在服务端自动校时之上）", api.cfg.get("time_offset", 0.0), -30.0)
            api.cfg["time_offset"] = v
            logger.success(f"已设置 time_offset={v}s")
        elif sel == "my_res":
            try:
                try:
                    api.load_from_cdp(api.cdp_url)
                except Exception:
                    api.load_from_credential(api.cfg.get("credential_file") or CREDENTIAL_FILE)
                items = api.list_my_reservations(1, 20)
                logger.info(f"共获取 {len(items)} 条预约")
                for it in items:
                    logger.info(f"  reservationId={it.get('reservationId') or it.get('id')} status={it.get('status')} "
                                f"{it.get('sessionStart') or ''} {it.get('activityName') or it.get('activityTitle') or ''} no={it.get('reservationNo') or ''}")
            except Exception as e:
                logger.error(str(e))
        elif sel == "webhook":
            cur = api.cfg.get("push_scmax_key") or api.cfg.get("push_webhook", "")
            u = PB.input_prompt("推送地址：企业微信 Webhook URL 或 Server酱 Max SendKey（scx-...）；留空关闭", cur)
            u = u.strip()
            if is_scmax_sendkey(u):
                api.cfg["push_scmax_key"] = u
                api.cfg["push_webhook"] = ""
            else:
                api.cfg["push_webhook"] = u
                api.cfg["push_scmax_key"] = ""
            logger.success("推送配置已更新（保存配置后生效）")
        elif sel == "reset":
            if PB.confirm_prompt("确定要删除本地 task.json 与缓存吗？此操作不可恢复", False):
                for p in (TASK_FILE, CACHE_FILE):
                    if p.exists():
                        p.unlink()
                logger.success("已恢复初始设置")


# CYGO 字符艺术（block 字体，内嵌静态字模，免依赖；风格对齐 BHYG_Legacy 横幅）
_CYGO_ART = [
    "  _|_|_|  _|      _|    _|_|_|    _|_|    ",
    "_|          _|  _|    _|        _|    _|  ",
    "_|            _|      _|  _|_|  _|    _|  ",
    "_|            _|      _|    _|  _|    _|  ",
    "  _|_|_|      _|        _|_|_|    _|_|    ",
]
# 纵向渐变色（青 → 蓝 → 紫），终端不支持颜色时自动回退纯文本
_CYGO_COLORS = ["\033[38;5;51m", "\033[38;5;45m", "\033[38;5;39m", "\033[38;5;33m", "\033[38;5;63m"]


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR") or os.environ.get("TERM", "").lower() in ("xterm-256color", "screen-256color"):
        return True
    return bool(getattr(sys.stdout, "isatty", lambda: False)())


def print_banner():
    color = _supports_color()
    reset = "\033[0m" if color else ""
    print("=" * 68)
    for i, line in enumerate(_CYGO_ART):
        pad = " " * max(0, (68 - len(line)) // 2)
        c = _CYGO_COLORS[i % len(_CYGO_COLORS)] if color else ""
        print(f"{c}{pad}{line.rstrip()}{reset}")
    print(f"  目标小程序：{APPID}   网关：{BASE}")
    print("=" * 68)
    logger.warning("提示：")
    logger.warning("1. 本工具仅供本人账号自动化预约使用，请遵守活动规则与平台协议。")
    logger.warning("2. status_delay 直接影响风控概率，小程序原生轮询间隔为 3s，切勿盲目调小。")
    logger.warning("3. 人机验证（40913）：auto 模式支持滑块拼图、文字点选、图标点选自动识别（低置信度不乱点），失败自动转 cdp/扫码/手输。")
    logger.warning("4. 登录支持：微信一键登录（CDP wx.login 静默）/ 短信验证码登录（脱离开发者工具）/ 本地凭据；服务端未提供扫码登录端点。")


def main():
    global PB
    parser = argparse.ArgumentParser(description="ciyuango 预约自动抢购 TUI")
    parser.add_argument("--run", action="store_true", help="不进入 TUI，直接按配置文件运行")
    parser.add_argument("--config", default=str(TASK_FILE), help="配置文件路径")
    parser.add_argument("--dry-run", action="store_true", help="干跑：走解析/预检/校时，但不发送真实下单 POST")
    args = parser.parse_args()

    print_banner()
    api = CygoAPI(logger=logger)

    if args.run:
        cfg = copy.deepcopy(DEFAULT_CONFIG)
        cfg.update(json.loads(Path(args.config).read_text(encoding="utf-8")))
        if args.dry_run:
            logger.warning("当前为 DRY-RUN 模式，不会发送真实预约请求")
        hunter = CygoHunter(cfg, dry_run=args.dry_run)
        try:
            hunter.run()
        except KeyboardInterrupt:
            logger.info("已手动退出")
        return

    while True:
        old = load_task()
        opts = []
        if old:
            opts.append(Choice("延续上次启动配置，立即开始", data="keep_all"))
            opts.append(Choice("沿用上次的目标（活动/城市/日期/场次），重新设置循环参数", data="keep_target"))
        opts.append(Choice("全新配置（活动 → 城市 → 日期 → 场次 → 循环参数）", data="new"))
        opts.append(Choice("登录方式管理（微信一键登录 / 短信验证码 / 本地凭据）", data="login"))
        opts.append(Choice("进入实用工具", data="tools"))
        opts.append(Choice("退出", data="exit"))

        try:
            sel = PB.list_prompt("请选择运行设置", opts)
        except (CancelledError, KeyboardInterrupt):
            logger.info("已手动退出")
            return

        if sel == "exit":
            return
        if sel == "login":
            api.cfg.update(old or DEFAULT_CONFIG)
            try:
                login_menu(api)
                if old:
                    save_task({**old, **{k: api.cfg.get(k, old.get(k))
                                         for k in ("time_offset", "push_webhook", "push_scmax_key", "cdp_url",
                                                   "login_method", "credential_file")}})
            except (CancelledError, KeyboardInterrupt):
                pass
            continue
        if sel == "tools":
            api.cfg.update(old or DEFAULT_CONFIG)
            try:
                tools_menu(api)
                if old:
                    save_task({**old, **{k: api.cfg.get(k, old.get(k))
                                         for k in ("time_offset", "push_webhook", "push_scmax_key", "cdp_url",
                                                   "login_method", "credential_file")}})
            except (CancelledError, KeyboardInterrupt):
                pass
            continue

        cfg = copy.deepcopy(DEFAULT_CONFIG)
        try:
            if sel == "keep_all" and old:
                cfg.update(old)
            else:
                if sel == "keep_target" and old:
                    cfg.update(old)
                else:
                    raw_cdp = PB.input_prompt("调试地址（可直接粘贴 devtools:// 链接；输入 sms 改用短信验证码登录）", cfg["cdp_url"])
                    if raw_cdp.strip().lower() == "sms":
                        cfg["login_method"] = "credential"
                        do_sms_login(api)
                    else:
                        cfg["cdp_url"] = normalize_cdp_url(raw_cdp)
                        api.cdp_url = cfg["cdp_url"]
                    if not wizard_target(api, cfg):
                        continue
                wizard_loop_params(cfg)

            if PB.confirm_prompt("保存当前配置到 task.json 并立即运行？", True):
                save_task(cfg)
                logger.success("配置已保存到 task.json")
                hunter = CygoHunter(cfg, dry_run=args.dry_run)
                try:
                    hunter.run()
                except KeyboardInterrupt:
                    logger.info("已手动退出（15s 内可安全关闭窗口）")
                    time.sleep(1)
            else:
                save_task(cfg)
                logger.info("配置已保存，返回主菜单")
        except CancelledError:
            logger.warning("已取消当前输入，返回主菜单")
        except Exception as e:
            logger.error(f"运行异常：{e}")


if __name__ == "__main__":
    main()
