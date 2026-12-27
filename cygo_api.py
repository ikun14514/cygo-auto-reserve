# -*- coding: utf-8 -*-
"""
cygo_api.py —— ciyuango 小程序 (wx6be9f205bbe5b451) 逆向客户端 + 防风控控制层 + 目录解析

逆向来源（运行时模块源码）：
  services/api.js、services/request.js、services/signature.js、
  services/reservationOperations.js、services/catalog.js、
  composables/useQuotaBoard.js、composables/useSessionLive.js、
  pages/reservations/confirm.js、pages/activity/index.js、
  components/catalog/ActivitySessionPicker.js

防风控设计参考 BHYG_Legacy：
  - 轮询间隔 status_delay 可配并提示风控概率（小程序原生节奏为 3s）
  - 下单前置延时 co_delay
  - 触发风控码后的冷却暂停 + 人工确认恢复（对应 BHYG 412 -> pause 60s -> ConfirmPrompt）
  - 降速与冷却窗口（对应 BHYG errno=3 强制慢速 5s / 20s 检测窗口）
  - 请求间隔随机抖动 jitter，时间偏移 time_offset 与自动校时
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import socket
import struct
import sys
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import requests
import websocket

BASE = "https://formal.ciyuango.com.cn"
CLIENT_VER = "1.0.0"
APPID = "wx6be9f205bbe5b451"
DEFAULT_CDP = "ws://127.0.0.1:62000/wx6be9f205bbe5b451"
CN_TZ = dt.timezone(dt.timedelta(hours=8))  # /api/open/v1/time 返回 tz=Asia/Shanghai

DEFAULT_UA = (
    "Mozilla/5.0 (Linux; Android 13; 2201123C Build/TKQ1.220829.002; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/111.0.5563.116 "
    "Mobile Safari/537.36 XWEB/5257 MMWEBSDK/20231202 MMWEBID/1234 "
    "MicroMessenger/8.0.44.2502(0x28002C52) WeChat/arm64 Weixin NetType/WIFI Language/zh_CN "
    f"ABI/arm64 miniProgram/{APPID}"
)

# 与 services/signature.js 中豁免集合完全一致
SIGN_EXEMPT = {
    "/api/open/v1/bootstrap", "/api/open/v1/upload/token", "/api/open/v1/captcha",
    "/api/open/v1/sms/code", "/api/open/v1/client/log", "/api/xcx/v1/auth/wx-login",
    "/api/xcx/v1/auth/phone-bind", "/api/xcx/v1/auth/sms-login", "/api/xcx/v1/auth/agree",
    "/api/open/v1/share/ticket",
}

# 服务端错误码（services/errors.js + services/reservations.js + 实测）
ERR_TEXT = {
    40101: "登录已失效，请重新登录", 40102: "请求签名校验失败", 40103: "请求已过期（时间戳偏差过大）",
    40104: "请求标识已使用", 40105: "当前身份无法执行此操作", 40106: "当前账号已下线", 40107: "登录凭据已过期",
    40901: "重复提交正在确认", 40902: "本场名额已满", 40903: "该场次已报名或已参与抽选",
    40904: "当前场次不可报名（未开放或已截止）", 40907: "报名次数已达上限", 40909: "账号处于黑名单或限制报名状态",
    40911: "尚未完成实名资料", 40913: "安全验证未通过（人机验证）", 40914: "本活动报名后不可再约（已报名过一次）",
    40916: "协议已更新需重新确认",
    42201: "参数校验未通过", 42901: "当前正在排队", 42902: "操作较频繁", 42903: "请求较频繁",
    42904: "请稍后重试", 50001: "服务暂时不可用", 50301: "当前服务繁忙", 50401: "请求超时（结果待确认）",
}

# BHYG 412 对应的风控/限流信号
RISK_HTTP_STATUS = {412, 429}
RISK_BIZ_CODES = {42902, 42903, 42904, 50301}
FATAL_BIZ_CODES = {40909}  # 黑名单/限制报名，立即熔断


class ApiException(Exception):
    def __init__(self, code, msg, http_status=200, data=None, trace_id=""):
        super().__init__(f"{code} {msg}")
        self.code = code
        self.msg = msg
        self.http_status = http_status
        self.data = data
        self.trace_id = trace_id
        self.text = ERR_TEXT.get(code, msg)


def op_id(prefix="req") -> str:
    return f"{prefix}-{int(time.time() * 1000):x}-{secrets.token_hex(4)}"


def parse_ms(value) -> int:
    """catalog.js 的 timeMillis 等价实现；字符串时间按服务端时区 UTC+8 解析。"""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        v = float(value)
        if v <= 0:
            return 0
        return int(v * 1000) if v < 1e12 else int(v)
    if isinstance(value, str) and value.strip():
        s = value.strip()
        try:
            if re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}", s):
                s2 = s.replace(" ", "T")
                if "+" not in s2[10:] and "Z" not in s2:
                    s2 += "+08:00"
                return int(dt.datetime.fromisoformat(s2).timestamp() * 1000)
            return int(float(s) * (1000 if float(s) < 1e12 else 1))
        except ValueError:
            return 0
    return 0


def fmt_cn(ms: int, pattern="%Y-%m-%d %H:%M") -> str:
    if not ms:
        return "-"
    return dt.datetime.fromtimestamp(ms / 1000, CN_TZ).strftime(pattern)


def date_key_cn(ms: int | None = None) -> str:
    ms = int(time.time() * 1000) if ms is None else ms
    return dt.datetime.fromtimestamp(ms / 1000, CN_TZ).strftime("%Y-%m-%d")


def display_city(city, province) -> str:
    """catalog.js displayCity 原样移植：市辖区/市辖县/辖区/空 回退取省名。"""
    bad = {"", "市辖区", "市辖县", "辖区"}
    c = city.strip() if isinstance(city, str) else ""
    p = province.strip() if isinstance(province, str) else ""
    return p if c in bad else c


def normalize_city_fallback(text: str) -> str:
    """当门店 province 缺失时，从地址或门店名前缀兜底识别城市（直辖市/地级市）。"""
    text = (text or "").strip()
    m = re.match(r"^(北京市|天津市|上海市|重庆市)", text)
    if m:
        return m.group(1)
    m = re.match(r"^([\u4e00-\u9fa5]{2,6}?市)", text)
    return m.group(1) if m else ""


# ---------------- CDP 会话读取 ----------------
def normalize_cdp_url(raw: str) -> str:
    """支持直接粘贴 devtools://devtools/bundled/inspector.html?ws=127.0.0.1:62000/wx..."""
    raw = (raw or "").strip()
    if raw.startswith("devtools://"):
        q = parse_qs(urlparse(raw).query)
        if q.get("ws"):
            return "ws://" + q["ws"][0]
    if raw.startswith("http://"):
        return "ws://" + raw[len("http://"):]
    if raw.startswith("https://"):
        return "wss://" + raw[len("https://"):]
    if raw and not raw.startswith("ws"):
        return "ws://" + raw
    return raw or DEFAULT_CDP


def cdp_call(ws_url: str, method: str, params: dict | None = None, timeout=10) -> dict:
    ws = websocket.create_connection(
        ws_url, timeout=timeout, suppress_origin=True,
        http_no_proxy=["127.0.0.1", "localhost"],
    )
    try:
        ws.send(json.dumps({"id": 1, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while time.time() < deadline:
            msg = json.loads(ws.recv())
            if msg.get("id") == 1:
                if "error" in msg:
                    raise RuntimeError(str(msg["error"]))
                return msg.get("result", {})
        raise TimeoutError("CDP 响应超时")
    finally:
        ws.close()


def _appservice_ctx_ids(cdp_input: str):
    ws_url = normalize_cdp_url(cdp_input)
    ws = websocket.create_connection(
        ws_url, timeout=10, suppress_origin=True,
        http_no_proxy=["127.0.0.1", "localhost"],
    )
    try:
        ws.send(json.dumps({"id": 1, "method": "Runtime.enable", "params": {}}))
        ids = []
        deadline = time.time() + 4
        while time.time() < deadline:
            try:
                m = json.loads(ws.recv())
            except Exception:
                break
            if m.get("method") == "Runtime.executionContextCreated":
                c = m.get("params", {}).get("context", {})
                if c.get("auxData", {}).get("type") == "default":
                    ids.append(c.get("id"))
            if m.get("id") == 1:
                # 再短暂收一下尾部事件
                deadline = min(deadline, time.time() + 0.4)
        found = []
        mid = 100
        for cid in ids:
            mid += 1
            ws.send(json.dumps({
                "id": mid, "method": "Runtime.evaluate",
                "params": {"expression": "typeof wx !== 'undefined' && typeof wx.getStorageSync === 'function'", "contextId": cid, "returnByValue": True},
            }))
            t_end = time.time() + 3
            while time.time() < t_end:
                m = json.loads(ws.recv())
                if m.get("id") == mid:
                    if (m.get("result", {}).get("result") or {}).get("value"):
                        found.append(cid)
                    break
        return ws, found
    except Exception:
        ws.close()
        raise


def read_session_from_cdp(cdp_input: str = DEFAULT_CDP) -> dict:
    """从微信开发者工具 CDP 读取已登录用户凭据与设备 ID（只读）。"""
    ws, ctx_ids = _appservice_ctx_ids(cdp_input)
    try:
        expr = (
            '(function(){try{'
            'var s=wx.getStorageSync("cygo:v1:session");'
            'var d=wx.getStorageSync("cygo:v1:installation-id");'
            'return JSON.stringify({s:s,d:d});'
            '}catch(e){return ""}})()'
        )
        for idx, cid in enumerate(ctx_ids):
            mid = 500 + idx
            ws.send(json.dumps({
                "id": mid, "method": "Runtime.evaluate",
                "params": {"expression": expr, "contextId": cid, "returnByValue": True},
            }))
            while True:
                m = json.loads(ws.recv())
                if m.get("id") == mid:
                    val = ((m.get("result") or {}).get("result") or {}).get("value")
                    break
            if not val:
                continue
            try:
                obj = json.loads(val)
            except (ValueError, TypeError):
                continue
            s = obj.get("s") or {}
            cred = s.get("credential") or {}
            if s.get("role") == "user" and cred.get("token") and cred.get("sessionSecret"):
                return {
                    "token": cred["token"],
                    "sessionSecret": cred["sessionSecret"],
                    "deviceId": obj.get("d") or op_id("device"),
                    "userId": str(s.get("subjectId", "")),
                    "tokenExpireAt": cred.get("tokenExpireAt") or 0,
                }
        raise RuntimeError("开发者工具当前未检测到已登录的用户会话，请先登录小程序（或手动传入 token/secret）")
    finally:
        ws.close()


# ---------------- 登录与凭据（wx.login / 短信验证码 / 本地凭据） ----------------
def app_data_dir() -> Path:
    """返回程序数据目录；PyInstaller 冻结后指向 exe 所在目录，而非临时解包目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


CREDENTIAL_FILE = app_data_dir() / "credentials.json"


def _der_read(buf: bytes, i: int):
    tag = buf[i]
    i += 1
    length = buf[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + length], i + length


def _parse_spki_rsa_public_key(der: bytes):
    """解析 DER SubjectPublicKeyInfo（RSA），返回 (n, e)。"""
    _, seq, _ = _der_read(der, 0)
    _, _alg, i = _der_read(seq, 0)
    _, bits, _ = _der_read(seq, i)
    _, rsa, _ = _der_read(bits[1:], 0)
    _, n_bytes, j = _der_read(rsa, 0)
    _, e_bytes, _ = _der_read(rsa, j)
    return int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")


def _mgf1_sha256(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def oaep_encrypt_phone(public_key_b64: str, phone: str) -> str:
    """
    复刻 services/oaep.js + services/loginSms.js：
    RSA-OAEP-256（SHA-256 / MGF1-SHA-256 / 32 字节随机 seed / 空 label），纯标准库零依赖。
    """
    der = base64.b64decode("".join(public_key_b64.split()))
    n, e = _parse_spki_rsa_public_key(der)
    k = (n.bit_length() + 7) // 8
    h = 32
    msg = phone.encode("utf-8")
    if k < 2 * h + len(msg) + 2:
        raise ValueError("RSA 密钥长度不足")
    db = hashlib.sha256(b"").digest() + b"\x00" * (k - 2 * h - len(msg) - 2) + b"\x01" + msg
    seed = secrets.token_bytes(h)
    masked_db = bytes(a ^ b for a, b in zip(db, _mgf1_sha256(seed, k - h - 1)))
    masked_seed = bytes(a ^ b for a, b in zip(seed, _mgf1_sha256(masked_db, h)))
    em = b"\x00" + masked_seed + masked_db
    cipher = pow(int.from_bytes(em, "big"), e, n)
    return base64.b64encode(cipher.to_bytes(k, "big")).decode("ascii")


def cdp_eval_in_appservice(cdp_input: str, expression: str, timeout: float = 15, await_promise: bool = False):
    """在小程序 AppService 上下文执行 JS 并返回 value（供 wx.login / wx.requestSubscribeMessage 使用）。"""
    ws, ctx_ids = _appservice_ctx_ids(cdp_input)
    try:
        if not ctx_ids:
            raise RuntimeError("未找到小程序 AppService 执行上下文，请确认微信开发者工具已打开小程序")
        mid = 900
        ws.send(json.dumps({
            "id": mid, "method": "Runtime.evaluate",
            "params": {
                "expression": expression, "contextId": ctx_ids[0],
                "returnByValue": True, "awaitPromise": await_promise,
            },
        }))
        deadline = time.time() + timeout
        while time.time() < deadline:
            m = json.loads(ws.recv())
            if m.get("id") == mid:
                res = m.get("result") or {}
                if res.get("exceptionDetails"):
                    desc = (res["exceptionDetails"].get("exception") or {}).get("description") or res["exceptionDetails"].get("text", "JS 异常")
                    raise RuntimeError(str(desc))
                return (res.get("result") or {}).get("value")
        raise TimeoutError("CDP 执行超时")
    finally:
        ws.close()


def cdp_wx_login_code(cdp_input: str = DEFAULT_CDP, timeout: float = 15) -> str:
    """通过开发者工具 CDP 调用 wx.login({provider:'weixin'}) 静默获取一次性 code（无需扫码/弹窗）。"""
    expr = (
        "new Promise(function(resolve){"
        "try{wx.login({provider:'weixin',"
        "success:function(r){resolve(JSON.stringify({code:r.code||'',errMsg:r.errMsg||''}))},"
        "fail:function(e){resolve(JSON.stringify({err:(e&&e.errMsg)||String(e)}))}})}"
        "catch(e){resolve(JSON.stringify({err:String(e)}))}})"
    )
    raw = cdp_eval_in_appservice(cdp_input, expr, timeout=timeout, await_promise=True)
    try:
        obj = json.loads(raw or "{}")
    except (ValueError, TypeError):
        raise RuntimeError(f"wx.login 返回异常：{raw}")
    if obj.get("err"):
        raise RuntimeError(f"wx.login 失败：{obj['err']}")
    if not obj.get("code"):
        raise RuntimeError("wx.login 未返回 code，请检查开发者工具登录状态")
    return obj["code"]


def cdp_installation_id(cdp_input: str = DEFAULT_CDP) -> str:
    """读取小程序本地设备 ID，保持与小程序一致的 X-Device-Id，降低风控。"""
    expr = '(function(){try{return wx.getStorageSync("cygo:v1:installation-id")||""}catch(e){return ""}})()'
    try:
        return cdp_eval_in_appservice(cdp_input, expr, timeout=6) or ""
    except Exception:
        return ""


def save_credential(data: dict, path: str | Path | None = None) -> Path:
    """保存登录凭据到本地文件（仅本人使用，权限 0600；不写入 task.json）。"""
    p = Path(path) if path else CREDENTIAL_FILE
    out = {
        "token": data.get("token", ""),
        "sessionSecret": data.get("sessionSecret", ""),
        "deviceId": data.get("deviceId", ""),
        "userId": str(data.get("userId", "")),
        "tokenExpireAt": data.get("tokenExpireAt") or 0,
        "loginMethod": data.get("loginMethod", ""),
        "savedAt": int(time.time() * 1000),
    }
    p.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def load_credential(path: str | Path | None = None) -> dict:
    p = Path(path) if path else CREDENTIAL_FILE
    if not p.exists():
        raise FileNotFoundError(f"本地凭据文件不存在：{p}")
    d = json.loads(p.read_text(encoding="utf-8"))
    if not d.get("token") or not re.fullmatch(r"[0-9a-fA-F]{64}", str(d.get("sessionSecret") or "")):
        raise ValueError("本地凭据文件不完整或已损坏，请重新登录")
    return d


# ---------------- 防风控控制器 ----------------
class RiskGuard:
    """
    防风控控制：节奏抖动、下单延时、限流冷却、连续无货降速、人工确认恢复。
    参照 BHYG_Legacy：
      - 412/业务风控 -> risk=True -> 暂停 60s -> 提示切换网络并确认继续
      - errno=3 慢一点 -> 强制慢速冷却
      - detect 模式 20s 抢购窗口
    """

    def __init__(self, config: dict, logger, confirm_cb=None, ask_ticket_cb=None):
        self.cfg = config
        self.log = logger
        self.confirm_cb = confirm_cb          # fn(question: str) -> bool
        self.ask_ticket_cb = ask_ticket_cb    # fn(captcha_id: str) -> str | None
        self.risk = False
        self.risk_count = 0
        self.sold_out_streak = 0
        self.consecutive_errors = 0

    def jitter_sec(self, base_sec: float) -> float:
        j = float(self.cfg.get("jitter_ms", 150)) / 1000.0
        return max(0.0, base_sec + (random.uniform(0, j) if j > 0 else 0.0))

    def co_delay(self):
        d = float(self.cfg.get("co_delay", 0.0))
        if d > 0:
            time.sleep(self.jitter_sec(d))

    def note_success(self):
        self.risk = False
        self.risk_count = 0
        self.consecutive_errors = 0

    def note_normal_fail(self, sold_out=False):
        self.consecutive_errors += 1
        if sold_out:
            self.sold_out_streak += 1
        else:
            self.sold_out_streak = 0

    def maybe_slowdown(self) -> bool:
        """连续无货/业务失败达到阈值后强制慢速冷却（参照 BHYG errno=3 slowdown_5s）。"""
        threshold = int(self.cfg.get("sold_out_threshold", 12))
        if threshold > 0 and self.sold_out_streak >= threshold and self.sold_out_streak % threshold == 0:
            cool = float(self.cfg.get("slowdown_sec", 5.0))
            self.log.warning(f"连续 {self.sold_out_streak} 次未抢到（名额已满/不可报），进入 {cool:.1f}s 降速冷却以防风控")
            time.sleep(self.jitter_sec(cool))
            return True
        return False

    def handle_risk(self, reason: str, severe=False) -> bool:
        """返回 True 表示继续，False 表示熔断停止。"""
        self.risk = True
        self.risk_count += 1
        pause = float(self.cfg.get("risk_pause_sec", 60.0))
        max_pause = float(self.cfg.get("risk_pause_max_sec", 300.0))
        action = self.cfg.get("risk_action", "ask")

        self.log.error(f"触发风控/限流信号：{reason}")
        self.log.error("防风控提示：请勿连续高频重试；必要时手动切换网络环境（开关飞行模式/切换 Wi-Fi）。")

        if severe:
            self.log.error("命中严重风控码（如 40909 黑名单/限制报名），为防止账号风险立即熔断停止。")
            return False

        if action == "stop":
            self.log.error("防风控策略为 stop，直接停止任务。")
            return False

        if action == "ask" and self.confirm_cb is not None:
            ok = self.confirm_cb(
                f"已触发风控/限流（{reason}）。建议暂停 {pause:.0f}s 或手动切换网络环境，确认恢复继续？"
            )
            if not ok:
                self.log.warning("用户选择暂停，进入冷却等待……")
                time.sleep(pause)
                # 冷却后再给一次继续机会
                ok2 = self.confirm_cb("冷却结束，是否恢复任务？（选否退出）")
                if not ok2:
                    self.log.error("用户终止任务")
                    return False
            else:
                # 用户确认排除后仍给基础冷却，模拟 BHYG pause_60s 思路的可控版
                self.log.info(f"冷却 {pause:.0f}s 后继续（可 Ctrl+C 中断）")
                time.sleep(pause)
        else:
            # pause 无人值守模式：指数退避
            backoff = min(max_pause, pause * (2 ** max(0, self.risk_count - 1)))
            self.log.warning(f"[pause 模式] 休眠 {backoff:.0f}s 后自动恢复（第 {self.risk_count} 次风控）")
            time.sleep(backoff)
        self.sold_out_streak = 0
        return True


# ---------------- 目录解析（活动/城市/日期/场次） ----------------
def normalize_activity(raw: dict) -> dict:
    status = raw.get("status")
    status_map = {0: "未开始", 1: "进行中", 2: "已结束", 3: "已下线"}
    return {
        "id": str(raw.get("id")),
        "title": raw.get("title") or raw.get("name") or "未命名活动",
        "status": status,
        "status_text": raw.get("statusText") or status_map.get(status, str(status)),
        "shelf_status": raw.get("shelfStatus"),
        "start_time": raw.get("startTime") or "",
        "end_time": raw.get("endTime") or "",
        "signup_start_ms": parse_ms(raw.get("signupStart")),
        "signup_start": fmt_cn(parse_ms(raw.get("signupStart"))),
        "signup_end_ms": parse_ms(raw.get("signupEnd")),
        "not_started": raw.get("notStarted"),
        "per_day_limit": raw.get("perDayLimit"),
        "max_enroll_per_user": raw.get("maxEnrollPerUser"),
        "captcha_threshold": raw.get("captchaThreshold"),
        "limit_text": raw.get("limitText") or "",
        "raw": raw,
    }


def normalize_session(s: dict) -> dict:
    start = s.get("sessionStart") or s.get("startTime") or ""
    end = s.get("sessionEnd") or s.get("endTime") or ""
    date = start[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", str(start)) else date_key_cn(parse_ms(start))
    t1, t2 = str(start)[11:16], str(end)[11:16]
    vids = []
    for part in str(s.get("venueIds") or "").split(","):
        part = part.strip()
        if part.isdigit() and part not in vids:
            vids.append(part)
    for v in s.get("venueList") or []:
        vid = str(v.get("venueId") or v.get("id") or "")
        if vid.isdigit() and vid not in vids:
            vids.append(vid)
    main_vid = str(s.get("venueId") or "")
    if main_vid.isdigit() and main_vid not in vids:
        vids.insert(0, main_vid)
    all_store = bool(s.get("allStore")) or (not main_vid and not vids)
    sig_ms = parse_ms(s.get("signupStart"))
    close_ms = min(x for x in [parse_ms(s.get("signupEnd")), parse_ms(s.get("enrollCloseAt"))] if x > 0) if any(
        x > 0 for x in [parse_ms(s.get("signupEnd")), parse_ms(s.get("enrollCloseAt"))]
    ) else 0
    stype = s.get("sessionType")
    return {
        "id": str(s.get("id")),
        "activity_id": str(s.get("activityId") or ""),
        "name": s.get("sessionName") or s.get("name") or "活动场次",
        "date": date,
        "time_text": f"{t1}-{t2}" if t1 and t2 else str(start)[11:16],
        "venue_id": main_vid,
        "venue_ids": vids,
        "all_store": all_store,
        "venue_name": s.get("venueName") or "",
        "city_raw": s.get("city") or "",
        "address": s.get("venueAddress") or "",
        "remaining": s.get("remaining") if isinstance(s.get("remaining"), int) else None,
        "can_enroll": s.get("canEnroll") if isinstance(s.get("canEnroll"), bool) else None,
        "status_text": s.get("statusText") or "",
        "type": "抽选" if stype == 1 else ("普通预约" if stype == 0 else ""),
        "session_type": stype,
        "signup_start_at": sig_ms,
        "close_at": close_ms,
        "raw": s,
    }


def session_matches_venue(s: dict, venue_id: str) -> bool:
    """catalog.js sessionMatchesVenue 原样移植。"""
    vid = str(venue_id or "")
    if not vid:
        return True
    if s.get("all_store"):
        return True
    return s.get("venue_id") == vid or vid in s.get("venue_ids", [])


def week_cn(date_str: str) -> str:
    try:
        y, m, d = map(int, date_str.split("-"))
        wd = dt.date(y, m, d).weekday()
        return ["周一", "周二", "周三", "周四", "周五", "周六", "周日"][wd]
    except Exception:
        return ""


def parse_venues(raw_venues: list, sessions: list[dict]) -> dict[str, dict]:
    """合并门店接口与会场信息，返回 {venueId: {id, name, city, province, district, address, hours}}"""
    vmap: dict[str, dict] = {}
    for v in raw_venues:
        vid = str(v.get("venueId") or v.get("id") or "")
        if not vid:
            continue
        name = (v.get("venueName") or v.get("name") or "").strip()
        # displayVenueName：去掉活动标题前缀（若带 · 分隔）
        raw_c = (v.get("city") or "").strip()
        prov = (v.get("province") or "").strip()
        city = display_city(raw_c, prov) or normalize_city_fallback(v.get("address") or "") or raw_c
        prev = vmap.get(vid, {})
        vmap[vid] = {
            "id": vid,
            "name": name or prev.get("name") or f"门店 {vid}",
            "city": city or prev.get("city") or "",
            "raw_city": raw_c,
            "province": prov or prev.get("province", ""),
            "district": (v.get("district") or prev.get("district", "")),
            "address": v.get("address") or prev.get("address", ""),
            "hours": v.get("businessHours") or prev.get("hours", ""),
        }
    # 用场次兜底补齐不在门店列表里的 venueId（此时只有 city 字段，可能为“市辖区”）
    for s in sessions:
        candidates = list(s.get("venue_ids") or []) + ([s["venue_id"]] if s["venue_id"] else [])
        for vid in candidates:
            if vid and vid not in vmap:
                # 从 场馆名 或 地址 兜底推断城市
                city = display_city(s["city_raw"], "") or normalize_city_fallback(s["address"])
                if not city or city in ("市辖区", "市辖县", "辖区"):
                    city = normalize_city_fallback(s["venue_name"]) or ""
                vmap[vid] = {
                    "id": vid, "name": s["venue_name"] or f"门店 {vid}",
                    "city": city, "raw_city": s["city_raw"], "province": "",
                    "district": "", "address": s["address"], "hours": "",
                }
    return vmap


def parse_cities(sessions: list[dict], vmap: dict[str, dict]) -> list[dict]:
    """
    返回 [{city, venue_ids: [...], venue_names: [...], count, dates: {date: n}}]，按场次数降序。
    城市归属依据：场次匹配的门店集合中出现过的城市。
    """
    city_venues: dict[str, set[str]] = defaultdict(set)
    city_sessions: dict[str, set[str]] = defaultdict(set)
    for s in sessions:
        matched_vids = [vid for vid, v in vmap.items() if session_matches_venue(s, vid)]
        # 只保留与该场具体 venue_ids 匹配的，避免 all_store 以外误配（session_matches_venue 已保证）
        for vid in matched_vids:
            c = vmap[vid].get("city") or "未知城市"
            city_venues[c].add(vid)
            city_sessions[c].add(s["id"])
    result = []
    for c, vids in city_venues.items():
        dates = Counter(s["date"] for s in sessions if s["id"] in city_sessions[c])
        names = [vmap[vid]["name"] for vid in sorted(vids) if vid in vmap]
        result.append({
            "city": c,
            "venue_ids": sorted(vids),
            "venue_names": names,
            "count": len(city_sessions[c]),
            "dates": dict(sorted(dates.items())),
        })
    result.sort(key=lambda x: (-x["count"], x["city"]))
    return result


def parse_dates(sessions: list[dict], venue_ids: list[str] | None = None,
                day_counts: dict | None = None) -> list[dict]:
    """
    返回 [{date, week, count, total_count}]，仅保留今天及以后日期。
    若只选 1 个 venueId 且接口给了 dayCounts，优先用 dayCounts 计数（与小程序日历组件一致）。
    """
    today = date_key_cn()
    filtered = []
    for s in sessions:
        if not s["date"] or s["date"] < today:
            continue
        if venue_ids and not any(session_matches_venue(s, vid) for vid in venue_ids):
            continue
        filtered.append(s)
    cnt = Counter(s["date"] for s in filtered)
    total_cnt = Counter(s["date"] for s in sessions if s["date"] >= today)
    use_dc = isinstance(day_counts, dict) and bool(day_counts) and venue_ids and len(venue_ids) == 1
    if use_dc:
        for k, v in day_counts.items():
            if re.match(r"^\d{4}-\d{2}-\d{2}$", k) and k >= today and int(v) > 0:
                cnt[k] = int(v)
    return [
        {"date": d, "week": week_cn(d), "count": cnt[d], "total_count": total_cnt.get(d, cnt[d])}
        for d in sorted(cnt.keys()) if cnt[d] > 0
    ]


def filter_sessions(sessions: list[dict], venue_ids: list[str] | None = None,
                    dates: list[str] | None = None, include_draw: bool = True) -> list[dict]:
    out = []
    for s in sessions:
        if venue_ids and not any(session_matches_venue(s, vid) for vid in venue_ids):
            continue
        if dates and s["date"] not in set(dates):
            continue
        if not include_draw and s["type"] == "抽选":
            continue
        out.append(s)
    out.sort(key=lambda s: (s["date"], s["time_text"], int(s["id"])))
    return out


# ---------------- 推送通知（Server酱 Max / SCMax） ----------------
SCMAX_SENDKEY_RE = re.compile(r"^scx-(\d+)-")


def is_scmax_sendkey(value: str) -> bool:
    """判断字符串是否像 Server酱 Max SendKey（scx-<uid>-<token>）。"""
    return bool(SCMAX_SENDKEY_RE.match(str(value or "").strip()))


def scmax_send(sendkey: str, title: str, desp: str = "", short: str = "",
               tags: list[str] | str | None = None, noip: bool | None = None,
               timeout: float = 10.0) -> dict:
    """
    Server酱 Max（SCMax）新版推送接口 POST https://<uid>.max.ft07.com/v1/send：
      - SendKey 格式 scx-<uid>-<24位base62>，从其中解析 <uid> 拼专属域名；
      - 鉴权用 Authorization: Bearer <SendKey>（绝不把 key 放进 URL / 日志）；
      - title 必填（>100 字服务端截断），desp 支持 Markdown（≤32KB），tags 最多 10 个；
      - 成功返回 {pushid, message_id}；失败抛 RuntimeError（附 HTTP 状态 / Retry-After / X-Request-ID，不含 key）。
    文档：https://doc.max.ft07.com/api/send.md
    """
    key = str(sendkey or "").strip()
    m = SCMAX_SENDKEY_RE.match(key)
    if not m or len(key) <= m.end():
        raise ValueError("Server酱 Max SendKey 格式应为 scx-<uid>-<token>")
    url = f"https://{m.group(1)}.max.ft07.com/v1/send"
    body: dict = {"title": str(title or "").strip()[:100] or "cygo 通知"}
    if desp:
        body["desp"] = str(desp)[:32000]
    if short:
        body["short"] = str(short)[:200]
    if tags:
        body["tags"] = list(tags) if isinstance(tags, (list, tuple)) else [str(tags)]
    if noip is not None:
        body["noip"] = bool(noip)
    try:
        r = requests.post(url, json=body, timeout=timeout,
                          headers={"Authorization": f"Bearer {key}", "Accept": "application/json"})
    except Exception as e:
        raise RuntimeError(f"SCMax 请求异常：{type(e).__name__}: {e}") from None
    try:
        data = r.json() if r.content else {}
    except Exception:
        data = {}
    if r.status_code == 200 and isinstance(data, dict) and (data.get("pushid") or data.get("message_id")):
        return data
    detail = ""
    if isinstance(data, dict):
        detail = str(data.get("error") or data.get("code") or data.get("message") or "")
    if not detail:
        detail = (r.text or "")[:200].replace("\n", " ").strip()
    msg = f"SCMax HTTP {r.status_code}"
    if detail:
        msg += f" {detail}"
    retry = r.headers.get("Retry-After")
    if retry:
        msg += f"（Retry-After={retry}s）"
    req_id = r.headers.get("X-Request-ID")
    if req_id:
        msg += f" X-Request-ID={req_id}"
    raise RuntimeError(msg)


# ---------------- NTP 校时（SNTP，纯标准库 UDP/123） ----------------
NTP_EPOCH_DELTA = 2208988800  # 1900-01-01 到 1970-01-01 的秒数
DEFAULT_NTP_SERVERS = [
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "time.cloudflare.com",
    "pool.ntp.org",
]
# 自动选源候选池：境内可达源优先，同时保留国际源兜底；最终用哪些由实际探测结果决定
NTP_CANDIDATE_POOL = [
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "ntp.ntsc.ac.cn",
    "cn.ntp.org.cn",
    "ntp.sjtu.edu.cn",
    "ntp.tuna.tsinghua.edu.cn",
    "ntp.ustc.edu.cn",
    "cn.pool.ntp.org",
    "pool.ntp.org",
    "time.apple.com",
    "time.windows.com",
    "ntp.ubuntu.com",
    "time.cloudflare.com",
    "time.nist.gov",
    "time.google.com",
]
NTP_AUTO_PICK = 3                      # 自动选源最终保留的源数量
NTP_AUTO_MAX_RTT_MS = 1500.0           # 自动选源：RTT 超过此值的候选不采用
NTP_AUTO_MAX_OFFSET_DIFF_MS = 300.0    # 自动选源：与中位偏差相差超过此值的离群源剔除


def _parse_ntp_server(spec: str) -> tuple[str, int]:
    """支持 'host'、'host:port'（默认 123）。"""
    s = str(spec).strip()
    if ":" in s and not s.startswith("["):
        host, _, port = s.rpartition(":")
        if port.isdigit():
            return host, int(port)
    return s, 123


def _ntp_median(values: list[float]) -> float:
    xs = sorted(values)
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2.0


def _dedupe_specs(specs) -> list[str]:
    """去空、去重（不区分大小写），保持原有顺序。"""
    out, seen = [], set()
    for spec in specs or []:
        s = str(spec).strip()
        key = s.lower()
        if s and key not in seen:
            seen.add(key)
            out.append(s)
    return out


def ntp_query(host: str, port: int = 123, timeout: float = 1.5) -> dict:
    """
    单次 SNTP 查询（4 时间戳法，抵消网络往返误差）：
      t0=本机发送，t1=服务器接收，t2=服务器发送，t3=本机接收
      offset = ((t1 - t0) + (t2 - t3)) / 2, delay = (t3 - t0) - (t2 - t1)
    返回 {server, port, offset_ms, delay_ms, stratum, server_time_ms}。
    """
    pkt = bytearray(48)
    pkt[0] = 0x1B  # LI=0, VN=3, Mode=3(client)
    t0 = time.time()
    t0_ntp = t0 + NTP_EPOCH_DELTA
    sec = int(t0_ntp)
    frac = int((t0_ntp - sec) * 4294967296.0)
    struct.pack_into("!II", pkt, 40, sec & 0xFFFFFFFF, frac & 0xFFFFFFFF)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(bytes(pkt), (host, port))
        data = b""
        while len(data) < 48:
            data, _addr = sock.recvfrom(512)
        t3 = time.time()
    finally:
        sock.close()

    mode = data[0] & 0x07
    stratum = data[1]
    if mode != 4:
        raise ValueError(f"NTP 响应模式异常：{mode}")
    if stratum == 0 or stratum >= 16:
        raise ValueError(f"NTP 服务器拒绝服务（stratum={stratum}）")

    def _ts(off: int) -> float | None:
        s, f = struct.unpack_from("!II", data, off)
        if s == 0:
            return None
        return (s - NTP_EPOCH_DELTA) + f / 4294967296.0

    t1 = _ts(32)  # 服务器接收时间戳
    t2 = _ts(40)  # 服务器发送时间戳
    if t1 is None or t2 is None:
        raise ValueError("NTP 时间戳为空")
    offset = ((t1 - t0) + (t2 - t3)) / 2.0
    delay = (t3 - t0) - (t2 - t1)
    return {
        "server": host,
        "port": port,
        "offset_ms": offset * 1000.0,
        "delay_ms": max(0.0, delay * 1000.0),
        "stratum": stratum,
        "server_time_ms": int(t2 * 1000),
    }


def _probe_ntp_server(spec: str, timeout: float = 1.5, samples: int = 2, logger=None) -> dict | None:
    """单个源的多次采样：取 RTT 最小的样本（丢弃 >2000ms 的样本），失败返回 None。"""
    host, port = _parse_ntp_server(spec)
    best = None
    for _ in range(max(1, samples)):
        try:
            info = ntp_query(host, port, timeout=timeout)
        except Exception as e:
            if logger:
                logger.debug(f"NTP {spec} 查询失败：{e}")
            continue
        if info["delay_ms"] > 2000:
            continue
        if best is None or info["delay_ms"] < best["delay_ms"]:
            best = info
    if best is not None:
        best["spec"] = spec
    return best


def _probe_ntp_servers_parallel(specs: list[str], timeout: float = 1.5, samples: int = 1,
                                logger=None) -> list[dict]:
    """并发探测多个 NTP 源：总等待时间约为 samples*timeout，不随候选数量线性增长。

    使用 daemon 线程 + join(deadline)：即使个别源 DNS 解析卡住，也不会拖住整体校时。
    """
    results: list[dict] = []
    lock = threading.Lock()

    def _worker(spec: str):
        got = _probe_ntp_server(spec, timeout=timeout, samples=samples, logger=logger)
        if got is not None:
            with lock:
                results.append(got)

    threads = []
    for i, spec in enumerate(specs):
        t = threading.Thread(target=_worker, args=(spec,), daemon=True, name=f"ntp-probe-{i}")
        t.start()
        threads.append(t)
    deadline = time.monotonic() + max(0.2, timeout * max(1, samples) + 0.3)
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    with lock:
        return list(results)


def _select_ntp_sources(results: list[dict], max_rtt_ms: float = NTP_AUTO_MAX_RTT_MS,
                        max_offset_diff_ms: float = NTP_AUTO_MAX_OFFSET_DIFF_MS,
                        pick: int = NTP_AUTO_PICK) -> list[dict]:
    """
    从探测成功的源中选出可信源：
      1. 剔除 RTT > max_rtt_ms 的慢源（全部超限时保留全部，聊胜于无）；
      2. 以所有候选偏差的中位数为基准，剔除偏差离群 > max_offset_diff_ms 的源（防假源/时区错源）；
      3. 按 (RTT, stratum) 排序，取前 pick 个（低延迟优先）。
    """
    if not results:
        return []
    usable = [r for r in results if r["delay_ms"] <= max_rtt_ms] or list(results)
    med = _ntp_median([r["offset_ms"] for r in usable])
    inliers = [r for r in usable if abs(r["offset_ms"] - med) <= max_offset_diff_ms] or list(usable)
    inliers.sort(key=lambda r: (r["delay_ms"], r["stratum"], abs(r["offset_ms"] - med)))
    return inliers[:max(1, int(pick))]


def _build_ntp_info(used: list[dict], *, probed: int, reachable: int, auto: bool) -> dict:
    offs = [r["offset_ms"] for r in used]
    return {
        "offset_ms": _ntp_median(offs),
        "delay_ms": min(r["delay_ms"] for r in used),
        "stratum": min(r["stratum"] for r in used),
        "servers_ok": len(used),
        "samples": used,
        "selected": [r.get("spec") or r["server"] for r in used],
        "probed": probed,
        "reachable": reachable,
        "auto": auto,
    }


def ntp_sync(servers: list[str] | None = None, timeout: float = 1.5, samples: int = 2,
             logger=None, auto_select: bool = False,
             max_rtt_ms: float = NTP_AUTO_MAX_RTT_MS,
             max_offset_diff_ms: float = NTP_AUTO_MAX_OFFSET_DIFF_MS,
             pick: int = NTP_AUTO_PICK) -> dict | None:
    """
    查询 NTP 服务器并返回校时结果；全部失败返回 None。

    auto_select=False：使用给定服务器列表，每台 samples 次取最小 RTT 样本，再取各源偏差中位数。
    auto_select=True ：把 servers 当作候选池并发探测（每源 1 次，整体耗时≈单次 timeout）：
      - 自动跳过不可达 / RTT 超限 / 偏差离群的源（例如境内连不上的 Cloudflare）；
      - 选出最优 pick 个源后再各测 samples 次（复测失败则回退首轮结果）；
      - 最终偏差取选中源的中位数。
    返回的 selected 字段为本次实际采用的源列表，可供上层缓存复用。
    """
    specs = _dedupe_specs(servers or DEFAULT_NTP_SERVERS)
    if not specs:
        return None

    if not auto_select:
        results = _probe_ntp_servers_parallel(specs, timeout=timeout, samples=samples, logger=logger)
        if not results:
            return None
        return _build_ntp_info(results, probed=len(specs), reachable=len(results), auto=False)

    first = _probe_ntp_servers_parallel(specs, timeout=timeout, samples=1, logger=logger)
    reachable = len(first)
    if not first:
        return None
    chosen = _select_ntp_sources(first, max_rtt_ms=max_rtt_ms,
                                 max_offset_diff_ms=max_offset_diff_ms, pick=pick)
    chosen_specs = [r["spec"] for r in chosen]
    used = chosen
    if samples > 1:
        recheck = _probe_ntp_servers_parallel(chosen_specs, timeout=timeout, samples=samples, logger=logger)
        by_spec = {r["spec"]: r for r in recheck}
        used = [by_spec.get(r["spec"], r) for r in chosen]  # 复测失败的源回退首轮探测结果
    return _build_ntp_info(used, probed=len(specs), reachable=reachable, auto=True)


# ---------------- API 客户端 ----------------
class CygoAPI:
    def __init__(self, config: dict | None = None, logger=None, risk_guard: RiskGuard | None = None):
        self.cfg = config or {}
        self.log = logger
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": self.cfg.get("user_agent") or DEFAULT_UA})
        self.token = ""
        self.session_secret = ""
        self.device_id = self.cfg.get("device_id") or op_id("device")
        self.user_id = ""
        self.cdp_url = normalize_cdp_url(self.cfg.get("cdp_url") or DEFAULT_CDP)
        self.clock_offset_ms = 0
        self.manual_offset_ms = int(float(self.cfg.get("time_offset", 0.0)) * 1000)
        self.time_source = "init"            # backend / ntp / init
        self.backend_offset_ms = 0
        self.backend_rtt_ms = 0
        self.ntp_offset_ms = 0
        self.ntp_delay_ms = 0
        self.ntp_info = None
        self.ntp_selected: list[str] = []   # 自动选源结果（spec 列表）
        self._ntp_selected_at = 0.0         # 上次完整选源时间戳
        self.req_count = 0                  # 本次运行向小程序后端发起的 HTTP 请求总数（用于审计节流效果）
        self.backend_vs_ntp_ms = None
        self._last_ntp_check = 0.0
        self.guard = risk_guard

    def log_info(self, msg):
        if self.log:
            self.log.info(msg)

    def log_warn(self, msg):
        if self.log:
            self.log.warning(msg)

    # ---- 会话与校时 ----
    def load_from_cdp(self, cdp_input: str | None = None):
        if cdp_input:
            self.cdp_url = normalize_cdp_url(cdp_input)
            self.cfg["cdp_url"] = cdp_input
        info = read_session_from_cdp(self.cdp_url)
        self.token = info["token"]
        self.session_secret = info["sessionSecret"]
        self.device_id = info["deviceId"]
        self.user_id = info["userId"]
        self.cfg["device_id"] = self.device_id
        return info

    def load_manual(self, token: str, secret: str, device_id: str = ""):
        self.token, self.session_secret = token.strip(), secret.strip()
        if device_id:
            self.device_id = device_id
        return True

    def load_from_credential(self, path: str | Path | None = None) -> dict:
        """从本地凭据文件恢复登录态（可完全脱离开发者工具运行）。"""
        d = load_credential(path)
        self.token = d["token"]
        self.session_secret = d["sessionSecret"]
        if d.get("deviceId"):
            self.device_id = d["deviceId"]
        self.user_id = str(d.get("userId") or "")
        self.cfg["device_id"] = self.device_id
        self.credential_file = str(Path(path) if path else CREDENTIAL_FILE)
        return d

    def _apply_login_credential(self, data: dict, method: str, persist: bool = False) -> dict:
        """校验并应用登录响应凭据（services/auth.js 的 l() 逻辑）。"""
        if not isinstance(data, dict) or not data.get("token") or not data.get("userId"):
            raise RuntimeError("登录响应不完整（缺少 token/userId）")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", str(data.get("sessionSecret") or "")):
            raise RuntimeError("登录响应缺少有效 sessionSecret")
        if data.get("accountStatus") and data["accountStatus"] != "normal":
            raise RuntimeError(f"当前账号状态无法登录：{data['accountStatus']}")
        self.token = data["token"]
        self.session_secret = data["sessionSecret"]
        self.user_id = str(data["userId"])
        self.cfg["device_id"] = self.device_id
        info = {
            "token": self.token, "sessionSecret": self.session_secret,
            "deviceId": self.device_id, "userId": self.user_id,
            "tokenExpireAt": data.get("tokenExpireAt") or 0,
            "needAgree": bool(data.get("needAgree")),
            "phoneBound": bool(data.get("phoneBound")),
            "loginMethod": method,
        }
        if persist:
            save_credential(info, self.cfg.get("credential_file"))
        return info

    def login_by_wx_cdp(self, cdp_input: str | None = None, persist: bool = True,
                        timeout: float = 15) -> dict:
        """
        微信一键静默登录（对应 services/auth.js loginAndAgree）：
        CDP 调 wx.login 拿 code -> POST /api/xcx/v1/auth/wx-login。
        无需扫码、无需用户点击授权框，但需开发者工具在线并可访问调试端口。
        """
        url = normalize_cdp_url(cdp_input or self.cfg.get("cdp_url") or self.cdp_url)
        dev = cdp_installation_id(url)
        if dev:
            self.device_id = dev
            self.cfg["device_id"] = dev
        ag = self.request("GET", "/api/open/v1/agreements", auth="optionalUser", timeout=10)
        agreement_ver = (ag.get("data") or {}).get("agreementVer") or ""
        if not agreement_ver:
            raise RuntimeError("协议版本暂未就绪，请稍后重试")
        code = cdp_wx_login_code(url, timeout=timeout)
        r = self.request("POST", "/api/xcx/v1/auth/wx-login",
                         data={"code": code, "deviceId": self.device_id,
                               "clientVer": CLIENT_VER, "agreementVer": agreement_ver},
                         auth="guest", timeout=timeout, request_id=op_id("login-wx"))
        if r.get("code") != 0:
            raise RuntimeError(f"微信登录失败：{r.get('code')} {r.get('msg')}")
        return self._apply_login_credential(r.get("data") or {}, "wx.login(CDP)", persist=persist)

    def send_login_sms(self, phone: str) -> dict:
        """
        发送登录短信验证码（对应 services/loginSms.js sendLoginSms）：
        手机号经服务端 RSA-OAEP-256 公钥加密后提交，完全脱离开发者工具。
        """
        phone = (phone or "").strip()
        if not re.fullmatch(r"1[3-9]\d{9}", phone):
            raise ValueError("请输入有效的 11 位手机号")
        pk_r = self.request("GET", "/api/open/v1/crypto/pubkey", auth="guest", timeout=10)
        pk = pk_r.get("data") or {}
        if pk.get("algorithm") != "RSA-OAEP-256" or not pk.get("publicKey"):
            raise RuntimeError("短信加密公钥暂不可用，请稍后重试")
        cipher = oaep_encrypt_phone(pk["publicKey"], phone)
        r = self.request("POST", "/api/open/v1/sms/code",
                         data={"scene": "sms_login", "phoneCipher": cipher},
                         auth="guest", timeout=12, request_id=op_id("login-sms"))
        if r.get("code") != 0:
            raise RuntimeError(f"短信发送失败：{r.get('code')} {r.get('msg')}")
        d = r.get("data") or {}
        if d.get("degraded"):
            raise RuntimeError("短信暂未开通，请使用微信一键登录")
        if not d.get("sendId"):
            raise RuntimeError("短信发送结果未确认，请稍后重试")
        return d

    def login_by_sms(self, send_id: str, sms_code: str, persist: bool = True,
                     timeout: float = 12) -> dict:
        """用短信验证码完成登录（对应 services/auth.js loginBySms）。"""
        sms_code = (sms_code or "").strip()
        if not re.fullmatch(r"\d{4,12}", sms_code):
            raise ValueError("请输入有效的短信验证码")
        r = self.request("POST", "/api/xcx/v1/auth/sms-login",
                         data={"sendId": send_id, "smsCode": sms_code, "deviceId": self.device_id},
                         auth="guest", timeout=timeout, request_id=op_id("login-sms-verify"))
        if r.get("code") != 0:
            raise RuntimeError(f"短信登录失败：{r.get('code')} {r.get('msg')}")
        return self._apply_login_credential(r.get("data") or {}, "sms_code", persist=persist)

    def server_now_ms(self) -> int:
        return int(time.time() * 1000) + self.clock_offset_ms + self.manual_offset_ms

    def _apply_backend_time(self, server_time_ms: int, t_req: float, t_resp: float) -> int:
        """用 RTT 中点估算后端时钟偏差（比直接用响应到达时刻少一半下行延迟误差）。"""
        off = int(round(server_time_ms - (t_req + t_resp) * 500.0))
        self.backend_offset_ms = off
        self.backend_rtt_ms = int(round((t_resp - t_req) * 1000))
        if not (self.cfg.get("time_sync", "auto") == "ntp" and self.time_source == "ntp"):
            self.clock_offset_ms = off
            self.time_source = "backend"
        return off

    def sync_clock_backend(self) -> int | None:
        t0 = time.time()
        r = self.request("GET", "/api/open/v1/time", timeout=8, _raw=True)
        t1 = time.time()
        st = ((r or {}).get("data") or {}).get("serverTime")
        if not st:
            return None
        return self._apply_backend_time(int(st), t0, t1)

    def sync_clock_ntp(self, servers: list[str] | None = None, timeout: float | None = None) -> dict | None:
        tmo = float(timeout if timeout is not None else self.cfg.get("ntp_timeout", 1.5))
        auto = bool(self.cfg.get("ntp_auto_select", True)) and servers is None

        if not auto:
            servers = servers or self.cfg.get("ntp_servers") or DEFAULT_NTP_SERVERS
            info = ntp_sync(servers, timeout=tmo, samples=2, logger=self.log)
        else:
            now = time.time()
            reselect = float(self.cfg.get("ntp_reselect_interval", 1800.0))
            info = None
            # 复用上次选源结果，避免每次校时都重新探测整个候选池
            if self.ntp_selected and (now - self._ntp_selected_at) < reselect:
                prev_selected = list(self.ntp_selected)
                info = ntp_sync(prev_selected, timeout=tmo, samples=2, logger=self.log)
                if info is not None:
                    info["auto"] = True
                    used_specs = list(info.get("selected") or [])
                    if used_specs and len(used_specs) < len(prev_selected):
                        # 部分已选源失效：收缩到本次可达的源，避免后续每次校时都等超时
                        self.ntp_selected = used_specs
                        self.log_warn(f"NTP 自动选源：部分已选源不可达，暂用 {', '.join(used_specs)}")
                        if len(used_specs) < min(2, int(self.cfg.get("ntp_pick_count", NTP_AUTO_PICK))):
                            self._ntp_selected_at = 0.0  # 仅剩单源：下次重新全量选源
                else:
                    self.log_warn("NTP 自动选源：已选源均不可达，重新探测候选池")
                    self.ntp_selected = []
            if info is None:
                preferred = list(self.cfg.get("ntp_servers") or [])
                pool = list(self.cfg.get("ntp_candidates") or NTP_CANDIDATE_POOL)
                candidates = _dedupe_specs(preferred + pool)
                info = ntp_sync(
                    candidates, timeout=tmo, samples=2, logger=self.log, auto_select=True,
                    max_rtt_ms=float(self.cfg.get("ntp_max_rtt_ms", NTP_AUTO_MAX_RTT_MS)),
                    max_offset_diff_ms=float(self.cfg.get("ntp_max_offset_diff_ms", NTP_AUTO_MAX_OFFSET_DIFF_MS)),
                    pick=int(self.cfg.get("ntp_pick_count", NTP_AUTO_PICK)),
                )
                if info is not None:
                    self.ntp_selected = list(info.get("selected") or [])
                    self._ntp_selected_at = time.time()
                    self.log_info(
                        f"NTP 自动选源：探测 {info.get('probed', len(candidates))} 个候选，"
                        f"可达 {info.get('reachable', 0)} 个，采用 {info['servers_ok']} 个源："
                        f"{', '.join(self.ntp_selected)}"
                    )
                else:
                    self.log_warn(f"NTP 自动选源：{len(candidates)} 个候选源全部不可达")

        self.ntp_info = info
        if info:
            self.ntp_offset_ms = int(round(info["offset_ms"]))
            self.ntp_delay_ms = info["delay_ms"]
        return info

    def sync_clock(self, mode: str | None = None) -> int:
        """
        校时入口。
          time_sync=backend : 仅小程序后端 GET /api/open/v1/time（RTT 中点校正）
          time_sync=ntp     : 优先公共 NTP（4 时间戳法），失败回退后端
          time_sync=auto    : 后端为权威基准（签名/开抢均按后端时钟），启动及每 10 分钟用 NTP 交叉校验；
                              后端不可用时自动改用 NTP
        """
        mode = str(mode or self.cfg.get("time_sync", "auto")).lower()
        if mode == "backend":
            if self.sync_clock_backend() is not None:
                self.log_info(f"校时[backend]：相对本机偏差 {self.clock_offset_ms}ms（HTTP RTT {self.backend_rtt_ms}ms）")
            else:
                self.log_warn("校时[backend]：后端 /api/open/v1/time 获取失败，沿用现有偏差")
            return self.clock_offset_ms

        if mode == "ntp":
            info = self.sync_clock_ntp()
            if info is not None:
                self.clock_offset_ms = self.ntp_offset_ms
                self.time_source = "ntp"
                self.log_info(f"校时[ntp]：相对本机偏差 {self.clock_offset_ms}ms"
                              f"（{info['servers_ok']} 个源，最小 RTT {info['delay_ms']:.1f}ms）")
                return self.clock_offset_ms
            self.log_warn("校时[ntp]：NTP 不可用（服务器可能封锁 UDP/123），回退小程序后端 /time")
            if self.sync_clock_backend() is not None:
                self.log_info(f"校时[backend 回退]：相对本机偏差 {self.clock_offset_ms}ms")
            return self.clock_offset_ms

        # auto
        b = self.sync_clock_backend()
        if b is None:
            info = self.sync_clock_ntp()
            if info is not None:
                self.clock_offset_ms = self.ntp_offset_ms
                self.time_source = "ntp"
                self.log_warn(f"校时[auto]：后端 /time 不可用，已改用 NTP，偏差 {self.clock_offset_ms}ms")
            else:
                self.log_warn("校时[auto]：后端 /time 与 NTP 均不可用，沿用现有偏差")
            return self.clock_offset_ms

        now = time.time()
        interval = float(self.cfg.get("ntp_check_interval", 600))
        if now - self._last_ntp_check >= interval:
            info = self.sync_clock_ntp()
            if info is not None:
                self._last_ntp_check = now
                diff = int(b - self.ntp_offset_ms)
                self.backend_vs_ntp_ms = diff
                if abs(diff) >= 1000:
                    self.log_warn(f"校时[auto]：后端偏差 {b}ms 与 NTP {self.ntp_offset_ms}ms 相差 {diff}ms；"
                                  f"以小程序后端为准（签名与开抢按后端时钟）")
                else:
                    self.log_info(f"校时[auto]：后端 {b}ms / NTP {self.ntp_offset_ms}ms，相差 {diff}ms"
                                  f"（以小程序后端为准，HTTP RTT {self.backend_rtt_ms}ms）")
            else:
                self._last_ntp_check = now - max(0.0, interval - 60.0)  # 60s 后再试
                self.log_info(f"校时[auto]：后端 {b}ms（NTP 不可用，HTTP RTT {self.backend_rtt_ms}ms）")
        return self.clock_offset_ms

    def _sign_headers(self, method: str, path: str, body_str: str) -> dict:
        ts = self.server_now_ms()
        nonce = secrets.token_hex(8)
        bh = hashlib.sha256(body_str.encode("utf-8")).hexdigest()
        msg = " / ".join([method, path, str(ts), nonce, bh])
        sig = hmac.new(self.session_secret.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()
        return {"X-Sign": sig, "X-Ts": str(ts), "X-Nonce": nonce, "X-Sign-Ver": "v1"}

    def request(self, method: str, path: str, query: dict | None = None, data=None,
                auth: str = "guest", request_id: str | None = None, timeout: float = 15, _raw: bool = False) -> dict:
        headers = {
            "Content-Type": "application/json", "Accept": "application/json",
            "X-Device-Id": self.device_id, "X-Client-Ver": CLIENT_VER, "X-Trace-Id": op_id("trace"),
            "Referer": f"https://servicewechat.com/{APPID}/6/page-frame.html",
        }
        if auth in ("user", "optionalUser") and self.token:
            headers["X-Token"] = self.token
        body_bytes = None
        body_str = ""
        if method in ("POST", "PUT", "DELETE"):
            body_str = "" if data is None else json.dumps(data, ensure_ascii=False, separators=(",", ":"))
            body_bytes = body_str.encode("utf-8") if data is not None else b""
        if request_id:
            headers["X-Request-Id"] = request_id
        if method in ("POST", "PUT", "DELETE") and path not in SIGN_EXEMPT and self.session_secret:
            headers.update(self._sign_headers(method, path, body_str))

        t_req = time.time()
        self.req_count += 1
        try:
            resp = self.session.request(
                method, BASE + path, params=query or None, data=body_bytes,
                headers=headers, timeout=timeout,
            )
        except requests.exceptions.Timeout:
            return {"code": "TIMEOUT", "msg": "请求超时", "http_status": 0}
        except requests.exceptions.RequestException as e:
            return {"code": "NETWORK", "msg": f"网络异常: {e}", "http_status": 0}
        t_resp = time.time()

        http_status = resp.status_code
        try:
            j = resp.json()
        except ValueError:
            j = {"code": f"HTTP_{http_status}", "msg": f"非 JSON 响应 (HTTP {http_status})"}
        if http_status < 200 or http_status >= 300:
            code = j.get("code") if isinstance(j.get("code"), int) else f"HTTP_{http_status}"
            j["http_status"] = http_status
            j.setdefault("msg", f"HTTP {http_status}")
            if j.get("code") == 0 or (http_status in RISK_HTTP_STATUS):
                j["code"] = http_status
            return j
        if isinstance(j.get("serverTime"), int):
            self._apply_backend_time(int(j["serverTime"]), t_req, t_resp)
        return j

    # ---- 活动/场次/门店 ----
    def get_activities(self, max_pages: int = 5) -> list[dict]:
        items = []
        for page in range(1, max_pages + 1):
            r = self.request("GET", "/api/open/v1/activities", query={"sort": "startTime", "page": page, "pageSize": 50})
            data = r.get("data") or {}
            lst = data.get("list") or []
            items.extend(lst)
            total = data.get("total") or 0
            if not lst or len(items) >= total:
                break
        return items

    def get_activity_detail(self, aid: str | int) -> dict | None:
        aid_str = str(aid).strip()
        if not re.match(r"^[1-9]\d{0,18}$", aid_str):
            return None
        r = self.request("GET", f"/api/open/v1/activities/{aid_str}")
        if r.get("code") != 0 or not (r.get("data") or {}).get("activity"):
            return None
        d = r["data"]
        act = normalize_activity(d["activity"])
        act["rules"] = d.get("rules") or {}
        act["config_ver"] = d.get("configVer")
        return act

    def discover_activities(self, scan_from: int = 1, scan_to: int = 15,
                            extra_ids: list[str] | None = None, scan_delay: float = 0.2,
                            progress_cb=None) -> list[dict]:
        """
        货架列表 + 门店/日历反查 ID + 手动 ID + 小范围扫描（因为服务端可能 shelfStatus=0 不上货架列表）。
        """
        found: dict[str, dict] = {}
        for raw in self.get_activities():
            a = normalize_activity(raw)
            found[a["id"]] = a

        cand_ids: list[str] = []
        if extra_ids:
            cand_ids.extend(str(x).strip() for x in extra_ids if str(x).strip().isdigit())

        # 门店反查
        try:
            vr = self.request("GET", "/api/open/v1/venues")
            for v in (vr.get("data") or {}).get("list") or []:
                aid = v.get("activityId")
                if aid and str(aid) not in cand_ids:
                    cand_ids.append(str(aid))
        except Exception:
            pass

        # 日历反查（当月与下月）
        for offset in (0, 1):
            today = dt.datetime.now(CN_TZ).date().replace(day=1)
            y = today.year + ((today.month - 1 + offset) // 12)
            m = (today.month - 1 + offset) % 12 + 1
            try:
                cr = self.request("GET", "/api/open/v1/calendar", query={"month": f"{y:04d}-{m:02d}"})
                for day in (cr.get("data") or {}).get("days") or []:
                    for s in day.get("sessions") or []:
                        aid = s.get("activityId")
                        if aid and str(aid) not in cand_ids:
                            cand_ids.append(str(aid))
            except Exception:
                pass

        if scan_to >= scan_from and scan_from >= 1:
            span_ids = [str(i) for i in range(scan_from, scan_to + 1)]
        else:
            span_ids = []

        ordered = []
        for x in cand_ids + span_ids:
            if x not in ordered and x not in found:
                ordered.append(x)
        ordered.sort(key=lambda x: int(x))

        for idx, aid in enumerate(ordered):
            a = self.get_activity_detail(aid)
            if a:
                found[a["id"]] = a
                if progress_cb:
                    progress_cb(f"[{idx + 1}/{len(ordered)}] 发现活动 #{aid}：{a['title']}")
            if scan_delay > 0 and aid in span_ids:
                time.sleep(scan_delay)
        result = list(found.values())
        result.sort(key=lambda a: (a["signup_start_ms"] or 0, int(a["id"])))
        return result

    def get_sessions(self, aid: str | int, venue_id: str = "") -> tuple[list[dict], dict]:
        query = {}
        if venue_id:
            query["venueId"] = venue_id
        r = self.request("GET", f"/api/open/v1/activities/{aid}/sessions", query=query or None, timeout=20)
        if r.get("code") != 0:
            raise ApiException(r.get("code"), r.get("msg", "获取场次失败"), trace_id=r.get("traceId", ""))
        data = r.get("data") or {}
        raw_list = list(data.get("list") or [])
        # 若服务端分页截断则补齐
        total = data.get("total") if isinstance(data.get("total"), int) else len(raw_list)
        page = 1
        while len(raw_list) < total and page < 20:
            page += 1
            r2 = self.request("GET", f"/api/open/v1/activities/{aid}/sessions",
                              query={"page": page, "pageSize": 200}, timeout=20)
            more = (r2.get("data") or {}).get("list") or []
            if not more:
                break
            known = {x.get("id") for x in raw_list}
            raw_list.extend(x for x in more if x.get("id") not in known)
        sessions = [normalize_session(x) for x in raw_list]
        day_counts = data.get("dayCounts") or {}
        return sessions, day_counts

    def get_venues(self, aid: str | int, sessions: list[dict]) -> dict[str, dict]:
        raw = []
        r = self.request("GET", "/api/open/v1/venues", query={"activityId": str(aid)}, timeout=12)
        raw = (r.get("data") or {}).get("list") or []
        if not raw:
            r2 = self.request("GET", "/api/open/v1/venues", timeout=12)
            raw = (r2.get("data") or {}).get("list") or []
        return parse_venues(raw, sessions)

    def open_time(self, sid: str | int) -> dict:
        r = self.request("GET", f"/api/open/v1/sessions/{sid}/open-time", timeout=8)
        return r.get("data") or {}

    def quota_poll(self, sid: str | int, quota_ver=None) -> dict:
        q = {"quotaVer": quota_ver} if quota_ver else None
        r = self.request("GET", f"/api/open/v1/sessions/{sid}/quota-poll", query=q, timeout=8)
        return r if r.get("code") == 0 else {"code": r.get("code"), "msg": r.get("msg")}

    def precheck(self, sid: str | int) -> dict:
        return self.request("GET", "/api/xcx/v1/reservations/precheck",
                            query={"sessionId": str(sid)}, auth="user", timeout=12)

    def list_my_reservations(self, page: int = 1, page_size: int = 20) -> list[dict]:
        r = self.request("GET", "/api/xcx/v1/reservations",
                         query={"page": page, "pageSize": page_size}, auth="user", timeout=12)
        return ((r.get("data") or {}).get("list") or []) if r.get("code") == 0 else []

    def find_by_request_id(self, request_id: str, max_pages: int = 3) -> dict | None:
        for p in range(1, max_pages + 1):
            items = self.list_my_reservations(p, 20)
            for it in items:
                if it.get("requestId") == request_id:
                    return it
            if len(items) < 20:
                break
        return None

    def queue_status(self, queue_token: str) -> dict:
        return self.request("GET", f"/api/xcx/v1/queue/{queue_token}", auth="user", timeout=10)

    def captcha_info(self) -> dict:
        r = self.request("POST", "/api/open/v1/captcha",
                         data={"scene": "reservation", "deviceId": self.device_id},
                         auth="optionalUser", request_id=op_id("captcha"), timeout=10)
        return r.get("data") or {}

    def save_subscribe_results(self, results: list[dict]) -> dict:
        return self.request("POST", "/api/xcx/v1/subscribe/results",
                            data={"scene": "reserve", "results": results},
                            auth="user", request_id=op_id("subscribe"))

    # ---- 创建预约（签名 + 幂等） ----
    def create_reservation(self, activity_id: str, session_id: str, request_id: str,
                           subscribe_auth=None, captcha_token: str | None = None,
                           timeout: float | None = None) -> dict:
        body = {
            "activityId": int(activity_id),
            "sessionId": int(session_id),
            "selfConfirmed": True,
            "clientAt": self.server_now_ms(),
        }
        if subscribe_auth:
            body["subscribeAuth"] = subscribe_auth
        if captcha_token:
            body["captchaToken"] = captcha_token
        body["requestId"] = request_id  # 与客户端一致：requestId 合并进 body 后参与签名
        t = timeout if timeout is not None else float(self.cfg.get("order_timeout", 10.0))
        return self.request("POST", "/api/xcx/v1/reservations", data=body,
                            auth="user", request_id=request_id, timeout=t)


def fetch_subscribe_auth(api: "CygoAPI", cdp_url: str, logger=None, max_templates: int = 3) -> dict | None:
    """
    参照 confirm.js 的 Se() 流程：调 wx.requestSubscribeMessage 弹出微信原生授权框，
    返回 {results: [{templateId, status}]}（最多 3 个模板），并调用 subscribe/results 保存。
    用户拒绝/关闭则返回 None，不强制。不做绕过。
    """
    tmpl_r = api.request("GET", "/api/xcx/v1/subscribe/templates",
                         query={"scene": "reservation"}, auth="user", timeout=10)
    ids = []
    for item in ((tmpl_r.get("data") or {}).get("templateIds") or []):
        tid = item if isinstance(item, str) else (item or {}).get("templateId")
        if isinstance(tid, str) and tid.strip():
            ids.append(tid.strip())
    ids = list(dict.fromkeys(ids))[:max_templates]
    if not ids:
        if logger:
            logger.warning("未获取到订阅模板，跳过订阅授权")
        return None
    expr = (
        "new Promise(resolve => { try { wx.requestSubscribeMessage({ tmplIds: "
        + json.dumps(ids, ensure_ascii=False)
        + ", success: r => resolve(r), fail: e => resolve({__err: (e && e.errMsg) || String(e)}) }); }"
        " catch (e) { resolve({__err: String(e)}); } })"
    )
    ws, ctx_ids = _appservice_ctx_ids(cdp_url)
    val = {}
    try:
        for idx, cid in enumerate(ctx_ids):
            mid = 900 + idx
            ws.settimeout(120)
            ws.send(json.dumps({
                "id": mid, "method": "Runtime.evaluate",
                "params": {"expression": expr, "contextId": cid, "awaitPromise": True, "returnByValue": True},
            }))
            while True:
                m = json.loads(ws.recv())
                if m.get("id") == mid:
                    val = ((m.get("result") or {}).get("result") or {}).get("value") or {}
                    break
            if "__err" not in val and isinstance(val, dict):
                break
    finally:
        ws.close()
    if "__err" in val or not isinstance(val, dict):
        if logger:
            logger.warning(f"订阅授权未完成：{val.get('__err', '已取消或拒绝')}")
        return None
    results = [
        {"templateId": tid, "status": val.get(tid)}
        for tid in ids if val.get(tid) in ("accept", "reject", "ban")
    ]
    if not results:
        return None
    api.save_subscribe_results(results)
    return {"results": results}
