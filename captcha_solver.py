# -*- coding: utf-8 -*-
"""
captcha_solver.py —— 腾讯滑块人机验证（captchaId / turing.captcha.qcloud.com）求解与人机协同

参考实现：
  - ffantasy/CapchaBot：腾讯滑块缺口识别 + 拟人拖拽节奏（mousedown → ~500ms → mousemove → mouseup）
    本模块将 TF.js 模型替换为「背景图 + 拼图精灵图」的模板匹配（NCC），直接利用小程序插件下发的
    dyn_show_info 精确定位缺口，无需下载 ~MB 级模型，纯 Pillow + NumPy 即可运行。
  - KasukuSakura/mirai-login-solver-sakura：扫码把滑块链接转到手机人工完成并回传 ticket。
    本模块实现了 Sakura 兼容的本地数据交换协议（/request/request/$id、/request/complete/$id）
    与二维码，手机完成滑块后 ticket 自动回传；同时提供 CDP 直接唤起小程序原生验证码组件的通道。

小程序插件协议（逆向自 __plugin__/wx1fe8d9a3cb067a75/appservice.js）：
  GET  https://turing.captcha.qcloud.com/cap_union_prehandle?aid=&customize_aid=&lang=zh-cn&userLanguage=zh-cn&pluginVersion=3
       -> JSONP "(...)"，含 sess、sid、data.dyn_show_info（bg_elem_cfg / sprite_url / fg_elem_list）
  POST https://turing.captcha.qcloud.com/cap_union_new_verify  (application/x-www-form-urlencoded)
       data = {sess, ans: JSON.stringify([{elem_id, type:"DynAnswerType_POS", data:"x,y"}]))
       -> {errorCode:"0", ticket, randstr, sess}（errorCode 50=答案错误，12=校验异常/风控）
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import random
import re
import socket
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import requests

CAPTCHA_DOMAIN = "https://turing.captcha.qcloud.com"
PREHANDLE_URL = CAPTCHA_DOMAIN + "/cap_union_prehandle"
REFRESH_URL = CAPTCHA_DOMAIN + "/cap_union_new_getsig"
VERIFY_URL = CAPTCHA_DOMAIN + "/cap_union_new_verify"
PLUGIN_CAPTCHA_URL = (
    "https://ssl.captcha.qq.com/template/wireless_mqq_captcha.html"
    "?style=simple&aid={aid}&uin=0&sid={sid}&capclass=1"
)

WX_UA = (
    "Mozilla/5.0 (Linux; Android 13; M2012K11AC Build/TKQ1.220829.002; wv) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/111.0.5563.116 "
    "Mobile Safari/537.36 XWEB/5257 MMWEBSDK/20231202 MMWEBID/1234 "
    "MicroMessenger/8.0.44.2502(0x28002C52) WeChat/arm64 Weixin NetType/WIFI "
    "Language/zh_CN ABI/arm64 miniProgram/wx6be9f205bbe5b451"
)


def _parse_jsonp(text: str) -> dict:
    t = text.strip()
    if t.startswith("(") and t.endswith(")"):
        t = t[1:-1]
    return json.loads(t)


def _load_image(data: bytes):
    """返回 RGB numpy 数组；优先 cv2，其次 Pillow（CI 仅依赖 Pillow + NumPy）。"""
    import numpy as np
    try:
        import cv2
        arr = cv2.imdecode(np.frombuffer(data, np.uint8), cv2.IMREAD_COLOR)
        if arr is None:
            raise ValueError("cv2.imdecode failed")
        return cv2.cvtColor(arr, cv2.COLOR_BGR2RGB)
    except Exception:
        from PIL import Image
        im = Image.open(io.BytesIO(data)).convert("RGB")
        return np.asarray(im)


def _ncc_array(band, tpl):
    """归一化互相关逐 x 得分数组（band 与 tpl 同高），返回长度 bw-tw+1 的 float32 数组。"""
    import numpy as np
    th, tw = tpl.shape[:2]
    bh, bw = band.shape[:2]
    if th > bh or tw > bw:
        return np.array([], dtype=np.float32)
    try:
        import cv2
        return cv2.matchTemplate(band, tpl, cv2.TM_CCOEFF_NORMED).astype(np.float32).ravel()
    except Exception:
        t = tpl.astype(np.float32)
        t0 = t - t.mean(axis=(0, 1), keepdims=True)
        denom_t = float(np.sqrt((t0 * t0).sum()))
        if denom_t <= 1e-6:
            return np.zeros(bw - tw + 1, dtype=np.float32)
        c = band.shape[2]
        wins = np.lib.stride_tricks.sliding_window_view(
            band.astype(np.float32), (th, tw, c), axis=(0, 1, 2)
        )[0, :, 0]  # (bw-tw+1, th, tw, C)
        p0 = wins - wins.mean(axis=(1, 2, 3), keepdims=True)
        denom_p = np.sqrt((p0 * p0).sum(axis=(1, 2, 3)))
        denom_p = np.where(denom_p <= 1e-6, 1.0, denom_p)
        return ((p0 * t0).sum(axis=(1, 2, 3)) / (denom_p * denom_t)).astype(np.float32)


def _white_mask(img):
    """近白低饱和像素掩膜（拼图白描边 / 白色背景）。"""
    import numpy as np
    a = img.astype(np.int16)
    mx = a.max(axis=2)
    mn = a.min(axis=2)
    return ((a[:, :, 0] > 200) & (a[:, :, 1] > 200) & (a[:, :, 2] > 200) & ((mx - mn) < 45))


def detect_slider_answer(dyn: dict, bg_bytes: bytes, sprite_bytes: bytes,
                         min_confidence: float = 0.55) -> dict | None:
    """
    从 dyn_show_info + 背景图 + 精灵图识别滑块目标位置。
    返回 {"elem_id", "type", "data": "x,y", "confidence", "candidates"} 或 None。
    """
    import numpy as np

    fg = dyn.get("fg_elem_list") or []
    pieces = [e for e in fg if (e.get("move_cfg") or {}).get("data_type")]
    if not pieces:
        return None
    piece = pieces[0]
    cfg = piece.get("move_cfg") or {}
    data_types = cfg.get("data_type") or []
    if "DynAnswerType_POS" not in data_types:
        return None
    px, py = piece.get("sprite_pos") or [0, 0]
    pw, ph = piece.get("size_2d") or [0, 0]
    ix, iy = piece.get("init_pos") or [0, 0]
    if pw < 40 or ph < 40:
        return None

    bg = _load_image(bg_bytes)
    sprite = _load_image(sprite_bytes)
    if py + ph > sprite.shape[0] or px + pw > sprite.shape[1]:
        return None
    tpl_full = sprite[py:py + ph, px:px + pw]

    # move_factor=[1,0] 表示仅水平移动，y 固定为 init_pos[1]
    factor = cfg.get("move_factor") or [1, 0]
    y_fixed = int(iy)
    if int(factor[1]) != 0:
        return None

    # 拼图白描边在背景中的对齐率：用于消除重复纹理带来的误匹配（多候选缺口场景）
    piece_white = _white_mask(tpl_full)
    wy, wx = np.where(piece_white)
    bg_white = _white_mask(bg)
    max_x = bg.shape[1]
    if len(wx) > 20:
        # 预计算每个候选 x 的描边对齐分
        ys = y_fixed + wy
        valid = (ys >= 0) & (ys < bg.shape[0])
        ys, wx = ys[valid], wx[valid]
        border = np.zeros(max_x + 1, dtype=np.float32)
        for x in range(max_x + 1):
            xs = x + wx
            ok = xs < bg.shape[1]
            if ok.sum() >= len(wx) * 0.9:
                border[x] = float(bg_white[ys[ok], xs[ok]].mean()) * (ok.sum() / len(wx))
    else:
        border = np.zeros(max_x + 1, dtype=np.float32)

    # 多组内边距 + NCC/描边联合评分：既利用拼图纹理，又利用白色轮廓消歧
    candidates = []
    for pad in (20, 26, 30):
        if ph - 2 * pad < 30 or pw - 2 * pad < 30:
            continue
        inner = tpl_full[pad:ph - pad, pad:pw - pad]
        band_y = y_fixed + pad
        if band_y < 0 or band_y + inner.shape[0] > bg.shape[0]:
            continue
        band = bg[band_y:band_y + inner.shape[0], :]
        ncc = _ncc_array(band, inner)
        if len(ncc) == 0:
            continue
        # ncc 的横坐标是裁剪后 inner 的位置（= 拼图框 x + pad），描边分需按 pad 对齐
        b = np.concatenate([np.zeros(min(pad, len(ncc)), dtype=np.float32),
                            border[:max(0, len(ncc) - pad)]])
        combined = ncc + 0.4 * b
        loc_x = int(np.argmax(combined))
        piece_x = loc_x - pad
        candidates.append((pad, piece_x, float(combined[loc_x]),
                           float(ncc[loc_x]), float(b[loc_x])))

    if not candidates:
        return None
    # 高置信度组加权平均得到最终 x（多组通常一致在 ±2px 内）
    weights = [max(0.0, c[2] - 0.25) ** 2 for c in candidates]
    best_x = int(round(sum(c[1] * w for c, w in zip(candidates, weights)) / max(1e-6, sum(weights))))
    best_score = max(c[3] for c in candidates if abs(c[1] - best_x) <= 4) if any(
        abs(c[1] - best_x) <= 4 for c in candidates) else max(c[3] for c in candidates)

    if best_score < min_confidence:
        return None

    # track_limit 约束，例如 "x>=50&&x<=552"
    m = re.search(r"x\s*>=?\s*(\d+)\s*&&\s*x\s*<=?\s*(\d+)", str(cfg.get("track_limit", "")))
    if m:
        best_x = max(int(m.group(1)), min(int(m.group(2)), best_x))

    return {
        "elem_id": piece["id"],
        "type": data_types[0],
        "data": f"{int(best_x)},{y_fixed}",
        "confidence": round(float(best_score), 4),
        "candidates": [{"pad": p, "x": x, "score": round(s, 3), "ncc": round(n, 3), "border": round(b, 2)}
                       for p, x, s, n, b in candidates],
    }


def simulate_drag_trajectory(start_x: float, start_y: float, delta_x: float,
                             steps: int = 28, duration: float = 0.62) -> list[tuple[float, float, int]]:
    """
    参考 CapchaBot 的 mousedown -> ~500ms -> mousemove -> mouseup 节奏，
    生成带缓入缓出与细微纵向抖动的拟人轨迹（用于驱动真实 UI 组件时）。
    返回 [(x, y, delay_ms), ...]（首元素为按下点）。
    """
    rng = random.Random()
    pause_ms = rng.randint(420, 560)
    out = [(start_x, start_y, pause_ms)]
    for i in range(1, steps + 1):
        t = i / steps
        # ease-in-out + 末端微回调，模拟人手减速
        eased = t * t * (3 - 2 * t)
        if t > 0.85:
            eased -= 0.012 * math.sin((t - 0.85) / 0.15 * math.pi)
        x = start_x + delta_x * eased + rng.uniform(-0.6, 0.6)
        y = start_y + rng.uniform(-0.8, 0.8)
        delay = max(8, int(duration * 1000 / steps * rng.uniform(0.7, 1.4)))
        out.append((x, y, delay))
    out.append((start_x + delta_x, start_y, rng.randint(40, 90)))
    return out


def solve_pow(prefix: str, target_md5: str, max_try: int = 300000) -> str | None:
    """求解 prehandle 下发的 comm_captcha_cfg.pow_cfg（md5(prefix + suffix) == target_md5）。"""
    for i in range(max_try):
        s = str(i)
        if hashlib.md5((prefix + s).encode()).hexdigest() == target_md5:
            return s
    return None


class TencentCaptchaSolver:
    """腾讯滑块自动求解器：预处置 → 下载图片 → 模板匹配 → 提交验证 → 返回 ticket。"""

    def __init__(self, captcha_app_id: str, logger=None, session=None,
                 min_confidence: float = 0.55, timeout: float = 12.0):
        self.aid = str(captcha_app_id)
        self.logger = logger
        self.session = session or requests.Session()
        self.min_confidence = min_confidence
        self.timeout = timeout
        self.headers = {"User-Agent": WX_UA}
        self.last_dyn = None
        self.last_sess = None

    def _log(self, level: str, msg: str):
        if self.logger:
            getattr(self.logger, level)(msg)

    def prehandle(self) -> dict | None:
        try:
            r = self.session.get(PREHANDLE_URL, params={
                "aid": self.aid, "customize_aid": self.aid,
                "lang": "zh-cn", "userLanguage": "zh-cn", "pluginVersion": "3",
            }, headers=self.headers, timeout=self.timeout)
            if r.status_code != 200:
                self._log("warning", f"captcha prehandle HTTP {r.status_code}")
                return None
            d = _parse_jsonp(r.text)
            self.last_sess = d.get("sess")
            self.last_dyn = ((d.get("data") or {}).get("dyn_show_info")) or {}
            return d
        except Exception as e:
            self._log("warning", f"captcha prehandle 异常：{e}")
            return None

    def verify_answer(self, sess: str, answer: dict) -> dict | None:
        ans = json.dumps([{
            "elem_id": answer["elem_id"],
            "type": answer["type"],
            "data": answer["data"],
        }], separators=(",", ":"))
        try:
            r = self.session.post(VERIFY_URL, data={"sess": sess, "ans": ans},
                                  headers={**self.headers, "content-type": "application/x-www-form-urlencoded"},
                                  timeout=self.timeout)
            if r.status_code != 200:
                return {"errorCode": str(r.status_code), "ticket": ""}
            return r.json()
        except Exception as e:
            self._log("warning", f"captcha verify 异常：{e}")
            return None

    def solve(self, max_rounds: int = 3, on_unsupported=None) -> str | None:
        """
        尝试自动完成滑块，返回 ticket；失败返回 None。
        on_unsupported(d, dyn) 可选回调：当返回非滑块（如文字点选）时调用，用于转人工协同。
        """
        for i in range(1, max_rounds + 1):
            d = self.prehandle()
            if not d:
                continue
            dyn = self.last_dyn or {}
            fg = dyn.get("fg_elem_list") or []
            if not fg:
                self._log("warning", f"本轮非滑块验证码（subcapclass={d.get('subcapclass')}，"
                                     f"提示={dyn.get('instruction')}），转人工/扫码协同")
                if on_unsupported:
                    on_unsupported(d, dyn)
                return None
            bg_cfg = dyn.get("bg_elem_cfg") or {}
            try:
                bg_bytes = self.session.get(CAPTCHA_DOMAIN + bg_cfg["img_url"],
                                            headers=self.headers, timeout=self.timeout).content
                sprite_bytes = self.session.get(CAPTCHA_DOMAIN + dyn["sprite_url"],
                                                headers=self.headers, timeout=self.timeout).content
            except Exception as e:
                self._log("warning", f"验证码图片下载失败：{e}")
                continue
            ans = detect_slider_answer(dyn, bg_bytes, sprite_bytes, self.min_confidence)
            if not ans:
                self._log("warning", f"第 {i}/{max_rounds} 轮缺口识别置信度不足，刷新重试")
                continue
            self._log("info", f"缺口识别 data={ans['data']} 置信度={ans['confidence']}")
            v = self.verify_answer(d["sess"], ans)
            code = str((v or {}).get("errorCode", ""))
            if code == "0" and (v or {}).get("ticket"):
                self._log("success", "腾讯滑块自动验证通过，已获取 ticket")
                return v["ticket"]
            self._log("warning", f"第 {i}/{max_rounds} 轮验证未通过（errorCode={code}），刷新重试")
            time.sleep(0.4)
        return None


# ---------------- Sakura 风格：扫码/链接人工协同回传 ticket ----------------

class SakuraRelay:
    """
    兼容 mirai-login-solver-sakura 数据交换协议的本地临时 HTTP 服务：
      GET  /request/request/<id>     -> {"reqid","rspuri":"/request/complete/<id>","data":{"type":"slider","url":...}}
      POST /request/complete/<id>    -> 收到 {"ticket": "..."} 或裸文本 ticket
      GET  /                         -> 简易人工完成页（显示扫码说明与提交框）
    """
    QR_TEMPLATE = (
        "https://ssl.captcha.qq.com/template/wireless_mqq_captcha.html"
        "?style=simple&aid={aid}&capclass=1&uin=0"
    )

    def __init__(self, captcha_app_id: str, logger=None, timeout: float = 180.0, port: int = 0):
        self.aid = str(captcha_app_id)
        self.logger = logger
        self.timeout = timeout
        self.req_id = uuid.uuid4().hex[:15].upper()
        self.ticket = None
        self.event = threading.Event()
        self.port = port
        self.httpd = None
        self.thread = None
        self.url = self.QR_TEMPLATE.format(aid=self.aid)

    def _log(self, level: str, msg: str):
        if self.logger:
            getattr(self.logger, level)(msg)

    def start(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, code=200, body="", ctype="application/json; charset=utf-8"):
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                p = urlparse(self.path).path
                if p == f"/request/request/{outer.req_id}":
                    self._send(200, json.dumps({
                        "reqid": outer.req_id,
                        "rspuri": f"/request/complete/{outer.req_id}",
                        "create-time": int(time.time() * 1000),
                        "data": {"type": "slider", "url": outer.url},
                    }, ensure_ascii=False))
                elif p == "/request/request":
                    self._send(200, json.dumps({
                        "port": outer.port or outer.httpd.server_address[1],
                        "server": outer._lan_ips(),
                        "id": outer.req_id,
                    }))
                elif p == "/":
                    self._send(200, outer._html(), "text/html; charset=utf-8")
                else:
                    self._send(404, "{}")

            def do_POST(self):
                p = urlparse(self.path).path
                if p != f"/request/complete/{outer.req_id}":
                    self._send(404, "{}")
                    return
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode("utf-8", "replace").strip()
                ticket = raw
                if raw.startswith("{"):
                    try:
                        ticket = json.loads(raw).get("ticket") or ""
                    except Exception:
                        ticket = ""
                elif "&" in raw and "ticket=" in raw:
                    ticket = parse_qs(raw).get("ticket", [""])[0]
                if ticket and not ticket.startswith("trerror_"):
                    outer.ticket = ticket
                    outer.event.set()
                    self._send(200, "OK", "text/plain; charset=utf-8")
                else:
                    self._send(400, "invalid ticket", "text/plain; charset=utf-8")

        self.httpd = ThreadingHTTPServer(("0.0.0.0", self.port), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    @staticmethod
    def _lan_ips():
        ips = ["127.0.0.1"]
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ips.append(s.getsockname()[0])
            s.close()
        except Exception:
            pass
        return ips

    def qr_payload(self) -> dict:
        return {"port": self.port, "server": self._lan_ips(), "id": self.req_id}

    def qr_terminal(self) -> str:
        """在终端输出二维码（若安装 qrcode 包）。"""
        try:
            import qrcode
            qr = qrcode.QRCode(border=1)
            qr.add_data(json.dumps(self.qr_payload(), separators=(",", ":")))
            qr.make(fit=True)
            buf = io.StringIO()
            qr.print_ascii(out=buf, invert=True)
            return buf.getvalue()
        except Exception:
            return ""

    def _html(self) -> str:
        return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>腾讯滑块人工协同</title><style>
body{{font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 20px;line-height:1.7}}
code{{background:#f2f4f8;padding:2px 6px;border-radius:4px}}input{{width:100%;padding:10px}}
button{{padding:10px 20px;margin-top:10px}}
</style></head><body><h2>腾讯滑块人工协同（Sakura 协议）</h2>
<p>在微信/手机完成滑块验证后，将得到的 <code>ticket</code> 粘贴到下方提交；或让 Sakura 客户端扫码自动回传。</p>
<p>验证码链接：<a href="{self.url}" target="_blank">{self.url}</a></p>
<input id="ticket" placeholder="粘贴 ticket"><br><button onclick="submitTicket()">提交 ticket</button>
<p id="msg"></p><script>
function submitTicket(){{var t=document.getElementById('ticket').value.trim();
fetch('/request/complete/{self.req_id}',{{method:'POST',body:t}}).then(r=>{{
document.getElementById('msg').textContent = r.ok ? '提交成功，可关闭本页' : 'ticket 无效';}});}}
</script></body></html>"""

    def wait(self, timeout: float | None = None) -> str | None:
        ok = self.event.wait(timeout or self.timeout)
        self.stop()
        return self.ticket if ok else None

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None


def solve_via_cdp(cdp_url: str, logger=None, timeout: float = 120.0) -> str | None:
    """
    Sakura 式人机协同的本地实现：在微信开发者工具中唤起小程序原生验证码弹窗
    （#reservation-captcha 组件，腾讯官方插件 wx1fe8d9a3cb067a75），
    用户本人滑动后通过 triggerVerify 拦截 {ret:0, ticket} 并回传。
    """
    import cygo_api as c

    def _log(level, msg):
        if logger:
            getattr(logger, level)(msg)

    try:
        ws, ids = c._appservice_ctx_ids(cdp_url)
    except Exception as e:
        _log("warning", f"CDP 连接失败，无法唤起小程序验证码弹窗：{e}")
        return None
    expr = """new Promise(function(resolve) {
      try {
        var pages = getCurrentPages();
        var page = pages[pages.length - 1];
        var comp = null;
        for (var i = pages.length - 1; i >= 0; i--) {
          var c = pages[i].selectComponent && pages[i].selectComponent('#reservation-captcha');
          if (c) { comp = c; break; }
        }
        if (!comp || typeof comp.show !== 'function') {
          resolve(JSON.stringify({err: 'NO_COMPONENT'})); return;
        }
        var orig = comp.triggerVerify ? comp.triggerVerify.bind(comp) : function(){};
        var done = false;
        comp.triggerVerify = function(detail) {
          if (!done) { done = true; resolve(JSON.stringify(detail || {})); }
          return orig(detail);
        };
        comp.show();
      } catch (e) { resolve(JSON.stringify({err: String(e)})); }
    })"""
    try:
        mid = 9001
        ws.send(json.dumps({
            "id": mid, "method": "Runtime.evaluate",
            "params": {"expression": expr, "contextId": ids[0],
                       "returnByValue": True, "awaitPromise": True},
        }))
        ws.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline:
            m = json.loads(ws.recv())
            if m.get("id") == mid:
                val = (m.get("result", {}).get("result") or {}).get("value")
                d = json.loads(val) if isinstance(val, str) and val.startswith("{") else {}
                if d.get("ret") == 0 and d.get("ticket"):
                    _log("success", "已从小程序原生验证码弹窗获取 ticket")
                    return d["ticket"]
                _log("warning", f"小程序验证码未完成或失败：{d}")
                return None
    except Exception as e:
        _log("warning", f"CDP 验证码协同异常：{e}")
    finally:
        try:
            ws.close()
        except Exception:
            pass
    return None
