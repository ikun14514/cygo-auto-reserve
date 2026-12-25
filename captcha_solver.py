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

import numpy as np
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
    生成拟人拖拽轨迹：返回 [(x, y, delay_ms), ...]（首元素为按下点）。

    参考 CapchaBot 的 mousedown → 停顿 ~500ms → mousemove → mouseup 节奏，
    并吸收看雪《[原创]验证码风控轨迹详解》的轨迹构造思路：
      1. 三次贝塞尔曲线（多点控制，带轻微纵向偏移）替代简单缓动；
      2. easeInOutSine 时间映射，实现低速起步 → 中段加速 → 末端减速；
      3. 到达目标后加入少量越界回拉（对应文中 cbb 终点回摆）与松手前 [-] 抖动。
    注：小程序纯 HTTP 协议 verify 只校验 sess/ans/PoW（已实测 errorCode=0），
    轨迹仅用于 CDP/真实 UI 自动化或带 TDC 行为采集的 Web 场景。
    """
    rng = random.Random()
    sign = 1.0 if delta_x >= 0 else -1.0
    dist = abs(delta_x)
    pause_ms = rng.randint(420, 560)
    out = [(start_x, start_y, pause_ms)]

    # 三点控制：起终点 + 两个带波动的控制点，纵向偏移随距离自适应
    dev = min(9.0, max(2.0, dist * 0.06))
    p0x, p0y = start_x, start_y
    p3x, p3y = start_x + delta_x, start_y
    p1x = start_x + delta_x * rng.uniform(0.18, 0.34)
    p1y = start_y + rng.uniform(-dev, dev)
    p2x = start_x + delta_x * rng.uniform(0.66, 0.84)
    p2y = start_y + rng.uniform(-dev, dev)

    def bezier(u: float):
        v = 1.0 - u
        x = v * v * v * p0x + 3 * v * v * u * p1x + 3 * v * u * u * p2x + u * u * u * p3x
        y = v * v * v * p0y + 3 * v * v * u * p1y + 3 * v * u * u * p2y + u * u * u * p3y
        return x, y

    def ease_in_out_sine(t: float) -> float:
        return -(math.cos(math.pi * t) - 1.0) / 2.0

    n = max(12, steps - 4)  # 预留终点回摆/抖动步
    for i in range(1, n + 1):
        u = ease_in_out_sine(i / n)
        x, y = bezier(u)
        x += rng.uniform(-0.5, 0.5)
        y += rng.uniform(-0.7, 0.7)
        delay = max(8, int(duration * 1000 / n * rng.uniform(0.7, 1.4)))
        out.append((x, y, delay))

    # 终点越界回摆（cbb 思路：先略微越过再回拉）与松手前微抖（[-1,-0.5,-1] 思路）
    target_x = start_x + delta_x
    overshoot = sign * rng.uniform(2.5, 6.0)
    settle = [
        (target_x + overshoot, start_y + rng.uniform(-0.6, 0.6), rng.randint(18, 32)),
        (target_x + overshoot * 0.45 - sign * 0.8, start_y + rng.uniform(-0.5, 0.5), rng.randint(16, 28)),
        (target_x - sign * 0.8, start_y + rng.uniform(-0.4, 0.4), rng.randint(16, 28)),
        (target_x, start_y, rng.randint(45, 90)),
    ]
    out.extend(settle)
    return out


def solve_pow(prefix: str, target_md5: str, max_try: int = 300000) -> str | None:
    """求解 prehandle 下发的 comm_captcha_cfg.pow_cfg（md5(prefix + suffix) == target_md5）。"""
    for i in range(max_try):
        s = str(i)
        if hashlib.md5((prefix + s).encode()).hexdigest() == target_md5:
            return s
    return None


# ---------------- 点选验证码（参考 AaronJny/captcha_detection：先定位候选字形，再与目标字形比对） ----------------
# captcha_detection 的思路是「目标检测切出候选字形 → 与标签字形比对（孪生网络/相似度）→ 按顺序输出坐标」。
# 这里针对腾讯点选验证码（subcapclass 2404 文字点选 / 2408 图标点选）做了无训练模型实现：
#   - 2404：HSV 颜色/形态学切出暖色汉字块 → 二值掩膜送 ddddocr 识别 → 与指令文字比对；
#   - 2408：精灵图切出目标图标 → 与背景暗色图标做多角度 Dice 形状相似度比对。

_OCR_ENGINE = None
_OCR_TRIED = False


def _get_ocr(logger=None):
    """惰性加载 ddddocr（仅文字点选需要）；不可用时返回 None 并降级人工。"""
    global _OCR_ENGINE, _OCR_TRIED
    if _OCR_TRIED:
        return _OCR_ENGINE
    _OCR_TRIED = True
    try:
        os.environ.setdefault("ORT_LOGGING_LEVEL", "3")
        import PIL.Image as _PILImage
        if not hasattr(_PILImage, "ANTIALIAS"):  # Pillow>=10 兼容 ddddocr 1.0.x
            _PILImage.ANTIALIAS = _PILImage.LANCZOS
        import ddddocr
        _OCR_ENGINE = ddddocr.DdddOcr(use_gpu=False)
    except Exception as e:
        if logger:
            logger.warning(f"ddddocr 不可用，文字点选将降级人工处理：{e}")
        _OCR_ENGINE = None
    return _OCR_ENGINE


def parse_click_targets(dyn: dict) -> list[str]:
    """从 instruction 解析需要依次点击的目标字符，如 '请依次点击：倍 薄 安 ' -> ['倍','薄','安']。"""
    instr = str(dyn.get("instruction") or "")
    for sep in ("：", ":"):
        if sep in instr:
            instr = instr.split(sep, 1)[1]
            break
    return [c for c in re.split(r"\s+", instr.strip()) if c]


def optimal_assignment(sim):
    """
    参考 Text_select_captcha/src/assign.py：
    N×M 相似度矩阵求最优一一匹配（目标数 ≤6 时穷举排列，否则贪心）。
    返回 (perm, score, margin)：perm[i] 为第 i 个目标匹配到的候选列（-1 表示未匹配），
    margin 为分配方案中每个目标 top1-top2 分差的均值，可作为低置信拒识依据。
    """
    import itertools
    n = len(sim)
    m = len(sim[0]) if n else 0
    if n == 0 or m == 0:
        return [-1] * n, 0.0, 0.0
    if max(n, m) > 6:
        work = np.array(sim, dtype=np.float64)
        perm = [-1] * n
        for _ in range(min(n, m)):
            i, j = divmod(int(np.argmax(work)), m)
            perm[i] = j
            work[i, :] = -np.inf
            work[:, j] = -np.inf
    elif n <= m:
        perm = list(max(itertools.permutations(range(m), n),
                        key=lambda p: sum(sim[i][p[i]] for i in range(n))))
    else:
        rows = max(itertools.permutations(range(n), m),
                   key=lambda p: sum(sim[p[j]][j] for j in range(m)))
        perm = [-1] * n
        for j, i in enumerate(rows):
            perm[i] = j
    score = sum(sim[i][perm[i]] for i in range(n) if perm[i] >= 0)
    margins = []
    for i, j in enumerate(perm):
        if j < 0:
            continue
        row = sorted(sim[i], reverse=True)
        if len(row) >= 2:
            margins.append(row[0] - row[1])
    return perm, float(score), float(np.mean(margins)) if margins else 0.0


def _rgb_gray(img):
    """RGB 转灰度（纯 NumPy，避免依赖 OpenCV）。"""
    return (0.299 * img[:, :, 0] + 0.587 * img[:, :, 1] + 0.114 * img[:, :, 2]).astype(np.float32)


def _dilate_mask(mask, k: int):
    """二值掩膜方形膨胀（纯 NumPy 平移叠加）。"""
    r = k // 2
    if r <= 0 or k <= 1:
        return mask
    pad = np.pad(mask, ((r, r), (r, r)))
    h, w = mask.shape
    out = np.zeros_like(mask, dtype=bool)
    for dy in range(k):
        for dx in range(k):
            out |= pad[dy:dy + h, dx:dx + w]
    return out


def _connected_components(mask):
    """四连通域标记（纯 Python BFS），返回 [(x, y, w, h, area), ...]。"""
    from collections import deque
    h, w = mask.shape
    seen = np.zeros_like(mask, dtype=bool)
    ys, xs = np.where(mask)
    out = []
    for y0, x0 in zip(ys.tolist(), xs.tolist()):
        if seen[y0, x0]:
            continue
        q = deque([(y0, x0)])
        seen[y0, x0] = True
        minx = maxx = x0
        miny = maxy = y0
        area = 0
        while q:
            y, x = q.popleft()
            area += 1
            if x < minx:
                minx = x
            elif x > maxx:
                maxx = x
            if y < miny:
                miny = y
            elif y > maxy:
                maxy = y
            if y > 0 and mask[y - 1, x] and not seen[y - 1, x]:
                seen[y - 1, x] = True
                q.append((y - 1, x))
            if y + 1 < h and mask[y + 1, x] and not seen[y + 1, x]:
                seen[y + 1, x] = True
                q.append((y + 1, x))
            if x > 0 and mask[y, x - 1] and not seen[y, x - 1]:
                seen[y, x - 1] = True
                q.append((y, x - 1))
            if x + 1 < w and mask[y, x + 1] and not seen[y, x + 1]:
                seen[y, x + 1] = True
                q.append((y, x + 1))
        out.append((minx, miny, maxx - minx + 1, maxy - miny + 1, area))
    return out


def _segment_blobs(img, th: int, k: int, min_area: int):
    """按暗色笔画阈值 + 膨胀求连通域，返回 [(x, y, w, h), ...]（去膨胀偏移后的紧致框）。"""
    g = _rgb_gray(img) if img.ndim == 3 else img[:, :, 0]
    m = _dilate_mask(g < th, k)
    off = k // 2
    out = []
    for x, y, w, h, a in _connected_components(m):
        if a >= min_area:
            out.append((x + off, y + off, max(1, w - k), max(1, h - k)))
    return out


def _tight_dark_mask(img, box, th: int):
    x, y, w, h = box
    g = _rgb_gray(img) if img.ndim == 3 else img[:, :, 0]
    reg = g[y:y + h, x:x + w] < th
    ys, xs = np.where(reg)
    if len(xs) == 0:
        return None
    return (reg[ys.min():ys.max() + 1, xs.min():xs.max() + 1].astype(np.uint8) * 255)


def _shape_similarity(tmask, cmask) -> float:
    """目标图标与候选图标的形状相似度：对候选做多角度旋转后缩放到目标尺寸，取 Dice 最大值（纯 PIL + NumPy）。"""
    from PIL import Image as _PILImage
    tt = (tmask > 0).astype(np.float32)
    target_h, target_w = tmask.shape[:2]
    base = _PILImage.fromarray((cmask > 0).astype(np.uint8) * 255)
    best = 0.0
    for ang in range(-30, 31, 6):
        rot = base.rotate(ang, resample=_PILImage.BILINEAR, expand=True, fillcolor=0)
        arr = np.asarray(rot) > 64
        ys, xs = np.where(arr)
        if len(xs) == 0:
            continue
        crop = arr[ys.min():ys.max() + 1, xs.min():xs.max() + 1]
        rr_img = _PILImage.fromarray(crop.astype(np.uint8) * 255).resize((target_w, target_h), _PILImage.BILINEAR)
        rr = np.asarray(rr_img).astype(np.float32) / 255.0
        inter = float((rr * tt).sum())
        score = 2 * inter / (float(rr.sum()) + float(tt.sum()) + 1e-6)
        if score > best:
            best = score
    return best


def _ncc_map(image: np.ndarray, tpl: np.ndarray, f_bg=None, shape=None, cache=None):
    """FFT 实现的归一化互相关匹配（纯 NumPy）。返回 (score_map, F_bg, (fh, fw))。"""
    H, W = image.shape
    h, w = tpl.shape
    if h < 4 or w < 4 or h > H or w > W:
        return None, f_bg, shape
    N = float(h * w)
    t = tpl.astype(np.float64)
    t = t - t.mean()
    dt = float(np.sqrt((t * t).sum()))
    if dt < 1e-6:
        return None, f_bg, shape
    if f_bg is None:
        fh = 1 << int(np.ceil(np.log2(H + 200)))
        fw = 1 << int(np.ceil(np.log2(W + 200)))
        f_bg = np.fft.rfft2(image.astype(np.float64), s=(fh, fw))
        shape = (fh, fw)
    fh, fw = shape
    f_t = np.fft.rfft2(t[::-1, ::-1], s=(fh, fw))
    corr = np.fft.irfft2(f_bg * f_t, s=(fh, fw))[h - 1:H, w - 1:W]

    key = (h, w)
    if cache is None or key not in cache:
        img = image.astype(np.float64)

        def _box_sum(a):
            s = np.pad(a, ((1, 0), (1, 0))).cumsum(0).cumsum(1)
            return s[h:, w:] - s[:-h, w:] - s[h:, :-w] + s[:-h, :-w]

        s1 = _box_sum(img)
        s2 = _box_sum(img * img)
        var = np.maximum(s2 - (s1 * s1) / N, 1e-6)
        denom_base = np.sqrt(var)
        if cache is not None:
            cache[key] = denom_base
    else:
        denom_base = cache[key]
    return corr / (denom_base * dt), f_bg, shape


def _transform_ink(patch: np.ndarray, scale: float, angle: float):
    """对图标墨迹模板做缩放 + 旋转（PIL），返回裁剪掉空边后的 float 模板。"""
    from PIL import Image as _PILImage
    im = _PILImage.fromarray(np.clip(patch * 255.0, 0, 255).astype(np.uint8))
    nw = max(6, int(round(patch.shape[1] * scale)))
    nh = max(6, int(round(patch.shape[0] * scale)))
    im = im.resize((nw, nh), _PILImage.BILINEAR)
    if angle:
        im = im.rotate(angle, resample=_PILImage.BILINEAR, expand=True, fillcolor=0)
    arr = np.asarray(im).astype(np.float32) / 255.0
    ys, xs = np.where(arr > 0.08)
    if len(xs) == 0:
        return None
    return arr[ys.min():ys.max() + 1, xs.min():xs.max() + 1]


def _downsample2(a: np.ndarray) -> np.ndarray:
    """2x2 均值池化降采样。"""
    h, w = a.shape[0] // 2 * 2, a.shape[1] // 2 * 2
    return (a[:h:2, :w:2] + a[1:h:2, :w:2] + a[:h:2, 1:w:2] + a[1:h:2, 1:w:2]) * 0.25


def _icon_peaks(bg_dark: np.ndarray, patch: np.ndarray, ctx: dict, top_k: int = 4):
    """粗到细多尺度/多角度 NCC 搜索图标：半分辨率粗搜 → 全分辨率局部 ROI 细化。"""
    bg_half = ctx["bg_half"]
    shape_half = ctx["shape_half"]
    cache_half = ctx["cache_half"]

    # 半分辨率粗搜
    best = (-1.0, 0, 0, 1.0, 0.0)
    for scale in (0.9, 1.15, 1.4, 1.65, 1.9, 2.15):
        for ang in range(-24, 25, 8):
            tpl = _transform_ink(patch, scale * 0.5, ang)
            if tpl is None:
                continue
            m, _, _ = _ncc_map(bg_half, tpl, ctx["f_half"], shape_half, cache_half)
            if m is None or m.size == 0:
                continue
            flat = int(np.argmax(m))
            score = float(m.ravel()[flat])
            if score > best[0]:
                py, px = divmod(flat, m.shape[1])
                best = (score, (px + tpl.shape[1] / 2) * 2, (py + tpl.shape[0] / 2) * 2, scale, ang)

    # 全分辨率局部 ROI 细化（粗搜位置 ±110 像素）
    cx0, cy0 = int(best[1]), int(best[2])
    R = 110
    y0, y1 = max(0, cy0 - R), min(bg_dark.shape[0], cy0 + R)
    x0, x1 = max(0, cx0 - R), min(bg_dark.shape[1], cx0 + R)
    roi = bg_dark[y0:y1, x0:x1]
    f_roi = np.fft.rfft2(roi.astype(np.float64), s=(512, 512))
    shape_roi = (512, 512)
    cache_roi = {}
    bestf = (-1.0, 0, 0, best[3], best[4])
    s0, a0 = best[3], best[4]
    for ds in (-0.12, -0.06, 0.0, 0.06, 0.12):
        for da in (-6, -3, 0, 3, 6):
            scale, ang = s0 + ds, a0 + da
            if scale < 0.7 or scale > 2.5:
                continue
            tpl = _transform_ink(patch, scale, ang)
            if tpl is None:
                continue
            m, _, _ = _ncc_map(roi, tpl, f_roi, shape_roi, cache_roi)
            if m is None or m.size == 0:
                continue
            flat = int(np.argmax(m))
            score = float(m.ravel()[flat])
            if score > bestf[0]:
                py, px = divmod(flat, m.shape[1])
                bestf = (score, x0 + px + tpl.shape[1] // 2, y0 + py + tpl.shape[0] // 2, scale, ang)

    # 用最优变换的响应图取多个局部峰值（供最优分配消歧）
    peaks = []
    tpl = _transform_ink(patch, bestf[3], bestf[4])
    if tpl is None:
        return peaks
    m, _, _ = _ncc_map(roi, tpl, f_roi, shape_roi, cache_roi)
    if m is None:
        return peaks
    work = m.copy()
    for _ in range(top_k):
        flat = int(np.argmax(work))
        score = float(work.ravel()[flat])
        py, px = divmod(flat, work.shape[1])
        peaks.append((score, int(x0 + px + tpl.shape[1] // 2), int(y0 + py + tpl.shape[0] // 2)))
        work[max(0, py - 30):py + 31, max(0, px - 30):px + 31] = -1.0
    return peaks


def detect_icon_click_answer(dyn: dict, bg_bytes: bytes, sprite_bytes: bytes,
                             min_score: float = 0.6) -> dict | None:
    """2408 图标点选：精灵图取目标图标墨迹，在背景暗度图上做多尺度/旋转 NCC 搜索，再最优分配。"""
    sprite = _load_image(sprite_bytes)
    bg = _load_image(bg_bytes)
    ins = dyn.get("ins_elem_cfg") or []
    if not ins:
        return None
    sx, sy = ins[0].get("sprite_pos") or [0, 0]
    sw, sh = ins[0].get("size_2d") or [sprite.shape[1], sprite.shape[0]]
    roi = _rgb_gray(sprite[sy:sy + sh, sx:sx + sw])
    bg_level = float(np.median(roi))
    ink = np.clip((bg_level - roi) / max(bg_level, 1.0), 0.0, 1.0)
    blobs = [b for b in _connected_components(_dilate_mask(ink > 0.25, 3)) if b[4] >= 40]
    blobs.sort(key=lambda b: b[0])  # 从左到右即点击顺序
    patches = []
    for x, y, w, h, _a in blobs:
        sub = ink[y:y + h, x:x + w]
        ys, xs = np.where(sub > 0.2)
        if len(xs) == 0:
            continue
        patches.append(sub[ys.min():ys.max() + 1, xs.min():xs.max() + 1])
    if not patches:
        return None

    bg_dark = 255.0 - _rgb_gray(bg)
    bg_half = _downsample2(bg_dark)
    hh, hw = bg_half.shape
    fh = 1 << int(np.ceil(np.log2(hh + 120)))
    fw = 1 << int(np.ceil(np.log2(hw + 120)))
    ctx = {
        "bg_half": bg_half,
        "f_half": np.fft.rfft2(bg_half.astype(np.float64), s=(fh, fw)),
        "shape_half": (fh, fw),
        "cache_half": {},
    }
    all_peaks = [_icon_peaks(bg_dark, p, ctx) for p in patches]
    if any(not pk for pk in all_peaks):
        return None

    # 汇总所有峰值并按距离聚类为候选图标位置
    clusters = []  # [[cx, cy, [(ti, score), ...]], ...]
    for ti, peaks in enumerate(all_peaks):
        for score, cx, cy in peaks:
            hit = None
            for c in clusters:
                if abs(c[0] - cx) <= 38 and abs(c[1] - cy) <= 38:
                    hit = c
                    break
            if hit is None:
                hit = [cx, cy, []]
                clusters.append(hit)
            hit[2].append((ti, score))
    sim = [[0.0] * len(clusters) for _ in patches]
    for ci, c in enumerate(clusters):
        for ti, score in c[2]:
            if score > sim[ti][ci]:
                sim[ti][ci] = score
    perm, _, margin = optimal_assignment(sim)
    answers = []
    chosen_scores = []
    for ti, ci in enumerate(perm):
        if ci < 0 or sim[ti][ci] < min_score:
            return None
        chosen_scores.append(round(sim[ti][ci], 3))
        cx, cy = clusters[ci][0], clusters[ci][1]
        answers.append({
            "elem_id": ti + 1,
            "type": "DynAnswerType_POS",
            "data": f"{int(cx)},{int(cy)}",
        })
    return {"kind": "icon_click", "answers": answers,
            "confidence": round(min(chosen_scores), 3),
            "margin": round(margin, 3), "scores": chosen_scores}


def _warm_glyph_boxes(img):
    """纯 NumPy 实现 RGB→HSV，提取暖色（黄/橙）文字掩膜并用形态学合并同一字的笔画。"""
    f = img.astype(np.float32)
    r, g, b = f[:, :, 0], f[:, :, 1], f[:, :, 2]
    mx = f.max(axis=2)
    mn = f.min(axis=2)
    diff = mx - mn
    sat = np.where(mx > 0, diff / np.maximum(mx, 1e-6), 0.0)
    hue = np.zeros_like(mx)
    nz = diff > 1e-6
    mr = (mx == r) & nz
    hue[mr] = ((g - b)[mr] / diff[mr]) % 6
    mg = (mx == g) & nz & ~mr
    hue[mg] = ((b - r)[mg] / diff[mg]) + 2
    mb = (mx == b) & nz & ~mr & ~mg
    hue[mb] = ((r - g)[mb] / diff[mb]) + 4
    hue = hue * (179.0 / 6.0)  # 对齐 OpenCV H∈[0,179]
    mask = (hue > 8) & (hue < 40) & (sat * 255 > 55) & (mx > 140)
    m = _dilate_mask(mask, 5)
    H, W = img.shape[:2]
    boxes = []
    for x, y, w, hh, a in _connected_components(m):
        if a < 0.004 * W * H:
            continue
        if not (0.055 * W <= w <= 0.30 * W and 0.055 * H <= hh <= 0.30 * H):
            continue
        if not (0.45 <= w / max(1, hh) <= 2.4):
            continue
        boxes.append((max(0, x - 2), max(0, y - 2), min(W - x + 2, w + 4), min(H - y + 2, hh + 4)))
    return (mask.astype(np.uint8) * 255), boxes


def _ocr_glyph(ocr, img, mask, box) -> list[str]:
    """对候选字形框做多尺度二值化裁剪（白底黑字）并 OCR，返回按出现顺序的识别结果列表。"""
    from PIL import Image as _PILImage, ImageOps
    x, y, w, h = box
    sub = mask[y:y + h, x:x + w] > 0
    base = _PILImage.fromarray(np.where(sub, 0, 255).astype(np.uint8))
    variants = []
    for scale in (1.0, 1.5):
        im = base if scale == 1.0 else base.resize((max(1, int(w * scale)), max(1, int(h * scale))),
                                                   _PILImage.BILINEAR)
        im = ImageOps.expand(im, border=10, fill=255)
        b = io.BytesIO()
        im.save(b, format="PNG")
        variants.append(b.getvalue())
    # 彩色原图裁剪作为补充票
    try:
        b = io.BytesIO()
        _PILImage.fromarray(img[y:y + h, x:x + w]).save(b, format="PNG")
        variants.append(b.getvalue())
    except Exception:
        pass
    out = []
    for data in variants:
        try:
            t = str(ocr.classification(data) or "").strip()
            if t:
                out.append(t)
        except Exception:
            continue
    return out


def detect_text_click_answer(dyn: dict, bg_bytes: bytes, logger=None) -> dict | None:
    """2404 文字点选：切出暖色汉字块 → ddddocr 识别 → 按指令顺序匹配输出点击坐标。"""
    targets = parse_click_targets(dyn)
    if not targets:
        return None
    ocr = _get_ocr(logger)
    if ocr is None:
        return None
    bg = _load_image(bg_bytes)
    mask, boxes = _warm_glyph_boxes(bg)
    if len(boxes) < len(targets):
        return None
    readings = [{"box": box, "raw": _ocr_glyph(ocr, bg, mask, box)} for box in boxes]
    # 相似度矩阵：某候选字在多个识别变体中被判为目标字则得满分，部分命中给低分
    sim = []
    for ch in targets:
        row = []
        for r in readings:
            raw = r["raw"]
            if any(t == ch for t in raw):
                row.append(1.0)
            elif raw and any(ch in t or (len(t) == 1 and len(ch) == 1 and ch != t) for t in raw):
                row.append(0.2)
            else:
                row.append(0.0)
        sim.append(row)
    perm, _, margin = optimal_assignment(sim)
    answers = []
    chosen_scores = []
    for idx, bi in enumerate(perm):
        if bi < 0 or sim[idx][bi] < 0.99:
            return None
        chosen_scores.append(1.0)
        x, y, w, h = boxes[bi]
        answers.append({
            "elem_id": idx + 1,
            "type": "DynAnswerType_POS",
            "data": f"{int(x + w // 2)},{int(y + h // 2)}",
        })
    return {"kind": "text_click", "answers": answers, "targets": targets,
            "readings": [{"box": r["box"], "raw": r["raw"]} for r in readings],
            "margin": round(margin, 3), "confidence": 1.0}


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

    def verify_answer(self, sess: str, answer: dict | list[dict],
                      pow_fields: dict | None = None) -> dict | None:
        items = answer if isinstance(answer, list) else [answer]
        ans = json.dumps([{
            "elem_id": a["elem_id"],
            "type": a["type"],
            "data": a["data"],
        } for a in items], separators=(",", ":"))
        body = {"sess": sess, "ans": ans}
        if pow_fields:
            body.update(pow_fields)
        try:
            r = self.session.post(VERIFY_URL, data=body,
                                  headers={**self.headers, "content-type": "application/x-www-form-urlencoded"},
                                  timeout=self.timeout)
            if r.status_code != 200:
                return {"errorCode": str(r.status_code), "ticket": ""}
            return r.json()
        except Exception as e:
            self._log("warning", f"captcha verify 异常：{e}")
            return None

    @staticmethod
    def prepare_pow(d: dict) -> dict:
        """求解 prehandle 下发的 pow_cfg（prefix + md5），返回 {pow_answer, pow_calc_time}。
        实测缺少这两个字段时即使答案正确也会返回 errorCode=12（环境/工作量为空校验失败）。"""
        pow_cfg = (((d.get("data") or {}).get("comm_captcha_cfg") or {}).get("pow_cfg") or {})
        prefix, target = str(pow_cfg.get("prefix") or ""), str(pow_cfg.get("md5") or "")
        if not prefix or not target:
            return {}
        t0 = time.perf_counter()
        suffix = solve_pow(prefix, target)
        if suffix is None:
            return {}
        return {
            "pow_answer": prefix + suffix,
            "pow_calc_time": str(max(1, int((time.perf_counter() - t0) * 1000))),
        }

    def solve(self, max_rounds: int = 3, on_unsupported=None) -> str | None:
        """
        尝试自动完成腾讯验证码（滑块 / 文字点选 / 图标点选），返回 ticket；失败返回 None。
        on_unsupported(d, dyn) 可选回调：当遇到无法自动处理的类型时调用，用于转人工协同。
        """
        last_unrecognized = None
        for i in range(1, max_rounds + 1):
            d = self.prehandle()
            if not d:
                continue
            dyn = self.last_dyn or {}
            fg = dyn.get("fg_elem_list") or []
            bg_cfg = dyn.get("bg_elem_cfg") or {}
            try:
                bg_bytes = self.session.get(CAPTCHA_DOMAIN + bg_cfg["img_url"],
                                            headers=self.headers, timeout=self.timeout).content
                sprite_bytes = None
                if dyn.get("sprite_url"):
                    sprite_bytes = self.session.get(CAPTCHA_DOMAIN + dyn["sprite_url"],
                                                    headers=self.headers, timeout=self.timeout).content
            except Exception as e:
                self._log("warning", f"验证码图片下载失败：{e}")
                continue

            if fg:
                ans = detect_slider_answer(dyn, bg_bytes, sprite_bytes, self.min_confidence)
                if not ans:
                    self._log("warning", f"第 {i}/{max_rounds} 轮缺口识别置信度不足，刷新重试")
                    continue
                self._log("info", f"滑块缺口识别 data={ans['data']} 置信度={ans['confidence']}")
                payload = ans
            elif bg_cfg.get("click_cfg"):
                targets = parse_click_targets(dyn)
                payload = None
                if targets:
                    payload = detect_text_click_answer(dyn, bg_bytes, logger=self.logger)
                elif (dyn.get("ins_elem_cfg") or []) and sprite_bytes:
                    payload = detect_icon_click_answer(dyn, bg_bytes, sprite_bytes)
                if not payload or not payload.get("answers"):
                    self._log("warning", f"第 {i}/{max_rounds} 轮点选验证码未能识别或置信度不足"
                                         f"（subcapclass={d.get('subcapclass')}，{dyn.get('instruction')}），刷新重试")
                    last_unrecognized = (d, dyn)
                    continue
                self._log("info", f"点选识别 {payload['kind']} -> "
                                  f"{[a['data'] for a in payload['answers']]}")
                payload = payload["answers"]
            else:
                self._log("warning", f"本轮验证码类型暂不支持自动识别（subcapclass={d.get('subcapclass')}，"
                                     f"提示={dyn.get('instruction')}），转人工/扫码协同")
                if on_unsupported:
                    on_unsupported(d, dyn)
                return None

            pow_fields = self.prepare_pow(d)
            if not pow_fields and ((((d.get("data") or {}).get("comm_captcha_cfg") or {}).get("pow_cfg"))):
                self._log("warning", "本轮 PoW 求解失败，verify 可能返回 errorCode=12")
            v = self.verify_answer(d["sess"], payload, pow_fields=pow_fields)
            code = str((v or {}).get("errorCode", ""))
            if code == "0" and (v or {}).get("ticket"):
                self._log("success", "腾讯验证码自动验证通过，已获取 ticket")
                return v["ticket"]
            if code == "12":
                self._log("warning", f"第 {i}/{max_rounds} 轮验证未通过（errorCode=12：答案正确但环境/工作量校验未通过，"
                                     f"请检查 PoW 字段或请求频率），刷新重试")
            else:
                self._log("warning", f"第 {i}/{max_rounds} 轮验证未通过（errorCode={code}），刷新重试")
            time.sleep(0.4)
        if last_unrecognized and on_unsupported:
            on_unsupported(*last_unrecognized)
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
