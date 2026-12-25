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


def detect_icon_click_answer(dyn: dict, bg_bytes: bytes, sprite_bytes: bytes,
                             min_score: float = 0.62) -> dict | None:
    """2408 图标点选：精灵图切出 N 个目标图标，在背景中按形状相似度找对应图标并给点击坐标。"""
    sprite = _load_image(sprite_bytes)
    bg = _load_image(bg_bytes)
    ins = dyn.get("ins_elem_cfg") or []
    if not ins:
        return None
    sx, sy = ins[0].get("sprite_pos") or [0, 0]
    sw, sh = ins[0].get("size_2d") or [sprite.shape[1], sprite.shape[0]]
    roi = sprite[sy:sy + sh, sx:sx + sw]
    t_boxes = _segment_blobs(roi, th=120, k=3, min_area=60)
    if not t_boxes:
        return None
    t_boxes.sort(key=lambda b: b[0])  # 从左到右即点击顺序

    bh, bw = bg.shape[:2]
    c_boxes = [b for b in _segment_blobs(bg, th=90, k=9, min_area=150)
               if 0.035 * bw <= b[2] <= 0.32 * bw and 0.05 * bh <= b[3] <= 0.32 * bh]
    if len(c_boxes) < len(t_boxes):
        return None
    t_masks = []
    for b in t_boxes:
        m = _tight_dark_mask(roi, b, 120)
        if m is not None:
            t_masks.append(m)
    if len(t_masks) != len(t_boxes):
        return None
    c_masks = [_tight_dark_mask(bg, b, 90) for b in c_boxes]
    sim = [[0.0] * len(c_boxes) for _ in t_masks]
    for ti, tm in enumerate(t_masks):
        for ci, cm in enumerate(c_masks):
            if cm is not None:
                sim[ti][ci] = _shape_similarity(tm, cm)
    perm, _, margin = optimal_assignment(sim)
    answers = []
    chosen_scores = []
    for ti, ci in enumerate(perm):
        if ci < 0 or sim[ti][ci] < min_score:
            return None
        chosen_scores.append(round(sim[ti][ci], 3))
        x, y, w, h = c_boxes[ci]
        answers.append({
            "elem_id": ti + 1,
            "type": "DynAnswerType_POS",
            "data": f"{int(x + w // 2)},{int(y + h // 2)}",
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

    def verify_answer(self, sess: str, answer: dict | list[dict]) -> dict | None:
        items = answer if isinstance(answer, list) else [answer]
        ans = json.dumps([{
            "elem_id": a["elem_id"],
            "type": a["type"],
            "data": a["data"],
        } for a in items], separators=(",", ":"))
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
        尝试自动完成腾讯验证码（滑块 / 文字点选 / 图标点选），返回 ticket；失败返回 None。
        on_unsupported(d, dyn) 可选回调：当遇到无法自动处理的类型时调用，用于转人工协同。
        """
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
                    self._log("warning", f"第 {i}/{max_rounds} 轮点选验证码未能识别"
                                         f"（subcapclass={d.get('subcapclass')}，{dyn.get('instruction')}），转人工协同")
                    if on_unsupported:
                        on_unsupported(d, dyn)
                    return None
                self._log("info", f"点选识别 {payload['kind']} -> "
                                  f"{[a['data'] for a in payload['answers']]}")
                payload = payload["answers"]
            else:
                self._log("warning", f"本轮验证码类型暂不支持自动识别（subcapclass={d.get('subcapclass')}，"
                                     f"提示={dyn.get('instruction')}），转人工/扫码协同")
                if on_unsupported:
                    on_unsupported(d, dyn)
                return None

            v = self.verify_answer(d["sess"], payload)
            code = str((v or {}).get("errorCode", ""))
            if code == "0" and (v or {}).get("ticket"):
                self._log("success", "腾讯验证码自动验证通过，已获取 ticket")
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
