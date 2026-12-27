# -*- coding: utf-8 -*-
"""测试：解析规则、TUI 向导流程、防风控与预约状态机（Mock 下单，不触发真实预约）"""
import json
import tempfile
import time
from pathlib import Path

import main as m
import cygo_api as c
from cygo_api import normalize_activity, normalize_session, parse_venues, parse_cities, parse_dates, filter_sessions, display_city


def make_fixture():
    venues_raw = [
        {"venueId": 2104, "venueName": "上海百联造趣场", "province": "上海市", "city": "市辖区", "district": "杨浦区", "address": "上海市杨浦区四平路2500号"},
        {"venueId": 2103, "venueName": "广州星寰广场", "province": "广东省", "city": "广州市", "district": "越秀区"},
        {"venueId": 2101, "venueName": "重庆重百造梦场", "province": "重庆市", "city": "市辖区", "district": "两江新区"},
    ]
    # 构造今天+1、+2 的场次日期
    today = c.dt.datetime.now(c.CN_TZ).date()
    d1 = (today + c.dt.timedelta(days=1)).isoformat()
    d2 = (today + c.dt.timedelta(days=2)).isoformat()
    raw_s = []
    for day in (d1, d2):
        for vid, vname, base_id in [(2104, "上海百联造趣场", 224), (2103, "广州星寰广场", 223), (2101, "重庆重百造梦场", 221)]:
            for idx in range(3):
                hh = 10 + idx
                raw_s.append({
                    "id": base_id + idx + (0 if day == d1 else 100), "activityId": 1,
                    "sessionName": f"{day} {hh}:00场（{vname}）",
                    "sessionStart": f"{day} {hh}:00:00", "sessionEnd": f"{day} {hh}:30:00",
                    "venueId": vid, "venueIds": str(vid), "venueName": vname,
                    "city": "市辖区", "sessionType": 0, "statusText": "活动未开始",
                    "canEnroll": False, "remaining": 50, "signupStart": 1893451200000,
                })
    return venues_raw, raw_s, d1, d2


def test_parsing():
    assert display_city("市辖区", "上海市") == "上海市"
    assert display_city("广州市", "广东省") == "广州市"
    assert c.parse_ms("2026-12-27 19:00:00") == 1798369200000
    vr, raw_s, d1, d2 = make_fixture()
    sessions = [normalize_session(x) for x in raw_s]
    vmap = parse_venues(vr, sessions)
    cities = parse_cities(sessions, vmap)
    names = {x["city"]: x["count"] for x in cities}
    assert names == {"上海市": 6, "广州市": 6, "重庆市": 6}, names
    sh = next(x for x in cities if x["city"] == "上海市")
    dates = parse_dates(sessions, sh["venue_ids"])
    assert [d["date"] for d in dates] == [d1, d2], dates
    assert all(d["count"] == 3 for d in dates)
    fs = filter_sessions(sessions, sh["venue_ids"], [d1])
    assert len(fs) == 3 and all(s["venue_id"] == "2104" for s in fs)
    print("[PASS] test_parsing")


class MockAPI:
    """模拟 CygoAPI 用于 TUI 向导与状态机测试"""
    cdp_url = c.DEFAULT_CDP

    def __init__(self):
        self.cfg = {}
        self.clock_offset_ms = 0
        vr, raw_s, self.d1, self.d2 = make_fixture()
        self.sessions = [normalize_session(x) for x in raw_s]
        self.vmap = parse_venues(vr, self.sessions)
        self.responses = []
        self.sent = []

    def load_from_cdp(self, cdp=None):
        return {"userId": "2414", "tokenExpireAt": 1798780486879, "token": "t", "sessionSecret": "s", "deviceId": "d"}

    def sync_clock(self):
        return 0

    def server_now_ms(self):
        return int(time.time() * 1000)

    def discover_activities(self, **kw):
        return [{
            "id": "1", "title": "明日方舟：终末地一周年庆典主题快闪（测试）",
            "signup_start": "2026-12-27 19:00", "signup_start_ms": 1798369200000,
            "status_text": "未开始",
        }]

    def get_sessions(self, aid, venue_id=""):
        return self.sessions, {self.d1: 9, self.d2: 9}

    def get_venues(self, aid, sessions):
        return self.vmap

    def precheck(self, sid):
        return {"code": 0, "data": {"needSubscribe": True, "needRealName": False, "realName": "陈**"}}

    def create_reservation(self, activity_id, session_id, request_id, subscribe_auth=None, captcha_token=None, timeout=None):
        self.sent.append({"session_id": session_id, "request_id": request_id, "captcha_token": captcha_token})
        return self.responses.pop(0)

    def find_by_request_id(self, request_id, max_pages=3):
        return None

    def captcha_info(self):
        return {"captchaId": "999888", "mode": "tencent"}


class ScriptedBackend:
    """按队列依次返回预设答案，模拟 noneprompt 交互"""
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def _next(self, kind, q):
        self.calls.append((kind, q))
        if not self.answers:
            raise AssertionError(f"答案耗尽，当前询问：{kind} {q}")
        a = self.answers.pop(0)
        if callable(a):
            return a(kind, q)
        return a

    def list_prompt(self, q, choices, default_select=None):
        return self._next("list", q)

    def checkbox_prompt(self, q, choices, default_select=None, validator=None, error_message=""):
        return self._next("checkbox", q)

    def input_prompt(self, q, default="", validator=None):
        return self._next("input", q)

    def confirm_prompt(self, q, default=True):
        return self._next("confirm", q)


def test_wizard_and_loop():
    tmp_dir = Path(tempfile.mkdtemp(prefix="cygo_test_"))
    m.CACHE_FILE = tmp_dir / "cache.json"
    api = MockAPI()
    cfg = dict(m.DEFAULT_CONFIG)
    # wizard_target 脚本：
    # 1. confirm scan -> True
    # 2. input scan range -> 1-2
    # 3. input manual ids -> ""
    # 4. list activity -> act[0]
    # 5. list city -> 上海市
    # 6. checkbox dates -> [d1]
    # 7. checkbox sessions -> 前2个上海场次
    sh = next(s for s in api.sessions if s["venue_id"] == "2104" and s["date"] == api.d1)
    act = api.discover_activities()[0]
    m.PB = ScriptedBackend([
        True, "1-2", "", act, {"city": "上海市", "venue_ids": ["2104"], "count": 6},
        [api.d1], [sh["id"]],  # checkbox 返回 id 列表由 validator 检查，mock 里直接返回
    ])
    # 注意：Mock checkbox 返回的是 data，而 wizard 期望的是对象 -> 调整脚本返回对象
    m.PB.answers[6] = [sh]
    ok = m.wizard_target(api, cfg)
    assert ok, "wizard_target 失败"
    assert cfg["city"] == "上海市" and cfg["venue_ids"] == ["2104"], cfg
    assert cfg["dates"] == [api.d1] and cfg["session_ids"] == [sh["id"]], cfg

    # wizard_loop_params 脚本
    m.PB = ScriptedBackend([
        "time",     # mode
        "2.5",      # status_delay
        "0.1",      # co_delay
        "0.5",      # order_delay
        "15",       # window_sec
        "10",       # max_minutes
        "1",        # max_success
        "0.05",     # time_offset
        "auto",     # time_sync
        "50",       # lead_ms
        True,       # 自定义防风控参数
        "150",      # jitter_ms
        "pause",    # risk_action
        "60",       # risk_pause_sec
        "10",       # sold_out_threshold
        "5.0",      # slowdown_sec
        "manual",   # captcha_mode
        "skip",     # subscribe_mode
    ])
    m.wizard_loop_params(cfg)
    assert cfg["mode"] == "time" and cfg["status_delay"] == 2.5 and cfg["risk_action"] == "pause"
    assert cfg["max_minutes"] == 10.0 and cfg["lead_ms"] == 50 and cfg["time_sync"] == "auto"
    print("[PASS] test_wizard_and_loop")


def test_state_machine():
    # 用 dry_run=False + MockAPI 测试状态机各分支，不接触网络
    cfg = dict(m.DEFAULT_CONFIG)
    cfg.update({"mode": "direct", "window_sec": 0.5, "max_minutes": 0.01, "max_success": 1,
                "order_delay": 0.05, "co_delay": 0, "jitter_ms": 0, "risk_action": "stop",
                "captcha_mode": "manual"})  # 保持离线，不触碰真实腾讯验证码服务
    m.PB = ScriptedBackend([])
    h = m.CygoHunter(cfg, dry_run=False)

    # A. 队列流程 -> passed -> 幂等续交成功（requestId 必须一致）
    api = MockAPI()
    api.responses = [
        {"code": 0, "data": {"queueToken": "qt_abc", "queue": {"position": 3}}},
        {"code": 0, "data": {"reservationId": "8888", "idempotentHit": False}},
    ]
    api.queue_status = lambda qt: {"code": 0, "data": {"state": "passed"}}
    h.api = api
    t = {"id": "224", "activity_id": "1"}
    res = h.try_reserve(t, "req_fixed_1", time.time() + 30)
    assert res == "success" and h.success_count == 1, res
    assert [x["request_id"] for x in api.sent] == ["req_fixed_1", "req_fixed_1"], api.sent

    # B. 人机验证 40913 -> 输入 ticket -> 同 requestId 带 captchaToken 重试成功
    h2 = m.CygoHunter(dict(cfg), dry_run=False)
    api2 = MockAPI()
    api2.responses = [
        {"code": 40913, "msg": "安全验证未通过"},
        {"code": 0, "data": {"reservationId": "9999"}},
    ]
    h2.api = api2
    m.PB = ScriptedBackend(["ticket_from_user"])
    res = h2.try_reserve({"id": "224", "activity_id": "1"}, "req_captcha_1", time.time() + 30)
    assert res == "success", res
    assert api2.sent[0]["captcha_token"] is None and api2.sent[1]["captcha_token"] == "ticket_from_user"
    assert api2.sent[1]["request_id"] == "req_captcha_1"

    # C. 超时/50401 -> 对账命中 -> success（不重复换 requestId）
    h3 = m.CygoHunter(dict(cfg), dry_run=False)
    api3 = MockAPI()
    api3.responses = [{"code": 50401, "msg": "timeout"}]
    api3.find_by_request_id = lambda rid: {"id": "7777", "requestId": rid}
    h3.api = api3
    res = h3.try_reserve({"id": "224", "activity_id": "1"}, "req_to_1", time.time() + 30)
    assert res == "success" and h3.success_count == 1

    # D. 风控 42903 -> risk_action=stop -> 立即熔断
    h4 = m.CygoHunter(dict(cfg), dry_run=False)
    api4 = MockAPI()
    api4.responses = [{"code": 42903, "msg": "请求较频繁"}]
    h4.api = api4
    res = h4.try_reserve({"id": "224", "activity_id": "1"}, "req_risk_1", time.time() + 30)
    assert res == "stop" and h4._stop is True

    # E. 严重风控 40909 -> 无论何种策略都熔断
    h5 = m.CygoHunter({**cfg, "risk_action": "pause", "risk_pause_sec": 1}, dry_run=False)
    api5 = MockAPI()
    api5.responses = [{"code": 40909, "msg": "黑名单或限制报名"}]
    h5.api = api5
    res = h5.try_reserve({"id": "224", "activity_id": "1"}, "req_risk_2", time.time() + 30)
    assert res == "stop" and h5._stop is True

    # F. 40914 本活动已报名过（如成功后误重启任务）-> 视为已达成并立即停止，不再循环刷请求
    h6 = m.CygoHunter(dict(cfg), dry_run=False)
    api6 = MockAPI()
    api6.responses = [{"code": 40914, "msg": "本活动报名后不可再约，您已报名过一次"}]
    h6.api = api6
    h6.burst(time.time() + 5, [{"id": "224", "activity_id": "1"}])
    assert h6.success_count == 1 and h6._stop is True and len(api6.sent) == 1, (h6.success_count, h6._stop, api6.sent)

    print("[PASS] test_state_machine")


def test_login_layer():
    """验证登录凭据层：RSA-OAEP-256 加密格式、凭据文件读写、ensure_credentials 优先级。"""
    import base64
    import hashlib

    # 测试用 2048 位 RSA 密钥对（仅用于单测，与真实账号无关）
    spki_b64 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr7uICKPkcKq5NavDbOXT5HAmRFq6EXXW3qwKUYbMRJ+wDiAm5u/DehLKp/2U6ALMNZ3pbADY65J9wwndvNhwFbhb3Z9RekHd76CUVAP4ONCQ2UoHhOORnI+A3NkMvyv5Q4NkWPuQniz0jV7BFnvphhHIGQRt2OkjuBET5CYQ8DSMjAMQ9g/8phY5KMuuOjopv5ZAJ0u0kBs5ZsSz5T851C73gx0LuBbXZHgLZEWwuS7uSuq9NhfurGkGLUmqLToMK5HIVW59n6IhN1xiX/369MOV6/NuK1Hz3eBgty+YarX3FiDE0g1P0y4TGcFFWvaSTcT5K1uGrIhO5SVOL1Z1bQIDAQAB"
    pkcs8_b64 = (
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCvu4gIo+Rwqrk1"
        "q8Ns5dPkcCZEWroRddberApRhsxEn7AOICbm78N6Esqn/ZToAsw1nelsANjrkn3D"
        "Cd282HAVuFvdn1F6Qd3voJRUA/g40JDZSgeE45Gcj4Dc2Qy/K/lDg2RY+5CeLPSN"
        "XsEWe+mGEcgZBG3Y6SO4ERPkJhDwNIyMAxD2D/ymFjkoy646Oim/lkAnS7SQGzlm"
        "xLPlPznULveDHQu4FtdkeAtkRbC5Lu5K6r02F+6saQYtSaotOgwrkchVbn2foiE3"
        "XGJf/fr0w5Xr824rUfPd4GC3L5hqtfcWIMTSDU/TLhMZwUVa9pJNxPkrW4asiE7l"
        "JU4vVnVtAgMBAAECggEASHTEfneA0Xl62ufCsGxEhQw+ovFbhaZ2HSKHMJ0pLORA"
        "lVppX8+c5ADKgSBbnJvGsha1bxwcVGj2pIu1Ws9My4/ThNnTINr2lH47mjZ2yooo"
        "JwdQeVjRKWG7ypNNn6cUY+NRZST4OFelz4Ixj8EwhGBhhfsfBY/+875K2sddNYRt"
        "3gekTEs6WqQCGAnf06kxU5MxxgXwPdG8xCJOOKdiesnibEmHVIycAp6idzx9qeWP"
        "6Cne22mrxwwQjiFitGomBtPytOEV3DlbVKi16+RxDCxf4khHUAmdEyZqQNxeaKq5"
        "AXJQw4L4gz4irGM3RsSkgXzxcYMXvrjK3Dq+CkTSiwKBgQDi9RQpBiu8tG5Rz678"
        "HYadL+LhF124wKdg6U4qJtW8wPcSvS7TJwUMzx9MVBVavNQYY9yv1ees1/MKnpr3"
        "QHJ7dH08A/P5JKeVEov+M3KY7yTAvQAVSrqrkED0dbSWzOgcaif1Q/RTfXTlCFuu"
        "2/AryeyHqTij0co+VIjBU1EfxwKBgQDGOF+vdXR17X5OYHDDliIkqHrEGE/igf0z"
        "5o1QlUtO3nk1rwcbnkp7mgtbkH6oajGKX8r4ynnxkcQOb+NQYjcS98JS0CgVHuxS"
        "YY0RmSLTCRREMpA3OkWdtBo4YO2WF3Ur+IN4JTp2LCLX9FKGVqqzGeFGFIqauL6v"
        "OYavwubpKwKBgQDEXWWfBQ7Mi5QzxqxQyD8TOz5ioHPfiRiImfOeNtGRKafcF8Eu"
        "wkD1TzN2N/3t7xjXLXfgzwNPIdzP4GCV8rXaqPQ9+/GYK6WvLkffnaXWOnsjI6Ox"
        "yGFwVTRODpU8MHfXNeXyqGP55L9B9pRU20iWqnOzAK/X1YjVmxBjrHGxOwKBgQCr"
        "rHdyxw8uc5pI103Sl1zK0wBAha3qRxq8sJkDicnHbPcdf5FwYg+wLSJZEzQfOJnf"
        "dkecYgBrMAvVVSJSpD1+uAYdIxsT78xNLR+4diCrFdnvlrtAmb9hbnKnEYuzym04"
        "v+tdSyDu6BrlXj17C+SbaXap83B3wDmmGPSFlQ/YMQKBgGW3f/FPd8DcYYCmNWBG"
        "nsAoNBgBlXENix4rOFps6r+VN/BTSY9zzsK7LeSxPf+/6F1QEXf4WajO8rTzuLTF"
        "4Wv+NoYtwmr92FzZtDICRmyTf8Q9UwGiiTjNV9xOfKtSskgG/WiOpK1LX3rpq3WM"
        "iogIOIwfMVIq9UHd77JA/Bme"
    )

    def oaep_decrypt(priv_der: bytes, cipher_b64: str) -> bytes:
        _, outer, _ = c._der_read(priv_der, 0)
        _, _version, i = c._der_read(outer, 0)
        _, _alg, i = c._der_read(outer, i)
        _, octets, _ = c._der_read(outer, i)
        _, rsa, _ = c._der_read(octets, 0)
        _, _v, j = c._der_read(rsa, 0)
        _, n_b, j = c._der_read(rsa, j)
        _, _e, j = c._der_read(rsa, j)
        _, d_b, _ = c._der_read(rsa, j)
        n, d = int.from_bytes(n_b, "big"), int.from_bytes(d_b, "big")
        k = (n.bit_length() + 7) // 8
        em = pow(int.from_bytes(base64.b64decode(cipher_b64), "big"), d, n).to_bytes(k, "big")
        assert em[0] == 0
        masked_seed, masked_db = em[1:33], em[33:]
        seed = bytes(a ^ b for a, b in zip(masked_seed, c._mgf1_sha256(masked_db, 32)))
        db = bytes(a ^ b for a, b in zip(masked_db, c._mgf1_sha256(seed, k - 33)))
        assert db[:32] == hashlib.sha256(b"").digest()
        return db[db.index(b"\x01", 32) + 1:]

    cipher = c.oaep_encrypt_phone(spki_b64, "13800138000")
    assert oaep_decrypt(base64.b64decode(pkcs8_b64), cipher) == b"13800138000"
    assert c.oaep_encrypt_phone(spki_b64, "13800138000") != cipher  # 随机 seed

    # 凭据文件读写与校验
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "cred.json"
        c.save_credential({"token": "t", "sessionSecret": "a" * 64,
                           "deviceId": "dev-1", "userId": "2414", "loginMethod": "sms_code"}, p)
        got = c.load_credential(p)
        assert got["userId"] == "2414" and got["deviceId"] == "dev-1" and got["loginMethod"] == "sms_code"
        p.write_text('{"token":"t","sessionSecret":"short"}', encoding="utf-8")
        try:
            c.load_credential(p)
            assert False, "损坏凭据应被拒绝"
        except ValueError:
            pass

    # ensure_credentials 优先级：CDP 现有 -> wx.login -> 本地凭据
    class LoginMockAPI:
        def __init__(self):
            self.calls = []
            self.token = ""
        def load_from_cdp(self, url):
            self.calls.append("cdp")
            return {"userId": "1", "tokenExpireAt": 1}
        def login_by_wx_cdp(self, url, persist=True):
            self.calls.append("wx")
            return {"userId": "1", "tokenExpireAt": 1}
        def load_from_credential(self, path):
            self.calls.append("cred")
            return {"userId": "1", "tokenExpireAt": 1}

    a1 = LoginMockAPI()
    h = m.CygoHunter(dict(m.DEFAULT_CONFIG), dry_run=True)
    h.api = a1
    assert h.ensure_credentials() and a1.calls == ["cdp"]

    a2 = LoginMockAPI()
    a2.load_from_cdp = lambda url: (_ for _ in ()).throw(RuntimeError("no cdp"))
    h.api = a2
    assert h.ensure_credentials() and a2.calls == ["wx"]

    a3 = LoginMockAPI()
    a3.load_from_cdp = lambda url: (_ for _ in ()).throw(RuntimeError("no cdp"))
    a3.login_by_wx_cdp = lambda url, persist=True: (_ for _ in ()).throw(RuntimeError("no wx"))
    h.api = a3
    assert h.ensure_credentials() and a3.calls == ["cred"]

    # TUI 登录菜单与短信/微信登录交互分支
    class MockPB:
        def __init__(self, answers):
            self.answers = list(answers)
            self.choices_seen = []
        def list_prompt(self, question, choices, default_select=None):
            self.choices_seen.append([x.data for x in choices])
            return self.answers.pop(0)
        def input_prompt(self, question, default="", validator=None):
            return self.answers.pop(0)
        def confirm_prompt(self, question, default=True):
            return self.answers.pop(0)

    class AuthMockAPI:
        def __init__(self):
            self.calls = []
            self.cdp_url = c.DEFAULT_CDP
            self.device_id = "dev-test"
            self.cfg = {}
        def send_login_sms(self, phone):
            self.calls.append(("sms_send", phone))
            return {"sendId": "sid-1", "ttlSec": 60, "retryAfterSec": 5}
        def login_by_sms(self, send_id, code, persist=True):
            self.calls.append(("sms_login", send_id, code, persist))
            return {"userId": "2414", "tokenExpireAt": 1798780486879}
        def login_by_wx_cdp(self, url, persist=True):
            self.calls.append(("wx_login", url, persist))
            return {"userId": "2414", "tokenExpireAt": 1798780486879}
        def load_from_credential(self, path):
            self.calls.append(("cred_load", path))
            return {"userId": "2414", "loginMethod": "sms_code"}

    old_pb = m.PB
    try:
        auth_api = AuthMockAPI()
        m.PB = MockPB(["13800138000", "123456"])
        m.do_sms_login(auth_api)
        assert auth_api.calls == [("sms_send", "13800138000"), ("sms_login", "sid-1", "123456", True)]

        auth_api2 = AuthMockAPI()
        m.PB = MockPB(["devtools://devtools/bundled/inspector.html?ws=127.0.0.1:62000/wx6be9f205bbe5b451"])
        m.do_wx_login(auth_api2)
        assert auth_api2.calls[0][0] == "wx_login" and auth_api2.calls[0][2] is True

        auth_api3 = AuthMockAPI()
        m.PB = MockPB(["sms", "13800138000", "123456", "back"])
        m.login_menu(auth_api3)
        assert "wx" in m.PB.choices_seen[0] and "sms" in m.PB.choices_seen[0] and "file" in m.PB.choices_seen[0]
        assert auth_api3.calls == [("sms_send", "13800138000"), ("sms_login", "sid-1", "123456", True)]
    finally:
        m.PB = old_pb

    print("[PASS] test_login_layer")


def test_captcha_solver():
    import json as _json
    import threading
    import requests as _requests
    import captcha_solver as cs

    ev = Path(__file__).resolve().parent / "evidence" / "captcha"
    for name, prefix, expect_x in [("sample", "sample", 480), ("live", "live", 526)]:
        d = _json.loads((ev / f"{prefix}_prehandle.json").read_text(encoding="utf-8")) if prefix == "live" else _json.loads((ev / "prehandle_slider.json").read_text(encoding="utf-8"))
        dyn = d["data"]["dyn_show_info"]
        bg = (ev / f"{name}_bg.png").read_bytes()
        sp = (ev / f"{name}_sprite.png").read_bytes()
        ans = cs.detect_slider_answer(dyn, bg, sp)
        assert ans is not None, f"{name}: 未识别到缺口"
        assert abs(int(ans["data"].split(",")[0]) - expect_x) <= 3, f"{name}: {ans}"
        assert ans["confidence"] >= 0.6, f"{name}: 置信度偏低 {ans}"

    traj = cs.simulate_drag_trajectory(50, 205, 430)
    xs = [p[0] for p in traj]
    assert len(traj) >= 25 and abs(traj[-1][0] - 480) < 1e-6 and abs(traj[-1][1] - 205) < 1e-6
    assert max(xs) > 480  # 终点越界回摆（贝塞尔 + cbb 思路）
    assert cs.solve_pow("1ceb078ca0cefd5#", "09ca446775157ee939ba965fac4aa0e8") == "88181"

    # Sakura 兼容协议本地闭环
    relay = cs.SakuraRelay("194145138", timeout=5).start()
    try:
        r = _requests.get(f"http://127.0.0.1:{relay.port}/request/request/{relay.req_id}", timeout=5)
        assert r.status_code == 200 and r.json()["data"]["type"] == "slider"
        assert r.json()["rspuri"] == f"/request/complete/{relay.req_id}"
        threading.Thread(
            target=lambda: _requests.post(
                f"http://127.0.0.1:{relay.port}/request/complete/{relay.req_id}",
                data="ticket-test-001", timeout=5,
            ), daemon=True,
        ).start()
        assert relay.wait(5) == "ticket-test-001"
    finally:
        relay.stop()

    # TencentCaptchaSolver.solve 使用本地夹具模拟完整求解链路
    d = _json.loads((ev / "live_prehandle.json").read_text(encoding="utf-8"))
    dyn = d["data"]["dyn_show_info"]
    bg = (ev / "live_bg.png").read_bytes()
    sp = (ev / "live_sprite.png").read_bytes()

    class FakeResp:
        def __init__(self, text="", content=b"", status_code=200):
            self.text, self.content, self.status_code = text, content, status_code
        def json(self):
            return _json.loads(self.text)

    class FakeSession:
        def get(self, url, **kw):
            if "prehandle" in url:
                return FakeResp("(" + _json.dumps(d) + ")")
            if "img_index=1" in url:
                return FakeResp(content=bg)
            if "img_index=0" in url:
                return FakeResp(content=sp)
            return FakeResp(status_code=404)
        def post(self, url, data=None, **kw):
            ans = _json.loads(data["ans"])[0]
            assert ans["data"] == "526,206" and data["sess"] == d["sess"]
            pow_cfg = d["data"]["comm_captcha_cfg"]["pow_cfg"]
            assert data["pow_answer"].startswith(pow_cfg["prefix"])
            import hashlib as _hl
            assert _hl.md5(data["pow_answer"].encode()).hexdigest() == pow_cfg["md5"]
            assert data["pow_calc_time"].isdigit()
            return FakeResp(_json.dumps({"errorCode": "0", "ticket": "t-mock-ok", "randstr": "@R"}))

    solver = cs.TencentCaptchaSolver("194145138", session=FakeSession())
    assert solver.solve(max_rounds=1) == "t-mock-ok"

    # 最优一一分配（Text_select_captcha 思路）：避免贪心陷入局部最优
    perm, score, margin = cs.optimal_assignment([[0.9, 0.8], [0.85, 0.1]])
    assert perm == [1, 0] and abs(score - 1.65) < 1e-6 and margin > 0

    # 2404 文字点选：倍 薄 安 -> 按指令顺序给出三个中心坐标
    d4 = _json.loads((ev / "click2404.json").read_text(encoding="utf-8"))
    r4 = cs.detect_text_click_answer(d4["data"]["dyn_show_info"],
                                     (ev / "click2404_bg.png").read_bytes())
    assert r4 and r4["targets"] == ["倍", "薄", "安"], r4
    pts4 = [a["data"] for a in r4["answers"]]
    exp4 = ["249,52", "150,354", "350,54"]
    for got, exp in zip(pts4, exp4):
        gx, gy = (int(v) for v in got.split(","))
        ex, ey = (int(v) for v in exp.split(","))
        assert abs(gx - ex) <= 8 and abs(gy - ey) <= 8, (pts4, exp4)
    assert [a["elem_id"] for a in r4["answers"]] == [1, 2, 3]

    # 2408 图标点选：1 / 5 / 柱状图 -> 按精灵图顺序返回背景图标中心
    d8 = _json.loads((ev / "click2408.json").read_text(encoding="utf-8"))
    r8 = cs.detect_icon_click_answer(d8["data"]["dyn_show_info"],
                                     (ev / "click2408_bg.png").read_bytes(),
                                     (ev / "click2408_sprite.png").read_bytes())
    assert r8 and r8["confidence"] >= 0.62, r8
    pts8 = [a["data"] for a in r8["answers"]]
    exp8 = ["280,42", "200,120", "200,359"]
    for got, exp in zip(pts8, exp8):
        gx, gy = (int(v) for v in got.split(","))
        ex, ey = (int(v) for v in exp.split(","))
        assert abs(gx - ex) <= 8 and abs(gy - ey) <= 8, (pts8, exp8)

    # 2408 困难样本（照片背景含猫/暗部干扰，旧暗色连通域法会失败）：粗到细 NCC 匹配
    d8b = _json.loads((ev / "click2408_alt.json").read_text(encoding="utf-8"))
    r8b = cs.detect_icon_click_answer(d8b["data"]["dyn_show_info"],
                                      (ev / "click2408_alt_bg.png").read_bytes(),
                                      (ev / "click2408_alt_sprite.png").read_bytes())
    assert r8b and r8b["confidence"] >= 0.8, r8b
    pts8b = [a["data"] for a in r8b["answers"]]
    exp8b = ["120,40", "200,200", "603,360"]
    for got, exp in zip(pts8b, exp8b):
        gx, gy = (int(v) for v in got.split(","))
        ex, ey = (int(v) for v in exp.split(","))
        assert abs(gx - ex) <= 12 and abs(gy - ey) <= 12, (pts8b, exp8b)

    # 点选完整求解链路（FakeSession）
    class FakeClickSession(FakeSession):
        def __init__(self):
            self.bg = (ev / "click2404_bg.png").read_bytes()
            self.posted = None
        def get(self, url, **kw):
            if "prehandle" in url:
                return FakeResp("(" + _json.dumps(d4) + ")")
            if "img_index=1" in url:
                return FakeResp(content=self.bg)
            return FakeResp(status_code=404)
        def post(self, url, data=None, **kw):
            items = _json.loads(data["ans"])
            self.posted = items
            assert [x["elem_id"] for x in items] == [1, 2, 3]
            pow_cfg = d4["data"]["comm_captcha_cfg"]["pow_cfg"]
            import hashlib as _hl
            assert data["pow_answer"].startswith(pow_cfg["prefix"])
            assert _hl.md5(data["pow_answer"].encode()).hexdigest() == pow_cfg["md5"]
            return FakeResp(_json.dumps({"errorCode": "0", "ticket": "t-click-ok", "randstr": "@R"}))

    fcs = FakeClickSession()
    solver2 = cs.TencentCaptchaSolver("194145138", session=fcs)
    assert solver2.solve(max_rounds=1) == "t-click-ok"
    assert fcs.posted and all(x["type"] == "DynAnswerType_POS" for x in fcs.posted)
    print("[PASS] test_captcha_solver")


def test_ntp_sync():
    import socket
    import struct
    import threading

    def start_fake_ntp(server_time_offset, stratum=2):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        stop = threading.Event()

        def _serve():
            srv.settimeout(0.15)
            while not stop.is_set():
                try:
                    data, addr = srv.recvfrom(512)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if len(data) < 48:
                    continue
                s0, f0 = struct.unpack_from("!II", data, 40)
                now_ntp = c.time.time() + c.NTP_EPOCH_DELTA + server_time_offset
                s2 = int(now_ntp)
                f2 = int((now_ntp - s2) * 4294967296.0)
                s1 = int(now_ntp - 0.001)
                f1 = int((now_ntp - 0.001 - s1) * 4294967296.0)
                resp = bytearray(48)
                resp[0] = 0x1C  # LI=0 VN=3 Mode=4(server)
                resp[1] = stratum
                struct.pack_into("!II", resp, 24, s0, f0)  # originate 回显请求发送时间
                struct.pack_into("!II", resp, 32, s1, f1)  # receive
                struct.pack_into("!II", resp, 40, s2, f2)  # transmit
                srv.sendto(bytes(resp), addr)

        th = threading.Thread(target=_serve, daemon=True)
        th.start()
        return srv, port, stop

    servers = []
    try:
        srv, port, stop = start_fake_ntp(2.5)
        servers.append((srv, stop))

        info = c.ntp_query("127.0.0.1", port, timeout=1.0)
        assert info["stratum"] == 2 and abs(info["offset_ms"] - 2500) < 120, info

        # 固定源模式（auto_select=False）：行为与旧版一致
        api = c.CygoAPI({
            "time_sync": "ntp", "ntp_auto_select": False,
            "ntp_servers": [f"127.0.0.1:{port}"], "ntp_timeout": 1.0,
        })
        off = api.sync_clock()
        assert api.time_source == "ntp" and abs(off - 2500) < 150, (off, api.time_source)
        assert abs(api.server_now_ms() - int((c.time.time() + 2.5) * 1000)) < 250

        # auto 模式：后端可用时以 /time 为准，NTP 仅交叉校验
        api2 = c.CygoAPI({
            "time_sync": "auto", "ntp_auto_select": False,
            "ntp_servers": [f"127.0.0.1:{port}"], "ntp_timeout": 1.0,
        })
        api2.backend_offset_ms = 0
        api2.sync_clock_backend = lambda: None  # 模拟后端不可用
        api2.sync_clock("auto")
        assert api2.time_source == "ntp" and abs(api2.clock_offset_ms - 2500) < 150

        # ---- 自动选源：不可达/离群/高 RTT 源应被剔除 ----
        srv_good2, port_good2, stop_good2 = start_fake_ntp(2.52)
        srv_bad, port_bad, stop_bad = start_fake_ntp(30.0, stratum=1)
        servers += [(srv_good2, stop_good2), (srv_bad, stop_bad)]
        dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()

        candidates = [f"127.0.0.1:{dead_port}", f"127.0.0.1:{port_bad}",
                      f"127.0.0.1:{port}", f"127.0.0.1:{port_good2}"]
        auto_cfg = {
            "time_sync": "ntp", "ntp_auto_select": True,
            "ntp_servers": [f"127.0.0.1:{dead_port}"], "ntp_candidates": candidates,
            "ntp_timeout": 1.0, "ntp_pick_count": 2, "ntp_reselect_interval": 1800.0,
            "ntp_max_rtt_ms": 1500.0, "ntp_max_offset_diff_ms": 300.0,
        }
        api3 = c.CygoAPI(auto_cfg)
        off3 = api3.sync_clock("ntp")
        inf3 = api3.ntp_info
        assert api3.time_source == "ntp" and abs(off3 - 2500) < 150, (off3, api3.time_source)
        assert inf3["auto"] is True and inf3["probed"] == 4 and inf3["reachable"] == 3, inf3
        assert inf3["servers_ok"] == 2
        assert f"127.0.0.1:{port_bad}" not in api3.ntp_selected, api3.ntp_selected
        assert set(api3.ntp_selected) == {f"127.0.0.1:{port}", f"127.0.0.1:{port_good2}"}
        assert api3._ntp_selected_at > 0

        # 复选缓存：未到期时只复测已选源（probed=2），不再探测整个候选池
        api3.sync_clock_ntp()
        assert api3.ntp_info["probed"] == 2 and api3.ntp_info["reachable"] == 2

        # 到期后重新全量选源
        api3.cfg["ntp_reselect_interval"] = 0.0
        api3.sync_clock_ntp()
        assert api3.ntp_info["probed"] == 4

        # 已选源失效时自动重新选源
        api3.cfg["ntp_reselect_interval"] = 1800.0
        api3.ntp_selected = [f"127.0.0.1:{dead_port}"]
        api3._ntp_selected_at = c.time.time()
        api3.sync_clock_ntp()
        assert api3.ntp_info["probed"] == 4 and abs(api3.ntp_info["offset_ms"] - 2500) < 150

        # 全部不可达 -> None（由上层回退后端）
        assert c.ntp_sync([f"127.0.0.1:{dead_port}"], timeout=0.5, samples=1,
                          auto_select=True) is None

        # _select_ntp_sources：RTT 超限与偏差离群均剔除
        fake = [
            {"spec": "fast-good", "offset_ms": 100.0, "delay_ms": 20.0, "stratum": 2},
            {"spec": "slow", "offset_ms": 100.0, "delay_ms": 900.0, "stratum": 1},
            {"spec": "outlier", "offset_ms": 9000.0, "delay_ms": 10.0, "stratum": 1},
            {"spec": "good2", "offset_ms": 110.0, "delay_ms": 30.0, "stratum": 2},
        ]
        sel = c._select_ntp_sources(fake, max_rtt_ms=500.0, max_offset_diff_ms=300.0, pick=3)
        assert [x["spec"] for x in sel] == ["fast-good", "good2"], sel
    finally:
        for srv, stop in servers:
            stop.set()
            srv.close()
    print("[PASS] test_ntp_sync")


def test_request_pacing():
    """无人值守等待期的后端请求节流：open-time 缓存 + 分级校时间隔。"""
    cfg = dict(m.DEFAULT_CONFIG)

    class OTAPI(MockAPI):
        def __init__(self, answer):
            super().__init__()
            self.calls = 0
            self.answer = answer

        def open_time(self, sid):
            self.calls += 1
            return self.answer

    # 1. 已知开抢时间：只查一次 open-time，之后长期缓存
    h = m.CygoHunter(dict(cfg), dry_run=True)
    api = OTAPI({"openAt": "2026-12-27 19:00:00"})
    h.api = api
    h.targets = [{"id": "221"}]
    for _ in range(8):
        res = h._targets_ready_now()
    assert api.calls == 1 and res[0][0]["signup_start_at"] > 0, (api.calls, res)

    # 2. 开抢时间未公布（openAt 为空）：TTL 内不重复请求，过期后重查
    h2 = m.CygoHunter({**cfg, "open_time_ttl": 0.05}, dry_run=True)
    api2 = OTAPI({})
    h2.api = api2
    h2.targets = [{"id": "224"}]
    for _ in range(5):
        h2._targets_ready_now()
    assert api2.calls == 1, api2.calls
    time.sleep(0.06)
    h2._targets_ready_now()
    assert api2.calls == 2, api2.calls

    # 3. 分级校时间隔（远 600s / 中 120s / 近 30s，±15% 抖动）
    for remain, lo, hi in ((7200, 510, 690), (1200, 102, 138), (120, 25.5, 34.5)):
        vals = [h._wait_sync_interval(remain) for _ in range(40)]
        assert all(lo <= v <= hi for v in vals), (remain, min(vals), max(vals))
    # 修复前数天等待：30s 固定周期 × (1 次 /time + 2 场次 open-time) ≈ 360 次/小时；
    # 修复后 2 天等待（>1h 档 600s、单次 open-time 缓存）约 300 次 / 2 天。
    # 3b. 定时模式截止时间自动延长：max_minutes 从开抢时刻起算
    now = time.time()
    open_ms = int((now + 2 * 86400) * 1000)
    base_deadline = now + 30 * 60
    ext = h._extend_deadline_for_open(base_deadline, open_ms)
    assert abs(ext - (open_ms / 1000.0 + 30 * 60 + 20.0)) < 1e-6, ext
    # 截止时间本来就晚于「开抢 + max_minutes」时不变
    later = open_ms / 1000.0 + 3600
    assert h._extend_deadline_for_open(later, open_ms) == later
    assert h._extend_deadline_for_open(base_deadline, 0) == base_deadline
    print("[PASS] test_request_pacing")


def test_banner_art():
    import io
    import os as _os
    import contextlib
    import main as m
    # 静态字模：5 行、宽 42，包含 _| 构成的 CYGO 轮廓
    assert len(m._CYGO_ART) == 5
    assert max(len(x) for x in m._CYGO_ART) == 42
    assert any("_|_|_|" in x for x in m._CYGO_ART)
    # 无颜色环境下输出纯文本，仍包含横幅元信息
    buf = io.StringIO()
    old_nocolor = _os.environ.pop("FORCE_COLOR", None)
    _os.environ["NO_COLOR"] = "1"
    try:
        with contextlib.redirect_stdout(buf):
            m.print_banner()
    finally:
        _os.environ.pop("NO_COLOR", None)
        if old_nocolor is not None:
            _os.environ["FORCE_COLOR"] = old_nocolor
    out = buf.getvalue()
    assert "_|_|_|" in out and "目标小程序" in out and "\033[" not in out
    assert "预约自动抢购 TUI" not in out
    assert m._supports_color() in (True, False)
    print("[PASS] test_banner_art")


def test_push_scmax():
    import os as _os

    calls = []

    class FakeResp:
        status_code = 200
        headers = {"X-Request-ID": "rid-1"}
        content = b'{"pushid":"401","message_id":"401"}'
        text = '{"pushid":"401","message_id":"401"}'

        def json(self):
            return {"pushid": "401", "message_id": "401"}

    def fake_post(url, **kw):
        calls.append((url, kw))
        return FakeResp()

    orig_post = c.requests.post
    orig_env = _os.environ.pop("SERVERCHAN_SENDKEY", None)
    key = "scx-12345-" + "Ab3" * 8
    try:
        c.requests.post = fake_post
        d = c.scmax_send(key, "预约成功 #1", "活动：测试\n场次：18:00", tags=["cygo"])
        assert d["pushid"] == "401"
        url, kw = calls[-1]
        assert url == "https://12345.max.ft07.com/v1/send", url
        assert kw["headers"]["Authorization"] == f"Bearer {key}"
        assert kw["json"]["title"] == "预约成功 #1"
        assert "活动：测试" in kw["json"]["desp"] and kw["json"]["tags"] == ["cygo"]

        # 非法 SendKey
        try:
            c.scmax_send("not-a-key", "t")
            assert False, "should raise ValueError"
        except ValueError:
            pass

        # 429 错误信息：带 Retry-After / X-Request-ID，且绝不包含 SendKey
        class RateLimited:
            status_code = 429
            headers = {"Retry-After": "60", "X-Request-ID": "abc123"}
            content = b'{"error":"rate_limited"}'
            text = '{"error":"rate_limited"}'

            def json(self):
                return {"error": "rate_limited"}

        c.requests.post = lambda url, **kw: RateLimited()
        try:
            c.scmax_send(key, "t")
            assert False, "should raise RuntimeError"
        except RuntimeError as e:
            s = str(e)
            assert "429" in s and "Retry-After=60" in s and "X-Request-ID=abc123" in s, s
            assert key not in s and "Ab3Ab3" not in s, s

        # _notify 路由：push_scmax_key 走 SCMax；push_webhook 里填 scx- 也走 SCMax；普通 URL 仍走旧 Webhook
        c.requests.post = fake_post
        cfg = dict(m.DEFAULT_CONFIG)
        cfg["push_scmax_key"] = key
        cfg["push_webhook"] = ""
        h = m.CygoHunter(cfg, dry_run=True)
        calls.clear()
        h._notify("预约成功 #2\n活动：A\n场次：B")
        assert calls[-1][0] == "https://12345.max.ft07.com/v1/send"
        assert calls[-1][1]["json"]["title"] == "预约成功 #2"
        assert "活动：A" in calls[-1][1]["json"]["desp"]

        cfg2 = dict(m.DEFAULT_CONFIG)
        cfg2["push_webhook"] = key
        h2 = m.CygoHunter(cfg2, dry_run=True)
        calls.clear()
        h2._notify("标题X\n正文")
        assert calls[-1][0] == "https://12345.max.ft07.com/v1/send"

        cfg3 = dict(m.DEFAULT_CONFIG)
        cfg3["push_webhook"] = "https://example.com/hook"
        h3 = m.CygoHunter(cfg3, dry_run=True)
        calls.clear()
        h3._notify("标题Y\n正文")
        assert calls[-1][0] == "https://example.com/hook"
        assert calls[-1][1]["json"] == {"msgtype": "text", "text": {"content": "标题Y\n正文"}}
    finally:
        c.requests.post = orig_post
        if orig_env is not None:
            _os.environ["SERVERCHAN_SENDKEY"] = orig_env
    print("[PASS] test_push_scmax")


if __name__ == "__main__":
    test_parsing()
    test_wizard_and_loop()
    test_state_machine()
    test_login_layer()
    test_captcha_solver()
    test_ntp_sync()
    test_request_pacing()
    test_push_scmax()
    test_banner_art()
    print("ALL TESTS PASSED")
