#!/usr/bin/env node
/**
 * 自动预约脚本 —— 目标：ciyuango 小程序 (wx6be9f205bbe5b451)
 *
 * 逆向结论（均来自运行时 JS 与实测验证）：
 *   BASE   = https://formal.ciyuango.com.cn
 *   创建预约 = POST /api/xcx/v1/reservations
 *   签名    = HMAC-SHA256(sessionSecret, "POST / /api/xcx/v1/reservations / <ts> / <nonce> / <sha256(body_hex)>")
 *   Header  = X-Token, X-Request-Id, X-Sign, X-Ts, X-Nonce, X-Sign-Ver=v1, X-Device-Id, X-Client-Ver, X-Trace-Id
 *
 * 用法示例（先 dry-run 预览）：
 *   node auto_reserve.mjs --activity=2 --session=551
 *   node auto_reserve.mjs --activity=2 --venue=2104 --date=2027-01-04 --time=10:00 --execute
 *
 * 依赖：Node >= 22（原生 fetch/WebSocket/crypto），无需 npm 包。
 * 默认不提交真实预约，必须显式加 --execute 才会 POST。
 */

import crypto from 'node:crypto';

const DEFAULT_CDP = 'ws://127.0.0.1:62000/wx6be9f205bbe5b451';
const BASE = 'https://formal.ciyuango.com.cn';
const CLIENT_VER = '1.0.0';
const CLIENT_ID = 'cygo-xcx';

// ---------- CLI ----------
function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const eq = a.indexOf('=');
    const key = a.slice(2, eq === -1 ? undefined : eq).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    if (eq !== -1) out[key] = a.slice(eq + 1);
    else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[key] = argv[++i];
    else out[key] = true;
  }
  return out;
}
const args = parseArgs(process.argv.slice(2));
const log = (...x) => console.log(`[${new Date().toISOString()}]`, ...x);
const warn = (...x) => console.warn(`[${new Date().toISOString()}] WARN`, ...x);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const opId = (p = 'req') => `${p}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
const mask = (s, head = 8) => (s ? `${s.slice(0, head)}…(${s.length})` : '(none)');

// ---------- CDP: 从微信开发者工具读取当前登录会话 ----------
async function cdpEvaluate(expression, cdpUrl, contextId) {
  const ws = new WebSocket(cdpUrl);
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('CDP 连接超时')), 10000);
      ws.onmessage = (ev) => {
        const m = JSON.parse(ev.data);
        if (m.id !== 1) return;
        clearTimeout(timer);
        if (m.error) return reject(new Error(JSON.stringify(m.error)));
        if (m.result?.exceptionDetails) return reject(new Error(m.result.exceptionDetails.text || 'CDP 执行异常'));
        resolve(m.result?.result?.value);
      };
      ws.onerror = (e) => { clearTimeout(timer); reject(new Error('CDP 连接失败: ' + (e.message || ''))); };
      ws.onopen = () => ws.send(JSON.stringify({
        id: 1, method: 'Runtime.evaluate',
        params: { expression, ...(contextId != null ? { contextId } : {}), returnByValue: true },
      }));
    });
  } finally {
    ws.close();
  }
}

async function listDefaultContexts(cdpUrl) {
  const ws = new WebSocket(cdpUrl);
  try {
    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => { reject(new Error('CDP 上下文枚举超时')); }, 10000);
      const ids = new Set();
      ws.onmessage = (ev) => {
        const m = JSON.parse(ev.data);
        if (m.method === 'Runtime.executionContextCreated' && m.params?.context?.auxData?.type === 'default') {
          ids.add(m.params.context.id);
        }
        if (m.id === 1) { clearTimeout(timer); resolve([...ids]); }
      };
      ws.onerror = () => { clearTimeout(timer); reject(new Error('CDP 连接失败')); };
      ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: 'Runtime.enable', params: {} }));
    });
  } finally {
    ws.close();
  }
}

async function loadCredentials() {
  const cdpUrl = args.cdp || DEFAULT_CDP;
  try {
    const contexts = await listDefaultContexts(cdpUrl);
    const expr = '(()=>{try{const s=wx.getStorageSync("cygo:v1:session");const d=wx.getStorageSync("cygo:v1:installation-id");return JSON.stringify({s,d})}catch(e){return ""}})()';
    for (const ctx of contexts) {
      let raw;
      try { raw = await cdpEvaluate(expr, cdpUrl, ctx); } catch { continue; }
      if (!raw) continue;
      let parsed; try { parsed = JSON.parse(raw); } catch { continue; }
      const session = parsed.s;
      if (session?.role === 'user' && session.credential?.token && session.credential?.sessionSecret) {
        const deviceId = parsed.d || opId('device');
        log(`已读取开发者工具会话：userId=${session.subjectId} device=${deviceId} token=${mask(session.credential.token)}`);
        return {
          token: session.credential.token,
          sessionSecret: session.credential.sessionSecret,
          deviceId,
        };
      }
    }
    warn('开发者工具中未检测到已登录用户会话，尝试回退到命令行凭据');
  } catch (e) {
    warn(`CDP 读取失败（${e.message}），尝试回退到命令行凭据`);
  }
  if (args.token && args.secret) {
    return { token: args.token, sessionSecret: args.secret, deviceId: args.deviceId || opId('device') };
  }
  throw new Error('缺少登录凭据。请在微信开发者工具中登录小程序，或通过 --token/--secret/--device-id 传入。');
}

// ---------- 签名与请求层（与 services/request.js + services/signature.js 一致） ----------
let cred = await loadCredentials();
let clockOffsetMs = 0;
const serverNow = () => Date.now() + clockOffsetMs;

function signatureHeaders(method, path, bodyStr, secret) {
  const ts = serverNow();
  const nonce = crypto.randomBytes(8).toString('hex');
  const bodyHash = crypto.createHash('sha256').update(bodyStr, 'utf8').digest('hex');
  const message = [method, path, String(ts), nonce, bodyHash].join(' / ');
  const sign = crypto.createHmac('sha256', secret).update(message, 'utf8').digest('hex');
  return { 'X-Sign': sign, 'X-Ts': String(ts), 'X-Nonce': nonce, 'X-Sign-Ver': 'v1' };
}

const SIGN_EXEMPT = new Set([
  '/api/open/v1/bootstrap', '/api/open/v1/upload/token', '/api/open/v1/captcha',
  '/api/open/v1/sms/code', '/api/open/v1/client/log', '/api/xcx/v1/auth/wx-login',
  '/api/xcx/v1/auth/phone-bind', '/api/xcx/v1/auth/sms-login', '/api/xcx/v1/auth/agree',
  '/api/open/v1/share/ticket',
]);

async function api(method, path, { query = {}, body, auth = 'guest', requestId, timeoutMs = 15000 } = {}) {
  const qs = Object.entries(query).filter(([, v]) => v != null)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&');
  const headers = {
    'Content-Type': 'application/json', 'Accept': 'application/json',
    'X-Device-Id': cred.deviceId, 'X-Client-Ver': CLIENT_VER, 'X-Trace-Id': opId('trace'),
  };
  if (auth === 'user' || auth === 'optionalUser') headers['X-Token'] = cred.token;
  const bodyStr = body !== undefined ? JSON.stringify(body) : '';
  const isWrite = ['POST', 'PUT', 'DELETE'].includes(method);
  if (requestId) headers['X-Request-Id'] = requestId;
  if (isWrite && !SIGN_EXEMPT.has(path)) {
    Object.assign(headers, signatureHeaders(method, path, bodyStr, cred.sessionSecret));
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(BASE + path + (qs ? '?' + qs : ''), {
      method, headers, body: body !== undefined ? bodyStr : undefined, signal: controller.signal,
    });
    const json = await res.json();
    if (Number.isFinite(json.serverTime)) clockOffsetMs = json.serverTime - Date.now();
    return json;
  } catch (e) {
    return { code: /abort/i.test(e.name + e.message) ? 'TIMEOUT' : 'NETWORK', msg: e.message };
  } finally {
    clearTimeout(timer);
  }
}

async function syncClock() {
  const r = await api('GET', '/api/open/v1/time');
  if (r.code === 0 && r.data?.serverTime) {
    clockOffsetMs = r.data.serverTime - Date.now();
    log(`服务端时间已同步：serverTime=${r.data.serverTime} offset=${clockOffsetMs}ms signWindow=${r.data.signWindowSec}s`);
  }
}

// ---------- 场次发现与排序 ----------
async function listSessions(activityId) {
  const r = await api('GET', `/api/open/v1/activities/${activityId}/sessions`);
  if (r.code !== 0) throw new Error(`获取场次失败：${r.code} ${r.msg}`);
  let list = r.data?.list || [];
  if (args.session) {
    const ids = new Set(String(args.session).split(',').map((s) => String(s.trim())).filter(Boolean));
    list = list.filter((s) => ids.has(String(s.id)));
  }
  if (args.venue) {
    const venues = new Set(String(args.venue).split(',').map((s) => String(s.trim())));
    list = list.filter((s) => venues.has(String(s.venueId)) || String(s.venueIds || '').split(',').some((v) => venues.has(v)));
  }
  if (args.date) {
    const dates = new Set(String(args.date).split(',').map((s) => String(s.trim())));
    list = list.filter((s) => dates.has(String(s.sessionStart || '').slice(0, 10)));
  }
  if (args.time) {
    const times = new Set(String(args.time).split(',').map((s) => String(s.trim())));
    list = list.filter((s) => times.has(String(s.sessionStart || '').slice(11, 16)));
  }
  list.sort((a, b) => (a.signupStart || 0) - (b.signupStart || 0) || a.id - b.id);
  return list;
}

// ---------- 预约结果对账（避免重复提交） ----------
async function findReservationByRequestId(requestId) {
  for (let page = 1; page <= 3; page++) {
    const r = await api('GET', '/api/xcx/v1/reservations', { query: { page, pageSize: 20 }, auth: 'user' });
    if (r.code !== 0) return null;
    const items = r.data?.list || [];
    const hit = items.find((it) => it.requestId === requestId);
    if (hit) return hit;
    if (items.length < 20) break;
  }
  return null;
}

async function pollQueue(queueToken, requestId, maxWaitSec = 300) {
  const deadline = Date.now() + maxWaitSec * 1000;
  while (Date.now() < deadline) {
    const r = await api('GET', `/api/xcx/v1/queue/${encodeURIComponent(queueToken)}`, { auth: 'user' });
    log(`排队查询：code=${r.code} state=${r.data?.state} position=${r.data?.position} eta=${r.data?.etaSec}s`);
    if (r.data?.state === 'passed') return 'passed';
    if (r.data?.state === 'expired') return 'expired';
    if (r.code !== 0) return 'error';
    await sleep(3000);
  }
  return 'timeout';
}

// ---------- 单个场次的提交流程 ----------
async function bookSession(session, activityId) {
  const sid = session.id;
  const path = '/api/xcx/v1/reservations';
  const requestId = opId('reserve');
  const payload = {
    activityId: Number(activityId),
    sessionId: Number(sid),
    selfConfirmed: true,
    clientAt: serverNow(),
  };
  if (args.subscribeAuth) {
    try { payload.subscribeAuth = JSON.parse(args.subscribeAuth); }
    catch { payload.subscribeAuth = args.subscribeAuth; }
  }
  if (args.captchaTicket) payload.captchaToken = args.captchaTicket;

  // 与客户端一致：requestId 合入 body 后再参与签名
  const body = { ...payload, requestId };
  log(`--- 提交场次 ${sid} (${session.sessionName}) ---`);
  log(`requestId=${requestId} payload=${JSON.stringify(payload)}`);

  if (!args.execute) {
    log('[DRY-RUN] 已生成完整签名请求，未发送 POST。加 --execute 才会真正提交。');
    return 'dry-run';
  }

  let retries = 0;
  const maxRetries = Number(args.maxRetries || 8);
  while (retries <= maxRetries) {
    const r = await api('POST', path, { body, auth: 'user', requestId });
    const code = r.code;

    if (code === 0) {
      if (r.data?.reservationId) {
        log(`预约成功：reservationId=${r.data.reservationId} no=${r.data.reservationNo || ''} ${JSON.stringify(r.data).slice(0, 600)}`);
        return 'success';
      }
      const qt = r.data?.queue?.queueToken || r.data?.queueToken;
      if (qt) {
        log(`进入排队：queueToken=${qt} position=${r.data?.queue?.position ?? r.data?.position}`);
        const st = await pollQueue(qt, requestId);
        if (st === 'passed') {
          // 排队通过后使用同一 requestId 幂等续交
          body.captchaToken = undefined;
          continue;
        }
        return 'queued';
      }
      log(`响应成功但无预约结果（需人工核对）：${JSON.stringify(r).slice(0, 500)}`);
      return 'uncertain';
    }

    if (code === 40913) {
      const cap = await api('POST', '/api/open/v1/captcha', {
        body: { scene: 'reservation', deviceId: cred.deviceId }, auth: 'optionalUser', requestId: opId('captcha'),
      });
      warn(`触发人机验证（40913）。captchaAppId=${cap.data?.captchaId} mode=${cap.data?.mode}`);
      warn('请在小程序中完成腾讯滑块验证，并把返回的 ticket 通过 --captcha-ticket=<ticket> 传入后重跑。');
      return 'captcha';
    }

    if ([40101, 40106, 40107].includes(code)) {
      warn(`登录态失效（${code}），重新从开发者工具读取会话`);
      cred = await loadCredentials();
      retries++;
      continue;
    }

    if ([40901, 42901, 50401, 'TIMEOUT', 'NETWORK'].includes(code) || code === 'TIMEOUT' || code === 'NETWORK') {
      const hit = await findReservationByRequestId(requestId);
      if (hit) { log(`对账命中已有预约：${hit.id}，不重复提交`); return 'success'; }
      if (code === 42901 && r.data?.queueToken) {
        const st = await pollQueue(r.data.queueToken, requestId);
        if (st === 'passed') continue;
        return 'queued';
      }
      retries++;
      warn(`结果未确认（${code} ${r.msg}），第 ${retries} 次对账重试`);
      await sleep(1200 + Math.random() * 800);
      continue;
    }

    if ([42902, 42903, 42904, 50301, 50001].includes(code)) {
      retries++;
      const wait = Math.min(8000, 800 * 2 ** Math.min(retries, 4)) + Math.random() * 400;
      warn(`限流/服务繁忙（${code} ${r.msg}），${Math.round(wait)}ms 后重试`);
      await sleep(wait);
      continue;
    }

    warn(`业务失败（${code} ${r.msg} traceId=${r.traceId || ''}），跳过该场次`);
    return 'failed';
  }
  warn('重试次数已达上限');
  return 'failed';
}

// ---------- 主流程 ----------
async function main() {
  const activityId = Number(args.activity || 2);
  await syncClock();
  const sessions = await listSessions(activityId);
  if (!sessions.length) throw new Error('未匹配到任何场次，请检查 --activity/--session/--venue/--date/--time');
  log(`共匹配 ${sessions.length} 个场次（展示前 10 个）：`);
  for (const s of sessions.slice(0, 10)) {
    log(`  #${s.id} ${s.sessionName} | 开抢=${new Date(s.signupStart || 0).toISOString()} | 余量=${s.remaining} | canEnroll=${s.canEnroll}`);
  }

    const prePollMs = Number(args.prePollMs || 1000);
    const nearPollMs = Number(args.nearPollMs || 3000);
    const attemptLimit = Number(args.maxTargets || 3);
    const skipWait = Boolean(args.now) || !args.execute;
    let attempted = 0;

    for (const s of sessions) {
      if (attempted >= attemptLimit) break;
      const openAt = Number(s.signupStart || 0);
      const ot = await api('GET', `/api/open/v1/sessions/${s.id}/open-time`);
      const openAtText = ot.data?.openAt || '未知';

      // 等待开抢：临近时按客户端 3s 节奏轮询配额，最后 10s 加密到 1s
      while (!skipWait && serverNow() < openAt - 200) {
        const remain = openAt - serverNow();
        const step = remain > 600000 ? 30000 : remain > 60000 ? 10000 : remain > 10000 ? nearPollMs : prePollMs;
        const q = await api('GET', `/api/open/v1/sessions/${s.id}/quota-poll`);
        log(`等待 #${s.id} 开放（${openAtText}），剩余 ${(remain / 1000).toFixed(1)}s，配额=${q.data?.remaining ?? '?'}`);
        await sleep(Math.min(remain - 200, step));
      }
      if (skipWait) log(`[${args.now ? '--now' : 'DRY-RUN'}] 跳过开抢等待，立即执行后续检查`);

    const pre = await api('GET', '/api/xcx/v1/reservations/precheck', { query: { sessionId: s.id }, auth: 'user' });
    if (pre.code !== 0) { warn(`预检失败 #${s.id}：${pre.code} ${pre.msg}`); continue; }
    log(`预检 #${s.id}：实名=${pre.data?.realName} 需订阅=${pre.data?.needSubscribe} 冲突=${pre.data?.enrollConflict?.reason || '无'}`);

    const quota = await api('GET', `/api/open/v1/sessions/${s.id}/quota-poll`);
    log(`开抢时刻 #${s.id}：serverNow=${serverNow()} openAt=${openAt} 余量=${quota.data?.remaining}`);

    const result = await bookSession(s, activityId);
    attempted++;
    if (['success', 'dry-run', 'captcha', 'queued'].includes(result)) {
      log(`场次 #${s.id} 结果：${result}，停止后续场次`);
      break;
    }
  }
  log('脚本结束');
}

main().catch((e) => { console.error('[FATAL]', e.message); process.exit(1); });
