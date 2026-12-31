/**
 * 综合业务与统计服务 Cloudflare Worker（模块化 + Feature Flags 可开关架构）
 *
 * 永久保留接口（不受开关影响）：
 *   /counter.js, /track, /ping, /stats, /cleanup
 *
 * 可开关业务接口：
 *   /api/config, /api/welcome, /api/announcements, /api/status,
 *   /api/applications, /api/messages, /api/messages/:id/like,
 *   /api/pay/create, /api/pay/simulate-confirm, /api/pay/query
 *
 * 管理员接口（统一 Bearer ADMIN_TOKEN Secret 鉴权）：
 *   /api/admin/verify, /api/admin/flags, /api/admin/announcements,
 *   /api/admin/nodes, /api/admin/applications, /api/admin/messages, /api/admin/orders
 *
 * 必填 Secret（严禁写死在代码中）：
 *   wrangler secret put ADMIN_TOKEN        （≥32 字符随机串，如 openssl rand -base64 32）
 *   wrangler secret put IP_SALT            （≥32 字符随机串，与 ADMIN_TOKEN 不同）
 * 可选 Secret / 变量（安全补丁新增）：
 *   ADMIN_TOKEN_NEXT   轮换过渡期的新令牌（新旧同时有效）
 *   TURNSTILE_SECRET   配置后申办/建言/下单强制人机校验
 *   LOCKDOWN / READ_ONLY   环境变量级硬总闸；FF_TRACK=false 关闭计数写入
 *   MSG_PREMOD=true    建言先审后发（需先执行迁移脚本）
 *   PAYMENT_MODE       非 simulate 时 /api/pay/simulate-confirm 整体下线
 *   可选绑定 RL_WRITE / RL_TRACK / RL_ADMIN（Workers Rate Limiting）
 */

// [可改] 默认敏感词库
const DEFAULT_BLOCKED_WORDS = [
  '代开发票', '刷单', '兼职日结', '裸聊', '博彩', '赌博',
  '办证', '刻章', '加微信', '加V', '色情', '外挂出售'
];

// [可改] 申办选择题白名单
const APPLICATION_OPTIONS = {
  channel_type: ['零元校园通道', '1.8元基础档候补', '3.8元标准档候补', '综合业务咨询'],
  usage_scenario: ['学术资料检索', '日常资讯浏览', '跨境办公协同', '其他合规用途'],
  network_env: ['校园网环境', '家庭宽带', '移动蜂窝网络', '政企专线']
};

// [可改] 预留支付方案（金额严格以“分”整数存储：1 = 0.01 元）
const PAYMENT_PLANS = {
  CHANNEL_VERIFY_001: {
    code: 'CHANNEL_VERIFY_001',
    name: '通道配额核验规费（试行）',
    amount_cents: 1,
    currency: 'CNY'
  }
};

// 全部受控模块与对应 wrangler.toml 环境变量映射
const FLAG_ENV_MAP = {
  announcements: 'FF_ANNOUNCEMENTS',
  status: 'FF_STATUS',
  applications: 'FF_APPLICATIONS',
  messages: 'FF_MESSAGES',
  welcome: 'FF_WELCOME',
  stats_panel: 'FF_STATS_PANEL',
  pass_card: 'FF_PASS_CARD',
  splash: 'FF_SPLASH',
  payment_sim: 'FF_PAYMENT_SIM',
  track: 'FF_TRACK' // [安全补丁] 计数写入(/track、/ping)的 Kill Switch
};

// ============================================================
// [安全补丁] 安全常量（均可按需调整）
// ============================================================
const ADMIN_TOKEN_MIN_LEN = 32;          // 令牌最短长度（建议 openssl rand -base64 32）
const ADMIN_FAIL_LIMIT = 5;              // 同一 IP 鉴权失败上限
const ADMIN_FAIL_WINDOW = 900;           // 失败计数/锁定窗口（秒）
const ANNOUNCEMENT_LEVELS = ['重要通告', '业务公告', '系统维护'];
const WRITE_MODULES = ['applications', 'messages', 'payment_sim', 'track'];
const ORDER_NO_RE = /^GF-\d{8}-[0-9A-HJKMNP-TV-Z]{6}$/;
const ORDER_TTL_SEC = 900;               // 模拟受理单 15 分钟未核销即过期
const REQUEST_ID_RE = /^[A-Za-z0-9-]{16,64}$/;
// 联系方式/外链引流特征（在“去空格去符号”后的文本上匹配）
const DEFAULT_BLOCKED_PATTERNS = [
  /https?:|www\.|[a-z0-9-]{2,}\.(?:com|cn|net|org|xyz|top|vip|cc|me|io|app|shop)(?![a-z])/,
  /(?:加|\+)(?:v|vx|wx|微|薇|威|q)/,
  /微信|威信|薇信|v信|vx号|qq群|q群|电报群|telegram|whatsapp/,
  /qq\d{5,}/
];

// 轻量内存缓存（15秒），降低 D1 免费额度读取消耗
let flagCache = { data: null, expiresAt: 0 };

// ============================================================
// 基础工具模块
// ============================================================
function getAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGINS || 'https://xijinpingvpn.com,https://www.xijinpingvpn.com';
  // [安全补丁] 不再支持通配 *，只接受完整的 https 源
  return raw.split(',').map((s) => s.trim()).filter((s) => s && s !== '*');
}

function isAllowedOrigin(origin, env) {
  return Boolean(origin) && getAllowedOrigins(env).includes(origin);
}

function buildCorsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Visit-Count',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
  // [安全补丁] 只回显白名单内的 Origin；不在白名单则不下发 Allow-Origin
  if (isAllowedOrigin(origin, env)) headers['Access-Control-Allow-Origin'] = origin;
  return headers;
}

function jsonResp(data, status = 200, request = null, env = {}, extraHeaders = {}) {
  const cors = request ? buildCorsHeaders(request, env) : {};
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      ...cors,
      ...extraHeaders
    }
  });
}

function num(v, def) { const n = Number(v); return Number.isFinite(n) ? n : def; }

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const bufA = enc.encode(a);
  const bufB = enc.encode(b);
  if (bufA.length !== bufB.length) return false;
  let diff = 0;
  for (let i = 0; i < bufA.length; i++) diff |= bufA[i] ^ bufB[i];
  return diff === 0;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

// [安全补丁] IPv6 归并到 /64，避免同一用户在前缀内换地址绕过按 IP 限流
function ipBucket(ip) {
  if (!ip.includes(':')) return ip;
  const mapped = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) return mapped[1];
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return groups.slice(0, 4).map((g) => g.toLowerCase().replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

let saltWarned = false;
async function hashIp(request, env) {
  const ip = ipBucket(request.headers.get('CF-Connecting-IP') || '0.0.0.0');
  // [安全补丁] 不再回退到 ADMIN_TOKEN：避免“泄露的 ip_hash 可离线爆破管理员令牌”，也避免轮换令牌时全部 ip_hash 失效
  const salt = env.IP_SALT || 'unset-salt-set-IP_SALT-secret';
  if (!env.IP_SALT && !saltWarned) { saltWarned = true; console.error(JSON.stringify({ evt: 'misconfig', msg: 'IP_SALT secret is not set' })); }
  return (await sha256Hex(`${ip}::${salt}`)).slice(0, 32);
}

// 轻量客户端指纹：只用于“收紧”限制（冷却），可被伪造，绝不能用来“放宽”限制
async function clientFingerprint(request, ipHash) {
  const ua = (request.headers.get('User-Agent') || '').slice(0, 200);
  const lang = (request.headers.get('Accept-Language') || '').slice(0, 60);
  return (await sha256Hex(`${ipHash}|${ua}|${lang}`)).slice(0, 24);
}

function logEvent(evt, request, extra = {}) {
  try {
    console.log(JSON.stringify({
      evt, t: nowSec(),
      path: request ? new URL(request.url).pathname : '',
      method: request ? request.method : '',
      ray: request ? (request.headers.get('CF-Ray') || '') : '',
      country: request ? getClientCountry(request) : '',
      ...extra
    }));
  } catch { /* 日志失败不影响主流程 */ }
}

function getClientCountry(request) {
  return (request.cf && request.cf.country) || request.headers.get('CF-IPCountry') || 'UNKNOWN';
}

// [安全补丁] 强制 application/json（使跨站表单/简单请求无法免预检提交）、按字节流式限长、只接受 JSON 对象
async function readJsonBody(request, maxBytes = 8192) {
  const ct = (request.headers.get('Content-Type') || '').toLowerCase();
  if (!ct.startsWith('application/json')) throw new Error('UNSUPPORTED_MEDIA_TYPE');
  const len = Number(request.headers.get('Content-Length') || '0');
  if (len > maxBytes) throw new Error('PAYLOAD_TOO_LARGE');
  if (!request.body) return {};
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch { /* ignore */ }
      throw new Error('PAYLOAD_TOO_LARGE');
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  let data;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
    data = text ? JSON.parse(text) : {};
  } catch { throw new Error('BAD_BODY'); }
  if (data === null || typeof data !== 'object' || Array.isArray(data)) throw new Error('BAD_BODY');
  return data;
}

// [安全补丁] 文本净化：NFKC 归一（全角→半角）、去控制符/零宽符/双向控制符、压缩空白
function cleanText(v) {
  return String(v ?? '')
    .normalize('NFKC')
    .replace(/[\u0000-\u001F\u007F-\u009F\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

// [安全补丁] 字段白名单：出现未声明字段或非字符串值一律 400
function pickFields(body, allowed) {
  for (const k of Object.keys(body)) {
    if (!allowed.includes(k)) throw new Error('BAD_FIELD');
  }
  const out = {};
  for (const k of allowed) {
    const v = body[k];
    if (v === undefined || v === null) { out[k] = ''; continue; }
    if (typeof v !== 'string' || v.length > 4096) throw new Error('BAD_FIELD');
    out[k] = cleanText(v);
  }
  return out;
}

// ---------- 限流分层 ----------
// 第 1 层：isolate 内存计数。零配额成本、不跨实例，只用于削掉单点洪峰
const memBuckets = new Map();
function memLimit(key, limit, windowSec) {
  const k = `${key}:${Math.floor(nowSec() / windowSec)}`;
  if (memBuckets.size > 5000) memBuckets.clear();
  const n = (memBuckets.get(k) || 0) + 1;
  memBuckets.set(k, n);
  return n <= limit;
}

// 第 2 层：Workers Rate Limiting 绑定（可选；wrangler.toml 未配置时自动放行）。不消耗 D1/KV 额度
async function edgeLimit(env, bindingName, key) {
  const rl = env[bindingName];
  if (!rl || typeof rl.limit !== 'function') return true;
  try { return (await rl.limit({ key })).success !== false; } catch { return true; }
}

// 第 3 层：D1 精确计数（每次 1~2 行写入，只给低频写接口用）。globalLimit>0 时同时累加全局桶 '*' 作熔断
async function checkRateLimit(env, ipHash, action, limit, windowSec, globalLimit = 0) {
  const windowStart = Math.floor(nowSec() / windowSec) * windowSec;
  const sql = `INSERT INTO rate_limits (ip_hash, action, window_start, count)
     VALUES (?, ?, ?, 1)
     ON CONFLICT(ip_hash, action, window_start)
     DO UPDATE SET count = count + 1
     RETURNING count`;
  const stmts = [env.DB.prepare(sql).bind(ipHash, action, windowStart)];
  if (globalLimit > 0) stmts.push(env.DB.prepare(sql).bind('*', action, windowStart));
  const res = await env.DB.batch(stmts);
  const own = Number(res[0]?.results?.[0]?.count ?? 1);
  if (globalLimit > 0) {
    const all = Number(res[1]?.results?.[0]?.count ?? 1);
    if (all > globalLimit) {
      if (all === globalLimit + 1) logEvent('global_breaker_open', null, { action, windowSec, globalLimit });
      return false;
    }
  }
  return own <= limit;
}

// 冷却：成功提交后 N 秒内同一“IP+指纹”不得再次提交。内存 + Cache API（均不占 D1/KV 额度，按机房近似）
const cooldownMem = new Map();
const cooldownReq = (key) => new Request(`https://cooldown.internal/${encodeURIComponent(key)}`);
async function isCoolingDown(key) {
  if ((cooldownMem.get(key) || 0) > Date.now()) return true;
  try {
    if (typeof caches !== 'undefined' && (await caches.default.match(cooldownReq(key)))) return true;
  } catch { /* Cache API 不可用时仅用内存 */ }
  return false;
}
async function markCooldown(key, seconds) {
  if (cooldownMem.size > 5000) cooldownMem.clear();
  cooldownMem.set(key, Date.now() + seconds * 1000);
  try {
    if (typeof caches !== 'undefined') {
      await caches.default.put(cooldownReq(key), new Response('1', { headers: { 'Cache-Control': `max-age=${seconds}` } }));
    }
  } catch { /* ignore */ }
}

// 公共写接口统一闸门：来源白名单 → 内存削峰 → 边缘限流 → 冷却 → D1 按 IP 限流 + 全局熔断
async function guardWrite(request, env, o) {
  if (!isAllowedOrigin(request.headers.get('Origin') || '', env)) {
    logEvent('origin_denied', request);
    return { resp: jsonResp({ error: '请求来源未获授权。' }, 403, request, env) };
  }
  const ipHash = await hashIp(request, env);
  const tooMany = (why) => {
    logEvent('rate_limited', request, { action: o.action, why, ip: ipHash.slice(0, 8) });
    return { resp: jsonResp({ error: o.message || '操作过于频繁，请稍后再试。' }, 429, request, env, { 'Retry-After': String(o.windowSec) }) };
  };
  if (!memLimit(`w:${ipHash}`, 40, 60)) return tooMany('mem');
  if (!(await edgeLimit(env, 'RL_WRITE', `${o.action}:${ipHash}`))) return tooMany('edge');
  const coolKey = `${o.action}:${await clientFingerprint(request, ipHash)}`;
  if (o.cooldownSec && (await isCoolingDown(coolKey))) return tooMany('cooldown');
  if (!(await checkRateLimit(env, ipHash, o.action, o.limit, o.windowSec, o.globalLimit || 0))) return tooMany('d1');
  return { resp: null, ipHash, coolKey };
}

// 幂等/防重放：前端每次填表生成 request_id，同一 request_id 当日只受理一次（复用 rate_limits 表，无需改表）
async function isReplay(env, requestId, action) {
  if (!requestId) return false;
  if (!REQUEST_ID_RE.test(requestId)) throw new Error('BAD_FIELD');
  return !(await checkRateLimit(env, `idem:${requestId}`, action, 1, 86400));
}

// Turnstile 人机校验（可选）：配置了 TURNSTILE_SECRET 才强制；令牌一次性、5 分钟有效，天然防重放
async function verifyTurnstile(request, env, token) {
  if (!env.TURNSTILE_SECRET) return true;
  if (typeof token !== 'string' || !token || token.length > 2048) return false;
  try {
    const form = new FormData();
    form.append('secret', env.TURNSTILE_SECRET);
    form.append('response', token);
    const ip = request.headers.get('CF-Connecting-IP');
    if (ip) form.append('remoteip', ip);
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
    return (await r.json()).success === true;
  } catch { return false; }
}

// isolate 内微缓存：把高频只读接口的 D1 读取压到“每实例每 TTL 一次”
const memCache = new Map();
async function cached(key, ttlMs, producer) {
  const hit = memCache.get(key);
  const now = Date.now();
  if (hit && hit.exp > now) return hit.val;
  const val = await producer();
  if (memCache.size > 200) memCache.clear();
  memCache.set(key, { val, exp: now + ttlMs });
  return val;
}
function dropCache(prefix) {
  for (const k of memCache.keys()) if (k.startsWith(prefix)) memCache.delete(k);
}

// [安全补丁] 归一后再匹配：去掉空格、标点、符号、零宽符，挡住“加 微 信 / 加Ｖ / 1 3 8-0 0 0 0…”这类拆字绕过
function squash(text) {
  return cleanText(text).toLowerCase().replace(/[\p{P}\p{S}\p{Z}\p{C}]/gu, '');
}

function containsPii(text) {
  if (!text) return false;
  const phoneRe = /(?<!\d)1[3-9]\d{9}(?!\d)/;
  const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
  const idCardRe = /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/;
  const raw = cleanText(text);
  const sq = squash(text);
  return phoneRe.test(raw) || emailRe.test(raw) || idCardRe.test(raw) || phoneRe.test(sq) || idCardRe.test(sq);
}

function containsBlockedWord(text, env) {
  if (!text) return false;
  const raw = cleanText(text).toLowerCase();
  const sq = squash(text);
  const extra = (env.EXTRA_BLOCKED_WORDS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const hitWord = DEFAULT_BLOCKED_WORDS.concat(extra).some((w) => {
    const k = squash(w);
    return raw.includes(w.toLowerCase()) || (k && sq.includes(k));
  });
  return hitWord || DEFAULT_BLOCKED_PATTERNS.some((re) => re.test(raw) || re.test(sq));
}

// [安全补丁] 管理鉴权：
//  - 凭据只从 Authorization 头读取；URL 里带 token 类参数直接 400（防止进日志/Referer/浏览器历史）
//  - 先各自 SHA-256 再恒定时间比较，不泄露令牌长度
//  - 支持 ADMIN_TOKEN_NEXT 轮换过渡；令牌最短 32 字符；缺失与错误统一 401，不区分原因
async function verifyAdmin(request, env) {
  if (typeof env.ADMIN_TOKEN !== 'string' || env.ADMIN_TOKEN.length < ADMIN_TOKEN_MIN_LEN) {
    return { ok: false, status: 503, message: '管理接口暂不可用。' };
  }
  const qs = new URL(request.url).searchParams;
  for (const k of ['token', 'access_token', 'admin_token', 'authorization', 'key', 'secret']) {
    if (qs.has(k)) return { ok: false, status: 400, message: '凭据只允许通过 Authorization 请求头传递。' };
  }
  const auth = request.headers.get('Authorization') || '';
  const presented = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const presentedHash = await sha256Hex(presented || 'no-credential');
  let matched = false;
  for (const candidate of [env.ADMIN_TOKEN, env.ADMIN_TOKEN_NEXT]) {
    if (typeof candidate === 'string' && candidate.length >= ADMIN_TOKEN_MIN_LEN) {
      const eq = timingSafeEqual(presentedHash, await sha256Hex(candidate));
      matched = matched || eq;
    }
  }
  if (!presented || !matched) return { ok: false, status: 401, message: '鉴权未通过。' };
  return { ok: true };
}

// 管理入口统一闸门：来源校验 → 削峰 → 先查锁定（锁定期内即使令牌正确也拒绝）→ 验令牌 → 失败计数与审计
async function adminGate(request, env) {
  const ipHash = await hashIp(request, env);
  const origin = request.headers.get('Origin');
  if (origin && !isAllowedOrigin(origin, env)) {
    return { resp: jsonResp({ error: '请求来源未获授权。' }, 403, request, env) };
  }
  const locked = () => ({ resp: jsonResp({ error: '鉴权失败次数过多，请稍后再试。' }, 429, request, env, { 'Retry-After': String(ADMIN_FAIL_WINDOW) }) });
  if (!memLimit(`adm:${ipHash}`, 120, 60)) return locked();
  if (!(await edgeLimit(env, 'RL_ADMIN', ipHash))) return locked();
  const windowStart = Math.floor(nowSec() / ADMIN_FAIL_WINDOW) * ADMIN_FAIL_WINDOW;
  const row = await env.DB.prepare(
    `SELECT count FROM rate_limits WHERE ip_hash = ? AND action = 'admin_auth_fail' AND window_start = ?`
  ).bind(ipHash, windowStart).first();
  if (row && Number(row.count) >= ADMIN_FAIL_LIMIT) return locked();

  const auth = await verifyAdmin(request, env);
  if (!auth.ok) {
    if (auth.status === 401) {
      await checkRateLimit(env, ipHash, 'admin_auth_fail', ADMIN_FAIL_LIMIT, ADMIN_FAIL_WINDOW);
      await auditLog(env, request, ipHash, false, 'auth_fail');
    }
    return { resp: jsonResp({ error: auth.message }, auth.status, request, env) };
  }
  return { resp: null, ipHash };
}

// 审计日志：写 D1（admin_audit 表）+ console（Workers Logs）。表不存在时不影响业务
async function auditLog(env, request, ipHash, ok, detail) {
  const path = new URL(request.url).pathname;
  logEvent('admin', request, { ok, detail, ip: ipHash.slice(0, 8) });
  try {
    await env.DB.prepare(
      `INSERT INTO admin_audit (ts, ip_hash, country, method, path, ok, detail) VALUES (?, ?, ?, ?, ?, ?, ?)`
    ).bind(nowSec(), ipHash, getClientCountry(request), request.method, path.slice(0, 200), ok ? 1 : 0, String(detail || '').slice(0, 300)).run();
  } catch (e) {
    console.error(JSON.stringify({ evt: 'audit_write_failed', msg: String(e && e.message).slice(0, 200) }));
  }
}

function generateSerial(prefix) {
  const d = new Date();
  const ymd = `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}`;
  const rand = Array.from(crypto.getRandomValues(new Uint8Array(6))).map((b) => '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[b % 32]).join('');
  return `${prefix}-${ymd}-${rand}`;
}

// ============================================================
// 模块 0：Feature Flags 开关引擎（env 硬总闸 + D1 热开关）
// ============================================================
async function getEffectiveFlags(env, bypassCache = false) {
  const now = Date.now();
  if (!bypassCache && flagCache.data && flagCache.expiresAt > now) {
    return flagCache.data;
  }

  const dbMap = {};
  let dbFailed = false;
  try {
    const { results } = await env.DB.prepare(`SELECT flag_key, enabled FROM feature_flags`).all();
    for (const row of results || []) {
      dbMap[row.flag_key] = Number(row.enabled) === 1;
    }
  } catch (e) {
    // 若 feature_flags 表尚未初始化，降级仅使用环境变量默认值
    // [安全补丁] 其它 D1 故障（如额度耗尽）时，写入类模块失效关闭（fail-closed）
    if (!/no such table/i.test(String(e && e.message))) dbFailed = true;
  }

  const effective = {};
  for (const [key, envName] of Object.entries(FLAG_ENV_MAP)) {
    const envVal = String(env[envName] ?? 'true').toLowerCase();
    // 环境变量设为 false 时作为硬总闸强制关闭；否则以 D1 热开关为准（默认 true）
    if (envVal === 'false' || envVal === '0') {
      effective[key] = false;
    } else {
      effective[key] = key in dbMap ? dbMap[key] : !(dbFailed && WRITE_MODULES.includes(key));
    }
  }

  flagCache = { data: effective, expiresAt: now + 15000 };
  return effective;
}

async function guardFlag(flagKey, request, env) {
  const flags = await getEffectiveFlags(env);
  if (!flags[flagKey]) {
    return jsonResp(
      { ok: false, disabled: true, module: flagKey, error: '该业务模块当前已暂停受理。' },
      503,
      request,
      env
    );
  }
  return null;
}

async function handleGetConfig(request, env) {
  const flags = await getEffectiveFlags(env);
  return jsonResp({ ok: true, flags, server_time: nowSec() }, 200, request, env, {
    'Cache-Control': 'public, max-age=15'
  });
}

// ============================================================
// 模块 1：保留现有计数与统计模块（永久可用，不受开关控制）
// ============================================================
function clientIp(request) {
  return request.headers.get('CF-Connecting-IP') || '';
}

function isOwnerIp(request, env) {
  const owners = String(env.OWNER_IPS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return owners.includes(clientIp(request));
}

async function getOnlineCount(env) {
  const ttl = num(env.ONLINE_TTL_SECONDS, 300);
  const row = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt FROM online WHERE last_seen >= ?`
  ).bind(nowSec() - ttl).first();
  return row ? Number(row.cnt) : 0;
}

function handleCounterJs(request, env) {
  const origin = new URL(request.url).origin;
  const script = `(function(){var q=new URLSearchParams(location.search);if(q.has('notrack'))localStorage.setItem('website_counter_notrack','1');var nt=localStorage.getItem('website_counter_notrack')==='1'?1:0;var id=localStorage.getItem('website_counter_visitor');if(!id){id=(crypto.randomUUID?crypto.randomUUID():Date.now()+'-'+Math.random());localStorage.setItem('website_counter_visitor',id);}var payload=function(){return JSON.stringify({visitor_id:id,notrack:nt,path:location.pathname,referrer:document.referrer,utm_source:q.get('utm_source')||''});};var send=function(p){fetch(${JSON.stringify(origin)}+p,{method:'POST',headers:{'Content-Type':'application/json'},body:payload(),keepalive:true}).catch(function(){});};send('/track');setInterval(function(){if(!document.hidden)send('/ping');},60000);window.websiteCounter={stats:function(){return fetch(${JSON.stringify(origin)}+'/stats').then(function(r){return r.json();});}};})();`;
  return new Response(script, {
    status: 200,
    headers: {
      'Content-Type': 'application/javascript; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
      ...buildCorsHeaders(request, env)
    }
  });
}

async function parseTrackPayload(request) {
  // [安全补丁] 仅 POST + JSON；格式错误直接抛出（400/415），不再静默当成一次访问
  const body = await readJsonBody(request, 4096);
  const get = (k) => body[k] ?? '';
  // referrer 只保留来源站点（去掉路径与查询串，避免把别人 URL 里的参数存进库）
  let referrer = '';
  let refHost = '';
  try {
    const u = new URL(String(get('referrer') || ''));
    if (u.protocol === 'http:' || u.protocol === 'https:') { referrer = u.origin.slice(0, 300); refHost = u.hostname; }
  } catch { /* 无来源 */ }
  let source = cleanText(get('utm_source')).slice(0, 100);
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(source)) source = refHost || 'direct';
  let path = cleanText(get('path') || '/').split(/[?#]/)[0].slice(0, 200);
  if (!/^\/[A-Za-z0-9\/._~%-]*$/.test(path)) path = '/other';
  const vid = String(get('visitor_id') || get('session_id') || '');
  return {
    visitorId: /^[A-Za-z0-9._-]{8,64}$/.test(vid) ? vid : '',
    notrack: get('notrack') === 1 || get('notrack') === '1' || get('notrack') === true,
    path,
    referrer,
    source: source || 'direct'
  };
}

// [安全补丁] 计数接口闸门：来源白名单 + 内存/边缘限流（不走 D1，避免“限流本身耗尽写额度”）
async function guardTrack(request, env) {
  if (!isAllowedOrigin(request.headers.get('Origin') || '', env)) {
    return { resp: jsonResp({ error: '请求来源未获授权。' }, 403, request, env) };
  }
  const ipHash = await hashIp(request, env);
  const perMin = Math.max(10, num(env.TRACK_PER_IP_PER_MIN, 120));
  if (!memLimit(`t:${ipHash}`, perMin, 60) || !(await edgeLimit(env, 'RL_TRACK', ipHash))) {
    return { resp: jsonResp({ ok: false, error: '请求过于频繁。' }, 429, request, env, { 'Retry-After': '60' }) };
  }
  const flags = await getEffectiveFlags(env);
  if (!flags.track) {
    return { resp: jsonResp({ ok: true, tracked: false, disabled: true }, 200, request, env) };
  }
  return { resp: null, ipHash };
}

async function handleTrack(request, env) {
  const gate = await guardTrack(request, env);
  if (gate.resp) return gate.resp;
  const ipHash = gate.ipHash;
  const country = getClientCountry(request);
  const ua = cleanText(request.headers.get('User-Agent') || '').slice(0, 300);
  const p = await parseTrackPayload(request);
  const visitorId = p.visitorId || ipHash;
  const ts = nowSec();

  // 同一访客同一路径 10 秒内只记一次（内存去重，挡住刷新连点与重放）
  if (!memLimit(`v:${visitorId}:${p.path}`, 1, 10)) {
    return jsonResp({ ok: true, tracked: false, deduped: true }, 200, request, env);
  }

  // 浏览器 notrack 优先于 OWNER_IPS；同时命中只记一条 excluded，不进正式统计
  // [安全补丁] 过期数据清理移到 runCleanup（定时/抽样触发），不再每次请求附带两条 DELETE
  const reason = p.notrack ? 'notrack' : (isOwnerIp(request, env) ? 'owner_ip' : null);
  if (reason) {
    await env.DB.prepare(
      `INSERT INTO excluded (visitor_id, ip_hash, country, path, source, referrer, user_agent, reason, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(visitorId, ipHash, country, p.path, p.source, p.referrer, ua, reason, ts).run();
    return jsonResp({ ok: true, tracked: false, excluded: true, reason }, 200, request, env);
  }

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO visits (visitor_id, ip_hash, country, path, source, referrer, user_agent, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(visitorId, ipHash, country, p.path, p.source, p.referrer, ua, ts),
    env.DB.prepare(
      `INSERT INTO online (visitor_id, ip_hash, country, path, source, last_seen)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(visitor_id) DO UPDATE SET ip_hash = excluded.ip_hash, country = excluded.country,
         path = excluded.path, source = excluded.source, last_seen = excluded.last_seen`
    ).bind(visitorId, ipHash, country, p.path, p.source, ts)
  ]);
  return jsonResp({ ok: true, tracked: true, excluded: false }, 200, request, env);
}

async function handlePing(request, env) {
  const gate = await guardTrack(request, env);
  if (gate.resp) return gate.resp;
  const p = await parseTrackPayload(request);
  const online = () => cached('online', 15000, () => getOnlineCount(env));
  if (p.notrack || isOwnerIp(request, env)) {
    return jsonResp({ ok: true, excluded: true, online: await online() }, 200, request, env);
  }
  const ipHash = gate.ipHash;
  const visitorId = p.visitorId || ipHash;
  // 同一访客 30 秒内的重复心跳不落库
  if (memLimit(`p:${visitorId}`, 1, 30)) {
    await env.DB.prepare(
      `INSERT INTO online (visitor_id, ip_hash, country, path, source, last_seen)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(visitor_id) DO UPDATE SET ip_hash = excluded.ip_hash, country = excluded.country,
         path = excluded.path, source = excluded.source, last_seen = excluded.last_seen`
    ).bind(visitorId, ipHash, getClientCountry(request), p.path, p.source, nowSec()).run();
  }
  return jsonResp({ ok: true, online: await online() }, 200, request, env);
}

function shanghaiDayStart(ts) {
  const offset = 8 * 3600;
  return Math.floor((ts + offset) / 86400) * 86400 - offset;
}

async function buildStats(env) {
  const ttl = num(env.ONLINE_TTL_SECONDS, 300);
  const now = nowSec();
  const dayStart = shanghaiDayStart(now);
  const hourStart = Math.floor(now / 3600) * 3600 - 23 * 3600;

  const [totals, today, onlineRow, countriesRes, sourcesRes, pathsRes, onlineCountriesRes, hourlyRes, excludedTotals, excludedToday, excludedHourlyRes] = await env.DB.batch([
    env.DB.prepare(`SELECT COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM visits`),
    env.DB.prepare(`SELECT COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM visits WHERE created_at >= ?`).bind(dayStart),
    env.DB.prepare(`SELECT COUNT(*) AS online FROM online WHERE last_seen >= ?`).bind(now - ttl),
    env.DB.prepare(`SELECT country, COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM visits GROUP BY country ORDER BY visits DESC LIMIT 15`),
    env.DB.prepare(`SELECT source, COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM visits GROUP BY source ORDER BY visits DESC LIMIT 15`),
    env.DB.prepare(`SELECT path, COUNT(*) AS visits FROM visits GROUP BY path ORDER BY visits DESC LIMIT 15`),
    env.DB.prepare(`SELECT country, COUNT(*) AS online FROM online WHERE last_seen >= ? GROUP BY country ORDER BY online DESC`).bind(now - ttl),
    env.DB.prepare(`SELECT CAST(created_at / 3600 AS INTEGER) * 3600 AS h, COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM visits WHERE created_at >= ? GROUP BY h`).bind(hourStart),
    env.DB.prepare(`SELECT COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM excluded`),
    env.DB.prepare(`SELECT COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM excluded WHERE created_at >= ?`).bind(dayStart),
    env.DB.prepare(`SELECT CAST(created_at / 3600 AS INTEGER) * 3600 AS h, COUNT(*) AS visits, COUNT(DISTINCT visitor_id) AS visitors FROM excluded WHERE created_at >= ? GROUP BY h`).bind(hourStart)
  ]);

  const t = totals.results[0] || {};
  const td = today.results[0] || {};
  const ex = excludedTotals.results[0] || {};
  const exd = excludedToday.results[0] || {};
  const zeroFill = (rows) => {
    const map = new Map((rows || []).map((r) => [Number(r.h), r]));
    return Array.from({ length: 24 }, (_, i) => {
      const h = hourStart + i * 3600;
      const r = map.get(h) || {};
      const iso = new Date(h * 1000).toISOString();
      return { hourStart: iso, hour: iso, visits: Number(r.visits || 0), views: Number(r.visits || 0), visitors: Number(r.visitors || 0) };
    });
  };
  const hourly = zeroFill(hourlyRes.results);
  const excludedHourly = zeroFill(excludedHourlyRes.results);
  const byCountry = countriesRes.results || [];
  const bySource = sourcesRes.results || [];
  const online = Number((onlineRow.results[0] || {}).online || 0);

  const stats = {
    totalVisits: Number(t.visits || 0),
    totalVisitors: Number(t.visitors || 0),
    todayVisits: Number(td.visits || 0),
    todayVisitors: Number(td.visitors || 0),
    online,
    onlineWindowSeconds: ttl,
    byCountry,
    bySource,
    byPath: pathsRes.results || [],
    onlineByCountry: onlineCountriesRes.results || [],
    hourlyLast24h: hourly,
    hourly,
    excludedVisits: Number(ex.visits || 0),
    excludedVisitors: Number(ex.visitors || 0),
    excludedTodayVisits: Number(exd.visits || 0),
    excludedTodayVisitors: Number(exd.visitors || 0),
    excludedHourlyLast24h: excludedHourly,
    excludedHourly
  };

  // 兼容旧接口形状 {ok, service, endpoints, stats}，同时给动态面板/后台扁平别名字段
  return {
    ok: true,
    service: 'website-counter',
    generatedAt: new Date(now * 1000).toISOString(),
    endpoints: { track: '/track', ping: '/ping', stats: '/stats', script: '/counter.js', cleanup: '/cleanup?days=90 (Bearer ADMIN_TOKEN)' },
    stats,
    views: stats.totalVisits,
    visitors: stats.totalVisitors,
    online,
    countries: byCountry.map((c) => ({ country: c.country, count: Number(c.visits) })),
    referrers: bySource.map((s) => ({ referrer: s.source, count: Number(s.visits) })),
    hourly: hourly.map((h) => ({ hour: h.hourStart, count: h.visits }))
  };
}

// [安全补丁] /stats 对外只给汇总数（60 秒缓存）；来源、路径、排除统计等明细只在 /api/admin/stats 返回
async function handleStats(request, env) {
  if (!memLimit(`s:${await hashIp(request, env)}`, 30, 60)) {
    return jsonResp({ error: '请求过于频繁。' }, 429, request, env, { 'Retry-After': '60' });
  }
  const full = await cached('stats', 60000, () => buildStats(env));
  const s = full.stats;
  return jsonResp({
    ok: true,
    service: full.service,
    generatedAt: full.generatedAt,
    stats: {
      totalVisits: s.totalVisits, totalVisitors: s.totalVisitors,
      todayVisits: s.todayVisits, todayVisitors: s.todayVisitors,
      online: s.online, onlineWindowSeconds: s.onlineWindowSeconds,
      byCountry: s.byCountry, hourlyLast24h: s.hourlyLast24h, hourly: s.hourly
    },
    views: full.views,
    visitors: full.visitors,
    online: full.online,
    countries: full.countries,
    hourly: full.hourly
  }, 200, request, env, { 'Cache-Control': 'public, max-age=30' });
}

async function runCleanup(env) {
  const ts = nowSec();
  // [安全补丁] 保留期下限 1 天：防止 RETENTION_DAYS 误配为 0 时把访问数据清空
  const retention = Math.max(1, num(env.RETENTION_DAYS, 90)) * 86400;
  const [r1, r2] = await env.DB.batch([
    env.DB.prepare(`DELETE FROM online WHERE last_seen < ?`).bind(ts - 600),
    env.DB.prepare(`DELETE FROM rate_limits WHERE window_start < ?`).bind(ts - 86400),
    env.DB.prepare(`DELETE FROM visits WHERE created_at < ?`).bind(ts - retention),
    env.DB.prepare(`DELETE FROM excluded WHERE created_at < ?`).bind(ts - retention),
    env.DB.prepare(`UPDATE orders SET status = 'EXPIRED' WHERE status = 'PENDING' AND created_at < ?`).bind(ts - ORDER_TTL_SEC)
  ]);
  try {
    await env.DB.prepare(`DELETE FROM admin_audit WHERE ts < ?`).bind(ts - 180 * 86400).run();
  } catch { /* 审计表未建时忽略 */ }
  return {
    deleted_online: r1.meta?.changes || 0,
    deleted_rate_limits: r2.meta?.changes || 0
  };
}

async function handleCleanup(request, env) {
  // [安全补丁] 与 /api/admin/* 共用同一闸门：失败计数、锁定、审计（原实现此处可无限次试令牌）
  const gate = await adminGate(request, env);
  if (gate.resp) return gate.resp;
  await auditLog(env, request, gate.ipHash, true, 'cleanup');
  const days = Math.min(3650, Math.max(1, num(new URL(request.url).searchParams.get('days'), 90)));
  const cutoff = nowSec() - days * 86400;
  const [r1, r2, r3] = await env.DB.batch([
    env.DB.prepare(`DELETE FROM visits WHERE created_at < ?`).bind(cutoff),
    env.DB.prepare(`DELETE FROM excluded WHERE created_at < ?`).bind(cutoff),
    env.DB.prepare(`DELETE FROM online WHERE last_seen < ?`).bind(nowSec() - 600)
  ]);
  memCache.clear();
  return jsonResp({
    ok: true, days,
    deleted_visits: r1.meta?.changes || 0,
    deleted_excluded: r2.meta?.changes || 0,
    deleted_online: r3.meta?.changes || 0
  }, 200, request, env);
}

// ============================================================
// 模块 2：简单版个性化欢迎语（零 D1 读写，零隐私收集）
// ============================================================
function handleWelcome(request, env) {
  const url = new URL(request.url);
  const country = getClientCountry(request);
  const langHeader = (request.headers.get('Accept-Language') || 'zh-CN').toLowerCase();
  const visitCount = Math.max(1, Math.min(9999, Number(url.searchParams.get('visits') || request.headers.get('X-Visit-Count') || '1') || 1));

  const regionMap = {
    CN: '境内网络区域', HK: '香港特别行政区', MO: '澳门特别行政区',
    TW: '台湾地区', JP: '日本联络区', US: '北美联络区', SG: '新加坡枢纽区', GB: '欧洲联络区'
  };
  const regionLabel = regionMap[country] || `海外区域（${country}）`;

  let stageMsg = '欢迎首次接入综合业务服务大厅，请先查阅最新政务通告与校园公益通道指南。';
  if (visitCount >= 2 && visitCount <= 5) {
    stageMsg = `欢迎第 ${visitCount} 次返回服务大厅，当前各主要节点监测数据已为您实时同步。`;
  } else if (visitCount > 5) {
    stageMsg = `感谢您第 ${visitCount} 次持续关注本平台，常规业务通道与建言专栏已为您保持畅通。`;
  }

  const isEn = langHeader.startsWith('en') && !langHeader.includes('zh');
  const greeting = isEn
    ? `Service Portal Notice [${regionLabel}] — Visit #${visitCount}. System telemetry and public notices are synchronized.`
    : `【${regionLabel}接入专线】${stageMsg}`;

  return jsonResp({ country, region_label: regionLabel, language: isEn ? 'en' : 'zh', visit_count: visitCount, greeting }, 200, request, env);
}

// ============================================================
// 模块 3：动态公告读取
// ============================================================
async function handleGetAnnouncements(request, env) {
  const items = await cached('announcements', 30000, async () => {
    const { results } = await env.DB.prepare(
      `SELECT id, title, content, level, updated_at
       FROM announcements WHERE is_active = 1
       ORDER BY sort_order ASC, updated_at DESC LIMIT 10`
    ).all();
    return results || [];
  });
  return jsonResp({ items }, 200, request, env, { 'Cache-Control': 'public, max-age=30' });
}

// ============================================================
// 模块 4：节点状态与在线人数实时刷新
// ============================================================
async function handleGetStatus(request, env) {
  const [online, nodes] = await Promise.all([
    cached('online', 15000, () => getOnlineCount(env)),
    cached('nodes', 15000, async () => (await env.DB.prepare(
      `SELECT id, node_code, name, region, status, load_pct, note, sort_order, updated_at
       FROM nodes ORDER BY sort_order ASC, id ASC`
    ).all()).results || [])
  ]);
  return jsonResp({ online, server_time: nowSec(), nodes }, 200, request, env, { 'Cache-Control': 'public, max-age=15' });
}

// ============================================================
// 模块 5：免实名申办名单提交
// ============================================================
async function handleSubmitApplication(request, env) {
  // [安全补丁] 来源白名单 + 分层限流 + 全局熔断（全站每 10 分钟最多 60 单）+ 成功后 30 秒冷却
  const gate = await guardWrite(request, env, {
    action: 'apply', limit: 3, windowSec: 600, globalLimit: 60, cooldownSec: 30,
    message: '提交过于频繁，请十分钟后再行申办。'
  });
  if (gate.resp) return gate.resp;
  const ipHash = gate.ipHash;

  const body = pickFields(await readJsonBody(request, 2048),
    ['website', 'nickname', 'channel_type', 'usage_scenario', 'network_env', 'request_id', 'cf_token']);

  if (body.website) {
    return jsonResp({ error: '检测到非法附加字段，请求已拦截。' }, 400, request, env);
  }

  const channelType = String(body.channel_type || '').trim();
  const usageScenario = String(body.usage_scenario || '').trim();
  const networkEnv = String(body.network_env || '').trim();

  if (
    !APPLICATION_OPTIONS.channel_type.includes(channelType) ||
    !APPLICATION_OPTIONS.usage_scenario.includes(usageScenario) ||
    !APPLICATION_OPTIONS.network_env.includes(networkEnv)
  ) {
    return jsonResp({ error: '请完整选择有效的申办选项。' }, 400, request, env);
  }

  let nickname = String(body.nickname || '').trim();
  if (nickname.length > 20) return jsonResp({ error: '称谓长度不得超过 20 个字符。' }, 400, request, env);
  if (containsPii(nickname)) return jsonResp({ error: '严禁填写手机号、邮箱或证件号等个人隐私信息。' }, 400, request, env);
  if (containsBlockedWord(nickname, env)) return jsonResp({ error: '称谓包含不符合规范的词汇，请调整后提交。' }, 400, request, env);

  if (!(await verifyTurnstile(request, env, body.cf_token))) {
    return jsonResp({ error: '人机校验未通过，请刷新页面后重试。' }, 403, request, env);
  }
  if (await isReplay(env, body.request_id, 'apply_idem')) {
    return jsonResp({ error: '该申办请求已受理，请勿重复提交。' }, 409, request, env);
  }

  const applyNo = generateSerial('SB');
  if (!nickname) nickname = `申办人-${applyNo.slice(-4)}`;

  await env.DB.prepare(
    `INSERT INTO applications (apply_no, nickname, channel_type, usage_scenario, network_env, country, ip_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(applyNo, nickname, channelType, usageScenario, networkEnv, getClientCountry(request), ipHash, nowSec()).run();
  await markCooldown(gate.coolKey, 30);

  return jsonResp({
    ok: true,
    apply_no: applyNo,
    nickname,
    channel_type: channelType,
    message: '申办意向已登记入库，请妥善留存受理编号。'
  }, 201, request, env);
}

// ============================================================
// 模块 6：轻量版群众建言、点赞与排行
// ============================================================
const isPremod = (env) => String(env.MSG_PREMOD || '').toLowerCase() === 'true';

async function handleGetMessages(request, env) {
  const url = new URL(request.url);
  const limit = Math.min(30, Math.max(5, Math.floor(num(url.searchParams.get('limit'), 15))));
  const premod = isPremod(env);

  // [安全补丁] 10 秒微缓存；对外不再返回发言者 country；开启先审后发(MSG_PREMOD=true)时只展示已通过的
  const data = await cached(`messages:${limit}:${premod}`, 10000, async () => {
    const [latestRes, rankingRes] = await env.DB.batch(premod ? [
      env.DB.prepare(`SELECT id, nickname, content, likes, created_at FROM messages WHERE status = 'approved' ORDER BY created_at DESC LIMIT ?`).bind(limit),
      env.DB.prepare(`SELECT id, nickname, content, likes, created_at FROM messages WHERE status = 'approved' ORDER BY likes DESC, created_at DESC LIMIT 5`)
    ] : [
      env.DB.prepare(`SELECT id, nickname, content, likes, created_at FROM messages ORDER BY created_at DESC LIMIT ?`).bind(limit),
      env.DB.prepare(`SELECT id, nickname, content, likes, created_at FROM messages ORDER BY likes DESC, created_at DESC LIMIT 5`)
    ]);
    return { items: latestRes.results || [], ranking: rankingRes.results || [] };
  });
  return jsonResp(data, 200, request, env);
}

async function handleCreateMessage(request, env) {
  const gate = await guardWrite(request, env, {
    action: 'message', limit: 3, windowSec: 300, globalLimit: 40, cooldownSec: 30,
    message: '建言提交过于频繁，请五分钟后再试。'
  });
  if (gate.resp) return gate.resp;
  const ipHash = gate.ipHash;

  const body = pickFields(await readJsonBody(request, 2048), ['website', 'nickname', 'content', 'request_id', 'cf_token']);
  if (body.website) return jsonResp({ error: '非法请求已拦截。' }, 400, request, env);

  const nickname = body.nickname || '匿名群众';
  const content = body.content;

  if (nickname.length > 20) return jsonResp({ error: '称谓长度不得超过 20 个字符。' }, 400, request, env);
  if (content.length < 2 || content.length > 200) return jsonResp({ error: '建言内容须在 2 至 200 个字符之间。' }, 400, request, env);
  if (containsPii(nickname) || containsPii(content)) return jsonResp({ error: '请勿附带手机号、邮箱或证件号等隐私信息。' }, 400, request, env);
  if (containsBlockedWord(nickname, env) || containsBlockedWord(content, env)) {
    return jsonResp({ error: '内容包含不符合本平台规范的词汇，请修正后重新提交。' }, 400, request, env);
  }

  if (!(await verifyTurnstile(request, env, body.cf_token))) {
    return jsonResp({ error: '人机校验未通过，请刷新页面后重试。' }, 403, request, env);
  }
  if (await isReplay(env, body.request_id, 'message_idem')) {
    return jsonResp({ error: '该建言已提交，请勿重复发送。' }, 409, request, env);
  }

  const ts = nowSec();
  // 同一 IP 10 分钟内的相同内容视为重复刷屏
  const dup = await env.DB.prepare(
    `SELECT id FROM messages WHERE ip_hash = ? AND content = ? AND created_at >= ? LIMIT 1`
  ).bind(ipHash, content, ts - 600).first();
  if (dup) return jsonResp({ error: '相同内容已提交，请勿重复发送。' }, 409, request, env);

  const premod = isPremod(env);
  const res = premod
    ? await env.DB.prepare(
      `INSERT INTO messages (nickname, content, likes, country, ip_hash, created_at, status)
       VALUES (?, ?, 0, ?, ?, ?, 'pending')`
    ).bind(nickname, content, getClientCountry(request), ipHash, ts).run()
    : await env.DB.prepare(
      `INSERT INTO messages (nickname, content, likes, country, ip_hash, created_at)
       VALUES (?, ?, 0, ?, ?, ?)`
    ).bind(nickname, content, getClientCountry(request), ipHash, ts).run();

  await markCooldown(gate.coolKey, 30);
  if (!premod) dropCache('messages:');
  return jsonResp({ ok: true, id: res.meta?.last_row_id, nickname, content, likes: 0, created_at: ts, pending: premod }, 201, request, env);
}

async function handleLikeMessage(request, env, messageId) {
  const id = Number(messageId);
  if (!Number.isInteger(id) || id <= 0) return jsonResp({ error: '无效的建言编号。' }, 400, request, env);
  // [安全补丁] 点赞是无请求体的 POST（浏览器不预检），必须在服务端校验 Origin，否则任意网站可借访客之手刷赞
  const gate = await guardWrite(request, env, { action: 'like', limit: 30, windowSec: 60, globalLimit: 600 });
  if (gate.resp) return gate.resp;
  const ipHash = gate.ipHash;

  const msg = isPremod(env)
    ? await env.DB.prepare(`SELECT id, likes FROM messages WHERE id = ? AND status = 'approved'`).bind(id).first()
    : await env.DB.prepare(`SELECT id, likes FROM messages WHERE id = ?`).bind(id).first();
  if (!msg) return jsonResp({ error: '目标建言不存在或已删除。' }, 404, request, env);

  const ins = await env.DB.prepare(
    `INSERT OR IGNORE INTO message_likes (message_id, ip_hash, created_at) VALUES (?, ?, ?)`
  ).bind(id, ipHash, nowSec()).run();

  if (!ins.meta?.changes) {
    return jsonResp({ ok: true, already_liked: true, likes: Number(msg.likes) }, 200, request, env);
  }
  const upd = await env.DB.prepare(`UPDATE messages SET likes = likes + 1 WHERE id = ? RETURNING likes`).bind(id).first();
  dropCache('messages:');
  return jsonResp({ ok: true, already_liked: false, likes: Number(upd ? upd.likes : msg.likes + 1) }, 200, request, env);
}

// ============================================================
// 模块 7：预留支付与规费模拟受理（1 分钱整数存储，无真实收款）
// [EXTENSION HOOK] 后续接入真实支付渠道时替换本模块内部逻辑
// ============================================================
// [安全补丁] 状态机：PENDING --(本人、15 分钟内、仅一次)--> PAID_SIMULATED；PENDING --(超时)--> EXPIRED。其余迁移一律拒绝
const isSimulateMode = (env) => String(env.PAYMENT_MODE || 'simulate').toLowerCase() === 'simulate';

async function handlePayCreate(request, env) {
  const gate = await guardWrite(request, env, {
    action: 'pay_create', limit: 5, windowSec: 300, globalLimit: 100,
    message: '受理单生成过于频繁，请五分钟后再试。'
  });
  if (gate.resp) return gate.resp;
  const ipHash = gate.ipHash;

  const body = pickFields(await readJsonBody(request, 1024), ['plan_code', 'nickname', 'request_id', 'cf_token']);
  const planCode = body.plan_code || 'CHANNEL_VERIFY_001';
  // Object.hasOwn：挡住 plan_code = "constructor" / "__proto__" 这类原型键（原实现会走到 500）
  const plan = Object.hasOwn(PAYMENT_PLANS, planCode) ? PAYMENT_PLANS[planCode] : null;
  if (!plan) return jsonResp({ error: '未检索到对应的规费核定项目。' }, 400, request, env);

  let nickname = body.nickname;
  if (nickname.length > 20 || containsPii(nickname) || containsBlockedWord(nickname, env)) {
    return jsonResp({ error: '称谓超限或包含不合规内容。' }, 400, request, env);
  }
  if (!(await verifyTurnstile(request, env, body.cf_token))) {
    return jsonResp({ error: '人机校验未通过，请刷新页面后重试。' }, 403, request, env);
  }

  const ts = nowSec();
  const shape = (o) => ({
    ok: true,
    order_no: o.order_no,
    plan_name: o.plan_name,
    amount_cents: o.amount_cents,
    amount_yuan: (Number(o.amount_cents) / 100).toFixed(2),
    currency: o.currency,
    status: 'PENDING',
    channel: 'SIMULATED',
    expires_at: Number(o.created_at) + ORDER_TTL_SEC
  });

  // 幂等：同一来源已有未过期的待核销单则直接复用，不再新建（每个来源最多 1 张 PENDING）
  const pending = await env.DB.prepare(
    `SELECT order_no, plan_name, amount_cents, currency, created_at FROM orders
     WHERE ip_hash = ? AND plan_code = ? AND status = 'PENDING' AND created_at >= ?
     ORDER BY created_at DESC LIMIT 1`
  ).bind(ipHash, plan.code, ts - ORDER_TTL_SEC).first();
  if (pending) return jsonResp({ ...shape(pending), reused: true }, 200, request, env);

  const orderNo = generateSerial('GF');
  if (!nickname) nickname = `缴款人-${orderNo.slice(-4)}`;

  await env.DB.prepare(
    `INSERT INTO orders (order_no, plan_code, plan_name, amount_cents, currency, status, channel, nickname, ip_hash, created_at)
     VALUES (?, ?, ?, ?, ?, 'PENDING', 'SIMULATED', ?, ?, ?)`
  ).bind(orderNo, plan.code, plan.name, plan.amount_cents, plan.currency, nickname, ipHash, ts).run();

  return jsonResp(shape({ order_no: orderNo, plan_name: plan.name, amount_cents: plan.amount_cents, currency: plan.currency, created_at: ts }), 201, request, env);
}

async function handlePaySimulateConfirm(request, env) {
  // 接入真实收款后必须把 PAYMENT_MODE 改为非 simulate：本接口即整体下线（真实支付只能由渠道服务端回调 + 验签确认）
  if (!isSimulateMode(env)) return jsonResp({ error: '请求的服务接口不存在。' }, 404, request, env);

  const gate = await guardWrite(request, env, { action: 'pay_confirm', limit: 10, windowSec: 300, globalLimit: 200 });
  if (gate.resp) return gate.resp;
  const ipHash = gate.ipHash;

  const body = pickFields(await readJsonBody(request, 1024), ['order_no']);
  const orderNo = body.order_no;
  if (!ORDER_NO_RE.test(orderNo)) return jsonResp({ error: '请提供有效的受理单号。' }, 400, request, env);

  const ts = nowSec();
  // 单条带条件的 UPDATE 完成“校验 + 迁移”，消除先查后改的竞态；只有本人、未过期、PENDING 的单能被核销
  const paid = await env.DB.prepare(
    `UPDATE orders SET status = 'PAID_SIMULATED', paid_at = ?
     WHERE order_no = ? AND ip_hash = ? AND status = 'PENDING' AND channel = 'SIMULATED' AND created_at >= ?
     RETURNING order_no, plan_name, amount_cents, paid_at`
  ).bind(ts, orderNo, ipHash, ts - ORDER_TTL_SEC).first();

  if (!paid) {
    const order = await env.DB.prepare(
      `SELECT status, paid_at FROM orders WHERE order_no = ? AND ip_hash = ?`
    ).bind(orderNo, ipHash).first();
    if (!order) return jsonResp({ error: '未检索到匹配的待核销受理单据。' }, 404, request, env);
    if (order.status === 'PAID_SIMULATED') {
      return jsonResp({ ok: true, order_no: orderNo, status: 'PAID_SIMULATED', paid_at: order.paid_at, message: '该受理单已完成核销。' }, 200, request, env);
    }
    return jsonResp({ error: '该受理单已过期或不可核销，请重新生成。', status: 'EXPIRED' }, 410, request, env);
  }

  return jsonResp({
    ok: true,
    order_no: paid.order_no,
    plan_name: paid.plan_name,
    amount_cents: paid.amount_cents,
    amount_yuan: (Number(paid.amount_cents) / 100).toFixed(2),
    status: 'PAID_SIMULATED',
    paid_at: paid.paid_at,
    message: '规费模拟核销已办结，当前通道未开启真实资金划扣。'
  }, 200, request, env);
}

async function handlePayQuery(request, env) {
  const ipHash = await hashIp(request, env);
  if (!memLimit(`q:${ipHash}`, 30, 60) || !(await edgeLimit(env, 'RL_WRITE', `pay_query:${ipHash}`))) {
    return jsonResp({ error: '查询过于频繁，请稍后再试。' }, 429, request, env, { 'Retry-After': '60' });
  }
  const orderNo = String(new URL(request.url).searchParams.get('order_no') || '').trim();
  if (!ORDER_NO_RE.test(orderNo)) return jsonResp({ error: '缺少有效的受理单号参数。' }, 400, request, env);
  // 只允许下单来源查询自己的单，挡住单号枚举
  const order = await env.DB.prepare(
    `SELECT order_no, plan_name, amount_cents, currency, status, channel, created_at, paid_at
     FROM orders WHERE order_no = ? AND ip_hash = ?`
  ).bind(orderNo, ipHash).first();
  if (!order) return jsonResp({ error: '未检索到该受理单据。' }, 404, request, env);
  if (order.status === 'PENDING' && Number(order.created_at) < nowSec() - ORDER_TTL_SEC) order.status = 'EXPIRED';
  return jsonResp({ ...order, amount_yuan: (Number(order.amount_cents) / 100).toFixed(2) }, 200, request, env);
}

// ============================================================
// 模块 8：管理员后台接口（统一 Bearer Secret 鉴权）
// ============================================================
// 公告留痕：改/删之前把旧版本写入 announcements_history，供后台一键回滚（表不存在时不阻断操作）
async function snapshotAnnouncement(env, id, op) {
  try {
    await env.DB.prepare(
      `INSERT INTO announcements_history (ann_id, title, content, level, is_active, sort_order, updated_at, op, changed_at)
       SELECT id, title, content, level, is_active, sort_order, updated_at, ?, ? FROM announcements WHERE id = ?`
    ).bind(op, nowSec(), id).run();
  } catch (e) {
    console.error(JSON.stringify({ evt: 'history_write_failed', msg: String(e && e.message).slice(0, 200) }));
  }
}

function parseAnnouncement(body) {
  const title = cleanText(body.title);
  const content = cleanText(body.content);
  if (!title || !content) return { error: '标题与正文均不得为空。' };
  if (title.length > 100 || content.length > 2000) return { error: '通告标题或正文超出长度限制。' };
  const level = String(body.level || '重要通告');
  if (!ANNOUNCEMENT_LEVELS.includes(level)) return { error: '通告级别不在允许范围内。' };
  const isActive = (body.is_active === 0 || body.is_active === false || body.is_active === '0') ? 0 : 1;
  const sortOrder = Math.min(9999, Math.max(0, Math.floor(num(body.sort_order, 100))));
  return { title, content, level, isActive, sortOrder };
}

async function handleAdminRoutes(request, env, path) {
  // [安全补丁] 锁定检查在验令牌之前：锁定期内令牌正确也不放行，失败响应不再成为“猜对与否”的判定器
  const gate = await adminGate(request, env);
  if (gate.resp) return gate.resp;

  const method = request.method;
  // 审计：所有写操作 + 名单/单据类数据读取
  if (method !== 'GET' || path === '/api/admin/applications' || path === '/api/admin/orders') {
    await auditLog(env, request, gate.ipHash, true, '');
  }
  if (method !== 'GET') memCache.clear();

  // 完整统计（含来源、路径、排除统计）仅管理员可见
  if (path === '/api/admin/stats' && method === 'GET') {
    return jsonResp(await cached('stats', 60000, () => buildStats(env)), 200, request, env);
  }
  // 审计日志查询
  if (path === '/api/admin/audit' && method === 'GET') {
    const { results } = await env.DB.prepare(
      `SELECT id, ts, substr(ip_hash, 1, 8) AS ip_tag, country, method, path, ok, detail
       FROM admin_audit ORDER BY id DESC LIMIT 200`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }

  if (path === '/api/admin/verify' && method === 'GET') {
    return jsonResp({ ok: true, message: '令牌校验通过' }, 200, request, env);
  }

  // 模块开关管理
  if (path === '/api/admin/flags' && method === 'GET') {
    const [{ results }, effective] = await Promise.all([
      env.DB.prepare(`SELECT flag_key, enabled, label, description, updated_at FROM feature_flags ORDER BY flag_key ASC`).all(),
      getEffectiveFlags(env, true)
    ]);
    // [安全补丁] 代码里有、但表里没有种子行的开关也列出来，保证每个模块都能在后台关掉
    const known = new Set((results || []).map((r) => r.flag_key));
    const rows = (results || []).concat(
      Object.keys(FLAG_ENV_MAP).filter((k) => !known.has(k)).map((k) => ({ flag_key: k, enabled: 1, label: k, description: '（尚无种子行，默认开启）', updated_at: null }))
    );
    const items = rows.map((r) => {
      const envName = FLAG_ENV_MAP[r.flag_key];
      const envLockedOff = envName && ['false', '0'].includes(String(env[envName] ?? 'true').toLowerCase());
      return { ...r, effective: Boolean(effective[r.flag_key]), env_locked_off: Boolean(envLockedOff) };
    });
    return jsonResp({ items }, 200, request, env);
  }
  const flagMatch = path.match(/^\/api\/admin\/flags\/([a-z0-9_]+)$/);
  if (flagMatch && method === 'PUT') {
    const key = flagMatch[1];
    if (!(key in FLAG_ENV_MAP)) return jsonResp({ error: '未知的功能模块键名。' }, 400, request, env);
    const body = await readJsonBody(request, 1024);
    if (typeof body.enabled !== 'boolean' && body.enabled !== 0 && body.enabled !== 1) {
      return jsonResp({ error: 'enabled 必须为布尔值。' }, 400, request, env);
    }
    const enabled = body.enabled ? 1 : 0;
    const upd = await env.DB.prepare(
      `UPDATE feature_flags SET enabled = ?, updated_at = ? WHERE flag_key = ?`
    ).bind(enabled, nowSec(), key).run();
    // [安全补丁] 原实现在种子行缺失时 UPDATE 影响 0 行却返回成功 → Kill Switch 静默失效；这里补插
    if (!upd.meta?.changes) {
      await env.DB.prepare(
        `INSERT INTO feature_flags (flag_key, enabled, label, description, updated_at) VALUES (?, ?, ?, '', ?)`
      ).bind(key, enabled, key, nowSec()).run();
    }
    flagCache = { data: null, expiresAt: 0 };
    return jsonResp({ ok: true, flag_key: key, enabled: Boolean(enabled) }, 200, request, env);
  }

  // 申办名单
  if (path === '/api/admin/applications' && method === 'GET') {
    const { results } = await env.DB.prepare(
      `SELECT id, apply_no, nickname, channel_type, usage_scenario, network_env, country, created_at
       FROM applications ORDER BY created_at DESC LIMIT 200`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }
  const appMatch = path.match(/^\/api\/admin\/applications\/(\d+)$/);
  if (appMatch && method === 'DELETE') {
    await env.DB.prepare(`DELETE FROM applications WHERE id = ?`).bind(Number(appMatch[1])).run();
    return jsonResp({ ok: true }, 200, request, env);
  }

  // 群众建言
  if (path === '/api/admin/messages' && method === 'GET') {
    const { results } = isPremod(env)
      ? await env.DB.prepare(
        `SELECT id, nickname, content, likes, country, created_at, status FROM messages ORDER BY created_at DESC LIMIT 200`
      ).all()
      : await env.DB.prepare(
        `SELECT id, nickname, content, likes, country, created_at FROM messages ORDER BY created_at DESC LIMIT 200`
      ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }
  const approveMatch = path.match(/^\/api\/admin\/messages\/(\d+)\/approve$/);
  if (approveMatch && method === 'PUT') {
    await env.DB.prepare(`UPDATE messages SET status = 'approved' WHERE id = ?`).bind(Number(approveMatch[1])).run();
    return jsonResp({ ok: true }, 200, request, env);
  }
  const msgMatch = path.match(/^\/api\/admin\/messages\/(\d+)$/);
  if (msgMatch && method === 'DELETE') {
    const id = Number(msgMatch[1]);
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM message_likes WHERE message_id = ?`).bind(id),
      env.DB.prepare(`DELETE FROM messages WHERE id = ?`).bind(id)
    ]);
    return jsonResp({ ok: true }, 200, request, env);
  }

  // 通告管理
  if (path === '/api/admin/announcements' && method === 'GET') {
    const { results } = await env.DB.prepare(
      `SELECT id, title, content, level, is_active, sort_order, updated_at
       FROM announcements ORDER BY sort_order ASC, updated_at DESC`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }
  if (path === '/api/admin/announcements' && method === 'POST') {
    const a = parseAnnouncement(await readJsonBody(request, 8192));
    if (a.error) return jsonResp({ error: a.error }, 400, request, env);
    const res = await env.DB.prepare(
      `INSERT INTO announcements (title, content, level, is_active, sort_order, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(a.title, a.content, a.level, a.isActive, a.sortOrder, nowSec()).run();
    return jsonResp({ ok: true, id: res.meta?.last_row_id }, 201, request, env);
  }
  // 公告变更历史与回滚
  if (path === '/api/admin/announcements/history' && method === 'GET') {
    const { results } = await env.DB.prepare(
      `SELECT id, ann_id, title, content, level, is_active, sort_order, updated_at, op, changed_at
       FROM announcements_history ORDER BY id DESC LIMIT 100`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }
  const restoreMatch = path.match(/^\/api\/admin\/announcements\/history\/(\d+)\/restore$/);
  if (restoreMatch && method === 'POST') {
    const h = await env.DB.prepare(
      `SELECT ann_id, title, content, level, is_active, sort_order FROM announcements_history WHERE id = ?`
    ).bind(Number(restoreMatch[1])).first();
    if (!h) return jsonResp({ error: '未找到该历史版本。' }, 404, request, env);
    await snapshotAnnouncement(env, h.ann_id, 'restore');
    const upd = await env.DB.prepare(
      `UPDATE announcements SET title = ?, content = ?, level = ?, is_active = ?, sort_order = ?, updated_at = ? WHERE id = ?`
    ).bind(h.title, h.content, h.level, h.is_active, h.sort_order, nowSec(), h.ann_id).run();
    if (!upd.meta?.changes) {
      // 原公告已被删除：按历史版本重新插入
      await env.DB.prepare(
        `INSERT INTO announcements (title, content, level, is_active, sort_order, updated_at) VALUES (?, ?, ?, ?, ?, ?)`
      ).bind(h.title, h.content, h.level, h.is_active, h.sort_order, nowSec()).run();
    }
    return jsonResp({ ok: true }, 200, request, env);
  }
  const annMatch = path.match(/^\/api\/admin\/announcements\/(\d+)$/);
  if (annMatch && method === 'PUT') {
    const a = parseAnnouncement(await readJsonBody(request, 8192));
    if (a.error) return jsonResp({ error: a.error }, 400, request, env);
    await snapshotAnnouncement(env, Number(annMatch[1]), 'update');
    const upd = await env.DB.prepare(
      `UPDATE announcements SET title = ?, content = ?, level = ?, is_active = ?, sort_order = ?, updated_at = ? WHERE id = ?`
    ).bind(a.title, a.content, a.level, a.isActive, a.sortOrder, nowSec(), Number(annMatch[1])).run();
    if (!upd.meta?.changes) return jsonResp({ error: '目标通告不存在。' }, 404, request, env);
    return jsonResp({ ok: true }, 200, request, env);
  }
  if (annMatch && method === 'DELETE') {
    await snapshotAnnouncement(env, Number(annMatch[1]), 'delete');
    await env.DB.prepare(`DELETE FROM announcements WHERE id = ?`).bind(Number(annMatch[1])).run();
    return jsonResp({ ok: true }, 200, request, env);
  }

  // 节点调度
  if (path === '/api/admin/nodes' && method === 'GET') {
    const { results } = await env.DB.prepare(
      `SELECT id, node_code, name, region, status, load_pct, note, sort_order, updated_at
       FROM nodes ORDER BY sort_order ASC, id ASC`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }
  if (path === '/api/admin/nodes' && method === 'POST') {
    const body = await readJsonBody(request, 4096);
    const nodeCode = String(body.node_code || '').trim();
    const name = String(body.name || '').trim();
    const region = String(body.region || '').trim();
    const status = ['online', 'busy', 'maintenance', 'offline'].includes(body.status) ? body.status : 'online';
    const loadPct = Math.min(100, Math.max(0, num(body.load_pct, 20)));
    if (!/^[A-Za-z0-9_-]{2,40}$/.test(nodeCode) || name.length > 60 || region.length > 60 || !name || !region) return jsonResp({ error: '节点编码、名称、区域为必填项。' }, 400, request, env);
    const res = await env.DB.prepare(
      `INSERT INTO nodes (node_code, name, region, status, load_pct, note, sort_order, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(nodeCode, name, region, status, loadPct, String(body.note || '').trim().slice(0, 100), num(body.sort_order, 100), nowSec()).run();
    return jsonResp({ ok: true, id: res.meta?.last_row_id }, 201, request, env);
  }
  const nodeMatch = path.match(/^\/api\/admin\/nodes\/(\d+)$/);
  if (nodeMatch && method === 'PUT') {
    const body = await readJsonBody(request, 4096);
    const status = ['online', 'busy', 'maintenance', 'offline'].includes(body.status) ? body.status : 'online';
    const loadPct = Math.min(100, Math.max(0, num(body.load_pct, 20)));
    // [安全补丁] 与新增节点保持同样的长度上限（原 PUT 不限长）
    if (String(body.name || '').trim().length > 60 || String(body.region || '').trim().length > 60) {
      return jsonResp({ error: '节点名称或区域超出长度限制。' }, 400, request, env);
    }
    await env.DB.prepare(
      `UPDATE nodes SET name = COALESCE(NULLIF(?, ''), name), region = COALESCE(NULLIF(?, ''), region),
       status = ?, load_pct = ?, note = ?, sort_order = ?, updated_at = ? WHERE id = ?`
    ).bind(String(body.name || '').trim(), String(body.region || '').trim(), status, loadPct, String(body.note || '').trim().slice(0, 100), num(body.sort_order, 100), nowSec(), Number(nodeMatch[1])).run();
    return jsonResp({ ok: true }, 200, request, env);
  }
  if (nodeMatch && method === 'DELETE') {
    await env.DB.prepare(`DELETE FROM nodes WHERE id = ?`).bind(Number(nodeMatch[1])).run();
    return jsonResp({ ok: true }, 200, request, env);
  }

  // 规费单据
  if (path === '/api/admin/orders' && method === 'GET') {
    const { results } = await env.DB.prepare(
      `SELECT id, order_no, plan_code, plan_name, amount_cents, currency, status, channel, nickname, created_at, paid_at
       FROM orders ORDER BY created_at DESC LIMIT 200`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
  }

  return jsonResp({ error: '未匹配到对应的管理接口。' }, 404, request, env);
}

// ============================================================
// 主路由入口
// ============================================================
const envOn = (v) => ['true', '1', 'on'].includes(String(v ?? '').toLowerCase());

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: buildCorsHeaders(request, env) });
    }

    const path = new URL(request.url).pathname.replace(/\/+$/, '') || '/';
    const isAdminPath = path.startsWith('/api/admin/') || path === '/cleanup';

    try {
      // [安全补丁] 0. 环境变量级硬总闸（不读 D1，D1 额度耗尽或令牌失陷时仍然有效）
      //    LOCKDOWN=true  → 除管理接口外全部 503（前端按“全部模块关闭”降级）
      //    READ_ONLY=true → 公共接口只读，所有写入 503
      if (envOn(env.LOCKDOWN) && !isAdminPath) {
        if (path === '/api/config') {
          const flags = Object.fromEntries(Object.keys(FLAG_ENV_MAP).map((k) => [k, false]));
          return jsonResp({ ok: true, lockdown: true, flags, server_time: nowSec() }, 200, request, env, { 'Cache-Control': 'public, max-age=60' });
        }
        if (path === '/counter.js') {
          return new Response('/* counter paused */', { status: 200, headers: { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=60' } });
        }
        return jsonResp({ ok: false, disabled: true, error: '服务维护中，请稍后再试。' }, 503, request, env, { 'Retry-After': '600' });
      }
      if (envOn(env.READ_ONLY) && !isAdminPath && request.method !== 'GET' && request.method !== 'HEAD') {
        return jsonResp({ ok: false, disabled: true, error: '当前为只读维护模式。' }, 503, request, env, { 'Retry-After': '600' });
      }

      // 1. 计数与统计接口（[安全补丁] /track、/ping 只接受 POST；写入受 track 开关控制）
      if (path === '/counter.js' && request.method === 'GET') return handleCounterJs(request, env);
      if (path === '/track' && request.method === 'POST') {
        if (ctx && Math.random() < 0.01) ctx.waitUntil(runCleanup(env).catch(() => {}));
        return await handleTrack(request, env);
      }
      if (path === '/ping' && request.method === 'POST') return await handlePing(request, env);
      if (path === '/stats' && request.method === 'GET') return await handleStats(request, env);
      if (path === '/cleanup' && request.method === 'POST') return await handleCleanup(request, env);

      // 2. 前端开关配置同步
      if (path === '/api/config' && request.method === 'GET') return await handleGetConfig(request, env);

      // 3. 可开关业务接口
      if (path === '/api/welcome' && request.method === 'GET') {
        return (await guardFlag('welcome', request, env)) || handleWelcome(request, env);
      }
      if (path === '/api/announcements' && request.method === 'GET') {
        return (await guardFlag('announcements', request, env)) || (await handleGetAnnouncements(request, env));
      }
      if (path === '/api/status' && request.method === 'GET') {
        return (await guardFlag('status', request, env)) || (await handleGetStatus(request, env));
      }
      if (path === '/api/applications' && request.method === 'POST') {
        return (await guardFlag('applications', request, env)) || (await handleSubmitApplication(request, env));
      }
      if (path === '/api/messages' && request.method === 'GET') {
        return (await guardFlag('messages', request, env)) || (await handleGetMessages(request, env));
      }
      if (path === '/api/messages' && request.method === 'POST') {
        return (await guardFlag('messages', request, env)) || (await handleCreateMessage(request, env));
      }
      const likeMatch = path.match(/^\/api\/messages\/(\d+)\/like$/);
      if (likeMatch && request.method === 'POST') {
        return (await guardFlag('messages', request, env)) || (await handleLikeMessage(request, env, likeMatch[1]));
      }

      // 4. 预留 0.01 元规费模拟接口
      if (path === '/api/pay/create' && request.method === 'POST') {
        return (await guardFlag('payment_sim', request, env)) || (await handlePayCreate(request, env));
      }
      if (path === '/api/pay/simulate-confirm' && request.method === 'POST') {
        return (await guardFlag('payment_sim', request, env)) || (await handlePaySimulateConfirm(request, env));
      }
      if (path === '/api/pay/query' && request.method === 'GET') {
        return (await guardFlag('payment_sim', request, env)) || (await handlePayQuery(request, env));
      }

      // 5. 管理员路由
      if (path.startsWith('/api/admin/')) return await handleAdminRoutes(request, env, path);

      if (path === '/' || path === '/health') {
        return jsonResp({ service: 'website-counter', status: 'operational', time: nowSec() }, 200, request, env);
      }

      return jsonResp({ error: '请求的服务接口不存在。' }, 404, request, env);
    } catch (err) {
      const code = err && err.message;
      if (err instanceof SyntaxError || code === 'BAD_BODY' || code === 'BAD_FIELD') {
        return jsonResp({ error: '请求报文格式有误。' }, 400, request, env);
      }
      if (code === 'UNSUPPORTED_MEDIA_TYPE') {
        return jsonResp({ error: '仅接受 application/json 请求。' }, 415, request, env);
      }
      if (code === 'PAYLOAD_TOO_LARGE') {
        return jsonResp({ error: '请求数据体积超出限制。' }, 413, request, env);
      }
      // [安全补丁] 对外仍只给通用文案；对内落一条结构化日志（不含令牌、IP 明文、请求体），用 CF-Ray 对账
      console.error(JSON.stringify({
        evt: 'unhandled', path, method: request.method,
        ray: request.headers.get('CF-Ray') || '', msg: String(code).slice(0, 300)
      }));
      return jsonResp({ error: '服务处理异常，请稍后重试。', ref: request.headers.get('CF-Ray') || undefined }, 500, request, env);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runCleanup(env));
  }
};