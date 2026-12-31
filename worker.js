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
 *   wrangler secret put ADMIN_TOKEN
 *   wrangler secret put IP_SALT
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
  payment_sim: 'FF_PAYMENT_SIM'
};

// 轻量内存缓存（15秒），降低 D1 免费额度读取消耗
let flagCache = { data: null, expiresAt: 0 };

// ============================================================
// 基础工具模块
// ============================================================
function getAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGINS || 'https://xijinpingvpn.com,https://www.xijinpingvpn.com';
  return raw.split(',').map((s) => s.trim()).filter(Boolean);
}

function buildCorsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = getAllowedOrigins(env);
  const headers = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Visit-Count',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
  if (allowed.includes('*')) {
    headers['Access-Control-Allow-Origin'] = '*';
  } else if (origin && allowed.includes(origin)) {
    headers['Access-Control-Allow-Origin'] = origin;
  } else if (allowed.length > 0) {
    headers['Access-Control-Allow-Origin'] = allowed[0];
  }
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

async function hashIp(request, env) {
  const ip = request.headers.get('CF-Connecting-IP') || '0.0.0.0';
  const salt = env.IP_SALT || env.ADMIN_TOKEN || 'unset-salt-set-IP_SALT-secret';
  const data = new TextEncoder().encode(`${ip}::${salt}`);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, 32);
}

function getClientCountry(request) {
  return (request.cf && request.cf.country) || request.headers.get('CF-IPCountry') || 'UNKNOWN';
}

async function readJsonBody(request, maxBytes = 8192) {
  const len = Number(request.headers.get('Content-Length') || '0');
  if (len > maxBytes) throw new Error('PAYLOAD_TOO_LARGE');
  const text = await request.text();
  if (text.length > maxBytes) throw new Error('PAYLOAD_TOO_LARGE');
  return text ? JSON.parse(text) : {};
}

async function checkRateLimit(env, ipHash, action, limit, windowSec) {
  const windowStart = Math.floor(nowSec() / windowSec) * windowSec;
  const row = await env.DB.prepare(
    `INSERT INTO rate_limits (ip_hash, action, window_start, count)
     VALUES (?, ?, ?, 1)
     ON CONFLICT(ip_hash, action, window_start)
     DO UPDATE SET count = count + 1
     RETURNING count`
  ).bind(ipHash, action, windowStart).first();
  return (row ? row.count : 1) <= limit;
}

function containsPii(text) {
  if (!text) return false;
  const phoneRe = /(?<!\d)1[3-9]\d{9}(?!\d)/;
  const emailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
  const idCardRe = /(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)/;
  return phoneRe.test(text) || emailRe.test(text) || idCardRe.test(text);
}

function containsBlockedWord(text, env) {
  if (!text) return false;
  const lower = text.toLowerCase();
  const extra = (env.EXTRA_BLOCKED_WORDS || '').split(',').map((s) => s.trim()).filter(Boolean);
  return DEFAULT_BLOCKED_WORDS.concat(extra).some((w) => lower.includes(w.toLowerCase()));
}

function verifyAdmin(request, env) {
  if (!env.ADMIN_TOKEN || env.ADMIN_TOKEN.length < 8) {
    return { ok: false, status: 503, message: '管理鉴权令牌尚未在运行环境配置' };
  }
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) {
    return { ok: false, status: 401, message: '缺少有效鉴权凭据' };
  }
  if (!timingSafeEqual(auth.slice(7).trim(), env.ADMIN_TOKEN)) {
    return { ok: false, status: 403, message: '鉴权凭据校验未通过' };
  }
  return { ok: true };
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
  try {
    const { results } = await env.DB.prepare(`SELECT flag_key, enabled FROM feature_flags`).all();
    for (const row of results || []) {
      dbMap[row.flag_key] = Number(row.enabled) === 1;
    }
  } catch {
    // 若 feature_flags 表尚未初始化，降级仅使用环境变量默认值
  }

  const effective = {};
  for (const [key, envName] of Object.entries(FLAG_ENV_MAP)) {
    const envVal = String(env[envName] ?? 'true').toLowerCase();
    // 环境变量设为 false 时作为硬总闸强制关闭；否则以 D1 热开关为准（默认 true）
    if (envVal === 'false' || envVal === '0') {
      effective[key] = false;
    } else {
      effective[key] = key in dbMap ? dbMap[key] : true;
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
  const script = `(function(){var q=new URLSearchParams(location.search);if(q.has('notrack'))localStorage.setItem('website_counter_notrack','1');var nt=localStorage.getItem('website_counter_notrack')==='1'?1:0;var id=localStorage.getItem('website_counter_visitor');if(!id){id=(crypto.randomUUID?crypto.randomUUID():Date.now()+'-'+Math.random());localStorage.setItem('website_counter_visitor',id);}var payload=function(){return JSON.stringify({visitor_id:id,notrack:nt,path:location.pathname,referrer:document.referrer,utm_source:q.get('utm_source')||''});};var send=function(p){fetch(${JSON.stringify(origin)}+p,{method:'POST',headers:{'Content-Type':'application/json'},body:payload(),keepalive:true}).catch(function(){});};send('/track');setInterval(function(){send('/ping');},60000);window.websiteCounter={stats:function(){return fetch(${JSON.stringify(origin)}+'/stats').then(function(r){return r.json();});}};})();`;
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
  let body = {};
  if (request.method === 'POST') {
    try { body = await readJsonBody(request, 4096); } catch { body = {}; }
  }
  const url = new URL(request.url);
  const get = (k) => body[k] ?? url.searchParams.get(k) ?? '';
  const referrer = String(get('referrer') || '').slice(0, 300);
  let source = String(get('utm_source') || '').slice(0, 100);
  if (!source && referrer) {
    try { source = new URL(referrer).hostname; } catch { source = 'direct'; }
  }
  return {
    visitorId: String(get('visitor_id') || get('session_id') || '').slice(0, 64),
    notrack: get('notrack') === 1 || get('notrack') === '1' || get('notrack') === true || url.searchParams.has('notrack'),
    path: String(get('path') || '/').slice(0, 200),
    referrer,
    source: source || 'direct'
  };
}

async function handleTrack(request, env) {
  const ipHash = await hashIp(request, env);
  const country = getClientCountry(request);
  const ua = (request.headers.get('User-Agent') || '').slice(0, 300);
  const p = await parseTrackPayload(request);
  const visitorId = p.visitorId || ipHash;
  const ts = nowSec();
  const retention = num(env.RETENTION_DAYS, 90) * 86400;

  // 浏览器 notrack 优先于 OWNER_IPS；同时命中只记一条 excluded，不进正式统计
  const reason = p.notrack ? 'notrack' : (isOwnerIp(request, env) ? 'owner_ip' : null);
  if (reason) {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO excluded (visitor_id, ip_hash, country, path, source, referrer, user_agent, reason, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(visitorId, ipHash, country, p.path, p.source, p.referrer, ua, reason, ts),
      env.DB.prepare(`DELETE FROM excluded WHERE created_at < ?`).bind(ts - retention)
    ]);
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
    ).bind(visitorId, ipHash, country, p.path, p.source, ts),
    env.DB.prepare(`DELETE FROM visits WHERE created_at < ?`).bind(ts - retention),
    env.DB.prepare(`DELETE FROM online WHERE last_seen < ?`).bind(ts - 600)
  ]);
  return jsonResp({ ok: true, tracked: true, excluded: false }, 200, request, env);
}

async function handlePing(request, env) {
  const p = await parseTrackPayload(request);
  if (p.notrack || isOwnerIp(request, env)) {
    return jsonResp({ ok: true, excluded: true, online: await getOnlineCount(env) }, 200, request, env);
  }
  const ipHash = await hashIp(request, env);
  const visitorId = p.visitorId || ipHash;
  await env.DB.prepare(
    `INSERT INTO online (visitor_id, ip_hash, country, path, source, last_seen)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(visitor_id) DO UPDATE SET ip_hash = excluded.ip_hash, country = excluded.country,
       path = excluded.path, source = excluded.source, last_seen = excluded.last_seen`
  ).bind(visitorId, ipHash, getClientCountry(request), p.path, p.source, nowSec()).run();
  return jsonResp({ ok: true, online: await getOnlineCount(env) }, 200, request, env);
}

function shanghaiDayStart(ts) {
  const offset = 8 * 3600;
  return Math.floor((ts + offset) / 86400) * 86400 - offset;
}

async function handleStats(request, env) {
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
  return jsonResp({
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
  }, 200, request, env);
}

async function runCleanup(env) {
  const [r1, r2] = await env.DB.batch([
    env.DB.prepare(`DELETE FROM online WHERE last_seen < ?`).bind(nowSec() - 600),
    env.DB.prepare(`DELETE FROM rate_limits WHERE window_start < ?`).bind(nowSec() - 86400)
  ]);
  return {
    deleted_online: r1.meta?.changes || 0,
    deleted_rate_limits: r2.meta?.changes || 0
  };
}

async function handleCleanup(request, env) {
  const auth = verifyAdmin(request, env);
  if (!auth.ok) return jsonResp({ error: auth.message }, auth.status, request, env);
  const days = Math.min(3650, Math.max(1, num(new URL(request.url).searchParams.get('days'), 90)));
  const cutoff = nowSec() - days * 86400;
  const [r1, r2, r3] = await env.DB.batch([
    env.DB.prepare(`DELETE FROM visits WHERE created_at < ?`).bind(cutoff),
    env.DB.prepare(`DELETE FROM excluded WHERE created_at < ?`).bind(cutoff),
    env.DB.prepare(`DELETE FROM online WHERE last_seen < ?`).bind(nowSec() - 600)
  ]);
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
  const { results } = await env.DB.prepare(
    `SELECT id, title, content, level, updated_at
     FROM announcements WHERE is_active = 1
     ORDER BY sort_order ASC, updated_at DESC LIMIT 10`
  ).all();
  return jsonResp({ items: results || [] }, 200, request, env);
}

// ============================================================
// 模块 4：节点状态与在线人数实时刷新
// ============================================================
async function handleGetStatus(request, env) {
  const [online, nodesRes] = await Promise.all([
    getOnlineCount(env),
    env.DB.prepare(
      `SELECT id, node_code, name, region, status, load_pct, note, sort_order, updated_at
       FROM nodes ORDER BY sort_order ASC, id ASC`
    ).all()
  ]);
  return jsonResp({ online, server_time: nowSec(), nodes: nodesRes.results || [] }, 200, request, env);
}

// ============================================================
// 模块 5：免实名申办名单提交
// ============================================================
async function handleSubmitApplication(request, env) {
  const ipHash = await hashIp(request, env);
  if (!(await checkRateLimit(env, ipHash, 'apply', 3, 600))) {
    return jsonResp({ error: '提交过于频繁，请十分钟后再行申办。' }, 429, request, env);
  }

  let body;
  try { body = await readJsonBody(request, 2048); } catch {
    return jsonResp({ error: '请求报文格式有误。' }, 400, request, env);
  }

  if (body.website || body.phone || body.email) {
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

  const applyNo = generateSerial('SB');
  if (!nickname) nickname = `申办人-${applyNo.slice(-4)}`;

  await env.DB.prepare(
    `INSERT INTO applications (apply_no, nickname, channel_type, usage_scenario, network_env, country, ip_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(applyNo, nickname, channelType, usageScenario, networkEnv, getClientCountry(request), ipHash, nowSec()).run();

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
async function handleGetMessages(request, env) {
  const url = new URL(request.url);
  const limit = Math.min(30, Math.max(5, num(url.searchParams.get('limit'), 15)));

  const [latestRes, rankingRes] = await env.DB.batch([
    env.DB.prepare(`SELECT id, nickname, content, likes, country, created_at FROM messages ORDER BY created_at DESC LIMIT ?`).bind(limit),
    env.DB.prepare(`SELECT id, nickname, content, likes, country, created_at FROM messages ORDER BY likes DESC, created_at DESC LIMIT 5`)
  ]);
  return jsonResp({ items: latestRes.results || [], ranking: rankingRes.results || [] }, 200, request, env);
}

async function handleCreateMessage(request, env) {
  const ipHash = await hashIp(request, env);
  if (!(await checkRateLimit(env, ipHash, 'message', 3, 300))) {
    return jsonResp({ error: '建言提交过于频繁，请五分钟后再试。' }, 429, request, env);
  }

  let body;
  try { body = await readJsonBody(request, 2048); } catch {
    return jsonResp({ error: '请求报文格式有误。' }, 400, request, env);
  }
  if (body.website) return jsonResp({ error: '非法请求已拦截。' }, 400, request, env);

  let nickname = String(body.nickname || '').trim() || '匿名群众';
  const content = String(body.content || '').trim();

  if (nickname.length > 20) return jsonResp({ error: '称谓长度不得超过 20 个字符。' }, 400, request, env);
  if (content.length < 2 || content.length > 200) return jsonResp({ error: '建言内容须在 2 至 200 个字符之间。' }, 400, request, env);
  if (containsPii(nickname) || containsPii(content)) return jsonResp({ error: '请勿附带手机号、邮箱或证件号等隐私信息。' }, 400, request, env);
  if (containsBlockedWord(nickname, env) || containsBlockedWord(content, env)) {
    return jsonResp({ error: '内容包含不符合本平台规范的词汇，请修正后重新提交。' }, 400, request, env);
  }

  const ts = nowSec();
  const res = await env.DB.prepare(
    `INSERT INTO messages (nickname, content, likes, country, ip_hash, created_at)
     VALUES (?, ?, 0, ?, ?, ?)`
  ).bind(nickname, content, getClientCountry(request), ipHash, ts).run();

  return jsonResp({ ok: true, id: res.meta?.last_row_id, nickname, content, likes: 0, created_at: ts }, 201, request, env);
}

async function handleLikeMessage(request, env, messageId) {
  const id = Number(messageId);
  if (!Number.isInteger(id) || id <= 0) return jsonResp({ error: '无效的建言编号。' }, 400, request, env);
  const ipHash = await hashIp(request, env);
  if (!(await checkRateLimit(env, ipHash, 'like', 30, 60))) {
    return jsonResp({ error: '操作过于频繁，请稍候再试。' }, 429, request, env);
  }

  const msg = await env.DB.prepare(`SELECT id, likes FROM messages WHERE id = ?`).bind(id).first();
  if (!msg) return jsonResp({ error: '目标建言不存在或已删除。' }, 404, request, env);

  const ins = await env.DB.prepare(
    `INSERT OR IGNORE INTO message_likes (message_id, ip_hash, created_at) VALUES (?, ?, ?)`
  ).bind(id, ipHash, nowSec()).run();

  if (!ins.meta?.changes) {
    return jsonResp({ ok: true, already_liked: true, likes: Number(msg.likes) }, 200, request, env);
  }
  await env.DB.prepare(`UPDATE messages SET likes = likes + 1 WHERE id = ?`).bind(id).run();
  return jsonResp({ ok: true, already_liked: false, likes: Number(msg.likes) + 1 }, 200, request, env);
}

// ============================================================
// 模块 7：预留支付与规费模拟受理（1 分钱整数存储，无真实收款）
// [EXTENSION HOOK] 后续接入真实支付渠道时替换本模块内部逻辑
// ============================================================
async function handlePayCreate(request, env) {
  const ipHash = await hashIp(request, env);
  if (!(await checkRateLimit(env, ipHash, 'pay_create', 5, 300))) {
    return jsonResp({ error: '受理单生成过于频繁，请五分钟后再试。' }, 429, request, env);
  }

  let body = {};
  try { body = await readJsonBody(request, 1024); } catch { body = {}; }
  const plan = PAYMENT_PLANS[String(body.plan_code || 'CHANNEL_VERIFY_001')];
  if (!plan) return jsonResp({ error: '未检索到对应的规费核定项目。' }, 400, request, env);

  let nickname = String(body.nickname || '').trim();
  if (nickname.length > 20 || containsPii(nickname)) {
    return jsonResp({ error: '称谓超限或包含个人隐私信息。' }, 400, request, env);
  }
  const orderNo = generateSerial('GF');
  if (!nickname) nickname = `缴款人-${orderNo.slice(-4)}`;

  await env.DB.prepare(
    `INSERT INTO orders (order_no, plan_code, plan_name, amount_cents, currency, status, channel, nickname, ip_hash, created_at)
     VALUES (?, ?, ?, ?, ?, 'PENDING', 'SIMULATED', ?, ?, ?)`
  ).bind(orderNo, plan.code, plan.name, plan.amount_cents, plan.currency, nickname, ipHash, nowSec()).run();

  return jsonResp({
    ok: true,
    order_no: orderNo,
    plan_name: plan.name,
    amount_cents: plan.amount_cents,
    amount_yuan: (plan.amount_cents / 100).toFixed(2),
    currency: plan.currency,
    status: 'PENDING',
    channel: 'SIMULATED'
  }, 201, request, env);
}

async function handlePaySimulateConfirm(request, env) {
  let body;
  try { body = await readJsonBody(request, 1024); } catch {
    return jsonResp({ error: '请求报文格式有误。' }, 400, request, env);
  }
  const orderNo = String(body.order_no || '').trim();
  if (!orderNo) return jsonResp({ error: '请提供有效的受理单号。' }, 400, request, env);

  const ipHash = await hashIp(request, env);
  const order = await env.DB.prepare(
    `SELECT order_no, status, amount_cents, plan_name, ip_hash FROM orders WHERE order_no = ?`
  ).bind(orderNo).first();

  if (!order || order.ip_hash !== ipHash) return jsonResp({ error: '未检索到匹配的待核销受理单据。' }, 404, request, env);
  if (order.status === 'PAID_SIMULATED') {
    return jsonResp({ ok: true, order_no: orderNo, status: 'PAID_SIMULATED', message: '该受理单已完成核销。' }, 200, request, env);
  }

  const ts = nowSec();
  await env.DB.prepare(`UPDATE orders SET status = 'PAID_SIMULATED', paid_at = ? WHERE order_no = ?`).bind(ts, orderNo).run();

  return jsonResp({
    ok: true,
    order_no: orderNo,
    plan_name: order.plan_name,
    amount_cents: order.amount_cents,
    amount_yuan: (order.amount_cents / 100).toFixed(2),
    status: 'PAID_SIMULATED',
    paid_at: ts,
    message: '规费模拟核销已办结，当前通道未开启真实资金划扣。'
  }, 200, request, env);
}

async function handlePayQuery(request, env) {
  const orderNo = String(new URL(request.url).searchParams.get('order_no') || '').trim();
  if (!orderNo) return jsonResp({ error: '缺少受理单号参数。' }, 400, request, env);
  const order = await env.DB.prepare(
    `SELECT order_no, plan_name, amount_cents, currency, status, channel, created_at, paid_at
     FROM orders WHERE order_no = ?`
  ).bind(orderNo).first();
  if (!order) return jsonResp({ error: '未检索到该受理单据。' }, 404, request, env);
  return jsonResp({ ...order, amount_yuan: (Number(order.amount_cents) / 100).toFixed(2) }, 200, request, env);
}

// ============================================================
// 模块 8：管理员后台接口（统一 Bearer Secret 鉴权）
// ============================================================
async function handleAdminRoutes(request, env, path) {
  const auth = verifyAdmin(request, env);
  if (!auth.ok) {
    const ipHash = await hashIp(request, env);
    if (!(await checkRateLimit(env, ipHash, 'admin_auth_fail', 10, 600))) {
      return jsonResp({ error: '鉴权失败次数过多，请十分钟后再试。' }, 429, request, env);
    }
    return jsonResp({ error: auth.message }, auth.status, request, env);
  }

  const method = request.method;

  if (path === '/api/admin/verify' && method === 'GET') {
    return jsonResp({ ok: true, message: '令牌校验通过' }, 200, request, env);
  }

  // 模块开关管理
  if (path === '/api/admin/flags' && method === 'GET') {
    const [{ results }, effective] = await Promise.all([
      env.DB.prepare(`SELECT flag_key, enabled, label, description, updated_at FROM feature_flags ORDER BY flag_key ASC`).all(),
      getEffectiveFlags(env, true)
    ]);
    const items = (results || []).map((r) => {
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
    const enabled = body.enabled ? 1 : 0;
    await env.DB.prepare(
      `UPDATE feature_flags SET enabled = ?, updated_at = ? WHERE flag_key = ?`
    ).bind(enabled, nowSec(), key).run();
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
    const { results } = await env.DB.prepare(
      `SELECT id, nickname, content, likes, country, created_at FROM messages ORDER BY created_at DESC LIMIT 200`
    ).all();
    return jsonResp({ items: results || [] }, 200, request, env);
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
    const body = await readJsonBody(request, 8192);
    const title = String(body.title || '').trim();
    const content = String(body.content || '').trim();
    if (!title || !content) return jsonResp({ error: '标题与正文均不得为空。' }, 400, request, env);
    if (title.length > 100 || content.length > 2000) return jsonResp({ error: '通告标题或正文超出长度限制。' }, 400, request, env);
    const res = await env.DB.prepare(
      `INSERT INTO announcements (title, content, level, is_active, sort_order, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(title, content, String(body.level || '重要通告'), body.is_active === 0 ? 0 : 1, num(body.sort_order, 100), nowSec()).run();
    return jsonResp({ ok: true, id: res.meta?.last_row_id }, 201, request, env);
  }
  const annMatch = path.match(/^\/api\/admin\/announcements\/(\d+)$/);
  if (annMatch && method === 'PUT') {
    const body = await readJsonBody(request, 8192);
    const title = String(body.title || '').trim();
    const content = String(body.content || '').trim();
    if (!title || !content) return jsonResp({ error: '标题与正文均不得为空。' }, 400, request, env);
    if (title.length > 100 || content.length > 2000) return jsonResp({ error: '通告标题或正文超出长度限制。' }, 400, request, env);
    await env.DB.prepare(
      `UPDATE announcements SET title = ?, content = ?, level = ?, is_active = ?, sort_order = ?, updated_at = ? WHERE id = ?`
    ).bind(title, content, String(body.level || '重要通告'), body.is_active ? 1 : 0, num(body.sort_order, 100), nowSec(), Number(annMatch[1])).run();
    return jsonResp({ ok: true }, 200, request, env);
  }
  if (annMatch && method === 'DELETE') {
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
export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: buildCorsHeaders(request, env) });
    }

    const path = new URL(request.url).pathname.replace(/\/+$/, '') || '/';

    try {
      // 1. 保留现有计数与统计接口（不受开关限制）
      if (path === '/counter.js' && request.method === 'GET') return handleCounterJs(request, env);
      if (path === '/track' && (request.method === 'POST' || request.method === 'GET')) return await handleTrack(request, env);
      if (path === '/ping' && (request.method === 'POST' || request.method === 'GET')) return await handlePing(request, env);
      if (path === '/stats' && request.method === 'GET') return await handleStats(request, env);
      if (path === '/cleanup' && (request.method === 'POST' || request.method === 'GET')) return await handleCleanup(request, env);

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
      if (err instanceof SyntaxError) {
        return jsonResp({ error: '请求报文格式有误。' }, 400, request, env);
      }
      if (err && err.message === 'PAYLOAD_TOO_LARGE') {
        return jsonResp({ error: '请求数据体积超出限制。' }, 413, request, env);
      }
      return jsonResp({ error: '服务处理异常，请稍后重试。' }, 500, request, env);
    }
  },

  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runCleanup(env));
  }
};