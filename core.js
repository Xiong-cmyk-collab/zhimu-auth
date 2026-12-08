/* =====================================================================
 * 智目科技 · 测试组工作台 —— 认证 + API 代理（平台无关核心）
 * =====================================================================
 * 这个模块承担三件事：
 *   1. 登录认证（账号密码 / 游客），会话、单点登录、限时
 *   2. 简易管理后台接口（账号增删改、在线查看、强制下线）
 *   3. 大模型 API 代理 —— ★ 这是最关键的一件：
 *      API Key 存在服务端环境变量里，前端拿不到。
 *      之前 Key 写在前端 config.js 里，base64 拆两段而已、
 *      任何人查看源代码就能拿走，等于把额度公开。
 *
 * 平台无关：本文件不出现任何 Deno / Cloudflare 专有 API，
 * 只吃标准 Web API（Request / Response / crypto / fetch）。
 * 入口见 worker.js（Cloudflare）与 deno/main.js（Deno Deploy）。
 *
 * ★★ 会话为什么改成无状态签名 ★★
 * Deno KV 和 Cloudflare KV 都是**最终一致**（全球 60s 内同步）。
 * 旧版每次请求都去 KV 读 sess:<token>，登录后下一个请求如果被调度
 * 到另一个边缘节点，会话还没同步过去 —— 用户会被莫名其妙踢下线。
 * 现在改成：Cookie 里放 HMAC 签名的无状态令牌，鉴权**零 KV 读取**。
 * KV 只在两处用：
 *   · 登录时查账号
 *   · uid:<用户名> 这条「单点登录指针」，用于强制下线/停用/改密码
 *
 * ★ 最终一致下的作废判据（很关键）
 * 指针记录 uid:<用户名> = { jti, iat, role, enabled }
 * 令牌里也有签发时间 a。
 * 判据是【只有当指针的 iat 比令牌的 a 更新时才作废】：
 *   读到旧指针 → 放过（宁可晚 60s 生效，也不误踢在线用户）
 *   读到新指针 → 作废（真正被顶掉/停用/改密码的，一定生效）
 * 这是「陈旧只可能放宽、绝不放严」的偏置，是最终一致下的正确做法。
 *
 * KV 键设计
 *   user:<userId>        账号 { id, name, pwd, salt, role, enabled, createdAt }
 *   name:<用户名>         → userId（登录时按名字查）
 *   sess:<jti>           会话 { jti, name, role, ip, ua, guest, expAt, loginAt }
 *   ip:<ip>              { token, jti, guest, lastGuestAt }
 *   uid:<用户名>         { token, jti, iat, role, enabled }  ← 单点登录指针
 *   lock:<ip>            登录失败锁定截止时间戳
 * ===================================================================== */

/* ---------- KV 键名转义：用户输入绝不能直接拼进键 ---------- */
const kUser = (id) => `user:${id}`;
const kName = (n) => `name:${encodeURIComponent(String(n).trim().toLowerCase())}`;
const kSess = (jti) => `sess:${jti}`;
const kIp = (ip) => `ip:${encodeURIComponent(ip || 'unknown')}`;
const kUid = (n) => `uid:${encodeURIComponent(String(n).trim().toLowerCase())}`;
const kLock = (ip) => `lock:${encodeURIComponent(ip)}`;
/* ---------- 更新通知的已读位置 ----------
   ★ 为什么必须存服务端：localStorage 是**这台电脑**的。
     换个浏览器、清一次缓存、或者换个 IP 从别处登录，红点就全量回来 ——
     而需求是「已读跟着账号走，只有发了新消息才算未读」。
     存本机等于把这个需求实现成了「已读跟着这台机器走」。
   值 { seen: "<通知 id>", at }；只存「读到哪一条」，未读条数由前端按数组下标算，
   这样加通知、删通知都不用动服务端。 */
const kSeen = (n) => `seen:${encodeURIComponent(String(n).trim().toLowerCase())}`;
/* ★ 被强制下线的 IP：拉黑名单，冷却期内该 IP 登不进来。
   key 是 kick:<ip>，值 { ip, at, until, by, name }，用 TTL 自然过期。
   ★ 只有拿得到真实 IP 时才写这条：Deno Deploy 不下发客户端 IP，所有人
     都记成 unknown，那是全站共享的一个桶，拉黑它等于封掉所有人。 */
const kKick = (ip) => `kick:${encodeURIComponent(ip || 'unknown')}`;
/* ★ 账号级冷却：key 是 kickn:<账号名>，值同 kick。
   拿不到真实 IP 时（unknown）靠这条兜底——否则「强制下线」退化成
   「下次刷新就回来」。IP 和账号双写，任一条生效就拦住。 */
const kKickName = (n) => `kickn:${encodeURIComponent(String(n || '').trim().toLowerCase())}`;
/* ★ 拥有者登录过的 IP：白名单，永不拉黑。
   拥有者换了 IP 登录会自动多登记一条；TTL 与会话一致，
   过期后不再登录就不再豁免（避免永久留后门）。 */
const kOwnerIp = (ip) => `ownerip:${encodeURIComponent(ip)}`;

/** 拿不到真实客户端 IP 时各平台给的都是 'unknown'，那不是「一个 IP」，是「没有 IP」。 */
const isRealIp = (ip) => !!ip && ip !== 'unknown' && ip !== 'UNKNOWN';

/* 「当前在线」的判定窗口。
   ★ sess: 记录只靠 TTL 自然过期（7 天），用户关掉浏览器后记录还在、
   单点登录指针也还对得上 —— 所以以前这个列表其实是
   「持有有效登录令牌的账号」，不是「现在在线的人」。
   表现就是明明有人早就走了，还挂着「剩余 7 天」排在最上面。
   现在加一个轻量心跳（/api/ping），超过这个窗口没心跳的就不算在线。
   取 15 分钟：比前端的 5 分钟心跳宽 3 倍，网络抖一下不会把人踢出列表。 */
const ONLINE_WINDOW_MIN = 15;

/* ★ 写「作废指针」时，i-iat 必须**严格大于**被作废令牌的签发时刻。
   getSession 的作废判据是 (cur.iat > p.a) —— 严格大于，不是大于等于。
   这里原来直接写 Date.now()：只要登录与「踢下线 / 改密码 / 删号」
   落在**同一毫秒**，指针 iat 就会跟令牌的 issuedAt 完全相等，
   判据不成立 → **被作废的令牌继续能用满 7 天**，而接口照样回 200。
   现场表现是「强制下线时灵时不灵」，而且极难复现（Date.now() 只到毫秒）。
   所以凡是抬高指针时间的地方一律过这个函数，下界取已知的最老签发时刻。 */
function bumpIat(earliest) {
  const now = Date.now();
  const floor = (earliest || 0) + 1;      /* 至少要比下界新 1ms */
  return now > floor ? now : floor;
}

const TTL_SESSION = 60 * 60 * 24 * 7;      /* 正常会话 7 天 */
const TTL_GUEST = 8 * 60;                  /* ★ 游客 8 分钟 */
const TTL_GUEST_IP = 6 * 60 * 60;          /* ★ 同 IP 游客冷却 6 小时 */
const KICK_COOLDOWN = 6 * 60 * 60;         /* ★ 被强制下线的 IP 冷却 6 小时 */
const PBKDF2_ITER_DEFAULT = 100000;

/* ---------- 基础工具 ---------- */
/* ★★ 用量探针（2026-11-26 定位 EdgeOne「Cloud Functions 数据传输」用在哪）
   控制台只给**总量**（30 天 8.11 GB ÷ 3382 次执行 = 2.4 MB/次），
   不给拆分明细，靠猜已经猜错过两次（读题库、静态资源都被排除）。
   这里把**每次调用**的三个数字都记下来，跑一批请求就能算出平均：
     rd  = 从 Blob 读了多少字节      wr = 往 Blob 写了多少字节
     out = 响应体多少字节            outN = 响应次数
   由 [[default]].js 在函数入口把增量并进 KV 的 q:stats:bytes，
   用 GET /api/q/admin/bytes 读出来。 */
const Q_STATS = { rd: 0, rdN: 0, wr: 0, wrN: 0, out: 0, outN: 0, calls: 0 };
function qStatsReset() {
  Q_STATS.rd = 0; Q_STATS.rdN = 0; Q_STATS.wr = 0; Q_STATS.wrN = 0;
  Q_STATS.out = 0; Q_STATS.outN = 0; Q_STATS.calls = 0;
}
function qStatsSnapshot() { return Object.assign({}, Q_STATS); }

/* ★ 包一层 KV，把每次读写的字节数记进探针。
   ★ 只包一次（__qwrapped），否则套娃。 */
function qWrapKv(env) {
  if (!env || !env.KV || env.KV.__qwrapped) return env;
  const base = env.KV;
  const w = {
    __qwrapped: true,
    async get(k, o) {
      const v = await base.get(k, o);
      Q_STATS.rdN++;
      Q_STATS.rd += (typeof v === 'string' ? v.length : (v ? 1 : 0));
      return v;
    },
    async put(k, v, o) {
      Q_STATS.wrN++;
      Q_STATS.wr += (typeof v === 'string' ? v.length : 0);
      return base.put(k, v, o);
    },
    async delete(k) { Q_STATS.wrN++; return base.delete(k); },
    async list(o) {
      const r = await base.list(o);
      const ks = (r && r.keys) || [];
      Q_STATS.rdN += ks.length;
      Q_STATS.rd += ks.length * 64;   /* key 名大概这么长 */
      return r;
    },
    _strong: (...a) => (base._strong ? base._strong(...a) : undefined),
    _dead: base._dead,
  };
  return Object.assign({}, env, { KV: w });
}

const json = (obj, status = 200, extra = {}) => {
  const body = JSON.stringify(obj);
  Q_STATS.out += body.length; Q_STATS.outN++;
  return new Response(body, {
    status,
    /* ★ nosniff：API 返的是 JSON，禁止浏览器猜类型。
       静态页面的整套安全头在 edgeone.json 里配（静态和函数是两套响应）。 */
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'X-Content-Type-Options': 'nosniff', ...extra }
  });
};

const fail = (msg, status = 400) => json({ ok: false, error: msg }, status);

/* ★ 客户端 IP。各平台塞的请求头不一样，全都要认。
   ⚠ 2026-11-18 实测：Deno Deploy 这边**一个 IP 请求头都不给**
   （cf-connecting-ip / dpc-connecting-ip / x-forwarded-for 全是空），
   老实现于是永远返回 'unknown' —— 全站共用一个 q:ip:unknown 键，
   「同一 IP 免密」就变成了「谁后登录谁覆盖」，等于没有。
   现在多认几个头，并做形状校验（不像 IP 的值直接丢掉，别把 'for=1.2.3.4'
   这种 RFC 7239 写法或 'unknown' 当成 IP）。 */
const IP_HEADERS = ['cf-connecting-ip', 'dpc-connecting-ip', 'x-forwarded-for',
  'x-real-ip', 'true-client-ip', 'x-client-ip', 'x-forwarded'];
function looksLikeIp(v) {
  if (!v) return false;
  if (/^(unknown|null|undefined|off|none)$/i.test(v)) return false;
  return /^[0-9a-f:.]{3,45}$/i.test(v);
}
function clientIp(req) {
  for (const n of IP_HEADERS) {
    const raw = req.headers.get(n);
    if (!raw) continue;
    const first = String(raw).split(',')[0].trim();
    if (looksLikeIp(first)) return first;
  }
  return 'unknown';
}

/* ---------- 登录限速的「桶」 ----------
 * ★★ 2026-11-26 实测修正（EdgeOne）—— 这条以前写错了，导致限流**从未生效**：
 *   原来是「IP + 账号名」分桶。但 EdgeOne 的 x-forwarded-for 第一个地址是
 *   **边缘节点的出口 IP**，同一个客户端的连续请求会在多个节点之间跳：
 *     43.168.34.113 / 43.146.21.152 / 43.159.77.71 / 43.168.34.51 …
 *   ⇒ 桶键每次都不同 → 失败计数被拆成 N 个桶，每个只记 1 次 → 永远到不了阈值 5
 *   ⇒ 外部安全评估实测「同一账号连错 6 次」全部返回 401，一次都没锁上。
 *   ⇒ 现在**账号级桶一律不含 IP**，只用账号名：
 *      · 同一账号连错 5 次 → 锁这个账号 10 分钟（防手抖、防针对单账号的爆破）
 *      · 别的账号不受影响（不像早前「连坐整个 IP」那样一人手滑全办公室登不进）
 *      · 残留风险：任何人都能对任意账号连错 5 次把它锁 10 分钟（可接受的 DoS，
 *        锁会自己过期；比"账号被撞库"轻得多）
 *   ★ IP 级计数（阈值 30）仍然保留作兜底，但 IP 在 EdgeOne 上不可靠，基本不触发。 */
function lockScope(req, name) {
  const who = encodeURIComponent(String(name || '').trim().toLowerCase());
  return 'acct:' + who;
}

/** 统一允许的来源：站点自己的域名 + 本地开发。
 *  没做白名单的话，任何人拿个网页都能拿你的 token 来调 —— 那登录就白做了。 */function corsOrigin(req, env) {
  const origin = req.headers.get('Origin') || '';
  const allow = (env.ALLOW_ORIGINS || '')
    .split(',').map((s) => s.trim()).filter(Boolean);
  if (allow.indexOf(origin) >= 0) return origin;
  return '';
}

function withCors(req, env, extra = {}) {
  const o = corsOrigin(req, env);
  return {
    'Access-Control-Allow-Origin': o || 'null',
    'Access-Control-Allow-Credentials': 'true',
    'Vary': 'Origin',
    ...extra
  };
}

/* =====================================================================
 * HMAC 签名令牌（无状态会话）
 * ===================================================================== */
function b64uEncode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64uDecode(str) {
  const s = atob(String(str).replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function hmacKey(secret) {
  return crypto.subtle.importKey(
    'raw', new TextEncoder().encode(String(secret)), { name: 'HMAC', hash: 'SHA-256' },
    false, ['sign', 'verify']);
}

/** v2：载荷用 AES-GCM 加密。密钥由 SESSION_SECRET 派生（不用另存一份密钥）。
 *  iv 12 字节随机，GCM 的认证标签自带完整性校验，不需要再挂一层 HMAC。 */
async function aesTokenKey(secret) {
  const raw = new TextEncoder().encode(String(secret) + '|token-v2|aes-gcm');
  const h = await crypto.subtle.digest('SHA-256', raw);
  return crypto.subtle.importKey('raw', h, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** payload（普通对象）→ "v2.<iv>.<密文+标签>"（v2 = 加密，v1 = 明文+签名）
 *
 *  ★ 为什么改：v1 是「Base64(载荷).HMAC」—— 签名有效，但**载荷是明文**，
 *    任何拿到令牌的人都能直接读出用户名、角色、客户端 IP、签发时间。
 *    （2026-11-26 外部安全评估 VULN-06，实测把线上令牌 base64 解开就能看全。）
 *  ★ 兼容性：verifyToken **同时认 v1 和 v2** —— 改版前发的令牌（7 天有效）
 *    继续能用，不会把在线的人踢下线；一周后自然全是 v2。 */
async function makeToken(payload, secret) {
  if (!secret) throw new Error('服务端没有配置 SESSION_SECRET');
  const key = await aesTokenKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const pt = new TextEncoder().encode(JSON.stringify(payload));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, pt));
  return 'v2.' + b64uEncode(iv) + '.' + b64uEncode(ct);
}

/** 验签/解密 + 解析。对不上一律返回 null，绝不「猜」。 */
async function verifyToken(tok, secret) {
  if (!secret || !tok) return null;
  const t = String(tok);

  /* ---- v2：加密令牌 ---- */
  if (t.indexOf('v2.') === 0) {
    const parts = t.split('.');
    if (parts.length !== 3) return null;
    try {
      const key = await aesTokenKey(secret);
      const iv = b64uDecode(parts[1]);
      const ct = b64uDecode(parts[2]);
      const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
      return JSON.parse(new TextDecoder().decode(pt));
    } catch (e) { return null; }
  }

  /* ---- v1：老令牌（Base64 明文 + HMAC 签名），兼容到自然过期 ---- */
  const dot = t.lastIndexOf('.');
  if (dot <= 0) return null;
  const body = t.slice(0, dot);
  const sig = t.slice(dot + 1);
  let ok = false;
  try {
    ok = await crypto.subtle.verify('HMAC', await hmacKey(secret),
      b64uDecode(sig), new TextEncoder().encode(body));
  } catch (e) { return null; }
  if (!ok) return null;
  try {
    return JSON.parse(new TextDecoder().decode(b64uDecode(body)));
  } catch (e) { return null; }
}

/* ---------- 密码哈希：PBKDF2-SHA256 + 每账号独立随机 salt ---------- */
function toHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hashPassword(pwd, saltHex, env) {
  const iter = Number(env && env.PBKDF2_ITER) > 0
    ? Number(env.PBKDF2_ITER) : PBKDF2_ITER_DEFAULT;
  const salt = saltHex
    ? Uint8Array.from(saltHex.match(/.{2}/g).map((h) => parseInt(h, 16)))
    : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(pwd), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, key, 256);
  return { hash: toHex(bits), salt: toHex(salt.buffer) };
}

/** 定长比较，避免按前缀逐字符比较泄露信息 */
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

async function sha256Hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(s)));
  return toHex(d);
}

function token() {
  return (crypto.randomUUID() + crypto.randomUUID()).replace(/-/g, '');
}

function readCookie(req, name) {
  const raw = req.headers.get('Cookie') || '';
  const hit = raw.split(';').map((s) => s.trim())
    .find((s) => s.startsWith(name + '='));
  return hit ? decodeURIComponent(hit.slice(name.length + 1)) : '';
}

/* ★ 必须 SameSite=None。
   站点在 space.mcode.cn、网关在 deno.net —— 这是**跨站**。
   SameSite=Lax 的规则是「跨站子请求既不发送也不存储 Cookie」，
   于是 /api/session 请求到网关时根本没带 Cookie → 401 →
   主页面跳登录页、登录页跳回来 → 无限闪屏。
   None + Secure 是跨站 Cookie 认证的硬性要求（Secure 不能省）。
   因为放开成跨站了，必须配套 CSRF 防护，见 assertSameOrigin()。 */
/* ★ 清 Cookie 的属性必须和当初设置时**完全一致**（Path / Secure / SameSite），
   否则浏览器不认这是同一个 Cookie，Max-Age=0 根本删不掉它。
   我们当初为了跨站用的是 SameSite=None; Secure，删的时候也得原样带上。
   少了 Secure 的症状是：点「退出登录」跳回登录页，登录页一查会话还在，
   又自动跳回工作台 —— 用户看到的就是「退出后又自己进去了」。 */
function clearCookie() {
  return 'ztk=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=None';
}

function setCookie(tk, maxAge) {
  return `ztk=${tk}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=None`;
}

/* ★ CSRF 防护：Cookie 既然允许跨站带了，就必须校验来源。
   带 Origin 头且不在白名单里的写操作一律 403。
   （同站部署时浏览器可能不带 Origin，此时放行 —— 那本来就不是跨站攻击面。） */
function assertSameOrigin(req, env) {
  const origin = req.headers.get('Origin');
  if (!origin) return null;                       /* 同站请求，没有 Origin */
  if (corsOrigin(req, env)) return null;          /* 白名单里的来源 */
  return fail('来源不被允许：' + origin, 403);
}

/* =====================================================================
 * 会话读取：验签（0 次 KV 读）+ 指针校验（1 次 KV 读）
 * ===================================================================== */
async function getSession(req, env) {
  const tk = readCookie(req, 'ztk') || (req.headers.get('X-ZT-Token') || '');
  if (!tk) return null;

  const p = await verifyToken(tk, env.SESSION_SECRET);
  if (!p) return null;
  if (!p.e || Date.now() > p.e) return null;

  const s = {
    token: tk, jti: p.j, uid: null, name: p.n, role: p.r || 'user',
    ip: p.i || 'unknown', guest: !!p.g,
    expAt: p.e, loginAt: p.a, lastSeen: Date.now()
  };

  /* 游客不查 KV：8 分钟短令牌，被顶掉也无所谓 */
  if (p.g) return s;

  /* ★ 单点登录 / 停用 / 改密码：
     只有当指针比令牌「新」才作废 —— 见文件头「最终一致下的作废判据」 */
  const cur = await env.KV.get(kUid(p.n), 'json');
  if (cur && (cur.iat || 0) > (p.a || 0)) {
    if (cur.jti !== p.j) return null;         // 被别处登录顶掉了
    if (cur.enabled === false) return null;   // 账号被停用
    if (cur.role) s.role = cur.role;          // 角色以指针为准（管理员改的）
  }
  return s;
}

function pubUser(name, role = 'user') {
  return { name, role };
}

/* ---------- 登录 ---------- */
async function handleLogin(req, env) {
  let body;
  try { body = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
  const name = String(body.name || '').trim();
  const pwd = String(body.pwd || '');
  const ip = clientIp(req);
  const ua = String(req.headers.get('User-Agent') || '').slice(0, 200);

  if (!name || !pwd) return fail('请填写账号与密码');

  /* ★ 被强制下线的 IP：6 小时内一律登不进来。
     没有这条的话，被踢的人换个浏览器/清个 Cookie 就能立刻回来，
     「强制下线」等于没踢。解除只能由拥有者在管理台手动放行。
     只有拿得到真实 IP 才拦；ip 为 unknown 时这是个全站共享桶，拦它等于拦所有人。 */
  if (isRealIp(ip)) {
    const kicked = await env.KV.get(kKick(ip), 'json');
    if (kicked && Date.now() < (kicked.until || 0)) {
      const mins = Math.max(1, Math.ceil(((kicked.until - Date.now()) / 60000)));
      return json({
        ok: false, error: 'ip_cooldown',
        msg: '本机 IP（' + ip + '）因被强制下线，' + mins + ' 分钟内无法登录。'
          + '若你换了账号仍然如此，说明是同 IP 的其他人被踢了。'
      }, 429);
    }
  }

  /* 暴力破解限速：同一 IP 连续失败 5 次锁 10 分钟
     ★ 2026-11-18：桶不能是全站共享的 'unknown'。
       Deno Deploy 不下发真实客户端 IP（cf-connecting-ip / dpc-connecting-ip /
       x-forwarded-for 全都没有），所有人算出来都是 'unknown' —— 那是个**全站共享桶**：
       一个人输错 5 次密码，**全站所有人 10 分钟都登不进去**
       （用户当场撞上了：登录页又把 429 说成「网关不可用」，他以为平台坏了，越试越多）。
       ⇒ 拿不到真实 IP 时，桶改成「账号名 + 浏览器指纹」：
         同一个账号在同一浏览器上输错 5 次照样锁（防手抖、防针对单账号的爆破），
         但不会连累别的账号、更不会连累同一出口的同事。
       ★ 改完必须重新部署网关才生效（deno deploy），见文件末尾的说明。 */
  const lockKey = kLock(lockScope(req, name));
  const lock = await env.KV.get(lockKey);
  if (lock && Date.now() < Number(lock)) {
    return fail('失败次数过多，请 ' + Math.ceil((lock - Date.now()) / 60000) + ' 分钟后再试', 429);
  }

  const id = await env.KV.get(kName(name), 'json');
  const user = id ? await env.KV.get(kUser(id), 'json') : null;

  if (!user || !user.enabled) {
    /* ★ 2026-12-08 修的 bug：这里原来调的是**答题站**的
       `bumpQFail(env, lockKey, lockIpKey)`，而第三个实参 `lockIpKey`
       在**本作用域根本没有定义**（它只存在于答题站登录函数里）⇒
       ReferenceError ⇒ 整个请求变成 500「服务端出错：lockIpKey is not defined」，
       本该是 401「账号或密码不正确」。
       症状：拿一个不存在的账号名去登录，前端看到 5xx 就显示「网关联系不上」，
       用户以为平台坏了、越试越多。
       ⇒ 工作台自己的失败计数就是下面密码错那条用的 `bumpFail(env, lockKey)`
       （账号级计数，连错 5 次锁 10 分钟），口径统一。
       ★ 回归测试：`D:\Ai\zhimu-studio-work\_test_core_login.mjs`（本地跑，不用起服务）。 */
    await bumpFail(env, lockKey);
    return fail('账号或密码不正确', 401);
  }
  const { hash } = await hashPassword(pwd, user.salt, env);
  if (!safeEqual(hash, user.pwd)) {
    await bumpFail(env, lockKey);
    return fail('账号或密码不正确', 401);
  }

  await env.KV.delete(lockKey);

  /* ★ 账号级冷却：拿不到真实 IP 时这是唯一的拦截手段。
     放在口令校验之后：放前面的话，不带口令的人挨个试就能知道
     「哪些账号正在被踢」，等于开了一个账号状态查询接口。
     拥有者账号豁免——能删这条冷却记录的只有拥有者本人，
     万一记上了就是永久自锁，谁也救不了。 */
  if (user.role !== 'owner') {
    const kickedName = await env.KV.get(kKickName(user.name), 'json');
    if (kickedName && Date.now() < (kickedName.until || 0)) {
      const mins = Math.max(1, Math.ceil(((kickedName.until - Date.now()) / 60000)));
      return json({
        ok: false, error: 'account_cooldown',
        msg: '账号 ' + user.name + ' 因被强制下线，' + mins + ' 分钟内无法登录。'
          + '若你不是本人操作，请联系拥有者。'
      }, 429);
    }
  }

  /* ★ 拥有者登录过的 IP 登记为白名单：这条 IP 永不被拉黑。
     必须放在「同 IP 复用会话」那条捷径之前，否则复用命中时不会走到这里。
     白名单只认「拥有者本人登录」这一件事——别人冒充 owner 账号是没用的，
     因为口令校验在更前面就过了。 */
  if (isRealIp(ip) && user.role === 'owner') {
    await env.KV.put(kOwnerIp(ip), JSON.stringify({
      ip, name: user.name, at: Date.now()
    }), { expirationTtl: TTL_SESSION });
  }

  /* ★ 同 IP 已有「同一个账号」的有效会话 → 直接复用（不必再走一遍会话写入）。
     必须比对账号名：只判断「这个 IP 上有会话」的话，
     共享 IP（办公室/网吧）下任何人输任意账号都会被换成已登录者的身份。

     ★ 还必须确认这条令牌没被作废。verifyToken 只验签名和过期，
       被踢 / 单点登录顶掉的令牌签名照样是好的；不复核 uid 指针的话，
       这里会把一条死令牌递回去 —— 登录显示成功，下一个请求就 401，
       表现就是「怎么都登不进去」，而且换个浏览器也一样。 */
  const ipRec = await env.KV.get(kIp(ip), 'json');
  if (ipRec && ipRec.token && !ipRec.guest && ipRec.name === user.name) {
    const p = await verifyToken(ipRec.token, env.SESSION_SECRET);
    const ptr = p ? await env.KV.get(kUid(user.name), 'json') : null;
    /* 指针缺失也算作废：宁可重新签一个，也别递一条可能已经作废的 */
    const alive = p && !p.g && p.n === user.name && Date.now() < p.e
      && ptr && ptr.jti === p.j && ptr.token === ipRec.token && ptr.token;
    if (alive) {
      return json({
        ok: true, reused: true, user: pubUser(p.n, p.r), token: ipRec.token,
        expireAt: p.e, guest: false
      }, 200, { 'Set-Cookie': setCookie(ipRec.token, TTL_SESSION) });
    }
  }

  /* 新会话 */
  const jti = token();
  const issuedAt = Date.now();
  const expAt = issuedAt + TTL_SESSION * 1000;
  const tk = await makeToken(
    { j: jti, n: user.name, r: user.role, g: 0, e: expAt, a: issuedAt, i: ip },
    env.SESSION_SECRET);

  /* sess: 只给「在线列表」和「强制下线」用，不参与鉴权 */
  await env.KV.put(kSess(jti), JSON.stringify({
    jti, name: user.name, role: user.role, ip, ua,
    guest: false, loginAt: issuedAt, lastSeen: issuedAt, expAt
  }), { expirationTtl: TTL_SESSION });

  /* 单点登录指针。旧 token 无需删除：旧令牌比这条旧，会被判失效。 */
  await env.KV.put(kUid(user.name), JSON.stringify({
    ip, token: tk, jti, iat: issuedAt, role: user.role, enabled: true
  }), { expirationTtl: TTL_SESSION });

  await env.KV.put(kIp(ip), JSON.stringify({
    token: tk, jti, name: user.name, guest: false,
    lastGuestAt: (ipRec || {}).lastGuestAt || 0
  }), { expirationTtl: TTL_SESSION });

  return json({
    ok: true, user: pubUser(user.name, user.role), token: tk, expireAt: expAt, guest: false
  }, 200, { 'Set-Cookie': setCookie(tk, TTL_SESSION) });
}

async function bumpFail(env, lockKey) {
  const k = `fail:${lockKey}`;
  const n = ((Number(await env.KV.get(k)) || 0) + 1);
  await env.KV.put(k, String(n), { expirationTtl: 900 });
  if (n >= 5) {
    await env.KV.put(lockKey, String(Date.now() + 10 * 60000), { expirationTtl: 900 });
    await env.KV.delete(k);
  }
}

/* ---------- 游客登录 ---------- */
async function handleGuest(req, env) {
  const ip = clientIp(req);
  const ipKey = kIp(ip);
  const rec = (await env.KV.get(ipKey, 'json')) || {};

  /* ★ 同 IP 6 小时内只能游客一次 */
  const cd = rec.lastGuestAt || 0;
  const left = 6 * 60 * 60 * 1000 - (Date.now() - cd);
  if (left > 0) {
    return json({
      ok: false, error: 'cooldown',
      msg: '本机 IP 在 ' + (cd ? Math.ceil(left / 60000) : 6 * 60) + ' 分钟内已经用过游客体验，'
        + '每个 IP 每 6 小时只能体验一次。需要的话请用正式账号登录。'
    }, 429);
  }

  const jti = token();
  const issuedAt = Date.now();
  const expAt = issuedAt + TTL_GUEST * 1000;
  const tk = await makeToken(
    { j: jti, n: '游客', r: 'guest', g: 1, e: expAt, a: issuedAt, i: ip },
    env.SESSION_SECRET);

  await env.KV.put(kSess(jti), JSON.stringify({
    jti, name: '游客', role: 'guest', ip,
    ua: String(req.headers.get('User-Agent') || '').slice(0, 200),
    guest: true, loginAt: issuedAt, lastSeen: issuedAt, expAt
  }), { expirationTtl: TTL_GUEST });

  await env.KV.put(ipKey, JSON.stringify({
    token: tk, jti, name: '游客', guest: true, lastGuestAt: issuedAt
  }), { expirationTtl: TTL_GUEST_IP });

  return json({
    ok: true, user: { name: '游客', role: 'guest' }, token: tk,
    expireAt: expAt, guest: true, ttlSeconds: TTL_GUEST
  }, 200, { 'Set-Cookie': setCookie(tk, TTL_GUEST) });
}

async function handleLogout(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const s = await getSession(req, env);
  if (s) {
    await env.KV.delete(kSess(s.jti));
    if (!s.guest) {
      const u = await env.KV.get(kUid(s.name), 'json');
      if (u && u.jti === s.jti) await env.KV.delete(kUid(s.name));
    }
  }
  /* 同 IP 的记忆也要清，否则下次进来会被自动登进去 */
  const ipKey = kIp(clientIp(req));
  const rec = await env.KV.get(ipKey, 'json');
  if (rec && s && rec.token === s.token) {
    await env.KV.put(ipKey, JSON.stringify({
      token: '', guest: false, lastGuestAt: rec.lastGuestAt || 0
    }), { expirationTtl: 60 });
  }
  return json({ ok: true }, 200, { 'Set-Cookie': clearCookie() });
}

/* ---------- 会话查询（前端启动时调；被挤下线时返回 ok:false）---------- */
async function handleSession(req, env) {
  const s = await getSession(req, env);
  if (!s) return json({ ok: false, reason: 'no_session' }, 401);
  return json({
    ok: true, user: pubUser(s.name, s.role),
    guest: !!s.guest, expireAt: s.expAt,
    leftSeconds: Math.max(0, Math.round((s.expAt - Date.now()) / 1000)),
    ip: s.ip
  });
}

/* ---------- 在线心跳 ----------
   ★ 为什么必须有它：sess: 记录只靠 TTL 自然过期（7 天）。
     用户关掉浏览器、页面一关，令牌还在、记录还在、指针也对得上 ——
     于是「当前在线」列出来的其实是「持有有效登录令牌的账号」，
     明明早就下线的人还挂着「剩余 7 天」排在最上面。
   工作台每 5 分钟（仅在页面可见时）打一次这个接口刷新 lastSeen，
   管理台按「多久没心跳」判定在线与否。
   成本：一次 KV 写 + 一个 204，空响应；60 秒内重复调用直接跳过写入。 */
/* ---------- 更新通知的已读位置 ----------
   GET  → 这个账号读到哪一条了
   POST → 标记已读（body { id }）
   ★ 游客不落盘：所有游客共用一个账号名，写进去就等于所有人的已读互相污染。
     这种情况返回 persisted:false，前端退回本机 localStorage —— 游客本来就是
     「用完就走」，已读不跟着走是合理的。 */
async function handleNotifySeen(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const s = await getSession(req, env);
  if (!s) return json({ ok: false, error: 'no_session' }, 401);
  if (Date.now() > s.expAt) return json({ ok: false, error: 'expired' }, 401);

  if (s.guest) return json({ ok: true, seen: '', persisted: false });

  const key = kSeen(s.name);
  if (req.method === 'POST') {
    let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
    /* id 只是「读到哪一条」的标记，不是自由文本，但仍然限长 + 去掉控制字符：
       它要拼进 KV 值的 JSON，存太长或带怪字符会让排查变得很痛苦。 */
    const id = String(b.id == null ? '' : b.id).replace(/[\x00-\x1F]/g, '').slice(0, 40);
    await env.KV.put(key, JSON.stringify({ seen: id, at: Date.now() }));
    return json({ ok: true, seen: id, persisted: true });
  }
  const rec = (await env.KV.get(key, 'json')) || {};
  return json({ ok: true, seen: String(rec.seen || ''), persisted: true });
}

async function handlePing(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const s = await getSession(req, env);
  if (!s) return json({ ok: false, error: 'no_session' }, 401);
  if (Date.now() > s.expAt) return json({ ok: false, error: 'expired' }, 401);
  const key = kSess(s.jti);
  const now = Date.now();
  const rec = (await env.KV.get(key, 'json')) || {
    jti: s.jti, name: s.name, role: s.role, ip: s.ip,
    guest: !!s.guest, loginAt: s.loginAt || now, lastSeen: 0
  };
  /* 防抖动：短时间内的重复心跳不重写，省掉无谓的 KV 写 */
  if (now - (rec.lastSeen || 0) < 60000) return json({ ok: true, skipped: true });
  rec.lastSeen = now;
  rec.expAt = s.expAt;
  await env.KV.put(key, JSON.stringify(rec), { expirationTtl: TTL_SESSION });
  return json({ ok: true, lastSeen: now });
}

/* =====================================================================
 * 答题站专用账号空间（与工作台完全隔离）
 * ---------------------------------------------------------------------
 * ★ 为什么要单独一套：答题站和工作台是两个产品，账号不该互相影响。
 *   共用一张账号表的话，「答题站只留 ZM1 / ZM2 两个管理员」会把
 *   工作台的运维账号一起降级 —— 这是实际踩过的坑，别再改回去。
 * ★ 隔离三件套：
 *   1) KV 键全部加 q: 前缀：账号 / 会话 / 单点指针 / 答题数据各有一套
 *   2) 令牌里带 s:'quiz' 站点标记：两边的令牌互相不认
 *   3) Cookie 用独立名 qztk、请求头用独立头 X-QZ-Token
 * ★ 答题站只有两种角色：admin / user，**没有拥有者**。
 * ===================================================================== */
const qUser = (id) => `q:user:${id}`;
const qName = (n) => `q:name:${encodeURIComponent(String(n).trim().toLowerCase())}`;
const qSess = (jti) => `q:sess:${jti}`;
const qIp = (ip) => `q:ip:${encodeURIComponent(ip || 'unknown')}`;
/* ★ 按**设备**记的免密记录（客户端 localStorage 里的随机 qdid）。
   为什么不能只靠 IP：手机走 4G/5G，运营商 CGNAT 的出口 IP 经常变；
   而 Deno Deploy 干脆连 IP 都给不出来。所以免密改成认「这台设备」。 */
const qDev = (did) => `q:dev:${encodeURIComponent(String(did || '').slice(0, 64))}`;
/* ★ 后端题库：q:qbank —— 判分用的权威题目+标准答案+得分点。
   ★ 判分绝不能信前端传上来的标准答案（能被篡改成满分），所以题目必须存服务端。 */
const Q_QBANK = 'q:qbank';
/* ★ AI 配置：q:aicfg —— {key, base, model}。API Key 只存在服务端，不进仓库。 */
const Q_AICFG = 'q:aicfg';
/* ★ 站内通知：q:notice:<账号名> → 通知数组（新的在前）
   ★ 2026-11-23 用户要求：「个人的通知应该要一直存在，就除非是自己手动删除」
     → ① **不设过期**：Deno KV 的 put 不传 expirationTtl 就是永久保留
       ② 条数上限从 20 提到 100（原来新通知会把最老的挤掉）
       ③ 标已读 / 删通知时都会重写一次（KV 上没有过期时间，所以不会自然消失） */
const qNotice = (name) => `q:notice:${encodeURIComponent(String(name || '').trim().toLowerCase())}`;
const NOTICE_MAX = 100;          /* 最多存多少条（新的在前） */

/* ★★ 2026-11-25 用户铁律：「默认一律不删真人记录」。
 *
 *   下面这几类数据**一律不设过期时间**（put 不传 expirationTtl = 永久保留）：
 *     q:sub:<id>   考试记录（原来 180 天）
 *     q:ai:<sub>:<qid>  AI 判分结果（原来 180 天）
 *     q:state:<name>   错题本 / 最好成绩 / 考试记录索引（原来 365 天）
 *
 *   为什么改：这些 TTL 是当初随手写的，**没有任何人要求它们过期**。
 *   实际上它们只会在「用户自己删考试记录」时才会被清理（core.js 里
 *   有 qSyncAfterExamRemoved / qCleanOrphanBest 跟着删），
 *   留着 TTL 只会让真人记录在没人察觉的时候消失 —— 与铁律直接冲突。
 *
 *   存储成本不用担心：一张答卷记录约 1~2 KB，一年 1000 场也就 2 MB。 */

/* 写通知数组：不设过期（永久保留），并按字节兜底别撑爆 KV 单值 64 KB */
async function qNoticePut(env, key, arr) {
  /* ★ 2026-11-25 修：这里原来写的是 const keep，下面的 keep = keep.slice(...) 其实是
     给常量重新赋值。Deno 里这行只有在通知数组超长（>48 KB）时才会走到，
     所以一直没暴露；EdgeOne Makers 的打包器（esbuild）在**静态检查阶段**
     就把它判成错误，整个构建直接失败。改成 let 即可，行为完全不变。 */
  let keep = arr.slice(0, NOTICE_MAX);
  let s = JSON.stringify(keep);
  while (keep.length > 1 && s.length > 48000) {
    keep = keep.slice(0, keep.length - 1);
    s = JSON.stringify(keep);
  }
  await env.KV.put(key, s);
}
/* ★ 答题站的拥有者：**有且只有这 2 个，固定不可转让**（2026-11-23 用户要求）。
   拥有者 = 管理员的全部权利 + 「把普通用户提升为管理员」这一条。
   通过注册只能成为普通用户 —— 注册处理器里 role 写死 'user'。 */
const QUIZ_OWNERS = ['ZM1', 'ZM2'];
const qUid = (n) => `q:uid:${encodeURIComponent(String(n).trim().toLowerCase())}`;
const qState = (n) => `q:state:${encodeURIComponent(String(n).trim().toLowerCase())}`;
/* ★ 锁按「账号」计，**不再把 IP 拼进键里**。
 *   原因（2026-11-26 实测）：EdgeOne 的 x-forwarded-for 第一个地址是**边缘节点的
 *   出口 IP**，同一个客户端的连续请求会在多个节点之间跳
 *   （43.168.34.113 / 43.146.21.152 / 43.159.77.71 …），
 *   键每次都变 → 失败计数被拆散 → 阈值 5 永远到不了 → **限流形同虚设**
 *   （外部安全评估实测连错 6 次全部 401，一次没锁）。
 *   ⇒ 账号级：同账号错 5 次 → 只锁这个账号 10 分钟（别的账号不受影响）。
 *   ⇒ IP 级计数（30 次）保留作兜底，但 IP 在 EdgeOne 上不可靠，基本不触发。 */
const qLock = (name) =>
  `q:lock:acct:${encodeURIComponent(String(name || '').trim().toLowerCase())}`;
const qLockIp = (ip) => `q:lockip:${encodeURIComponent(ip)}`;
const Q_LOCK_ACCOUNT_MAX = 5;      /* 同账号连续错 5 次 → 锁 10 分钟 */
const Q_LOCK_IP_MAX = 30;          /* 同 IP 跨账号错 30 次 → 锁 30 分钟 */
const Q_REGISTER_PER_HOUR = 30;   /* 单台设备每小时最多注册多少个（见 handleQRegister） */
const Q_REGISTER_PER_HOUR_GLOBAL = 500; /* 全站每小时注册上限（兜底，防换设备批量刷） */
/* ★ 在线判定窗口：5 分钟（原值）。
   2026-11-26 曾临时放宽到 40 分钟（配合把心跳拉到 30 分钟，为了省 EdgeOne 的
   按调用计费配额）。现在后端搬到自建服务器、心跳恢复 60 秒 → 窗口回到 5 分钟。 */
const Q_ONLINE_WINDOW_MIN = 5;

function qSetCookie(tk, maxAge) {
  return `qztk=${tk}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=None`;
}

/** 答题站会话：只认 s==='quiz' 的令牌，读写都用 q: 前缀的键 */
async function getQuizSession(req, env, tokenOverride) {
  /* tokenOverride：会话检查走 POST + form body 时，令牌放在 body 里传过来
     （这样是**简单请求**，浏览器不预检，手机慢网下不会超时）。 */
  const tk = tokenOverride || readCookie(req, 'qztk') || (req.headers.get('X-QZ-Token') || '');
  if (!tk) return null;
  const p = await verifyToken(tk, env.SESSION_SECRET);
  if (!p || p.s !== 'quiz') return null;          /* ★ 站点标记：工作台的令牌这里不认 */
  if (!p.e || Date.now() > p.e) return null;
  const s = {
    token: tk, jti: p.j, name: p.n, role: p.r || 'user',
    ip: p.i || 'unknown', guest: false, expAt: p.e, loginAt: p.a, lastSeen: Date.now()
  };
  const cur = await env.KV.get(qUid(p.n), 'json');
  if (cur) {
    /* 被封禁 / 被删号 → 立刻失效 */
    if (cur.enabled === false) return null;
    if (cur.role) s.role = cur.role;
    /* ★ 不再因为「别处又登录了一次」就把当前会话作废。
       原来这里判 cur.iat > p.a 且 jti 不同就 return null，等于
       「同一账号同时只能在一处登录」—— 手机和电脑互相踢，
       用户要的「7 天不用再输密码」根本落不了地。
       改密码 / 删号 / 封禁 依然立刻踢掉（见 admin users PUT/DELETE 与 qPurgeSessions）。 */
  }
  return s;
}

/** 答题站管理员：admin 或 owner 都算（owner 拥有管理员的全部权利） */
async function isQuizAdmin(req, env) {
  const s = await getQuizSession(req, env);
  if (!s) return null;
  const id = await env.KV.get(qName(s.name), 'json');
  const u = id ? await env.KV.get(qUser(id), 'json') : null;
  return u && u.enabled && (u.role === 'admin' || u.role === 'owner') ? u : null;
}

/** 答题站拥有者：只有 ZM1 / ZM2 */
async function isQuizOwner(req, env) {
  const s = await getQuizSession(req, env);
  if (!s) return null;
  const id = await env.KV.get(qName(s.name), 'json');
  const u = id ? await env.KV.get(qUser(id), 'json') : null;
  return u && u.enabled && u.role === 'owner' ? u : null;
}

/** 是否已经存在拥有者（用来限制 setup 只有拥有者能调） */
async function hasQuizOwner(env) {
  for (const nm of QUIZ_OWNERS) {
    const id = await env.KV.get(qName(nm), 'json');
    if (!id) continue;
    const u = await env.KV.get(qUser(id), 'json');
    if (u && u.enabled && u.role === 'owner') return true;
  }
  return false;
}

async function qIssueSession(env, u, req, did) {
  const ip = clientIp(req);
  const ua = String(req.headers.get('User-Agent') || '').slice(0, 200);
  const jti = token();
  const issuedAt = Date.now();
  const expAt = issuedAt + TTL_SESSION * 1000;
  const tk = await makeToken(
    { j: jti, n: u.name, r: u.role, g: 0, s: 'quiz', e: expAt, a: issuedAt, i: ip },
    env.SESSION_SECRET);
  await env.KV.put(qSess(jti), JSON.stringify({
    jti, name: u.name, role: u.role, ip, ua, guest: false,
    loginAt: issuedAt, lastSeen: issuedAt, expAt
  }), { expirationTtl: TTL_SESSION });
  await env.KV.put(qUid(u.name), JSON.stringify({
    ip, token: tk, jti, iat: issuedAt, role: u.role, enabled: u.enabled !== false
  }), { expirationTtl: TTL_SESSION });
  const ipRec = await env.KV.get(qIp(ip), 'json');
  await env.KV.put(qIp(ip), JSON.stringify({
    token: tk, jti, name: u.name, guest: false,
    /* keep=true 才记这个 —— 之后同 IP 同账号可以直接复用会话，免密进 */
    keep: u.keep !== false,
    lastGuestAt: (ipRec || {}).lastGuestAt || 0
  }), { expirationTtl: TTL_SESSION });
  /* ★ 按设备记一份（免密的主路径）：换 IP、换网络都不影响。
     did 是客户端 localStorage 里的随机串，不是密码也不是隐私。 */
  if (did) {
    if (u.keep !== false) {
      await env.KV.put(qDev(did), JSON.stringify({
        name: u.name, token: tk, jti, at: issuedAt
      }), { expirationTtl: TTL_SESSION });
    } else {
      /* ★ 用户把「保持登录」关了 → 本机的免密记录必须一起清掉。
         不清的话会出现「明明取消了，下次密码留空还是能进」的诡异行为。 */
      await env.KV.delete(qDev(did));
    }
  }
  return { token: tk, expireAt: expAt };
}

/* ---------- AI 配置：KV 优先，其次环境变量 ---------- */
async function qModelConfig(env) {
  let rec = null;
  try { rec = await env.KV.get(Q_AICFG, 'json'); } catch (e) { rec = null; }
  rec = rec || {};
  return {
    key: rec.key || env.MODEL_API_KEY || '',
    /* ★ 默认用**新的** OpenAI 兼容端点：旧的 api.minimax.chat/v1/text/chatcompletion_v2
       已废弃（M2 / abab6.5-chat / MiniMax-Text-01 全部下线），现在报
       "The model X is no longer available"。国内基址 api.minimaxi.com。 */
    base: rec.base || 'https://api.minimaxi.com/v1/chat/completions',
    model: rec.model || 'MiniMax-M3.1-Flash'
  };
}

/* ---------- 填空题：规范化比对 ---------- */
function qNormText(s) {
  /* ★ 注意：原来是 `return String(...).replace(...)` —— 直接 return，
     后面再补归一就是**死代码**（return 之后不执行）。
     现在改成先赋值 t，再做归一，最后 return。 */
  let t = String(s == null ? '' : s)
    .replace(/[\s\u3000]/g, '')                 /* 去掉所有空白（含全角空格） */
    .replace(/[（]/g, '(').replace(/[）]/g, ')')
    .replace(/[，]/g, ',').replace(/[。]/g, '.')
    .replace(/[：]/g, ':').replace(/[；]/g, ';')
    .replace(/[：]/g, ':')
    .replace(/[～]/g, '-').replace(/~/g, '-')
    .replace(/[－—–−]/g, '-')                     /* 各种横线统一 */
    .replace(/[×✕✖]/g, 'x')
    .replace(/[°]/g, '')
    .toLowerCase();
  /* ★ 单位别名：中文单位写法差异（「伏」vs「V」）。
     不归一的话，数值近似分支会因为文字不同而判错。 */
  for (const pair of Q_UNIT_ALIAS) {
    if (t.indexOf(pair[0]) >= 0) t = t.split(pair[0]).join(pair[1]);
  }
  /* ★ 中文数字 → 阿拉伯数字（**整串**是中文数字才转）。
     标准答案写「三」、考生写「3」，以前判错，现在对。 */
  const cn = qCnNum(t);
  if (cn !== null) t = cn;
  return t;
}

/* 中文数字 → 阿拉伯数字。整串是中文数字才转；不是就返回 null。
   「三」→3 「十」→10 「十一」→11 「二十」→20 「三十」→30 */
const Q_CN_DIGIT = { '零': 0, '一': 1, '二': 2, '两': 2, '三': 3, '四': 4, '五': 5, '六': 6, '七': 7, '八': 8, '九': 9 };
const Q_CN_UNIT = { '十': 10, '百': 100, '千': 1000 };
function qCnNum(s) {
  if (!/^[零一二两三四五六七八九十百千]+$/.test(s)) return null;
  let total = 0, section = 0, num = 0;
  for (const ch of s) {
    if (Q_CN_DIGIT[ch] !== undefined) { num = Q_CN_DIGIT[ch]; continue; }
    if (Q_CN_UNIT[ch] !== undefined) { section += (num || 1) * Q_CN_UNIT[ch]; num = 0; continue; }
    return null;
  }
  return String(total + section + num);
}

/* 中文单位 → 英文/符号写法（归一用） */
const Q_UNIT_ALIAS = [
  ['伏特', 'v'], ['伏', 'v'],
  ['瓦特', 'w'], ['瓦', 'w'],
  ['赫兹', 'hz'], ['赫', 'hz'],
  ['毫安', 'ma'], ['安培', 'a'],
  ['欧姆', 'ohm'],
  ['毫米', 'mm'], ['厘米', 'cm'], ['千米', 'km']
];
/* 同义词表：标准答案 → 其它可接受的写法（规范化后比较） */
const Q_ANSWER_ALIAS = {
  'stm32g474ret6': ['stm32g474'],
  '4.75-5.25v': ['4.75-5.25', '4.75~5.25'],
  '4.7-5.2v': ['4.7-5.2', '4.7~5.2'],
  '0.5-1.0m': ['0.5-1.0', '0.5m-1.0m', '0.5-1.0m'],
  '62.70x17.80mm': ['62.7x17.8mm', '62.70x17.80'],
  '4.75-5.25': ['4.75~5.25'],
  'ip65': ['ip65'],
  '±1.2a': ['1.2a', '±1.2'],
  'l1': ['l1'],
  '32': ['32颗']
};
/* 填空题比对。★ 返回 {hit, conf, how}：
   conf = 这次判定的**确定程度**（也就是「这道题的得分有多可靠、要不要人工再看一眼」）
   · 精确匹配 / 同义词命中 → 1.00
   · 数值近似命中　　　　→ 0.95
   · 没命中　　　　　　　→ 0.50（同义词表/写法可能有缺口，值得扫一眼）
   · 考生没填　　　　　　→ 0.80（不是判分不准，是确实没答） */
function qFillMatch(std, user) {
  const a = qNormText(std), b = qNormText(user);
  /* 未作答：系统很确定他没答 → 判 0 分是可靠的，可信度给 1 */
  if (!a || !b) return { hit: false, conf: 1, how: '未作答' };
  if (a === b) return { hit: true, conf: 1, how: '精确匹配' };
  const alias = Q_ANSWER_ALIAS[a];
  if (alias && alias.indexOf(b) >= 0) return { hit: true, conf: 1, how: '同义词命中' };
  /* 数字近似：两边数字个数相同且逐个相对误差 ≤1%
     ★★ 去掉数字后的文字必须**一致或互为后缀** —— 只比数字的话，
       「TELEM1」和「CAN 1」会判成命中（数字都是 1）→ 白送分。
       2026-11-24 实测踩到过：标准答案 TELEM1，考生写 CAN 1，直接拿了满分。
       但也不能要求文字**完全相等**：学生答得啰嗦但意思对很常见
       （标准「PWM数量为16路」→ 答「16路」）→ 放宽成「一方是另一方的后缀」。
       单位写法差异（「伏」vs「V」）在 qNormText 里已归一，不靠这条兜。 */
  const na = a.match(/-?\d+(?:\.\d+)?/g), nb = b.match(/-?\d+(?:\.\d+)?/g);
  if (na && nb && na.length === nb.length && na.length > 0) {
    const ok = na.every(function (x, i) {
      const fx = parseFloat(x), fy = parseFloat(nb[i]);
      if (fx === fy) return true;
      const scale = Math.max(Math.abs(fx), Math.abs(fy));
      return scale > 0 && Math.abs(fx - fy) <= scale * 0.01;
    });
    const stripNum = (x) => x.replace(/-?\d+(?:\.\d+)?/g, '');
    if (ok) {
      const sa = stripNum(a), sb = stripNum(b);
      if (sa === sb) return { hit: true, conf: 0.95, how: '数值近似' };
      /* 表述有省略：标准「PWM数量为16路」vs 考生「16路」→ 去掉数字后
         「pwm数量为路」vs「路」→ 前者是后者的前缀（多的是修饰语）→ 算对。
         但「TELEM1」vs「CAN 1」去掉数字是「telem」vs「can」，互不为后缀 → 仍判错。 */
      if (sa && sb && (sa.endsWith(sb) || sb.endsWith(sa))) {
        return { hit: true, conf: 0.95, how: '数值近似（表述有省略）' };
      }
    }
  }
  return { hit: false, conf: 0.5, how: '不匹配' };
}

/* ---------- 填空题「顺序可打乱」 ---------- */
/* 用户 2026-11-24 提的需求：像「M9N 支持的卫星系统是 ___、___、___ 和 ___」
   这种列举型填空题，考生把答案打乱写（Galileo、GPS、BeiDou、GLONASS）也算对。
   ★ 判据：**题干里相邻两个空之间只允许出现枚举连接词**（、/或/和/与/及），
     且各空的标准答案互不相同 → 这是「列举型」，顺序无意义。
   为什么不能用「有顿号就算」：PMU「6 针线束引脚定义：第 1、2 针是 ___，
   第 3 针是 ___，第 4 针是 ___，第 5、6 针是 ___」也有顿号，
   但每个空都绑死了具体针脚，顺序是有意义的 —— 那种题必须按位置判。
   2026-11-24 实测：三个板块一共 18 道多空填空题，按这个判据
   精确命中 2 道（V6X「通过 ___ 或 ___ 接口」、M9N「支持的卫星系统」），
   其余 16 道（温度范围、尺寸、针脚定义、电流电压…）全部正确排除。 */
const Q_ENUM_SEP = /^[、，,和与及或()（）\s]*(?:以及|或者|或|和|与|及|、)[、，,和与及或()（）\s]*$/;

/* ★★ 2026-11-24 用户补充：**相邻空级**判准。
   原来 qFillOrderFree 是「整题一个开关」：只要有**任何一对**相邻空之间不是
   纯枚举连接词，整道题都退回按位置判。
   用户举的反例（Droneer GCS 第 1 题）：
     「支持的飞控生态包括 ____ 和 ____，并兼容任何使用 ____ 协议通信的自动驾驶仪」
   → 第 1、2 空之间是「和」（可互换），第 2、3 空之间是「，并兼容任何使用」（必须固定）
   → 这是一道**混合题**：前两空要能对调，后一空要按位置。
   原来会被整题判成固定序 → 考生写「PX4 和 ARDUPILOT」就拿不到分。

   现在改成**逐对判断**：qFillFreePairs 返回 free[i]，
   free[i]=true 表示「第 i 空与第 i+1 空之间是纯枚举连接词 → 这一对可以互换」。
   再按 free 边把空切成若干组（连续 free 边连起来的空属于同一组），
   组内做内容完美匹配，组与组之间不乱。 */
function qFillFreePairs(q) {
  const blanks = (q && q.blanks) || [];
  const n = blanks.length;
  if (n < 2) return [];
  const answers = blanks.map(function (b) { return String((b && b.answer) || '').trim(); });
  const stem = String((q && q.stem) || '');
  const parts = stem.split(/_{3,}/);
  if (parts.length - 1 !== n) return new Array(n - 1).fill(false);
  const free = new Array(n - 1).fill(false);
  for (let i = 0; i < n - 1; i++) {
    /* 连接词 → 这一对可互换；
       ★ 且这两个空的标准答案必须**互不相同**（相同的话互换没有意义，
         按位置判的结果也一样，留给按位置判更稳）。 */
    if (Q_ENUM_SEP.test(parts[i + 1]) && answers[i] && answers[i + 1] && answers[i] !== answers[i + 1]) {
      free[i] = true;
    }
  }
  return free;
}

/* 整题是否「完全可乱序」（所有相邻对都是枚举连接词）。
   保留给测试脚本与「整题集合匹配」用；真正的判分走下面的分组匹配。 */
function qFillOrderFree(q) {
  const blanks = (q && q.blanks) || [];
  if (blanks.length < 2) return false;
  const answers = blanks.map(function (b) { return String((b && b.answer) || '').trim(); });
  if (answers.some(function (a) { return !a; })) return false;
  if (new Set(answers).size !== answers.length) return false;
  const free = qFillFreePairs(q);
  if (!free.length) return false;
  for (let i = 0; i < free.length; i++) if (!free[i]) return false;
  return true;
}

/* 按 free 边把空分组：连续 free 边连起来的空属于同一组（组内可任意排列）。
   返回 [[0,1],[2],[3,4],…] 这样的下标数组。 */
function qFillGroups(free) {
  const groups = [];
  if (!free || !free.length) return groups;
  let cur = [0];
  for (let i = 0; i < free.length; i++) {
    if (free[i]) { cur.push(i + 1); }
    else { groups.push(cur); cur = [i + 1]; }
  }
  groups.push(cur);
  return groups;
}

/* 给「顺序可打乱」的填空题做**内容集合匹配**：
   找一组排列，让第 i 个标准答案能对上考生答案里的某一个。
   找不到完美匹配就返回 null（按位置判，该错就错）。
   返回 perm：perm[i] = 第 i 个标准答案对应考生第几个空（-1 = 没配上）。 */
function qFillSetPair(stds, users) {
  const n = stds.length;
  if (users.length !== n) return null;
  const used = new Array(n).fill(false);
  const perm = new Array(n).fill(-1);
  function walk(i) {
    if (i >= n) return true;
    for (let j = 0; j < n; j++) {
      if (used[j]) continue;
      const u = users[j];
      if (!String(u == null ? '' : u).trim()) continue;
      if (!qFillMatch(stds[i], u).hit) continue;
      used[j] = true; perm[i] = j;
      if (walk(i + 1)) return true;
      used[j] = false; perm[i] = -1;
    }
    return false;
  }
  return walk(0) ? perm : null;
}

/* ★★ 分组匹配（2026-11-24 新增）：
   把可乱序的相邻空按 free 边分组，**每组独立**做内容完美匹配；
   某组配不上就只让那一组退回按位置判，**不影响其它组**。

   例（Droneer GCS 第 1 题）：
     标准 [ARDUPILOT, PX4, MAVLink]
     题干「第 1、2 空之间是『和』，第 2、3 空之间是『，并兼容任何使用』」
     → free = [true, false] → 分组 [[0,1],[2]]
     考生 [PX4, ARDUPILOT, MAVLink]
     → 组 [0,1] 配对成功（0→考生1，1→考生0）；组 [2] 按位置，配上 MAVLink
     → 全对 ✅

   返回 perm：perm[i] = 第 i 个标准答案对应考生第几空；-1 = 该空按位置判（没配上）。
   返回 null 表示「没有任何可乱序的组」，调用方直接按位置判。 */
function qFillGroupPerm(q, userVals) {
  const blanks = (q && q.blanks) || [];
  const n = blanks.length;
  if (n < 2) return null;
  const free = qFillFreePairs(q);
  if (!free.some(function (x) { return x; })) return null;
  const groups = qFillGroups(free);
  const stds = blanks.map(function (b) { return b.answer; });
  const perm = new Array(n).fill(-1);
  /* 先按位置判一遍（后面没配上的组就用这个结果） */
  for (let i = 0; i < n; i++) {
    perm[i] = userVals[i] != null && String(userVals[i]).trim() ? i : -1;
  }
  let anyGroup = false;
  for (const g of groups) {
    if (g.length < 2) continue;      /* 单个空固定位置 */
    anyGroup = true;
    const gs = g.map(function (i) { return stds[i]; });
    const gu = g.map(function (i) { return userVals[i]; });
    const p = qFillSetPair(gs, gu);
    if (p) {
      for (let k = 0; k < g.length; k++) perm[g[k]] = g[p[k]];
    } else {
      /* 这组配不上 → 全部退回按位置判（perm 保持原值） */
      for (let k = 0; k < g.length; k++) perm[g[k]] = g[k];
    }
  }
  return anyGroup ? perm : null;
}

/* ★ 填空题**部分分**（2026-11-24 用户要求改的）
   原来：一空没答上就整题 0 分。用户反馈「填两个框错一个就全错不合理」。
   现在：
     · 2 个空：答对 1 个 = 1 分（每空 1 分）
     · 3 个空及以上：每空 0.5 分
     · **全对：给该题满分**（3 空全对也是满分 2 分，不是 1.5）
   例：M9N「卫星系统」4 空，答对 2 个 = 1 分；PMU「引脚定义」4 空，错 1 个 = 1.5 分。 */
function qFillPartialScore(hitCount, blankCount, maxScore) {
  const max = Number(maxScore) || 0;
  if (blankCount <= 0) return 0;
  if (hitCount >= blankCount) return max;          /* 全对给满分 */
  const per = (blankCount === 2) ? 1 : 0.5;         /* 每空分值 */
  return Math.max(0, Math.min(max, hitCount * per));
}

/* ---------- 从模型输出里抠出 JSON ---------- */
function qParseAiJson(raw) {
  let t = String(raw || '');
  /* ★ 兜底：有些模型（如 MiniMax-M3）会先输出一段 <think>…</think> 思考过程，
       JSON 在后面。M3.1-Flash 一般不输出，但统一剥一下更保险。 */
  t = t.replace(/<think[\s\S]*?<\/think>/gi, '');
  const i = t.indexOf('{'), j = t.lastIndexOf('}');
  if (i < 0 || j <= i) return null;
  try { return JSON.parse(t.slice(i, j + 1)); } catch (e) { return null; }
}

/* ---------- 简答题：相似表达本地预判 ---------- */
/* 归一化：去所有空白、全角转半角、去常见标点、转小写。
   「16 路」「16路」「 １６ 路 」归一化后都是「16路」。 */
function qNormMatch(s) {
  return String(s == null ? '' : s)
    .replace(/[\s\u3000]/g, '')
    .replace(/[！-～]/g, function (c) { return String.fromCharCode(c.charCodeAt(0) - 0xFEE0); })
    .replace(/[，。、；：？！“”‘’（）【】《》「」『』,.!?;:"'()\[\]{}<>-]/g, '')
    .toLowerCase();
}

/* 取得分点的核心内容：
   「答出「16 路」」→ 「16 路」
   「能区分出接收机应走 SBUS RC / PPM 输入」→ 原文（没有引号包裹时） */
function qPointCore(t) {
  let s = String(t == null ? '' : t);
  const m = s.match(/[「『\u201c\u201d"\u2018\u2019]([^」』\u201c\u201d"\u2018\u2019]+)[」』\u201c\u201d"\u2018\u2019]/);
  if (m) return m[1];
  s = s.replace(/^\s*(答出|能说出|说出|提到|能区分出|答对)\s*/g, '');
  return s;
}

/* 本地预判：哪些得分点在考生答案里出现了 */
function qLocalPointHits(points, answer) {
  const na = qNormMatch(answer);
  const hits = [];
  if (!na) return hits;
  for (let i = 0; i < points.length; i++) {
    const core = qPointCore(points[i].text);
    const nc = qNormMatch(core);
    if (!nc) continue;
    /* 核心内容整体出现在答案里 → 命中
       （长短都算：长的说明考生基本照写了） */
    if (na.indexOf(nc) >= 0) { hits.push(i); continue; }
    /* 数字 + 单位这种短片段：允许答案里数字和单位挨着出现（去掉空格后即可） */
    const num = nc.match(/^(\d+(?:\.\d+)?)([a-z%\u00b0\u5ea6\u8def\u4e2a\u9488\u7ec4\u53f0\u6b21\u7c92\u6beb\u53f0]+)$/);
    if (num && na.indexOf(num[1] + num[2]) >= 0) { hits.push(i); continue; }
    /* 核心内容里含「数字+单位」且整体就是个短断言
       （如「每组上限 1.2 A」「16 路」「1.2A」）：
       只要答案里出现同样的数字+单位就算命中 —— 写法差异不算差别。
       核心内容长（还夹着别的意思）时不走这条，交给模型判断。 */
    const tok = nc.match(/(\d+(?:\.\d+)?[a-z%\u00b0\u5ea6\u8def\u4e2a\u9488\u7ec4\u53f0\u6b21\u7c92\u6beb\u53f0]+)/);
    if (tok && nc.length <= tok[0].length + 6 && na.indexOf(tok[1]) >= 0) { hits.push(i); continue; }
    /* 纯数字得分点（如「16」）：答案里出现同样数字且上下文含单位词 */
    const pure = nc.match(/^(\d+(?:\.\d+)?)$/);
    if (pure && na.indexOf(pure[1]) >= 0) { hits.push(i); }
  }
  return hits;
}

/* ---------- 简答题 AI 判分 ---------- */
/* ★ 模型只回答「哪些得分点命中了」，**分数由程序按命中累加** ——
   模型就算胡说，也最多错几个点，不会凭空给出 8 分。 */
async function qAiGradeShort(env, q, userAnswer) {
  const points = Array.isArray(q.points) ? q.points : [];
  const max = Number(q.score || 3);
  const answer = String(userAnswer || '').trim();
  if (!points.length) {
    return { score: 0, max: max, hits: [], confidence: 0, reason: '题目没有得分点', needManual: true };
  }
  if (!answer) {
    /* ★ 未作答 = 该题 0 分（与填空题口径统一）。
       可信度给 1：系统很确定他没答，判 0 分是可靠的，不用人工再看。
       graded:false → 整卷可信度不把它算进去（避免一堆没答的题把可信度虚高）。 */
    return { score: 0, max: max, hits: [], confidence: 1, reason: '未作答',
      needManual: false, graded: false };
  }
  const cfg = await qModelConfig(env);
  if (!cfg.key) {
    return { score: 0, max: max, hits: [], confidence: 0,
      reason: '服务端未配置模型密钥', needManual: true, pending: true };
  }
  /* ★ 先本地做一次相似匹配：确定性的命中直接算数，
     不依赖模型判得严不严（模型额度用尽时也不至于白丢分）。 */
  const localHits = qLocalPointHits(points, answer);
  const pl = points.map(function (p, i) {
    return '[' + i + '] ' + p.text + '（' + p.points + ' 分）';
  }).join('\n');
  const prompt = [
    '你是培训考试判分助手。判断「考生答案」是否命中了每一个得分点。',
    '',
    (localHits.length
      ? '【系统预判】以下得分点在考生答案里已按「写法一致即命中」的规则匹配上，请一并算命中：'
        + localHits.map(function (i) { return '[' + i + ']'; }).join(' ') + '\n'
      : ''),
    '【题目】' + q.stem,
    '',
    '【参考答案】' + (q.reference || ''),
    '',
    '【得分点】',
    pl,
    '',
    '【考生答案】' + answer,
    '',
    '只输出一个 JSON 对象，不要任何其它文字，也不要输出思考过程：',
    '{"hits":[命中的得分点编号],"confidence":0到1之间的数,"reason":"一句话理由"}',
    '',
    '判定规则：',
    '1. 只有当考生答案**实质性地表达**了该得分点的内容才算命中；只是出现了相近的词但意思相反，不算命中。',
    '2. 没提到、答非所问、或与得分点无关的得分点，不命中。',
    '3. 允许用不同措辞表达同一个意思。',
    '4. ★ **数字、单位、空格、全半角、大小写、标点的写法差异一律不算差别**：',
    '   得分点写「16 路」，考生写「16路」「PWM 数量为16路」「十六路输出的 PWM 通道共 16 路」都要算命中；',
    '   得分点写「1.2 A」，考生写「1.2A」「每组 1.2 安培」也要算命中。',
    '5. confidence 是你对本次判断的把握程度（0 到 1）。'
  ].join('\n');

  const body = JSON.stringify({
    model: cfg.model,
    messages: [{ role: 'user', content: prompt }],
    temperature: 0.1,
    stream: false
  });
  /* ★ 模型端点会限流（HTTP 429）。一次撞上就整道判 0 分太亏，
     退避重试两次再放弃。等待不占 CPU，墙钟时间无所谓。 */
  const BACKOFF = [1500, 3500];
  let r = null;
  let lastStatus = 0;
  let lastNetDetail = '';
  for (let attempt = 0; attempt <= BACKOFF.length; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, 25000);
    try {
      r = await fetch(cfg.base, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + cfg.key },
        body: body,
        signal: ctrl.signal
      });
    } catch (e) {
      r = null;
      lastStatus = (e && e.name === 'AbortError') ? 'timeout' : 'neterr';
      /* ★ EdgeOne 的 Cloud Functions「数据传输」配额超了，会在**出站链路**上直接拒，
         报错形态是 fetch failed，cause 里带 OUTBOUND_RESTRICTED / egress quota。
         不把这个特征挑出来的话，用户只会看到"网络异常"，
         根本不知道是平台配额问题（跟题库、模型、答案都没关系）。 */
      if (lastStatus === 'neterr') {
        const cz = e && e.cause ? String(e.cause.message || e.cause) : '';
        if (/egress|quota|OUTBOUND_RESTRICTED|PagesLimit/i.test(cz)) {
          lastStatus = 'egress';
          lastNetDetail = cz.slice(0, 160);
        }
      }
    }
    clearTimeout(timer);
    if (r && r.ok) break;
    lastStatus = r ? r.status : lastStatus;
    /* 只有 429 / 5xx 值得重试；4xx 的其它错误重试也没用 */
    if (!(lastStatus === 429 || (typeof lastStatus === 'number' && lastStatus >= 500))) break;
    if (attempt < BACKOFF.length) {
      await new Promise(function (rs) { setTimeout(rs, BACKOFF[attempt]); });
    }
  }
  try {
    if (!r || !r.ok) {
      /* ★ 把模型端的**原话**带出来。429 不一定是「每分钟请求太多」，
         也可能是账号的 Token Plan 额度用尽 —— 管理员看到原话才知道该找谁。 */
      let raw = '';
      if (r) { try { raw = (await r.text()).slice(0, 300); } catch (e) { raw = ''; } }
      let detail = '';
      try {
        const jj = JSON.parse(raw);
        detail = String((jj.error && jj.error.message) || jj.message || '').slice(0, 120);
      } catch (e) { detail = ''; }
      let why;
      if (lastStatus === 429) {
        why = '模型额度用尽或被限流' + (detail ? '：' + detail : '') + ' → 这道题请人工判分';
      } else if (lastStatus === 'timeout') {
        why = '判分超时，请人工判分';
      } else if (lastStatus === 'neterr') {
        why = '网络异常，请人工判分';
      } else if (lastStatus === 'egress') {
        why = '服务器出网被平台限制（EdgeOne Cloud Functions 出站配额已用满），'
          + '不是题目或模型的问题 → 这道题请人工判分'
          + (lastNetDetail ? '（' + lastNetDetail + '）' : '');
      } else {
        why = '模型返回 HTTP ' + lastStatus + (detail ? '：' + detail : '') + ' → 请人工判分';
      }
      return { score: 0, max: max, hits: [], confidence: 0, reason: why,
        needManual: true, pending: true, quotaHit: lastStatus === 429 };
    }
    const j = await r.json();
    const raw = (j.choices && j.choices[0] && j.choices[0].message && j.choices[0].message.content) || '';
    const out = qParseAiJson(raw);
    if (!out || !Array.isArray(out.hits)) {
      return { score: 0, max: max, hits: [], confidence: 0,
        reason: '模型输出无法解析，需人工判分', needManual: true, pending: true };
    }
    /* 只接受合法范围内的编号 */
    const hits = [];
    for (const h of out.hits) {
      const i = parseInt(h, 10);
      if (Number.isInteger(i) && i >= 0 && i < points.length && hits.indexOf(i) < 0) hits.push(i);
    }
    /* ★ 本地相似匹配命中的**并进来**：
       写法差异（16路 / 16 路 / PWM 数量为16路）不该丢分。 */
    for (const i of localHits) {
      if (hits.indexOf(i) < 0) hits.push(i);
    }
    hits.sort(function (a, b) { return a - b; });
    let score = 0;
    for (const i of hits) score += Number(points[i].points || 0);
    score = Math.max(0, Math.min(score, max));
    let conf = parseFloat(out.confidence);
    if (!Number.isFinite(conf)) conf = 0;
    conf = Math.max(0, Math.min(1, conf));
    /* 本地确定性匹配命中了 → 置信度不能低于 0.9（模型说没命中也认） */
    if (localHits.length && conf < 0.9) conf = 0.9;
    /* 可信度低 → 标记出来让管理员重点看 */
    const needManual = conf < 0.6 || (score === 0 && answer.length > 12);
    return {
      score: score, max: max, hits: hits, confidence: Math.round(conf * 100) / 100,
      reason: String(out.reason || '').slice(0, 200),
      needManual: needManual
    };
  } catch (e) {
    const msg = (e && e.name === 'AbortError') ? '判分超时' : ('判分失败：' + ((e && e.message) || e));
    return { score: 0, max: max, hits: [], confidence: 0, reason: msg,
      needManual: true, pending: true };
  }
}

/* 写一条通知。★ 通知写失败**绝不能影响主流程**（封禁/改角色照样要成功）
   who = 动作发起人（不是收件人）。前端用它把正文里的名字高亮。 */
async function qNotify(env, name, type, title, body, link, who) {
  if (!name) return;
  try {
    const key = qNotice(name);
    const arr = (await env.KV.get(key, 'json')) || [];
    arr.unshift({
      id: token().slice(0, 16),
      type: type || 'info',
      title: title || '',
      body: body || '',
      link: link || '',
      who: who || '',
      at: Date.now(),
      read: false
    });
    await qNoticePut(env, key, arr);
  } catch (e) {
    /* 通知写失败就忽略 */
  }
}

/* ---------- 站外邮件（Resend） ----------
   ★ 收件人只有「管理员 / 拥有者」，触发场景**只有一条**：普通用户交卷 → 待复核。
     角色变更、封禁、密码重置、复核完成这些一律只走站内通知，不发邮件。
   ★ 账号被撤销管理身份 / 被停用 / 被删除时，邮箱要同步清空 ——
     不然人都不在了，管理员那边还在收他的考试提醒。 */
const Q_MAIL_FROM_DEFAULT = '产品培训答题库 <no-reply@mail.droneerquestionbank.top>';
const Q_MAIL_API = 'https://api.resend.com/emails';
const Q_REVIEW_URL = 'https://droneerquestionbank.top/#/review';

/* 邮箱格式校验 —— 只挡明显写错的，不做过度校验。 */
function qValidEmail(s) {
  const v = String(s || '').trim();
  if (!v || v.length > 254) return false;
  return /^[^\s@,;:<>()[\]\\"]+@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$/.test(v);
}

/* 查某个账号的角色。查不到返回 ''（**不猜**）。 */
async function qRoleOf(env, name) {
  try {
    const id = await env.KV.get(qName(name), 'json');
    if (!id) return '';
    const u = await env.KV.get(qUser(id), 'json');
    if (!u) return '';
    return u.role || 'user';
  } catch (e) { return ''; }
}

/* 生成「有新的考试待复核」的邮件（主题 + 正文 + HTML 版）。
   ★ 文案是用户 2026-11-25 定的版本，主题行带 AI 建议得分和整体可信度，别自己改。
   ★ HTML 版与纯文本版**逐字一致**，只是排版不同 —— 纯文本邮件更容易被
     收件方（QQ/163）判成垃圾，HTML 版带结构，进收件箱概率高不少。
     两版共用同一份字段，不会走样。 */
function qMailEsc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
function qReviewMail(rec, low) {
  const name = rec.name || '';
  const board = rec.boardName || '';
  const score = rec.finalScore, total = rec.totalScore;
  const confTxt = (rec.confidence == null ? '—' : rec.confidence) + '%';
  /* ★ AI 到底判了几道（未作答的题本地判 0，没过 AI）—— 文案要按实际说，
     不能一句「AI 建议得分」就让人以为 AI 正常工作了。 */
  const aiGraded = qAiGradedCount(rec);
  const shortTotal = rec.shortCount || 0;
  const blankShort = Math.max(0, shortTotal - aiGraded);
  const hasAi = aiGraded > 0;
  const subject = '【产品培训答题库】' + name + ' 提交了「' + board + '」考试，'
    + (hasAi
      ? ('AI 建议得分 ' + score + ' / ' + total + '（整体可信度 ' + confTxt + '），待复核')
      : ('当前得分 ' + score + ' / ' + total + '（本次没有 AI 判分），待复核'));
  const head = !hasAi
    ? '有新的考试待复核（本次没有 AI 判分）'
    : (low
      ? '这场考试的 AI 判分可信度偏低（' + confTxt + '），建议优先复核。'
      : '有新的考试待复核');
  /* 字段表：纯文本和 HTML 都从这里生成，保证两版一致 */
  const rows = [
    ['考生', name],
    ['考试', board],
  ];
  if (hasAi) {
    rows.push(['AI 建议得分', score + ' / ' + total]);
    rows.push(['整体可信度', confTxt]);
    if (shortTotal) {
      rows.push(['其中简答题', shortTotal + ' 道由 AI 判定'
        + (blankShort ? '（' + blankShort + ' 道未作答，按 0 分计）' : '') + '，建议逐题复核']);
    }
  } else {
    rows.push(['当前得分', score + ' / ' + total + '（只包含选择题和填空题）']);
    rows.push(['AI 判分', '本次没有 AI 判分：' + (shortTotal || 0) + ' 道简答题未作答，按 0 分计']);
    rows.push(['整体可信度', '不适用（本次没有 AI 判分题）']);
  }
  rows.push(['提交时间', qFmtClock(rec.at) || '—']);
  /* ★ 2026-11-26：中途退出的次数也写进邮件字段表（退 1 次写 1 次）。 */
  const exitsN = Number(rec.exits) || 0;
  if (exitsN > 0) {
    rows.push(['中途退出', exitsN + ' 次（用时已锁定）']);
  }
  const tail = [
    hasAi
      ? 'AI 给的是初步建议，最终成绩以管理员人工复核为准。'
      : '这次没有 AI 参与判分，得分只包含选择题和填空题，最终成绩以管理员人工复核为准。',
    '请登录答题库处理：',
    Q_REVIEW_URL,
    '—— 产品培训答题库',
  ];

  const text = [head, '']
    .concat(rows.map(r => r[0] + '：' + r[1]))
    .concat(['']).concat(tail).join('\n');

  const TH = 'padding:6px 14px 6px 0;color:#8A93A3;font-size:13px;white-space:nowrap;vertical-align:top;';
  const TD = 'padding:6px 0;color:#1B1F27;font-size:14px;';
  const html = '<div style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,\'Helvetica Neue\',Arial,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;font-size:14px;color:#1B1F27;line-height:1.7;max-width:560px">'
    + '<p style="margin:0 0 14px;font-size:17px;font-weight:600;color:#1B1F27">' + qMailEsc(head) + '</p>'
    + '<table style="border-collapse:collapse;margin:0 0 18px">'
    + rows.map(r => '<tr><td style="' + TH + '">' + qMailEsc(r[0]) + '</td><td style="' + TD + '">' + qMailEsc(r[1]) + '</td></tr>').join('')
    + '</table>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[0]) + '</p>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[1]) + '<br>'
    + '<a href="' + qMailEsc(Q_REVIEW_URL) + '" style="color:#2C62D9;text-decoration:none">' + qMailEsc(Q_REVIEW_URL) + '</a></p>'
    + '<p style="margin:18px 0 0;color:#8A93A3;font-size:13px">' + qMailEsc(tail[3]) + '</p>'
    + '</div>';

  return { subject: subject, text: text, html: html };
}

/* 生成「收通知邮件已关闭」的邮件。
   ★ 取消绑定时**也要发一封** —— 让本人知道"以后不会再收到邮件了"，
     并**写明关闭原因**（本人取消 / 管理员身份被取消 / 账号被停用 / 账号被删除）
     和**操作人**是谁（别人操作时必须让人知道）。
   reason：关闭原因（一句人话）
   operator：操作人账号名
   selfOperated：true = 本人自己点的（本人取消 / 本人删自己的号） */
function qUnbindMail(accountName, email, at, reason, operator, selfOperated) {
  const subject = '【产品培训答题库】收通知邮件已关闭';
  const rows = [
    ['账号', accountName || ''],
    ['原绑定邮箱', email || ''],
    ['关闭时间', qFmtClock(at) || '—'],
    ['关闭原因', reason || ''],
  ];
  if (!selfOperated && operator) rows.push(['操作人', operator]);
  const tail = [
    '从现在起，答题库不会再往这个邮箱发送考试待复核的邮件提醒。',
    '站内通知不受影响 —— 你仍然能在答题库里看到通知。',
    selfOperated
      ? '以后想重新开启，回到答题库 → 管理后台 → 通知设置 填一次邮箱就行：'
      : '如果这不是你本人的操作，请联系拥有者处理。',
    'https://droneerquestionbank.top/#/admin',
    '—— 产品培训答题库',
  ];
  const text = ['收通知邮件已关闭', '']
    .concat(rows.map(r => r[0] + '：' + r[1]))
    .concat(['']).concat(tail).join('\n');

  const TH = 'padding:6px 14px 6px 0;color:#8A93A3;font-size:13px;white-space:nowrap;vertical-align:top;';
  const TD = 'padding:6px 0;color:#1B1F27;font-size:14px;';
  const html = '<div style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,\'Helvetica Neue\',Arial,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;font-size:14px;color:#1B1F27;line-height:1.7;max-width:560px">'
    + '<p style="margin:0 0 14px;font-size:17px;font-weight:600;color:#1B1F27">收通知邮件已关闭</p>'
    + '<table style="border-collapse:collapse;margin:0 0 18px">'
    + rows.map(r => '<tr><td style="' + TH + '">' + qMailEsc(r[0]) + '</td><td style="' + TD + '">' + qMailEsc(r[1]) + '</td></tr>').join('')
    + '</table>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[0]) + '</p>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[1]) + '</p>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[2])
    + (selfOperated ? '<br><a href="' + qMailEsc(tail[3]) + '" style="color:#2C62D9;text-decoration:none">' + qMailEsc(tail[3]) + '</a>' : '')
    + '</p>'
    + '<p style="margin:18px 0 0;color:#8A93A3;font-size:13px">' + qMailEsc(tail[4]) + '</p>'
    + '</div>';

  return { subject: subject, text: text, html: html };
}

/* ★ 这场卷子里，简答题里 **AI 真正判了几道**。
   - 未作答的题：core.js 本地直接判 0 分（graded:false），**根本没经过 AI**；
   - AI 没判出来的（pending）：也不算判了。
   ★ 通知文案必须按这个口径写 ——
     2026-11-26 用户指出：通知里写着「AI 建议得分 2 / 122，整体可信度 100%，
     10 道简答题由 AI 判定」，但那 10 道全是「未作答」，AI 一道都没参与。
     不说实话会让人以为 AI 正常工作、还给出了可信度。 */
function qAiGradedCount(rec) {
  const aiMap = (rec && rec.ai && typeof rec.ai === 'object') ? rec.ai : {};
  let n = 0;
  for (const k of Object.keys(aiMap)) {
    const g = aiMap[k];
    if (!g || g.pending) continue;
    if (g.graded === false) continue;      /* 未作答：本地判 0，没过 AI */
    n++;
  }
  return n;
}

/* 生成「收通知邮箱已绑定成功」的确认邮件。
   ★ 这封信的作用不只是"告诉你成功了" —— 它顺便**验证这个邮箱真的能收到**：
     被 Resend 抑制、进了垃圾箱、发信服务报错，都会在这封信上暴露出来。
     所以文案里特意提示"如果进了垃圾箱就把发件人加白名单"。 */
function qBindMail(accountName, email, at) {
  const subject = '【产品培训答题库】收通知邮箱已绑定成功';
  const rows = [
    ['账号', accountName || ''],
    ['绑定邮箱', email || ''],
    ['绑定时间', qFmtClock(at) || '—'],
  ];
  const tail = [
    '从现在起，有普通用户提交考试需要复核时，答题库会同时给你发一封邮件提醒。',
    '站内通知照常送达，邮件是额外的提醒；「测试」账号交卷的提醒不发邮件。',
    '以后想换邮箱或取消提醒，回到答题库 → 管理后台 → 通知设置 就能改：',
    'https://droneerquestionbank.top/#/admin',
    '如果这封邮件进了垃圾箱，请把发件人 no-reply@mail.droneerquestionbank.top 加进白名单。',
    '—— 产品培训答题库',
  ];
  const text = ['收通知邮箱已绑定成功', '']
    .concat(rows.map(r => r[0] + '：' + r[1]))
    .concat(['']).concat(tail).join('\n');

  const TH = 'padding:6px 14px 6px 0;color:#8A93A3;font-size:13px;white-space:nowrap;vertical-align:top;';
  const TD = 'padding:6px 0;color:#1B1F27;font-size:14px;';
  const html = '<div style="font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,\'Helvetica Neue\',Arial,\'PingFang SC\',\'Microsoft YaHei\',sans-serif;font-size:14px;color:#1B1F27;line-height:1.7;max-width:560px">'
    + '<p style="margin:0 0 14px;font-size:17px;font-weight:600;color:#1B1F27">收通知邮箱已绑定成功</p>'
    + '<table style="border-collapse:collapse;margin:0 0 18px">'
    + rows.map(r => '<tr><td style="' + TH + '">' + qMailEsc(r[0]) + '</td><td style="' + TD + '">' + qMailEsc(r[1]) + '</td></tr>').join('')
    + '</table>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[0]) + '</p>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[1]) + '</p>'
    + '<p style="margin:0 0 6px">' + qMailEsc(tail[2]) + '<br>'
    + '<a href="' + qMailEsc(tail[3]) + '" style="color:#2C62D9;text-decoration:none">' + qMailEsc(tail[3]) + '</a></p>'
    + '<p style="margin:0 0 6px;color:#8A93A3;font-size:13px">' + qMailEsc(tail[4]) + '</p>'
    + '<p style="margin:18px 0 0;color:#8A93A3;font-size:13px">' + qMailEsc(tail[5]) + '</p>'
    + '</div>';

  return { subject: subject, text: text, html: html };
}

/* 给**一个**地址发一封邮件。返回 { sent, error }，**不抛异常**。
   ★ 被 Resend 抑制的地址在这里直接拦掉 —— 发过去也是白发
     （API 返 200 但邮件根本不投递，还不给退信）。 */
async function qSendMail(env, to, mail) {
  try {
    const key = String((env && env.RESEND_API_KEY) || '').trim();
    if (!key) return { sent: false, error: '服务端未配置邮件服务' };
    const addr = String(to || '').trim();
    if (!qValidEmail(addr)) return { sent: false, error: '邮箱格式不对' };
    const suppressed = await qResendSuppressed(env);
    if (suppressed.indexOf(addr.toLowerCase()) >= 0) {
      return { sent: false, error: '该邮箱在 Resend 抑制名单里，邮件发不出去' };
    }
    const from = String((env && env.RESEND_FROM) || '').trim() || Q_MAIL_FROM_DEFAULT;
    const res = await fetch(Q_MAIL_API, {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + key, 'Content-Type': 'application/json' },
      body: JSON.stringify({ from: from, to: [addr], subject: mail.subject, text: mail.text, html: mail.html }),
    });
    if (!res.ok) {
      const detail = String(await res.text()).slice(0, 300);
      console.log('[mail] 发送失败 ' + res.status + ' ' + detail);
      return { sent: false, error: '邮件服务返回 ' + res.status };
    }
    console.log('[mail] 已发送 → ' + addr + '（' + mail.subject + '）');
    return { sent: true, error: '' };
  } catch (e) {
    console.log('[mail] 发送异常：' + String((e && e.message) || e));
    return { sent: false, error: String((e && e.message) || e) };
  }
}

/* 把邮件发给所有「填了邮箱的管理员 / 拥有者」。
   ★ 整个函数自带 try/catch：邮件发不出去**绝不能**影响判分主流程。 */
async function qMailAdmins(env, mail) {
  try {
    const key = String((env && env.RESEND_API_KEY) || '').trim();
    if (!key) { console.log('[mail] 未配置 RESEND_API_KEY，跳过站外邮件'); return { skipped: true }; }
    const list = await env.KV.list({ prefix: 'q:user:' });
    const targets = [];
    for (const k of list.keys) {
      const u = await env.KV.get(k.name, 'json');
      if (!u || u.enabled === false) continue;
      if (u.role !== 'admin' && u.role !== 'owner') continue;
      if (!qValidEmail(u.email)) continue;
      targets.push(String(u.email).trim());
    }
    if (!targets.length) { console.log('[mail] 没有管理员填邮箱，跳过'); return { sent: 0, targets: 0 }; }
    /* ★ 被 Resend 抑制的地址直接跳过 —— 发过去也是白发（API 返 200 但不投递） */
    const suppressed = await qResendSuppressed(env);
    const live = targets.filter(t => suppressed.indexOf(t.toLowerCase()) < 0);
    if (suppressed.length) {
      console.log('[mail] 抑制名单：' + suppressed.join(', ') + '（这些地址发不出去）');
    }
    if (!live.length) { console.log('[mail] 收件人全被抑制，跳过'); return { sent: 0, targets: targets.length, suppressed: suppressed.length }; }
    let sent = 0, failed = 0;
    for (const to of live) {
      const r = await qSendMail(env, to, mail);
      if (r.sent) sent++; else failed++;
    }
    console.log('[mail] 发送完成：成功 ' + sent + ' 失败 ' + failed);
    return { sent: sent, failed: failed, targets: targets.length };
  } catch (e) {
    console.log('[mail] 邮件流程异常（不影响判分）：' + String((e && e.message) || e));
    return { error: String((e && e.message) || e) };
  }
}

/* 查 Resend 的**抑制名单**。
   ★ 为什么必须有这个：收件人一旦进了抑制名单，Resend 的 API **照样返回 200**，
     但邮件根本不会投递（last_event = suppressed），也没有退信。
     不主动查的话，管理员会以为「邮件发出去了」，其实一封都没到。
     （2026-11-25 实测：2238717434@qq.com 早在 10-08 就被手动加进抑制名单，
      站点一直"发成功"，用户却一封都没收到。） */
let _qSuppCache = { at: 0, list: null };
async function qResendSuppressed(env) {
  const key = String((env && env.RESEND_API_KEY) || '').trim();
  if (!key) return [];
  const now = Date.now();
  if (_qSuppCache.list && (now - _qSuppCache.at) < 600000) return _qSuppCache.list;
  try {
    const res = await fetch('https://api.resend.com/suppressions', { headers: { 'Authorization': 'Bearer ' + key } });
    if (!res.ok) return [];
    const j = await res.json();
    const list = Array.isArray(j && j.data) ? j.data : [];
    const emails = list.map(x => String((x && x.email) || '').toLowerCase()).filter(Boolean);
    _qSuppCache = { at: now, list: emails };
    return emails;
  } catch (e) { return []; }
}

/* 查 Resend 账号里已用的发件域名（管理后台显示「发件域名 1/3」用）。
   ★ 查不到就返回 null，前端显示「未配置」——**不要瞎编数字**。 */
let _qDomainCache = { at: 0, data: null };
async function qResendDomains(env) {
  const key = String((env && env.RESEND_API_KEY) || '').trim();
  if (!key) return null;
  const now = Date.now();
  if (_qDomainCache.data && (now - _qDomainCache.at) < 600000) return _qDomainCache.data;
  try {
    const res = await fetch('https://api.resend.com/domains', { headers: { 'Authorization': 'Bearer ' + key } });
    if (!res.ok) return null;
    const j = await res.json();
    const list = Array.isArray(j && j.data) ? j.data : [];
    const out = { used: list.length, limit: 3, items: list.map(d => ({ name: d.name, status: d.status })) };
    _qDomainCache = { at: now, data: out };
    return out;
  } catch (e) { return null; }
}

/* 把时间戳格式成「11-24 16:02」这种能直接塞进通知正文的样子。
   ★ Deno Deploy 跑在 UTC，国内用户看服务器本地时间会差 8 小时，
     所以这里**显式按 UTC+8** 换算，不依赖部署环境的时区设置。 */
function qFmtClock(ts) {
  const n = Number(ts);
  if (!Number.isFinite(n) || n <= 0) return '';
  const d = new Date(n + 8 * 60 * 60 * 1000);   /* 先偏移成 UTC+8 的"墙上时间" */
  const p = function (x) { return String(x).padStart(2, '0'); };
  return p(d.getUTCMonth() + 1) + '-' + p(d.getUTCDate()) + ' ' + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes());
}

/* ---------- 题库存取（gzip + base64 + 分块） ----------
   ★ Deno KV 单个 value 上限 64 KiB，100 题 × 2 板块的题库 JSON 有 ~190 KB，
     直接存会报 "Value too large (max 65536 bytes)"。
     所以：gzip → base64 → 分块（每块 56 KB）写到 q:qbank:c0/c1/…，
     头信息（块数、编码）写在 q:qbank，读取时拼回来解压。 */
const Q_QBANK_CHUNK = 'q:qbank:c';
const Q_QBANK_CHUNK_SIZE = 56000;

async function qGzipB64(text) {
  const bytes = new TextEncoder().encode(text);
  const cs = new CompressionStream('gzip');
  const w = cs.writable.getWriter();
  w.write(bytes);
  w.close();
  const buf = new Uint8Array(await new Response(cs.readable).arrayBuffer());
  let s = '';
  for (let i = 0; i < buf.length; i += 0x8000) {
    s += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
  }
  return btoa(s);
}
async function qGunzipB64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const ds = new DecompressionStream('gzip');
  const w = ds.writable.getWriter();
  w.write(bytes);
  w.close();
  const out = await new Response(ds.readable).arrayBuffer();
  return new TextDecoder().decode(out);
}

/* ---------- 交卷 / 判分 / 复核 ---------- */
/* ★ 每道简答题的 AI 判定写**独立 key**。
   为什么不能都塞在同一条考试记录里：grade-one 是「读整条 → 改一个字段 → 整条写回」，
   并发时后写的会把先写的覆盖掉（KV 没有事务，最后写赢）。
   实测过：一场 10 道简答的考试，最后有 5 道判定丢失、显示「待判」。
   拆成独立 key 之后互不干扰。 */
/* ★ AI 判定用**独立前缀** q:ai: ——
   原来用 q:sub:<id>:ai:<qid>，和考试记录 `q:sub:<id>` 前缀一样，
   于是 list({prefix:'q:sub:'}) 会把几千个 AI 判定 key 全拉出来，
   串行 get 下来直接超时 → 「待复核」列表空白/很慢。 */
const qAiKey = (subId, qid) => 'q:ai:' + subId + ':' + qid;

/* 把一次考试里所有简答题的 AI 判定读出来。
   真源 = 独立 key；老的 rec.ai 只作兜底（兼容历史记录）。 */
async function qGatherAi(env, subId, qids, fallback) {
  const out = {};
  for (const qid of qids) {
    let g = null;
    try { g = await env.KV.get(qAiKey(subId, qid), 'json'); } catch (e) { g = null; }
    if (!g && fallback && fallback[qid]) g = fallback[qid];
    if (g) out[qid] = g;
  }
  return out;
}
/* ★ 题库进程内缓存：题库是 gzip 分块存的，每次读都要拉 4 个 KV 块再解压，
   复核详情页一次要读好几遍（列表、判分、详情），没有缓存要等 3~5 秒。
   60 秒过期，写题库时立刻失效。
   ★ 2026-11-25 额度优化：60 秒 → 300 秒。
     Deno Deploy 免费版 KV 读上限 45 万/月，题库每次缓存失效都要 3 次 KV 读 + 解压 538KB。
     题库一天也改不了几次，5 分钟缓存完全够用，KV 读直接降到 1/5。 */
let Q_QBANK_CACHE = null;
const Q_QBANK_CACHE_MS = 300000;

async function qLoadQbank(env) {
  const now = Date.now();
  if (Q_QBANK_CACHE && (now - Q_QBANK_CACHE.at) < Q_QBANK_CACHE_MS) {
    return Q_QBANK_CACHE.rec;
  }
  let head = null;
  try { head = await env.KV.get(Q_QBANK, 'json'); } catch (e) { head = null; }
  if (!head || !head.chunks) return null;
  let raw = '';
  for (let i = 0; i < head.chunks; i++) {
    let c = null;
    try { c = await env.KV.get(Q_QBANK_CHUNK + i); } catch (e) { c = null; }
    if (c == null) return null;
    raw += c;
  }
  let text;
  try {
    text = (head.codec === 'gz64') ? await qGunzipB64(raw) : raw;
  } catch (e) { return null; }
  try {
    const rec = JSON.parse(text);
    if (rec && rec.boards) {
      Q_QBANK_CACHE = { at: now, rec: rec };
      return rec;
    }
    return null;
  } catch (e) { return null; }
}
/* ---------- 题目快照（省 EdgeOne 出站配额的关键） ----------
   ★ 为什么要有这个：
     以前每次需要题目，都从 Blob 重拉**整份题库**（gzip 分块，~2.4 MB）。
     EdgeOne Cloud Functions 实例不常驻 → core.js 里那个 300 秒的进程内缓存
     几乎不命中 → **判一道题拉一次**，一场 10 道简答题 = 11 次 ≈ 26 MB。
     30 天下来 Cloud Functions 数据传输冲到 8 GB，超过免费版 5 GB 配额 →
     平台在出站链路上直接掐（OUTBOUND_RESTRICTED），AI 判分和站外邮件全废。
   ★ 怎么解决：
     交卷时把「这道卷子用到的题目」压缩后写进考试记录（q:sub:<id>），
     之后判一题 / 结算 / 复核 / 错题回看都只读这条记录（几十 KB），
     不再拉整份题库。一场考试从 11 次降到 1 次。
   ★ 老记录没有快照 → 自动回退去读题库，行为完全不变。 */
const Q_SNAP_V = 1;
async function qMakeSnap(items, qb) {
  const arr = items.map(function (it) {
    const q = it.q || {};
    return {
      id: q.id, b: it.boardId, t: q.type, s: it.score,
      /* ★ 板块显示名也存进来（系列考试里每道题要标「XX产品·YY板块」）——
         这样复核页/明细页不用再拉题库算名字。 */
      l: qb ? qBoardLabel(qb, qFindBoard(qb, it.boardId)) : '',
      q: {
        id: q.id, no: q.no, type: q.type, category: q.category, stem: q.stem,
        options: q.options, blanks: q.blanks, blankCount: q.blankCount,
        answer: q.answer, answerText: q.answerText, explanation: q.explanation,
        points: q.points, reference: q.reference, score: q.score,
        source: q.source, seq: q.seq
      }
    };
  });
  try {
    return { v: Q_SNAP_V, e: 'gz64', d: await qGzipB64(JSON.stringify(arr)) };
  } catch (e) {
    return { v: Q_SNAP_V, e: 'raw', d: JSON.stringify(arr) };
  }
}
async function qReadSnap(rec) {
  if (!rec || !rec.snap) return null;
  const s = rec.snap;
  try {
    const txt = (s.e === 'raw') ? String(s.d) : await qGunzipB64(String(s.d));
    const arr = JSON.parse(txt);
    if (Array.isArray(arr) && arr.length) return arr;
  } catch (e) { /* 快照坏了 → 回退读题库 */ }
  return null;
}
/* ★ 取一份卷子的题目清单：**优先用快照**，老记录才回退去拉整份题库。
   返回 [{ q, score, boardId, id, type }]，跟老的 qRecItems 形状一致。 */
async function qPaperItems(env, rec) {
  const snap = await qReadSnap(rec);
  if (snap) {
    return snap.map(function (it) {
      return { q: it.q, score: it.s, boardId: it.b, id: it.id, type: it.t, label: it.l || '' };
    });
  }
  const qb = await qLoadQbank(env);
  if (!qb) return null;
  return qRecItems(rec, qb).map(function (it) {
    return {
      q: it.q, score: it.score, boardId: it.boardId, id: it.q.id, type: it.q.type,
      label: qBoardLabel(qb, qFindBoard(qb, it.boardId)),
    };
  });
}

/* ---------- 账号 → 考试记录 的索引 ----------
   key = q:subof:<账号名>:<subId> → subId
   ★ 为什么要有这个：
     删账号时必须**连带删掉他的考试记录**。不删的话，待复核列表里会留下一堆
     「账号已不存在」的幽灵记录 —— 管理员点进去能改分，但成绩写不回任何人
     （账号都没了），纯垃圾。
     而 q:sub:<subId> 的 key 里没有账号名，只能靠这个索引**按前缀找**，
     不用把每条记录的内容都读一遍。 */
const Q_SUBOF = 'q:subof:';
function qSubOfKey(name, subId) {
  return Q_SUBOF + encodeURIComponent(String(name || '')) + ':' + subId;
}

/* 找出某个账号名下的全部考试记录 id。
   优先走索引；老数据没有索引时全量扫一遍 q:sub: 兜底。
   ★★ 2026-11-26 修（删账号没连带删掉考试记录，用户 2026-11-26 23:00 反馈）：
      原来写的是 `String(k).slice(pre.length)` ——
      ★ **k 是 {name:"..."} 对象，不是字符串**（自建服务器适配层 list() 返回的就是对象），
        `String(k)` → "[object Object]" → slice 出来是**空串**！
      ⇒ qSubsOfName 返回一堆空 id → qDeleteSub 删的是 "q:sub:"（空 id），
        真正的 q:sub:<id> 一条都没删掉，但接口照样回 ok → 用户看着「删了但还在」。
      ★ 正确写法：取 k.name（适配层给的字符串名），并兼容 k 本身就是字符串的情况。 */
async function qSubsOfName(env, name) {
  const out = [];
  const pre = Q_SUBOF + encodeURIComponent(String(name || '')) + ':';
  /* ★ 统一取出 key 的字符串名：k 可能是 {name:...} 也可能直接是字符串 */
  const keyName = (k) => (k && typeof k === 'object') ? String(k.name || '') : String(k || '');
  try {
    const l = await env.KV.list({ prefix: pre });
    (l.keys || []).forEach(function (k) {
      const nm = keyName(k);
      if (nm.indexOf(pre) === 0) out.push(nm.slice(pre.length));
    });
  } catch (e) { /* 索引读不到就往下走兜底 */ }
  if (out.length) return out;
  /* 兜底：老数据没有索引 → 扫全量（删除账号是低频操作，可接受） */
  try {
    const l = await env.KV.list({ prefix: 'q:sub:' });
    for (const k of (l.keys || [])) {
      const r = await env.KV.get(k.name, 'json');
      if (r && r.name === name) out.push(String(k.name).slice('q:sub:'.length));
    }
  } catch (e) { /* 扫不到就只删账号 */ }
  return out;
}

/* 把一条考试记录连同它的 AI 判定、索引一起删干净 */
async function qDeleteSub(env, subId, name) {
  /* ★ 2026-11-26：这里原本有"删 AI 判定"和"删明细"两段，第一段整块包在 try 里。
     ★ 第一段抛错（服务器上 SNAPSHOT=off → qPaperItems 要去拉整份题库，可能超时/抛错）
       虽然被 catch 住了，但**后面的删明细照样会执行**（catch 之后继续往下走），
       所以不是这里的问题 —— 这里只是加个独立 try，保证 AI 缓存删不掉也不影响删明细。 */
  try {
    const r = await env.KV.get('q:sub:' + subId, 'json');
    if (r) {
      let items = null;
      try { items = await qPaperItems(env, r); } catch (e) { items = null; }
      const qids = items ? items.map(function (it) { return it.q.id; }) : [];
      await Promise.all(qids.map(function (qid) {
        return env.KV.delete(qAiKey(subId, qid)).catch(function () { });
      }));
    }
  } catch (e) { /* 单条失败不影响删账号 */ }
  await env.KV.delete('q:sub:' + subId).catch(function () { });
  if (name) await env.KV.delete(qSubOfKey(name, subId)).catch(function () { });
}

function qFindBoard(qb, boardId) {
  if (!qb) return null;
  for (const b of qb.boards) if (b.id === boardId) return b;
  return null;
}
function qFindQ(board, qid) {
  if (!board) return null;
  for (const q of (board.questions || [])) if (q.id === qid) return q;
  return null;
}

/* ---------- 系列：几个板块合成一个「系列产品」（2026-11-24 用户要求） ---------- */
function qFindSeries(qb, id) {
  if (!qb || !Array.isArray(qb.series)) return null;
  for (const s of qb.series) if (s.id === id) return s;
  return null;
}
function qSeriesBoards(qb, series) {
  const ids = (series && series.boards) || [];
  const out = [];
  for (const id of ids) {
    const b = qFindBoard(qb, id);
    if (b) out.push(b);
  }
  return out;
}
/* Fisher-Yates 洗牌 */
function qShuffle(a) {
  const r = a.slice();
  for (let i = r.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    const t = r[i]; r[i] = r[j]; r[j] = t;
  }
  return r;
}
/* 系列显示名 → 统一加「产品」二字：
   「开源系统」→「开源系统产品」
   「道通系列产品」→ 名字里**已经带「产品」**，不要再拼一次
   （否则显示成「道通系列产品产品·XAJ…」，重复了）。 */
function qSeriesLabel(series) {
  if (!series) return '';
  const n = String(series.name || '');
  return /产品$/.test(n) ? n : n + '产品';
}
/* 显示用名：系列里的板块显示成「<系列名>产品·<板块名>」
   例：开源系统产品·V6X飞控控制器（用户 2026-11-24 明确要求这个写法） */
function qBoardLabel(qb, board) {
  if (!board) return '';
  const s = board.series ? qFindSeries(qb, board.series) : null;
  if (!s) return board.name;
  return qSeriesLabel(s) + '·' + board.name;
}
/* ★ 组一份系列考试卷：跨系列里所有板块，按题型各抽 N 道（题量/分值来自系列配置）。
   每道题记 id / boardId / type / score —— score 用**系列配置的分值**，不是板块原分值。 */
function qComposeSeriesPaper(qb, series) {
  const boards = qSeriesBoards(qb, series);
  const ex = (series && series.exam) || {};
  const nC = Number(ex.choice) || 0, nF = Number(ex.fill) || 0, nS = Number(ex.short) || 0;
  const sC = Number(ex.scoreChoice) || 1, sF = Number(ex.scoreFill) || 2, sS = Number(ex.scoreShort) || 3;
  const pool = { choice: [], fill: [], short: [] };
  for (const b of boards) {
    for (const q of (b.questions || [])) {
      if (q.type === 'choice') pool.choice.push({ q: q, boardId: b.id });
      else if (q.type === 'fill') pool.fill.push({ q: q, boardId: b.id });
      else pool.short.push({ q: q, boardId: b.id });
    }
  }
  const items = [];
  let seq = 0;
  const push = function (arr, score) {
    for (const it of arr) {
      seq++;
      items.push({ id: it.q.id, boardId: it.boardId, type: it.q.type, score: score, seq: seq });
    }
  };
  push(qShuffle(pool.choice).slice(0, nC), sC);
  push(qShuffle(pool.fill).slice(0, nF), sF);
  push(qShuffle(pool.short).slice(0, nS), sS);
  return {
    items: items,
    total: items.reduce(function (a, x) { return a + x.score; }, 0),
    minutes: Number(ex.minutes) || 60
  };
}

/* 一条考试记录对应的「卷子」：
   普通板块 = 该板块的全部题；系列考试 = rec.paper 里抽出来的那 80 道（跨多个板块）。
   返回 [{ q, score, boardId }]，score 是**这道题在本卷里的分值**。 */
function qRecItems(rec, qb) {
  if (rec && Array.isArray(rec.paper) && rec.paper.length) {
    const out = [];
    for (const it of rec.paper) {
      const b = qFindBoard(qb, it.boardId);
      const q = b ? qFindQ(b, it.id) : null;
      if (q) out.push({ q: q, score: it.score, boardId: it.boardId });
    }
    return out;
  }
  const b = qFindBoard(qb, rec && rec.board);
  return ((b && b.questions) || []).map(function (q) {
    return { q: q, score: q.score, boardId: b.id };
  });
}

/* POST /api/q/paper —— 组一份「系列考试卷」。
   ★ 为什么组卷放服务器：组卷规则（各抽多少道、总分多少）是**考试规则**，
     前端组 = 前端决定考什么；服务器组 → 规则在服务器，前端只照着渲染。
   卷子先落 KV（q:paper:<id>，3 小时过期），交卷时带 paperId 回来。 */
/* ★ 系列综合考试开关。
   ★ 2026-11-27 因「题库要改」暂时关闭；★ 2026-11-28 题库改完 → **已重新打开**。
   ★ 以后再要临时关闭：把 false 改成 true / true 改成 false（前端 quiz.js 里同名常量也要一起改）。 */
const SERIES_EXAM_ENABLED = true;

async function handleQPaper(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);
  /* ★ 暂未开启 → 直接拒绝组卷（前端也拦了，这里是双保险） */
  if (!SERIES_EXAM_ENABLED) return fail('该功能暂未开启', 403);
  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const qb = await qLoadQbank(env);
  if (!qb) return fail('题库尚未同步到服务器，请联系管理员', 503);
  const series = qFindSeries(qb, String(b.series || '').trim());
  if (!series) return fail('没有这个系列', 404);
  const paper = qComposeSeriesPaper(qb, series);
  if (!paper.items.length) return fail('题库里没有可用的题目', 400);
  const paperId = token().slice(0, 16);
  await env.KV.put('q:paper:' + paperId, JSON.stringify({
    id: paperId, name: sess.name, series: series.id, items: paper.items,
    total: paper.total, minutes: paper.minutes, at: Date.now()
  }), { expirationTtl: 3 * 60 * 60 });
  return json({
    ok: true, paperId: paperId, items: paper.items, total: paper.total,
    minutes: paper.minutes,
    totalScore: Number((series.exam || {}).totalScore) || paper.total,
    name: qSeriesLabel(series) + '·系列综合考试'
  });
}

/* POST /api/q/submit —— 交卷：程序判选择/填空，简答题留给 AI */
async function handleQSubmit(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);

  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const boardId = String(b.board || '').trim();
  const paperId = String(b.paperId || '').trim();
  const answers = (b.answers && typeof b.answers === 'object') ? b.answers : {};
  const usedMs = Math.max(0, Number(b.usedMs) || 0);
  /* ★ 2026-11-26 用户要求：考试中途退出要**体现在交卷记录里**（退 1 次写 1 次）。
     前端在退出时把次数攒起来，交卷时一起带上来。 */
  const exits = Math.max(0, Math.min(99, Number(b.exits) || 0));

  const qb = await qLoadQbank(env);
  if (!qb) return fail('题库尚未同步到服务器，请联系管理员', 503);

  /* ★ 系列考试：卷子是**服务器组好**的（POST /q/paper），交卷时带 paperId 回来。
     普通板块考试：卷子就是这个板块的全部题。 */
  let paper = null;
  if (paperId) {
    paper = await env.KV.get('q:paper:' + paperId, 'json');
    if (!paper || paper.name !== sess.name) return fail('试卷已失效，请重新开始考试', 410);
  }
  const board = paper ? null : qFindBoard(qb, boardId);
  if (!paper && !board) return fail('没有这个板块', 404);

  /* 卷子清单：[{ q, score, boardId }] */
  const items = paper
    ? paper.items.map(function (it) {
        const bb = qFindBoard(qb, it.boardId);
        const q = bb ? qFindQ(bb, it.id) : null;
        return q ? { q: q, score: it.score, boardId: it.boardId } : null;
      }).filter(function (x) { return !!x.q; })
    : (board.questions || []).map(function (q) { return { q: q, score: q.score, boardId: board.id }; });
  if (!items.length) return fail('试卷是空的，请重新开始考试', 400);

  const auto = {};     /* 程序判的：选择题 / 填空题 */
  const needGrade = []; /* 要 AI 判的：简答题 */
  let autoScore = 0;
  for (const it of items) {
    const q = it.q;
    const qScore = it.score || q.score || 0;   /* 系列考试用系列配置的分值 */
    const raw = answers[q.id];
    if (q.type === 'short') {
      needGrade.push(q.id);
      auto[q.id] = { score: 0, max: qScore, kind: 'short', done: false };
      continue;
    }
    if (q.type === 'fill') {
      const blanks = q.blanks || [];
      let sc = 0;
      const detail = [];
      /* 整题可信度 = 各空里最不确定的那个 */
      let conf = 1;
      const userVals = blanks.map(function (b, i) {
        return raw && typeof raw === 'object' ? (raw['b' + (i + 1)] || '') : '';
      });
      const ms = userVals.map(function (u, i) { return qFillMatch(blanks[i].answer, u); });
      const allHitPos = ms.every(function (m) { return m.hit; });
      let perm = null;     /* perm[i] = 第 i 个标准答案对应考生第几空 */
      /* ★ 列举型填空题：顺序可以打乱。
         位置没对上，但内容能一一配起来（集合一致）→ 也算全对。
         例：标准 GPS/GLONASS/BeiDou/Galileo，考生写 Galileo/GPS/BeiDou/GLONASS。

         ★★ 2026-11-24 升级为**分组匹配**（qFillGroupPerm）：
         原来只有「整题全乱序」或「整题全按位置」两种。
         现在按**相邻空之间是不是枚举连接词**逐对判断、切成组，
         组内可乱序、组间固定 ——
         像「包括 ____ 和 ____，并兼容任何使用 ____ 协议」这种混合题，
         前两空对调能判对、后一空仍按位置判。 */
      if (!allHitPos) {
        perm = qFillGroupPerm(q, userVals);
        if (perm) {
          for (let i = 0; i < blanks.length; i++) {
            const j = perm[i];
            if (j >= 0 && j !== i) {
              const m2 = qFillMatch(blanks[i].answer, userVals[j]);
              if (m2.hit) ms[i] = { hit: true, conf: m2.conf, how: '乱序命中' };
            }
          }
        }
      }
      let hitN = 0;
      for (let i = 0; i < blanks.length; i++) {
        const m = ms[i];
        /* 乱序命中时，按标准答案的次序显示考生的作答：
           「第 N 空」永远对应第 N 个标准，管理员一眼看得懂。
           ★ perm[i] 可能为 -1（该空考生没填）→ 兜底成空串，别取到 undefined。 */
        const pi = (perm && perm[i] >= 0) ? perm[i] : i;
        const ju = userVals[pi];
        if (m.hit) hitN++;
        if (m.conf < conf) conf = m.conf;
        detail.push({ id: blanks[i].id, answer: blanks[i].answer, user: String(ju || ''),
          hit: m.hit, conf: m.conf, how: m.how });
      }
      /* ★ 填空题**部分分**（2026-11-24 用户要求）：
         2 空答对 1 个 = 1 分；3 空及以上每空 0.5 分；全对给满分。
         原来是一空没答上就整题 0 分。 */
      sc = qFillPartialScore(hitN, blanks.length, qScore || 2);
      sc = Math.max(0, Math.min(sc, qScore || 2));
      auto[q.id] = { score: sc, max: qScore || 2, kind: 'fill', done: true, conf: conf, blanks: detail };
      autoScore += sc;
      continue;
    }
    /* choice：答案是 0~3 的索引 */
    let pick = -1;
    if (typeof raw === 'number') pick = raw;
    else if (typeof raw === 'string') {
      const s = raw.trim().toUpperCase();
      if (s >= 'A' && s <= 'D') pick = s.charCodeAt(0) - 65;
      else if (/^[0-3]$/.test(s)) pick = parseInt(s, 10);
    }
    const ok = pick === q.answer;
    const sc = ok ? (qScore || 1) : 0;
    auto[q.id] = { score: sc, max: qScore || 1, kind: 'choice', done: true, pick: pick, right: ok };
    autoScore += sc;
  }

  const subId = token().slice(0, 20);
  /* 总分：普通板块 = 板块总分；系列考试 = 这份卷子的题分之和（65×1 + 10×2 + 5×3 = 100） */
  const totalScore = items.reduce(function (a, it) { return a + (it.score || 0); }, 0);
  /* 显示名：系列里的板块 → 「开源系统产品·V6X飞控控制器」（用户 2026-11-24 指定的写法） */
  const series = paper ? qFindSeries(qb, paper.series) : null;
  const boardName = paper
    ? (series ? (qSeriesLabel(series) + '·系列综合考试') : '系列综合考试')
    : qBoardLabel(qb, board);
  const rec = {
    id: subId, name: sess.name,
    board: paper ? (paper.series || boardId) : boardId,
    boardName: boardName,
    at: Date.now(), usedMs: usedMs, totalScore: totalScore,
    answers: answers, auto: auto, ai: {},
    /* ★ 2026-11-26：中途退出次数（退 1 次写 1 次） */
    exits: exits,
    /* ★ 系列考试：把卷子存进记录，后面汇总/明细/复核都按它来 */
    paper: paper ? paper.items : null,
    status: needGrade.length ? 'grading' : 'pending_review',
    finalScore: null, confidence: null
  };
  /* ★★ 把「这道卷子用到的题目」快照进记录 —— 省 EdgeOne 出站配额的关键。
     有了它，判一题/结算/复核都只读这条记录（几十 KB），
     不再每题去 Blob 重拉整份题库（~2.4 MB）。详见 qMakeSnap 的注释。
     ★★ 但**自建服务器上要关掉**（env.SNAPSHOT='off'）：
        Deno KV 单个值上限 64 KB，而一场考试 70+ 道题的快照（题干+选项+解析+得分点）
        压缩后仍有几十 KB，加上记录本身 → **超限直接 500**。
        服务器上读题库是本地 SQLite（微秒级，还命中进程内缓存），不心疼出站。 */
  rec.snap = (env.SNAPSHOT === 'off') ? null : await qMakeSnap(items, qb);
  await env.KV.put('q:sub:' + subId, JSON.stringify(rec));
  /* ★ 写「账号 → 考试记录」索引：以后删账号时能连带删干净他的考试记录 */
  await env.KV.put(qSubOfKey(rec.name, subId), subId);
  if (paper) { try { await env.KV.delete('q:paper:' + paper.id); } catch (e) { /* 用完即删 */ } }

  if (!needGrade.length) {
    /* 没有简答题 → 直接进入待复核 */
    rec.status = 'pending_review';
    rec.finalScore = autoScore;
    rec.confidence = 100;
    await env.KV.put('q:sub:' + subId, JSON.stringify(rec));
    await qAfterGrading(env, rec, board);
  }
  return json({
    ok: true, subId: subId, totalScore: totalScore, autoScore: autoScore,
    needGrade: needGrade, status: rec.status
  });
}

/* ★ 判一题的核心逻辑：**只写独立 key** q:ai:<subId>:<qid>。
   ★ 为什么抽出来：批量判分要**并发**跑很多题，而 rec.ai / rec.pendingAi
     都记在 rec 这**一条**记录上 —— 并发改它必然互相覆盖（后写的抹掉先写的）。
     所以每题只写自己那个独立 key，最后由批量接口统一汇总一次。
     （这个坑 2026-11-23 踩过一次，才改成独立 key。）
   ★ items 复用一次取好的题目清单（快照），不用每题再取一遍。 */
async function qGradeOneCore(env, rec, items, qid) {
  let q = null;
  for (const it of items) { if (it.q.id === qid) { q = it.q; break; } }
  if (!q) return { qid: qid, g: null, err: '题目不存在' };
  const raw = rec.answers ? rec.answers[qid] : '';
  const g = await qAiGradeShort(env, q, raw);
  await env.KV.put(qAiKey(rec.id, qid), JSON.stringify(g));
  return { qid: qid, g: g, err: '' };
}

/* POST /api/q/grade-one —— 判一道简答题（老接口，保留兼容） */
async function handleQGradeOne(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);

  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const subId = String(b.subId || '').trim();
  const qid = String(b.qid || '').trim();
  const rec = await env.KV.get('q:sub:' + subId, 'json');
  if (!rec) return fail('考试记录不存在', 404);
  if (rec.name !== sess.name) return fail('只能判自己的卷', 403);

  /* ★ 取题：优先用**交卷时写下的快照**（几十 KB），老记录才回退去拉整份题库。
     —— 以前这里是「每判一题拉一次 2.4MB 题库」，一场考试 11 次，配额直接爆。 */
  const items = await qPaperItems(env, rec);
  if (!items || !items.length) return fail('题目不存在', 404);

  const r = await qGradeOneCore(env, rec, items, qid);
  if (r.err) return fail(r.err, 404);
  const g = r.g;
  /* 考试记录里也同步一份（调试/兜底用；不再作为唯一真源） */
  rec.ai = rec.ai || {};
  rec.ai[qid] = g;
  /* ★ 没判出来的题记下来，5 小时后自动重判 */
  rec.pendingAi = Array.isArray(rec.pendingAi) ? rec.pendingAi : [];
  if (g && g.pending) {
    if (rec.pendingAi.indexOf(qid) < 0) rec.pendingAi.push(qid);
    if (!rec.retryAt) rec.retryAt = Date.now() + Q_RETRY_DELAY_MS;
  } else {
    rec.pendingAi = rec.pendingAi.filter(function (x) { return x !== qid; });
  }
  await env.KV.put('q:sub:' + subId, JSON.stringify(rec));
  return json({ ok: true, qid: qid, result: g });
}

/* POST /api/q/grade-many —— 一次判完这张卷的所有简答题（2026-11-26 加）
   ★ 为什么加这个：
     EdgeOne 免费版 Cloud Functions 的「数据传输」配额是**按函数调用次数**算的
     （实测每次调用约 2.3 MB 固定开销，与业务代码无关 —— 应用层全部加起来才 127 KB）。
     原来前端对每道简答题各调一次 /grade-one → 一场考试 12 次调用 ≈ 28.8 MB；
     改成一次 grade-many 判完所有题 → 一场只有 3 次调用 ≈ 7.2 MB（**-75%**）。
     ★ key 仍然只在服务端，分数仍由服务端算，**没有任何安全性损失**。
       （「把 AI 判分搬到前端」也能降到 2 次调用，但要把 MiniMax key 下发到浏览器、
        而且分数改成前端说了算 —— 收益只多 8%，代价大得多，不划算。）
   ★ 并发 4 路（和重判 qRetryOne 一致）。
     每题只写自己的独立 key q:ai:<subId>:<qid>，互不覆盖；
     rec.ai / rec.pendingAi 在**最后统一汇总一次**。
   ★ 超时保护：整轮有总预算（90 秒），超了没判完的题标 pending，
     留给 5 小时后的自动重判 —— 宁可等重判，也不能让函数被硬掐（掐了结果就丢了）。 */
async function handleQGradeMany(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);

  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const subId = String(b.subId || '').trim();
  const rec = await env.KV.get('q:sub:' + subId, 'json');
  if (!rec) return fail('考试记录不存在', 404);
  if (rec.name !== sess.name) return fail('只能判自己的卷', 403);

  const items = await qPaperItems(env, rec);
  if (!items || !items.length) return fail('题目不存在', 404);

  /* 要判哪些题：body 给了 qids 就按给的，没给就判这张卷所有简答题 */
  const shortIds = items.filter(function (it) { return it.q && it.q.type === 'short'; })
    .map(function (it) { return it.q.id; });
  let qids = Array.isArray(b.qids) ? b.qids.map(function (x) { return String(x); }) : shortIds.slice();
  qids = qids.filter(function (x) { return shortIds.indexOf(x) >= 0; });
  if (!qids.length) return json({ ok: true, subId: subId, done: 0, remain: 0, graded: [], pending: [] });

  /* ★ 并发 2 路（和前端原来逐题判时一样 —— 模型端点会限流 429，别打爆它）。
     ★ 整轮预算 80 秒：函数本身最长 120 秒，留 40 秒给冷启动和收尾。
       超了没判完的题标 pending，留给 5 小时后的自动重判 ——
       宁可等重判，也不能让函数被硬掐（掐了结果就丢了）。 */
  const CONC = 2;
  const BUDGET_MS = 80000;
  const t0 = Date.now();
  const results = [];
  const still = [];
  let cursor = 0;
  const worker = async function () {
    for (;;) {
      const i = cursor++;
      if (i >= qids.length) return;
      if (Date.now() - t0 > BUDGET_MS) { still.push(qids[i]); continue; }
      const r = await qGradeOneCore(env, rec, items, qids[i]);
      if (r.err || !r.g) { still.push(qids[i]); continue; }
      results.push(r);
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);

  /* ★ 统一汇总：并发期间每题只写自己的独立 key，这里才动 rec（只动一次，不会互相覆盖） */
  rec.ai = rec.ai || {};
  rec.pendingAi = Array.isArray(rec.pendingAi) ? rec.pendingAi : [];
  for (const r of results) {
    const g = r.g;
    rec.ai[r.qid] = g;
    if (g.pending) {
      if (rec.pendingAi.indexOf(r.qid) < 0) rec.pendingAi.push(r.qid);
    } else {
      rec.pendingAi = rec.pendingAi.filter(function (x) { return x !== r.qid; });
    }
  }
  /* 没判完的（超预算/失败）也算 pending，留给自动重判 */
  for (const qid of still) {
    if (rec.pendingAi.indexOf(qid) < 0) rec.pendingAi.push(qid);
  }
  if (rec.pendingAi.length && !rec.retryAt) rec.retryAt = Date.now() + Q_RETRY_DELAY_MS;
  await env.KV.put('q:sub:' + subId, JSON.stringify(rec));

  return json({
    ok: true, subId: subId, done: results.length, remain: still.length,
    /* ★ 每题的完整判定结果一起返回（前端回顾页要显示得分/命中/理由）。
       10 道题约 3 KB，不影响传输量。 */
    results: results.map(function (r) { return { qid: r.qid, g: r.g }; }),
    pending: rec.pendingAi, ms: Date.now() - t0
  });
}

/* POST /api/q/finish —— 全部判完：汇总总分 + 可信度 + 发通知 */
async function handleQFinish(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);

  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const subId = String(b.subId || '').trim();
  const rec = await env.KV.get('q:sub:' + subId, 'json');
  if (!rec) return fail('考试记录不存在', 404);
  if (rec.name !== sess.name) return fail('只能提交自己的卷', 403);

  /* ★ 卷子清单：普通板块 = 板块全部题；系列考试 = rec.paper 里那 80 道。
     优先用**交卷时写下的快照**（在 rec 里，不用再拉题库）；老记录才回退读题库。 */
  const items = await qPaperItems(env, rec);
  if (!items || !items.length) return fail('题目不可用，请联系管理员', 503);

  let score = 0, confSum = 0, confN = 0, shortCount = 0, shortMax = 0, pending = 0;
  const perQ = {};
  /* ★ 汇总时按题读**独立 key**，避免并发写入互相覆盖导致的「丢结果」 */
  const shortIds = items.filter(function (it) { return it.q.type === 'short'; })
    .map(function (it) { return it.q.id; });
  const aiAll = await qGatherAi(env, subId, shortIds, rec.ai);
  for (const it of items) {
    const q = it.q;
    const qScore = it.score || q.score || 0;
    const a = rec.auto && rec.auto[q.id];
    const g = aiAll[q.id];
    if (q.type === 'short') {
      shortCount++; shortMax += qScore || 3;
      /* ★★ 判据必须是「**判出来了**」，不是「有没有结果对象」。
         AI 额度用尽/限流/超时时，g 照样存在（score=0, pending=true, needManual=true），
         原来只判 `if (g)` → pending 永远是 0 →
         ① rec.status 被错标成 pending_review（实际还有题没判）
         ② qAfterGrading 被调用 → 这张卷子按「已判完 50 分」写进
            成绩汇总 / 最好成绩 / 错题本，还发出一条「AI 建议得分 50/80」的假通知
         ③ 前端显示「待判 0 道」，销售以为判完了
         2026-11-24 实测：MiniMax 额度用尽时 10 道简答全被判成「已判完 0 分」。 */
      if (g && !g.pending) {
        score += g.score; confSum += g.confidence; confN++;
        perQ[q.id] = { score: g.score, max: g.max, ai: true };
      } else {
        pending++;
        perQ[q.id] = { score: 0, max: qScore || 3, ai: true, pending: true };
      }
    } else if (a) {
      score += a.score;
      /* ★ 每题分也要记进 perQ —— 只写 short 分支的话，
        选择题/填空题在用户明细里得分显示成「—」（final=null）。 */
      perQ[q.id] = { score: a.score, max: qScore || 0 };
    }
  }
  const confidence = confN ? Math.round((confSum / confN) * 100) : 100;
  rec.status = pending ? 'grading' : 'pending_review';
  rec.finalScore = score;
  rec.confidence = confidence;
  rec.perQ = perQ;
  rec.shortCount = shortCount;
  rec.shortMax = shortMax;
  rec.pendingCount = pending;
  /* ★ 没判出分的简答题：记下来，5 小时后自动重判 */
  const stillPend = [];
  for (const qid of shortIds) {
    const g = aiAll[qid];
    if (!g || g.pending) stillPend.push(qid);
  }
  rec.pendingAi = stillPend;
  rec.retryAt = stillPend.length ? (rec.retryAt || (Date.now() + Q_RETRY_DELAY_MS)) : null;
  await env.KV.put('q:sub:' + subId, JSON.stringify(rec));

  /* ★★ AI 判分服务不可用（额度用尽 / 限流 / 超时）→ **给学生发一条站内通知**。
     原来 pending>0 时直接跳过 qAfterGrading → 学生交完卷**一条通知都收不到**，
     像什么都没发生过，也不知道那几道简答题的分去哪了。
     文案（2026-11-24 用户逐字确认）：
       标题「简答题暂时没判出分」
       正文「你刚提交的「{板块}」考试，选择题和填空题已经判完，但 {n} 道简答题暂时没判出分
             （AI 判分服务不可用），先记 0 分。系统会在 {恢复时间} 自动重判；
             管理员复核后会在「我的考试记录」里给出最终成绩。」
     ★ rec.pendingNotified 防重复：finish 可能被调用多次（前端重试 / 重判后再 finish），
       只发一条，别把学生的通知刷屏。 */
  if (pending > 0 && !rec.pendingNotified) {
    const resetTxt = qFmtClock(rec.retryAt);
    await qNotify(env, rec.name, 'grading_pending', '简答题待人工判分',
      '你刚提交的「' + rec.boardName + '」考试，选择题和填空题已经判完，但 ' + pending
      + ' 道简答题暂时没判出分（**AI 判分服务当前不可用** —— 通常是服务器出网受限或模型额度用尽），先记 0 分。'
      + '系统会在 ' + (resetTxt || '稍后') + ' 自动重判；'
      + '管理员复核后会在「我的考试记录」里给出最终成绩。',
      '#/');
    rec.pendingNotified = true;
    await env.KV.put('q:sub:' + subId, JSON.stringify(rec));
  }

  /* ★ board 传 null：qAfterGrading 内部自己走快照取题，不用再拉整份题库 */
  if (!pending) await qAfterGrading(env, rec, null);
  return json({
    ok: true, subId: subId, score: score, totalScore: rec.totalScore,
    confidence: confidence, pending: pending, status: rec.status
  });
}

/* 列出全部答题账号名（删记录时要把所有账号的汇总都扫一遍） */
async function qUserNames(env) {
  const out = [];
  try {
    const list = await env.KV.list({ prefix: 'q:user:' });
    for (const k of list.keys) {
      const u = await env.KV.get(k.name, 'json');
      if (u && u.name) out.push(u.name);
    }
  } catch (e) { /* 读不到就按空的处理 */ }
  return out;
}

/* 从一份考试记录算出「这道卷子错了哪些题」。
   ★ 口径必须跟前端 markWrong 一致：
     - 选择题：**未作答不算错**（前端只在 picked != null && picked !== answer 时 markWrong）
     - 填空题：整题计分，0 分就是没答全 → 算错
     - 简答题：没拿满分 → 算错（但简答/填空**不进错题本**，前端只对选择题 markWrong）
   ★ 系列考试（rec.paper）的卷子跨多个板块 → 传 items 进来，
     不然只能算第一个板块的题。 */
function qComputeWrong(rec, board, items) {
  const wrongIds = [], wrongPicks = {};
  /* ★ 系列考试（rec.paper）的卷子跨多个板块 → 用 rec.paper 里的题型/分值。
     不需要题库：paper 项本身就带 id/type/score，auto/perQ 里也有每题得分。 */
  const list = items || (rec && Array.isArray(rec.paper) && rec.paper.length
    ? rec.paper.map(function (it) { return { q: { id: it.id, type: it.type, score: it.score }, score: it.score }; })
    : ((board && board.questions) || []).map(function (q) { return { q: q, score: q.score }; }));
  for (const it of list) {
    const q = it.q || it;
    const a = (rec.auto && rec.auto[q.id]) || null;
    const pq = (rec.perQ && rec.perQ[q.id]) || null;
    if (q.type === 'short') {
      const got = pq ? (Number(pq.score) || 0) : 0;
      const max = pq ? (Number(pq.max) || 0) : (it.score || q.score || 3);
      if (max > 0 && got < max) wrongIds.push(q.id);
      continue;
    }
    if (q.type === 'fill') {
      const got = a ? (Number(a.score) || 0) : 0;
      const max = a ? (Number(a.max) || 0) : (it.score || q.score || 0);
      if (max > 0 && got < max) wrongIds.push(q.id);
      continue;
    }
    /* choice：未作答（pick < 0）不算错 */
    if (a && a.kind === 'choice' && a.pick >= 0 && !a.right) {
      wrongIds.push(q.id);
      wrongPicks[q.id] = a.pick;
    }
  }
  return { wrongIds: wrongIds, wrongPicks: wrongPicks };
}

/* 删掉一条考试记录后，把「最好成绩」和「错题本」一起同步过去。
   ★ 原来只删了 exams 里那一条 —— 卡片上还挂着「最好 120/150」「错题 1」，
     用户看到的就是「记录删了、数据还在」（用户反馈：不会同步更新）。 */
function qSyncAfterExamRemoved(st, rec, board, items) {
  if (!st || !rec) return;
  /* 1) 最好成绩：只有被删的这条**正是**该板块的最佳成绩时才重算。
        （不无条件重算 —— exams 是滚动窗口，外面可能还有更早的历史最好。） */
  const boardId = rec.board;
  const ob = st.best && st.best[boardId];
  if (ob && (Number(ob.score) || 0) === (Number(rec.finalScore) || 0)) {
    let nb = null;
    for (const e of (st.exams || [])) {
      if (!e || e.board !== boardId) continue;
      if (!nb || (Number(e.score) || 0) > (Number(nb.score) || 0)) {
        nb = { score: Number(e.score) || 0, total: Number(e.total) || 0, at: Number(e.at) || 0 };
      }
    }
    st.best = st.best || {};
    if (nb) st.best[boardId] = nb; else delete st.best[boardId];
  }
  /* 2) 错题本：这次考试答错的选择题，次数减 1；减到 0 就删掉。
        （错题本里只有选择题 —— 练习模式也只对选择题 markWrong。） */
  if (st.wrong && typeof st.wrong === 'object') {
    const w = qComputeWrong(rec, board, items);
    const choiceIds = {};
    if (rec && Array.isArray(rec.paper) && rec.paper.length) {
      for (const it of rec.paper) if (it.type === 'choice') choiceIds[it.id] = 1;
    } else if (items && items.length) {
      /* ★ 用快照里的题目清单（不用再拉整份题库） */
      for (const it of items) if (it.q && it.q.type === 'choice') choiceIds[it.q.id] = 1;
    } else {
      for (const q of ((board && board.questions) || [])) if (q.type === 'choice') choiceIds[q.id] = 1;
    }
    for (const qid of w.wrongIds) {
      if (!choiceIds[qid]) continue;
      const one = st.wrong[qid];
      if (!one) continue;
      const t = (Number(one.times) || 1) - 1;
      if (t <= 0) delete st.wrong[qid]; else one.times = t;
    }
  }
}

/* 清掉「无源之水」的最佳成绩：某个板块**一条考试记录都没有**了，
   best 里那一项就是残留 —— 它本来只能由考试记录写出来。
   ★ 判据必须是「一条都没有」而不是「对不上某条记录」：
     exams 是滚动窗口（上限 100），最早的记录被挤掉后历史最好仍然有效，
     按「对不上」判断会误删真人的历史最好成绩。 */
function qCleanOrphanBest(st) {
  if (!st || !st.best || typeof st.best !== 'object') return;
  const seen = {};
  for (const e of (st.exams || [])) {
    if (e && e.board) seen[e.board] = 1;
  }
  for (const bid of Object.keys(st.best)) {
    if (!seen[bid]) delete st.best[bid];
  }
}

/* 现存的考试明细 id 集合（q:sub:<id>）。
   ★ 考试记录**以明细为准**：明细没了 = 这条记录已经被删掉了。
   一次最多列 1000 条；正好满 1000 就返回 null（读不全就别过滤，
   宁可多显示一条，也不要把真人记录误删）。 */
async function qLiveSubIds(env) {
  try {
    const list = await env.KV.list({ prefix: 'q:sub:', limit: 1000 });
    if (list.keys.length >= 1000) return null;
    const live = {};
    for (const k of list.keys) live[k.name.slice('q:sub:'.length)] = 1;
    return live;
  } catch (e) { return null; }
}

/* 判分完成后：写进用户成绩记录 + 通知管理员 + 通知答题人
   opts.skipAdminNotify=true：重判路径上管理员已经收到过一条通知了，别重复发。 */
async function qAfterGrading(env, rec, board, opts) {
  opts = opts || {};
  /* 写进用户自己的答题状态（这样「我的考试记录」里能看到） */
  try {
    const key = qState(rec.name);
    const cur = (await env.KV.get(key, 'json')) || {};
    const st = (cur.state && typeof cur.state === 'object') ? cur.state : {};
    st.exams = Array.isArray(st.exams) ? st.exams : [];
    /* ★ 后端**自己算错题**（以前只写分数、不写错题）。
       少了 wrongIds，后台历史抽屉就显示「全对」、点开什么都没有 ——
       用户反馈「我点了它，没有反应」。 */
    /* ★ 错题计算也走**快照**（rec.snap 里就有题目），不再拉整份题库。
       老记录没有快照时 qPaperItems 会自动回退去读题库。 */
    const snapItems = await qPaperItems(env, rec);
    const wrong = qComputeWrong(rec, board, snapItems);
    const entry = {
      at: rec.at, board: rec.board, boardName: rec.boardName,
      score: rec.finalScore, total: rec.totalScore, usedMs: rec.usedMs,
      subId: rec.id, pending: rec.status === 'pending_review',
      wrongIds: wrong.wrongIds, wrongPicks: wrong.wrongPicks
    };
    /* ★ 幂等：同一个 subId **就地更新**，不重复 push。
       原来是无脑 push → 同一次考试（提交时写一次、finish 时又写一次）
       会出现两条一模一样的记录。 */
    let hit = -1;
    for (let i = 0; i < st.exams.length; i++) {
      if (st.exams[i] && st.exams[i].subId === rec.id) { hit = i; break; }
    }
    if (hit >= 0) st.exams[hit] = entry; else st.exams.push(entry);
    if (st.exams.length > 100) st.exams = st.exams.slice(-100);
    st.best = st.best || {};
    const curBest = st.best[rec.board];
    if (!curBest || rec.finalScore > curBest.score) {
      st.best[rec.board] = { score: rec.finalScore, total: rec.totalScore, at: rec.at };
    }
    await env.KV.put(key, JSON.stringify({ state: st, name: rec.name, at: Date.now() }));
  } catch (e) { /* 写成绩失败不影响主流程 */ }

  /* 通知管理员/拥有者 */
  const users = await env.KV.list({ prefix: 'q:user:' });
  const admins = [];
  for (const k of users.keys) {
    const u = await env.KV.get(k.name, 'json');
    if (u && u.enabled && (u.role === 'admin' || u.role === 'owner')) admins.push(u.name);
  }
  const low = rec.confidence != null && rec.confidence < 70;
  /* ★ 这场卷子里 AI 到底判了几道简答题（未作答的不算） */
  const aiGraded = qAiGradedCount(rec);
  const shortTotal = rec.shortCount || 0;
  const blankShort = Math.max(0, shortTotal - aiGraded);
  if (!opts.skipAdminNotify) {
    /* ★ 2026-11-26 用户要求：中途退出的**次数**要在通知里体现出来
       （"退 1 次写 1 次" —— 管理员一眼看出这份卷子是不是断断续续答的）。 */
    const exitsN = Number(rec.exits) || 0;
    const exitTxt = exitsN > 0
      ? '（该考生<b>中途退出 ' + exitsN + ' 次</b>，用时已锁定。）'
      : '';
    for (const nm of admins) {
      /* ★ 文案必须说实话：没让 AI 判过就别写「AI 建议得分 / 由 AI 判定」。 */
      const body = aiGraded > 0
        ? (rec.name + ' 刚提交了「' + rec.boardName + '」考试。AI 建议得分 ' + rec.finalScore
          + ' / ' + rec.totalScore + '，整体可信度 ' + rec.confidence + '%。'
          + (shortTotal ? shortTotal + ' 道简答题由 AI 判定'
            + (blankShort ? '（其中 ' + blankShort + ' 道未作答，按 0 分计）' : '')
            + '，建议优先复核其中可信度偏低的几题。' : '')
          + exitTxt)
        : (rec.name + ' 刚提交了「' + rec.boardName + '」考试。'
          + '**本次没有 AI 判分**（' + (shortTotal || 0) + ' 道简答题未作答，按 0 分计）。'
          + '当前显示 ' + rec.finalScore + ' / ' + rec.totalScore
          + ' 只包含选择题和填空题，可信度不适用。建议在「待复核」里逐题人工确认。'
          + exitTxt);
      await qNotify(env, nm, low ? 'review_low' : 'review_new',
        low ? '⚠ 有低可信度的判分待复核' : '有新的考试待复核',
        body,
        '#/review', rec.name);
    }
    /* ★★ 站外邮件：**只有普通用户交卷待复核**才发。
       管理员/拥有者自己考的卷不发（人就在页面上）；测试账号交卷也不发
       （站内通知照发，只是不发邮件 —— 这是「测试」角色存在的意义）。
       整段自带 try/catch，邮件出问题绝不影响判分主流程。 */
    try {
      const fromRole = await qRoleOf(env, rec.name);
      if (fromRole === 'user') {
        await qMailAdmins(env, qReviewMail(rec, low));
      }
    } catch (e) {
      console.log('[mail] 触发失败（不影响判分）：' + String((e && e.message) || e));
    }
  }
  /* 通知答题人 */
  await qNotify(env, rec.name, 'grading_done',
    aiGraded > 0 ? '等待管理员复核' : '已交卷，等待人工判分',
    aiGraded > 0
      ? ('「' + rec.boardName + '」考试已完成初步判分：AI 建议得分 ' + rec.finalScore
        + ' / ' + rec.totalScore + '，整体可信度 ' + rec.confidence + '%。'
        + '这只是初步结果，管理员会逐题复核，最终成绩以复核结果为准。')
      : ('「' + rec.boardName + '」考试已交卷：当前得分 ' + rec.finalScore + ' / ' + rec.totalScore
        + '（只包含选择题和填空题）。'
        + (shortTotal ? '本次 ' + shortTotal + ' 道简答题未作答，没有经过 AI 判分。' : '本次没有简答题。')
        + '管理员会逐题复核，最终成绩以复核结果为准。'),
    '#/');
}

/* 这道题考生**有没有作答**（答题卡里「白」的判定）。
   ★ 填空题：有一空填了就算「答了」→ 没答全 = 答错（红），不是没答（白）。
     简答题：写了内容才算答了。选择题：选了才算。 */
function qAnswered(rec, q) {
  const a = (rec.auto && rec.auto[q.id]) || null;
  if (q.type === 'short') {
    const v = rec.answers ? rec.answers[q.id] : '';
    return !!(typeof v === 'string' ? v.trim() : v);
  }
  if (q.type === 'fill') {
    const blanks = (a && Array.isArray(a.blanks)) ? a.blanks : (q.blanks || []);
    for (const b of blanks) {
      if (b && b.user != null && String(b.user).trim()) return true;
    }
    return false;
  }
  return !!(a && typeof a.pick === 'number' && a.pick >= 0);
}

/* ---------- 复核相关 ---------- */
async function handleQSubmissions(req, env, path, subId) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  const list = await env.KV.list({ prefix: 'q:sub:' });
  const rows = [];
  for (const k of list.keys) {
    const r = await env.KV.get(k.name, 'json');
    if (!r || !r.id) continue;   /* 不是考试记录（防御） */
    if (subId) {
      if (r.id !== subId) continue;
      const detail = {};
      /* ★ 卷子清单：优先用**快照**（交卷时写下的），老记录才回退去拉整份题库。
         板块显示名也在快照里（it.label），所以这里完全不用题库。 */
      const items = await qPaperItems(env, r);
      if (!items || !items.length) continue;
      /* ★ 同上：逐题读独立 key */
      const ids = items.map(function (it) { return it.q.id; });
      const aiAll = await qGatherAi(env, r.id, ids, r.ai);
      for (const it of items) {
        const q = it.q;
        const qScore = it.score || q.score || 0;
        detail[q.id] = {
          no: q.no, seq: (q.seq != null) ? q.seq : q.no,
          type: q.type, stem: q.stem, score: qScore,
          /* ★ 来源板块：系列考试里每道题标「开源系统产品·V6X飞控控制器」
             （用户 2026-11-24 要求每题标出是哪个板块的） */
          boardId: it.boardId || null,
          boardLabel: it.label || '',
          options: q.options || null, reference: q.reference || null,
          points: q.points || null,
          /* ★ blanks 要给**考生作答**（含标准答案/填写内容/命中与否/每空可信度），
             不能给题目的空 —— 给题目的空的话，前端读到的 user/hit/conf 全是空，
             显示成「考生填：（空）」「未命中」，跟上面的得分自相矛盾。 */
          blanks: (r.auto && r.auto[q.id] && Array.isArray(r.auto[q.id].blanks))
            ? r.auto[q.id].blanks : (q.blanks || null),
          /* ★ answer：选择题的正确选项下标。漏了它管理员只能看到
             「对/错」，看不到「正确答案是什么」，没法判断该不该改分。 */
          answer: (typeof q.answer === 'number') ? q.answer : null,
          explanation: q.explanation || '', source: q.source || '',
          user: r.answers ? r.answers[q.id] : '',
          auto: (r.auto && r.auto[q.id]) || null,
          ai: aiAll[q.id] || null,
          /* ★ 每题最终得分 + 有没有作答 ——
             答题卡的红/绿/白就靠这两个字段（用户 2026-11-24 要求）。
             perQ 是交卷时汇总的那一份；万一没走到 finish（考生中途关了页面），
             就退回 auto（选择/填空）或 AI 判定（简答）。 */
          final: (r.perQ && r.perQ[q.id] && typeof r.perQ[q.id].score === 'number')
            ? r.perQ[q.id].score
            : (q.type === 'short'
              ? ((aiAll[q.id] && typeof aiAll[q.id].score === 'number') ? aiAll[q.id].score : null)
              : ((r.auto && r.auto[q.id] && typeof r.auto[q.id].score === 'number') ? r.auto[q.id].score : null)),
          max: qScore || 0,
          answered: qAnswered(r, q),
          /* ★ pick：考生选了第几项。
             答题卡/全卷里要标出「他选的是哪个」，
             只给 auto 的话前端读不到顶层 pick，标记就出不来。 */
          pick: (r.auto && r.auto[q.id] && typeof r.auto[q.id].pick === 'number'
            && r.auto[q.id].pick >= 0) ? r.auto[q.id].pick : null,
          /* ★ 每题的可信度：填空题用规则判的 conf，简答题用 AI 的 confidence */
          conf: q.type === 'short'
            ? ((aiAll[q.id] && typeof aiAll[q.id].confidence === 'number') ? aiAll[q.id].confidence : null)
            : ((r.auto && r.auto[q.id] && typeof r.auto[q.id].conf === 'number') ? r.auto[q.id].conf : null)
        };
      }
      return json({ ok: true, sub: r, detail: detail });
    }
    rows.push({
      id: r.id, name: r.name, board: r.board, boardName: r.boardName,
      at: r.at, usedMs: r.usedMs, score: r.finalScore, total: r.totalScore,
      confidence: r.confidence, status: r.status,
      shortCount: r.shortCount || 0, shortMax: r.shortMax || 0,
      /* ★ 2026-11-26：中途退出次数（前端列表要显示"退 N 次"） */
      exits: Number(r.exits) || 0
    });
  }
  if (subId) return fail('考试记录不存在', 404);
  rows.sort(function (a, b2) { return (b2.at || 0) - (a.at || 0); });
  return json({ ok: true, rows: rows });
}

/* DELETE /api/q/submissions/:id —— 删掉一条考试记录（误交 / 重复的卷子）
   ★★ 2026-11-26：支持删「孤儿记录」—— id 形如 `@orphan:<时间戳>:<板块>`。
      这种记录**明细从来没存到服务端**（交卷时网关失败），只在成绩汇总里留了一条，
      用户在管理后台看到"考试场次 1"但点开是空的、也删不掉（用户 2026-11-26 反馈）。
      定位方式：按「时间戳 + 板块」精确匹配汇总里的那一条。 */
async function handleQSubDelete(req, env, subId) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  /* ★ 孤儿记录：没有明细，只能按"时间+板块"从汇总里精确摘掉那一条 */
  const orphanM = /^@orphan:(\d+):(.*)$/.exec(String(subId || ''));
  if (orphanM) {
    const oAt = Number(orphanM[1]);
    const oBoard = orphanM[2] || '';
    const names = await qUserNames(env);
    let removed = 0, hitName = '';
    for (const nm of names) {
      try {
        const sk = qState(nm);
        const cur = (await env.KV.get(sk, 'json')) || {};
        const st = (cur.state && typeof cur.state === 'object') ? cur.state : {};
        if (!Array.isArray(st.exams)) continue;
        const before = st.exams.length;
        st.exams = st.exams.filter(function (e) {
          /* ★ 只摘"没有明细"的那一条 —— 有 subId 的绝不能碰（那是真人记录） */
          if (e && e.subId) return true;
          return !(Number(e.at || 0) === oAt && String(e.board || '') === oBoard);
        });
        if (st.exams.length !== before) {
          removed += before - st.exams.length;
          hitName = nm;
          qCleanOrphanBest(st);
          await env.KV.put(sk, JSON.stringify({ state: st, name: nm, at: Date.now() }));
        }
      } catch (e) { /* 忽略 */ }
    }
    if (!removed) return fail('这条记录已经不在了', 404);
    return json({ ok: true, id: subId, name: hitName, cleaned: [hitName], orphan: true });
  }

  const key = 'q:sub:' + subId;
  const rec = await env.KV.get(key, 'json');
  /* ★ 用快照取题（不再拉整份题库）；后面摘汇总时也要用 */
  const snapItems = rec ? await qPaperItems(env, rec) : null;

  /* ★ 明细可能**已经没了**（删过一次 / 180 天过期），但成绩汇总里还留着这一条。
     原来这里直接 404 → 汇总永远摘不掉 → 后台「考试=1」删了还在，
     用户再点就是「读取失败」。现在：**明细没了也照样把汇总摘干净**。 */
  if (rec) {
    /* ★ 删干净：记录本身 + 每道题的 AI 判定缓存 + 账号索引 */
    await qDeleteSub(env, subId, rec.name);
  }

  /* 答题人自己的成绩记录里也摘掉这一条。
     ★ 扫**所有**账号：明细没了的时候不知道这条属于谁，只能全扫。 */
  const names = await qUserNames(env);
  if (rec && names.indexOf(rec.name) < 0) names.push(rec.name);
  const cleaned = [];
  for (const nm of names) {
    try {
      const sk = qState(nm);
      const cur = (await env.KV.get(sk, 'json')) || {};
      const st = (cur.state && typeof cur.state === 'object') ? cur.state : {};
      if (Array.isArray(st.exams)) {
        const before = st.exams.length;
        st.exams = st.exams.filter(function (e) { return e.subId !== subId; });
        if (st.exams.length !== before) {
          /* ★ 记录删了，「最好成绩」和「错题本」也要跟着走 ——
             否则卡片上还挂着「最好 120/150」「错题 1」，看着像没删干净。 */
          if (rec && rec.name === nm) qSyncAfterExamRemoved(st, rec, null, snapItems);
          qCleanOrphanBest(st);
          cleaned.push(nm);
          await env.KV.put(sk, JSON.stringify({ state: st, name: nm, at: Date.now() }));
        }
      }
    } catch (e) { /* 忽略 */ }
  }

  return json({ ok: true, id: subId, name: rec ? rec.name : (cleaned[0] || ''), cleaned: cleaned });
}

/* POST /api/q/submissions/:id/review —— 管理员逐题确认/改分后提交 */
async function handleQReview(req, env, subId) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const rec = await env.KV.get('q:sub:' + subId, 'json');
  if (!rec) return fail('考试记录不存在', 404);

  const perQ = (b.perQ && typeof b.perQ === 'object') ? b.perQ : {};
  const finalPer = {};
  let score = 0;
  /* ★ 卷子清单：优先用**快照**（交卷时写下的），老记录才回退去拉整份题库。
     复核每题都要用到题目，所以这里是最需要省配额的地方。 */
  const items = await qPaperItems(env, rec);
  if (!items || !items.length) return fail('题目不可用，请联系管理员', 503);
  const ids = items.map(function (it) { return it.q.id; });
  const aiAll = await qGatherAi(env, subId, ids, rec.ai);
  for (const it of items) {
    const q = it.q;
    const qScore = it.score || q.score || 0;
    const a = rec.auto && rec.auto[q.id];
    const g = aiAll[q.id];
    let sc = null;
    if (Object.prototype.hasOwnProperty.call(perQ, q.id)) {
      const v = Number(perQ[q.id]);
      if (Number.isFinite(v)) sc = Math.max(0, Math.min(v, qScore || 0));
    }
    if (sc == null) {
      if (g) sc = g.score;
      else if (a) sc = a.score;
      else sc = 0;
    }
    finalPer[q.id] = { score: sc, max: qScore || 0 };
    score += sc;
  }
  rec.perQ = finalPer;
  rec.finalScore = score;
  rec.status = 'reviewed';
  rec.review = { by: admin.name, at: Date.now() };
  await env.KV.put('q:sub:' + subId, JSON.stringify(rec));

  /* 同步更新用户成绩记录里的分数
     ★ 原来是「只在已有条目上 forEach 改分数」，条目不存在就什么都不做。
       AI 挂掉时 finish 不写这条记录（还有题没判出来，分数没定），
       于是管理员人工复核完的**最终分直接丢了** —— 考试次数/最好成绩/错题本都不动。
       改成 upsert：条目不存在就补一条（错题本按复核后的逐题得分重算）。 */
  try {
    const key = qState(rec.name);
    const cur = (await env.KV.get(key, 'json')) || {};
    const st = (cur.state && typeof cur.state === 'object') ? cur.state : {};
    st.exams = Array.isArray(st.exams) ? st.exams : [];
    let hit = -1;
    for (let i = 0; i < st.exams.length; i++) {
      if (st.exams[i] && st.exams[i].subId === subId) { hit = i; break; }
    }
    if (hit >= 0) {
      /* 已有条目：只改分数（错题本沿用判分时的口径，不动） */
      st.exams[hit].score = score;
      st.exams[hit].pending = false;
      st.exams[hit].reviewed = true;
    } else {
      /* ★ 错题计算走**快照**（items 就是从快照来的），不再拉整份题库 */
      const wrong = qComputeWrong(rec, null, items);
      st.exams.push({
        at: rec.at, board: rec.board, boardName: rec.boardName,
        score: score, total: rec.totalScore, usedMs: rec.usedMs,
        subId: subId, pending: false, reviewed: true,
        wrongIds: wrong.wrongIds, wrongPicks: wrong.wrongPicks
      });
      if (st.exams.length > 100) st.exams = st.exams.slice(-100);
    }
    st.best = st.best || {};
    const curBest = st.best[rec.board];
    if (!curBest || score > (Number(curBest.score) || 0)) {
      st.best[rec.board] = { score: score, total: rec.totalScore, at: rec.at };
    }
    await env.KV.put(key, JSON.stringify({ state: st, name: rec.name, at: Date.now() }));
  } catch (e) { /* 忽略 */ }

  await qNotify(env, rec.name, 'review_done', '考试评价已完成',
    admin.name + ' 已完成你的「' + rec.boardName + '」考试评价，最终得分 ' + score + ' / '
    + rec.totalScore + '（' + (rec.totalScore ? Math.round(score * 100 / rec.totalScore) : 0)
    + '%）。复核明细可以在「我的考试记录」里逐题查看。', '#/', admin.name);
  return json({ ok: true, finalScore: score, totalScore: rec.totalScore });
}

/* ---------- 延迟重判（AI 没判出分的简答题，5 小时后再来一次） ---------- */
/* ★ 人工已经复核过的（status='reviewed'）一律跳过 ——
   管理员都定稿了，AI 再判一遍把分数改回去才是添乱。 */
const Q_RETRY_DELAY_MS = 5 * 60 * 60 * 1000;   /* 5 小时 */
const Q_RETRY_BUDGET_MS = 100000;              /* 单份记录一轮重判最多跑 100 秒 */
const Q_RETRY_TOTAL_BUDGET_MS = 120000;        /* ★ 整轮（所有记录加起来）最多 120 秒 */
                                             /*   前端按钮超时是 150 秒，超了前端先断。
                                                force 模式一次可能扫十几份记录，
                                                不设总预算会跑到一半前端就报超时。 */

async function qRetryOne(env, rec, board, now, deadline, qb) {
  const pend = (rec.pendingAi || []).slice();
  if (!pend.length) return { done: 0, remain: 0, ok: true };
  /* ★ 系列考试的卷子跨多个板块 → board 查不到，按卷子清单取题（要真题目：题干/得分点要喂给模型）
     ★ 优先用**快照**（交卷时写下的）—— 重判是判分里最频繁的动作，
       以前每次都重拉整份题库（~2.4 MB），配额就是这么爆的。 */
  const items = await qPaperItems(env, rec);
  let src = items;
  if (!src) {
    /* 老记录没有快照 → 才回退去拉整份题库 */
    const qb2 = await qLoadQbank(env);
    src = qb2 ? qRecItems(rec, qb2).map(function (it) { return { q: it.q, score: it.score, boardId: it.boardId }; }) : [];
  }
  const qs = src.map(function (it) { return it.q; }).filter(function (q) {
    return pend.indexOf(q.id) >= 0;
  });
  let done = 0;
  const still = [];
  const t0 = Date.now();
  /* ★★ **并发判**（4 路）。
     为什么敢并发：每道题的判定写的是**独立 key** `q:ai:<subId>:<qid>`，
     2026-11-23 修的「并行判分互相覆盖」那个 bug 就是靠改成独立 key 解决的，
     现在并发不会互相踩。
     为什么必须并发：原来是**一道一道串行**判，10 道题要 25~30 秒；
     管理员点一次「立即重试」可能扫到十几份待判记录 → 4 分钟 → 前端 150 秒先断。
     并发后一份记录 5~8 秒，几份记录一起也就十几秒。 */
  const CONC = 4;
  let cursor = 0;
  const worker = async function () {
    for (;;) {
      const i = cursor++;
      if (i >= qs.length) return;
      const q = qs[i];
      /* 单份预算 + 整轮总预算，谁先到谁停（剩下的留到下一轮） */
      if (Date.now() - t0 > Q_RETRY_BUDGET_MS) { still.push(q.id); continue; }
      if (deadline && Date.now() > deadline) { still.push(q.id); continue; }
      const raw = rec.answers ? rec.answers[q.id] : '';
      const g = await qAiGradeShort(env, q, raw);
      if (g && g.pending) { still.push(q.id); continue; }
      await env.KV.put(qAiKey(rec.id, q.id), JSON.stringify(g));
      rec.ai = rec.ai || {};
      rec.ai[q.id] = g;
      done++;
    }
  };
  await Promise.all([worker(), worker(), worker(), worker()]);
  /* 没轮到 / 还失败的留到下一轮 */
  for (const qid of pend) {
    if (still.indexOf(qid) < 0 && !qs.some(function (q) { return q.id === qid; })) still.push(qid);
  }
  rec.pendingAi = still;

  /* 重新汇总总分与可信度
     ★ 系列考试的卷子跨多个板块 → 必须按卷子清单（items）汇总，
       否则 board 为空 → 分数被算成 0。
     ★ items 已经在上面取好了（优先快照），这里直接复用，不再拉题库。 */
  const ids = items.map(function (it) { return it.q.id; });
  const aiAll = await qGatherAi(env, rec.id, ids, rec.ai);
  let score = 0, confSum = 0, confN = 0;
  const perQ = {};
  for (const it of items) {
    const q = it.q;
    const qScore = it.score || q.score || 0;
    const a = rec.auto && rec.auto[q.id];
    const g = aiAll[q.id];
    let sc = 0;
    if (q.type === 'short') {
      sc = g ? g.score : 0;
      /* 只对 AI 真正判过的题取平均（未作答的不算） */
      if (g && g.graded !== false) { confSum += g.confidence; confN++; }
    } else if (a) sc = a.score;
    perQ[q.id] = { score: sc, max: qScore || 0 };
    score += sc;
  }
  rec.perQ = perQ;
  rec.finalScore = score;
  rec.confidence = confN ? Math.round((confSum / confN) * 100) : rec.confidence;
  rec.pendingCount = still.length;
  if (!still.length) {
    rec.retryAt = null;
    rec.status = 'pending_review';
  } else {
    /* 还剩几道没判出来：半小时后再试一轮（额度可能已经恢复） */
    rec.retryAt = now + 30 * 60 * 1000;
  }
  return { done: done, remain: still.length, ok: true, score: score };
}

/* 扫全部提交，把**到期**的重判一遍。onlyName 限定只处理某个人的。
   ★ force=true = **不等倒计时**，现在就把所有还没判出来的题重判一遍
     （管理员点「立即重试 AI 判分」就是这个语义；
      自动触发那条路 force=false，仍然只重判到期的，免得每次打开页面就烧额度）。 */
async function qRetryAllDue(env, onlyName, force) {
  const now = Date.now();
  const deadline = now + Q_RETRY_TOTAL_BUDGET_MS;
  const list = await env.KV.list({ prefix: 'q:sub:' });
  /* ★ 2026-11-25 额度优化：题库**懒加载**。
     原来每次 cron 都 qLoadQbank（3 次 KV 读 + 解压 538KB JSON），
     但绝大多数记录 pendingAi 是空的、根本不需要题库。
     改成「真的要重判时才加载」—— 大多数轮次 0 次 KV 读。
     cron 每小时跑一次 → 每天 24 次，省下来的 KV 读很可观。 */
  let qb = null;
  let scanned = 0, due = 0, skipped = 0, redone = 0, remain = 0, notYet = 0, budgetOut = 0;
  const touched = [];
  for (const k of list.keys) {
    const rec = await env.KV.get(k.name, 'json');
    if (!rec || !rec.id) continue;   /* 不是考试记录（防御） */
    if (onlyName && rec.name !== onlyName) continue;
    scanned++;
    /* ★ 人工已定稿 → 不再 AI 判 */
    if (rec.status === 'reviewed') { skipped++; continue; }
    const pend = rec.pendingAi || [];
    if (!pend.length) continue;
    /* 没到重判时间：force 模式**照样重判**（这正是「立即重试」的意义） */
    if (!force && (rec.retryAt || 0) > now) { notYet++; continue; }
    if (Date.now() > deadline) { budgetOut++; continue; }   /* 整轮预算用完，剩下下轮再说 */
    due++;
    /* ★ 取题走快照（qRetryOne 内部处理），这里**不再拉整份题库** */
    const r = await qRetryOne(env, rec, null, now, deadline, null);
    redone += r.done; remain += r.remain;
    await env.KV.put('q:sub:' + rec.id, JSON.stringify(rec));
    /* ★★ 重判**全部成功** → 把成绩正式写进汇总（成绩记录/最好成绩/错题本/通知学生）。
       为什么必须在这里补：AI 不可用时 finish 不调 qAfterGrading（还有题没判出来，
       分数没定，不能写进成绩库）；如果重判成功后也没人补写，
       这张卷子的成绩就**永远丢了** —— 交卷记录还在，但考试次数/最好成绩/错题本都不动。
       skipAdminNotify：下面那段循环已经给管理员发过一条通知了，别重复发。 */
    if (r.done && r.remain === 0 && rec.status !== 'reviewed') {
      try { await qAfterGrading(env, rec, null, { skipAdminNotify: true }); }
      catch (e) { /* 写成绩失败不影响重判流程 */ }
    }
    /* ★ score 要取 rec.finalScore —— 记录里**没有** score 字段，
       原来写 rec.score → 通知里出现「AI 建议得分 undefined」（2026-11-24 用户截图发现）。 */
    if (r.done) touched.push({ id: rec.id, name: rec.name, board: rec.boardName, score: rec.finalScore, total: rec.totalScore, remain: r.remain });
  }
  /* 重判出分的，通知管理员去复核 */
  for (const t of touched) {
    const users = await env.KV.list({ prefix: 'q:user:' });
    for (const uk of users.keys) {
      const u = await env.KV.get(uk.name, 'json');
      if (u && u.enabled && (u.role === 'admin' || u.role === 'owner')) {
        await qNotify(env, u.name, 'review_new',
          '有考试已重新判分，请复核',
          t.name + ' 的「' + t.board + '」考试刚刚重新判分，AI 建议得分 ' + t.score
          + ' / ' + t.total + '。' + (t.remain ? ('还有 ' + t.remain + ' 道题没判出来。') : '全部题目都判出来了。')
          + '请到「待复核」里确认。', '#/review', t.name);
      }
    }
  }
  return { ok: true, scanned: scanned, due: due, skipped: skipped, redone: redone, remain: remain,
    touched: touched.length, forced: !!force, notYet: notYet, budgetOut: budgetOut };
}



/* POST /api/q/admin/retry-grading —— 管理员手动触发重判
   POST /api/q/retry-mine        —— 答题人触发重判自己的
   ★ body 里带 {"force":true} = **不等倒计时，现在就重判所有还没判出来的题**。
     原来只有一个语义（只重判「已到期」的），管理员点「立即重试 AI 判分」
     在倒计时没到时是空跑 → 弹「没有到期的重判任务」，
     但用户的预期是「额度恢复了就立刻重判，别等 5 小时」→ 加 force。 */
async function handleQRetryGrading(req, env, mine) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  let b = null;
  try { b = await qReadBody(req); } catch (e) { b = null; }
  const force = !!(b && b.force);
  if (mine) {
    const sess = await getQuizSession(req, env);
    if (!sess) return fail('登录已失效，请重新登录', 401);
    const r = await qRetryAllDue(env, sess.name, force);
    return json(r);
  }
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  const r = await qRetryAllDue(env, null, force);
  return json(r);
}

/* ---------- 我的考试记录（普通用户看自己的） ---------- */
async function handleQMySubs(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);
  const list = await env.KV.list({ prefix: 'q:sub:' });
  const rows = [];
  for (const k of list.keys) {
    const r = await env.KV.get(k.name, 'json');
    /* 没有 id 的不是考试记录（防御） */
    if (!r || !r.id) continue;
    if (r.name !== sess.name) continue;
    rows.push({
      id: r.id, board: r.board, boardName: r.boardName, at: r.at, usedMs: r.usedMs,
      score: r.finalScore, total: r.totalScore, confidence: r.confidence,
      status: r.status, shortCount: r.shortCount || 0, shortMax: r.shortMax || 0,
      /* ★ 2026-11-26：中途退出次数（考生自己也能看到"我退出了几次"） */
      exits: Number(r.exits) || 0
    });
  }
  rows.sort(function (a, b2) { return (b2.at || 0) - (a.at || 0); });
  return json({ ok: true, rows: rows });
}

/* DELETE /api/q/my/subs/:id —— 答题人删**自己**的一条考试记录
   ★ 汇总里有、明细已经没了的记录也要能删得掉（原来的
     DELETE /api/q/submissions/:id 要求明细存在才摘汇总，碰上就 404 了）。 */
async function handleQMySubDelete(req, env, subId) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);

  const key = 'q:sub:' + subId;
  const rec = await env.KV.get(key, 'json');
  if (rec && rec.name !== sess.name) return fail('只能删除自己的考试记录', 403);

  /* 明细 + 每题的 AI 判定（有才删） */
  /* ★ 删干净：记录本身 + 每道题的 AI 判定缓存 + 账号索引 */
  const myItems = rec ? await qPaperItems(env, rec) : null;
  if (rec) await qDeleteSub(env, subId, rec.name);
  else { try { await env.KV.delete(key); } catch (e) { /* 忽略 */ } }

  /* 成绩汇总里摘掉这一条（明细不在也要摘） */
  let removed = 0;
  try {
    const sk = qState(sess.name);
    const cur = (await env.KV.get(sk, 'json')) || {};
    const st = (cur.state && typeof cur.state === 'object') ? cur.state : null;
    if (st && Array.isArray(st.exams)) {
      const before = st.exams.length;
      st.exams = st.exams.filter(function (e) { return e.subId !== subId; });
      removed = before - st.exams.length;
      /* ★ 记录删了，「最好成绩」和「错题本」也要跟着走 ——
         否则卡片上还挂着「最好 120/150」「错题 1」，看着像没删干净。 */
      if (removed > 0 && rec) qSyncAfterExamRemoved(st, rec, null, myItems);
      qCleanOrphanBest(st);
      await env.KV.put(sk, JSON.stringify({ state: st, name: sess.name, at: Date.now() }));
    }
  } catch (e) { /* 忽略 */ }

  return json({ ok: true, id: subId, removed: removed });
}

/* GET /api/q/my/subs/:id —— 用户查**自己**那次的逐题明细
   ★ 只给他自己的答案 + AI 判定 + 最终得分，**不下发标准答案/得分点**：
     否则用户做完就能翻出答案背下一次考试，题库就废了。 */
async function handleQMySubDetail(req, env, subId) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);
  const rec = await env.KV.get('q:sub:' + subId, 'json');
  if (!rec) return fail('考试记录不存在', 404);
  if (rec.name !== sess.name) return fail('只能查看自己的考试记录', 403);

  const detail = {};
  /* ★ 卷子清单：普通板块 = 板块全部题；系列考试 = rec.paper 里那 80 道（跨三个板块）。
     优先用**快照**（交卷时写下的），老记录才回退去拉整份题库。 */
  const items = await qPaperItems(env, rec);
  if (!items || !items.length) return fail('题目不可用，请联系管理员', 503);
  const ids = items.map(function (it) { return it.q.id; });
  const aiAll = await qGatherAi(env, subId, ids, rec.ai);
  for (const it of items) {
    const q = it.q;
    const qScore = it.score || q.score || 0;
    const a = (rec.auto && rec.auto[q.id]) || null;
    const g = aiAll[q.id] || null;
    const fin = (rec.perQ && rec.perQ[q.id]) ? rec.perQ[q.id] : null;
    const item = {
      no: q.no, seq: (q.seq != null) ? q.seq : q.no,
      type: q.type, stem: q.stem, score: qScore,
      /* ★ 来源板块标签：系列考试里每题标「开源系统产品·V6X飞控控制器」
         （板块显示名在快照里，不用再拉题库算） */
      boardId: it.boardId || null,
      boardLabel: it.label || '',
      /* ★ 每题可信度（与管理员那边同一个口径） */
      conf: (q.type === 'short')
        ? ((g && typeof g.confidence === 'number') ? g.confidence : null)
        : ((a && typeof a.conf === 'number') ? a.conf : null),
      user: rec.answers ? rec.answers[q.id] : '',
      /* ★ 跟管理员那边同一口径：没走到 finish 时退回 auto（选择/填空）或 AI（简答），
         免得答题卡上全是「没判分」的中性色。 */
      final: fin ? fin.score
        : (q.type === 'short'
          ? ((g && typeof g.score === 'number') ? g.score : null)
          : ((a && typeof a.score === 'number') ? a.score : null)),
      max: qScore || 0,
      /* ★ 有没有作答：答题卡里「白」的判定（用户 2026-11-24 要求） */
      answered: qAnswered(rec, q),
      options: q.options || null,
      answer: (typeof q.answer === 'number') ? q.answer : null,
      reference: q.reference || null,
      points: q.points || null,
      explanation: q.explanation || ''
    };
    if (q.type === 'choice' && a) {
      item.pick = (typeof a.pick === 'number' && a.pick >= 0) ? a.pick : null;
      item.right = !!a.right;
    }
    if (q.type === 'fill' && a && Array.isArray(a.blanks)) {
      item.blanks = a.blanks.map(function (b) {
        return { id: b.id, user: b.user, answer: b.answer, hit: !!b.hit,
          conf: (typeof b.conf === 'number') ? b.conf : null, how: b.how || '' };
      });
    }
    if (q.type === 'short' && g) {
      item.ai = { score: g.score, max: g.max, hits: g.hits || [],
        confidence: g.confidence, reason: g.reason, needManual: !!g.needManual,
        /* ★ pending=true = AI **没判出来**（服务不可用/超时/解析失败）。
           它跟「判了但判成 0 分」是两回事，界面必须分开显示。 */
        pending: !!g.pending,
        /* ★ quotaHit=true = 这次失败是因为**模型额度/积分用尽**（不是超时、不是解析失败）。
           以前没往下透传 → 前端和测试都分不清「额度用尽」和「服务偶发挂」，
           白白把一次额度问题当成偶发故障。 */
        quotaHit: !!g.quotaHit };
      /* 得分点的文字也要打码 —— 只给编号，文字是答案的一部分 */
      item.hitCount = (g.hits || []).length;
      item.pointCount = Array.isArray(q.points) ? q.points.length : 0;
    }
    detail[q.id] = item;
  }
  return json({
    ok: true,
    sub: {
      id: rec.id, board: rec.board, boardName: rec.boardName, at: rec.at,
      usedMs: rec.usedMs, score: rec.finalScore, total: rec.totalScore,
      confidence: rec.confidence, status: rec.status,
      shortCount: rec.shortCount || 0, shortMax: rec.shortMax || 0,
      /* ★ 没判出来的题 + 重判时间，前端要显示「5 小时后自动重判」 */
      pendingAi: Array.isArray(rec.pendingAi) ? rec.pendingAi : [],
      retryAt: rec.retryAt || 0
    },
    detail: detail
  });
}

/* POST /api/q/admin/qbank —— 把题库同步进服务器（owner 才能写）
   POST /api/q/admin/aicfg —— 写 AI 配置（key/base/model），owner 才能写 */
async function handleQAdminConfig(req, env, what) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const owner = await isQuizOwner(req, env);
  if (!owner) return fail('只有拥有者可以执行', 403);

  /* GET /api/q/admin/aicfg —— 只回 base / model / 有没有密钥，
     **绝不回传 key 本身**（密钥只留在服务器 KV 里）。
     用途：管理后台显示当前配置 + 出问题时能准确改回去。
     ★ 必须放在「读请求体」**前面** —— GET 没有请求体，
       先解析会直接报「请求体不是合法 JSON」。 */
  if (what === 'aicfg' && req.method === 'GET') {
    let prev = null;
    try { prev = await env.KV.get(Q_AICFG, 'json'); } catch (e) { prev = null; }
    prev = prev || {};
    return json({
      ok: true, hasKey: !!prev.key,
      base: prev.base || 'https://api.minimaxi.com/v1/chat/completions',
      model: prev.model || 'MiniMax-M3.1-Flash'
    });
  }

  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }

  if (what === 'qbank') {
    if (!b || !Array.isArray(b.boards)) return fail('缺少 boards');
    /* ★ series 也要一起存：系列（系列产品）配置在这里面，
       少了它 /q/paper 就报「没有这个系列」（2026-11-24 踩过）。 */
    const rec = {
      version: String(b.version || ''), boards: b.boards,
      series: Array.isArray(b.series) ? b.series : [],
      at: Date.now()
    };
    const text = JSON.stringify(rec);
    /* 压缩优先；运行环境没有 CompressionStream 就退回明文分块 */
    const canGzip = (typeof CompressionStream !== 'undefined');
    let payload = text;
    if (canGzip) {
      try { payload = await qGzipB64(text); } catch (e) { payload = text; }
    }
    const codec = (payload !== text) ? 'gz64' : 'raw';
    const n = Math.max(1, Math.ceil(payload.length / Q_QBANK_CHUNK_SIZE));
    for (let i = 0; i < n; i++) {
      await env.KV.put(Q_QBANK_CHUNK + i, payload.slice(i * Q_QBANK_CHUNK_SIZE, (i + 1) * Q_QBANK_CHUNK_SIZE));
    }
    /* 清掉上一版多余的块（从 n 开始往后找，碰到空就停） */
    for (let i = n; i < n + 20; i++) {
      const old = await env.KV.get(Q_QBANK_CHUNK + i);
      if (old == null) break;
      await env.KV.delete(Q_QBANK_CHUNK + i);
    }
    await env.KV.put(Q_QBANK, JSON.stringify({
      v: 1, codec: codec, chunks: n, size: payload.length, at: Date.now()
    }));
    /* 题库刚更新 → 缓存立刻失效，下一次读就是新题库 */
    Q_QBANK_CACHE = null;
    const cnt = b.boards.reduce(function (a, x) { return a + ((x.questions || []).length); }, 0);
    return json({ ok: true, boards: b.boards.length, questions: cnt,
      bytes: payload.length, chunks: n, codec: codec });
  }
  /* aicfg：
     ★ key 留空 = **保持原密钥不变**（原来留空等于清空，一不小心就把判分通道弄挂了）。
       要清除必须显式传 clearKey:true。 */
  let prev = null;
  try { prev = await env.KV.get(Q_AICFG, 'json'); } catch (e) { prev = null; }
  prev = prev || {};
  let key = prev.key || '';
  if (b.clearKey === true) key = '';
  else if (typeof b.key === 'string' && b.key.trim()) key = b.key.trim();
  const rec = {
    key: key,
    base: typeof b.base === 'string' && b.base ? b.base.trim() : (prev.base || 'https://api.minimaxi.com/v1/chat/completions'),
    model: typeof b.model === 'string' && b.model ? b.model.trim() : (prev.model || 'MiniMax-M3.1-Flash')
  };
  await env.KV.put(Q_AICFG, JSON.stringify(rec));
  return json({ ok: true, base: rec.base, model: rec.model, hasKey: !!rec.key });
}

/* POST /api/q/admin/quota —— 探查 AI 额度（**不消耗 request 配额**）
   ★ 管理员点「立即重试 AI 判分」时先探一下，没额度就别白跑一趟。
     走 MiniMax 官方的额度查询接口：
       GET https://www.minimaxi.com/v1/token_plan/remains
       - 走 **www** 主机（不是 api.*）
       - 必须用**订阅 Key**（按量付费 Key 会被拒 → 退化成打一个最小请求试）
       - 这个接口**不消耗**请求配额，可以随便探
     返回 5 小时窗口 + 周窗口的剩余百分比。
     2026-11-24 实测：控制台显示「5 小时已用 29%」，但 API 侧这个接口
     返回 current_interval_status=2（已耗尽）、remaining_percent=0 →
     控制台和 API 限流不是同一套口径，看控制台会误判。 */
async function handleQAdminQuota(req, env) {
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  const cfg = await qModelConfig(env);
  if (!cfg.key) return json({ ok: true, hasQuota: false, source: 'none', reason: '还没配 AI 密钥' });

  /* ★★ 两个探针**并发**跑，谁先回来用谁；每个都**强制超时**。
     2026-11-24 踩坑：原来是一个个 host 串行 fetch，而且**没设超时** →
     Deno 边缘节点连 www.minimaxi.com 会挂住 → 整个请求卡死（前端 40 秒超时）。
     现在：三条 host 并发 + 6 秒超时，兜底探针并发 + 12 秒超时，
     整个接口最多 ~12 秒返回。 */
  const withTimeout = async function (ms, fn) {
    const ctrl = new AbortController();
    const timer = setTimeout(function () { ctrl.abort(); }, ms);
    try { return await fn(ctrl.signal); } finally { clearTimeout(timer); }
  };

  /* 1) 官方额度查询接口（不消耗 request 配额，最准） */
  const hosts = ['https://www.minimaxi.com', 'https://www.minimax.cn', 'https://www.minimax.io'];
  const probeQuota = async function (h) {
    try {
      return await withTimeout(6000, async function (signal) {
        const r = await fetch(h + '/v1/token_plan/remains', {
          headers: { 'Authorization': 'Bearer ' + cfg.key }, signal: signal
        });
        const j = await r.json().catch(function () { return null; });
        const br = j && j.base_resp;
        if (!br || br.status_code !== 0) return null;   /* 这个 host 不认这个 key */
        const m = (j.model_remains || [])[0] || {};
        const pct = (typeof m.current_interval_remaining_percent === 'number')
          ? m.current_interval_remaining_percent : null;
        const wPct = (typeof m.current_weekly_remaining_percent === 'number')
          ? m.current_weekly_remaining_percent : null;
        const exhausted = (m.current_interval_status === 2) || (pct != null && pct <= 0);
        return {
          ok: true, hasQuota: !exhausted, source: 'token_plan',
          intervalPercent: pct, intervalStatus: m.current_interval_status,
          weeklyPercent: wPct,
          resetAt: m.remains_time ? (Date.now() + m.remains_time) : 0
        };
      });
    } catch (e) { return null; }
  };

  /* 2) 兜底：打一个最小请求试一下（按量付费 Key 走这条路，
        也顺带确认 api.* 主机到底通不通） */
  const probeChat = async function () {
    try {
      return await withTimeout(12000, async function (signal) {
        const r = await fetch(cfg.base, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + cfg.key },
          body: JSON.stringify({ model: cfg.model, messages: [{ role: 'user', content: 'ok' }], max_tokens: 4, stream: false }),
          signal: signal
        });
        const j = await r.json().catch(function () { return {}; });
        if (r.ok && j.choices && j.choices.length) {
          return { ok: true, hasQuota: true, source: 'probe' };
        }
        const msg = (j.error && (j.error.message || j.error)) || ('HTTP ' + r.status);
        return { ok: true, hasQuota: false, source: 'probe', reason: String(msg).slice(0, 200) };
      });
    } catch (e) {
      return { ok: true, hasQuota: false, source: 'probe', reason: (e && e.message) || '网络异常' };
    }
  };

  const [quotaHits, chatRes] = await Promise.all([
    Promise.all(hosts.map(probeQuota)),
    probeChat()
  ]);
  const q = quotaHits.find(function (x) { return !!x; });
  if (q) return json(q);
  return json(chatRes || { ok: true, hasQuota: false, source: 'none', reason: '额度探查失败' });
}

/* 站内通知接口：GET 读我的 / POST 标记已读 */
async function handleQNotices(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const sess = await getQuizSession(req, env);
  if (!sess) return fail('登录已失效，请重新登录', 401);

  const key = qNotice(sess.name);
  const arr = (await env.KV.get(key, 'json')) || [];

  /* DELETE：{ids:[...]} 删掉指定的几条。
     ★ 一键清空**彻底下线**（用户要求）：删除只能一条一条点右上角的 ✕。
       不传 ids 的清空请求直接 404 —— 不留后门，免得谁一调用就把整批通知抹了。 */
  if (req.method === 'DELETE') {
    let b = {};
    try { b = await qReadBody(req); } catch (e) { b = {}; }
    const ids = Array.isArray(b.ids) ? b.ids.map(function (x) { return String(x); }) : null;
    /* ★ 不传 ids = **清除当前账号的全部通知**（用户 2026-11-24 明确要求的功能）。
       范围只限**调用者自己**：key 是 qNotice(sess.name)，碰不到别人的通知。
       （这个接口 2026-11-24 之前是 404「不支持清空」，
         当时是因为用户觉得一键清空太粗暴、想找回某条没辙；
         现在用户自己点名要这个功能，所以重新放开，并配一个二次确认弹窗。）
       逐条删除（传 ids）照旧。 */
    if (!ids) {
      const n = arr.length;
      if (!n) return json({ ok: true, removed: 0, left: 0, clearedAll: true });
      await qNoticePut(env, key, []);
      return json({ ok: true, removed: n, left: 0, clearedAll: true });
    }
    if (!ids.length) return fail('不支持清空全部通知，请逐条删除', 404);
    const keep = arr.filter(function (n) { return ids.indexOf(String(n.id)) < 0; });
    await qNoticePut(env, key, keep);
    return json({ ok: true, removed: arr.length - keep.length, left: keep.length });
  }

  if (req.method === 'POST') {
    let b = {};
    try { b = await qReadBody(req); } catch (e) { b = {}; }
    const ids = Array.isArray(b.ids) ? b.ids.map(x => String(x)) : null;
    for (const n of arr) {
      if (!n.read && (!ids || ids.indexOf(String(n.id)) >= 0)) n.read = true;
    }
    await qNoticePut(env, key, arr);
    return json({ ok: true, unread: 0 });
  }

  const unread = arr.filter(n => !n.read).length;
  return json({ ok: true, notices: arr.slice(0, NOTICE_MAX), unread: unread });
}

async function qPurgeSessions(env, name) {
  const list = await env.KV.list({ prefix: 'q:sess:' });
  for (const k of list.keys) {
    const s = await env.KV.get(k.name, 'json');
    if (s && s.name === name) await env.KV.delete(k.name);
  }
}

/* ★ 读请求体：兼容 application/json 和 application/x-www-form-urlencoded。
   为什么要兼容后者：POST 带 application/json 属于「非简单请求」，
   浏览器必须先发一次 CORS 预检（OPTIONS），等于一次操作两个往返。
   移动网络下实测登录就是这么超时失败的（网关本身要 2~3 秒，冷启动更久）。
   改用 form-urlencoded 就是**简单请求**，不用预检 —— 直接一次往返。 */
async function qReadBody(req) {
  const ct = (req.headers.get('Content-Type') || '').toLowerCase();
  if (ct.indexOf('application/x-www-form-urlencoded') >= 0) {
    const form = await req.formData();
    const o = {};
    for (const [k, v] of form.entries()) o[k] = (typeof v === 'string') ? v : '';
    return o;
  }
  return await req.json();
}

/* ---------- 答题站：公开注册 ---------- */
async function handleQRegister(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }

  const name = String(b.name || '').trim();
  const pwd = String(b.pwd || '');
  const ip = clientIp(req);
  if (!name || !pwd) return fail('请填写账号与密码');
  if (name.length < 2 || name.length > 24) return fail('账号长度要 2~24 个字符');
  if (!/^[\u4e00-\u9fa5A-Za-z0-9_.\-]+$/.test(name)) {
    return fail('账号只能用中文、字母、数字、下划线、点和短横线');
  }
  if (pwd.length < 6) return fail('密码至少 6 位');
  if (pwd.length > 64) return fail('密码太长（最多 64 位）');
  if (await env.KV.get(qName(name))) return fail('这个账号已存在，换一个', 409);

  /* ★ 限流按**设备**算，不用 IP ——
     Deno Deploy 不传真实 IP（clientIp 恒为 'unknown'），
     按 IP 算等于**全站共用一个桶**：一个人批量注册就能把同事的正常注册一起封掉。
     现在：主桶按设备（did），再叠一个全局兜底桶防批量刷。 */
  const did = String(b.did || '').slice(0, 64);
  const regKey = 'q:reg:' + (did
    ? 'd:' + encodeURIComponent(did)
    : 'ip:' + encodeURIComponent(ip || 'unknown'));
  const cnt = Number(await env.KV.get(regKey)) || 0;
  if (cnt >= Q_REGISTER_PER_HOUR) return fail('这台设备注册太频繁了，一小时后再试', 429);
  const gKey = 'q:reg:global';
  const gcnt = Number(await env.KV.get(gKey)) || 0;
  if (gcnt >= Q_REGISTER_PER_HOUR_GLOBAL) return fail('注册请求过多，请稍后再试', 429);

  const id = token().slice(0, 12);
  const { hash, salt } = await hashPassword(pwd, null, env);
  /* role 写死 user：注册的人一律是普通用户，要管理员找 ZM1/ZM2 建 */
  const u = { id, name, pwd: hash, salt, role: 'user', enabled: true, createdAt: Date.now(), regIp: ip };
  await env.KV.put(qUser(id), JSON.stringify(u));
  await env.KV.put(qName(name), JSON.stringify(id));
  await env.KV.put(regKey, String(cnt + 1), { expirationTtl: 3600 });
  await env.KV.put(gKey, String(gcnt + 1), { expirationTtl: 3600 });

  const sess = await qIssueSession(env, Object.assign({}, u, { keep: parseKeep(b.keep) }),
    req, String(b.did || '').slice(0, 64));

  /* ★ 新人欢迎通知（2026-11-25 用户要求）：
     注册成功的那一刻，**只给刚注册的这一个账号**发一条站内通知。
     qNotify 内部自带 try/catch —— 通知写失败绝不能把注册搞失败。 */
  await qNotify(env, u.name, 'welcome', '欢迎加入产品培训答题库',
    '**' + u.name + '**，你好！欢迎加入产品培训答题库。\n\n'
    + '这里汇总了 **Droneer 各产品线的培训题库**，可以逐题练习、看题目总览，也可以按模块参加模拟考试。\n\n'
    + '考试模式提交后由 **AI 初步判分**：客观题自动比对，简答题由 AI 对照参考答案给分并说明理由。'
    + 'AI 的结果只是初步结论，**最终成绩以管理员人工复核为准**，复核完成后你会收到站内通知。\n\n'
    + '有问题可以联系管理员。',
    '#/');

  /* ★ 新人标记：把该账号的答题状态初始化出来，带 tutorialDone = 0。
     这个字段是「**新手指引还没做过**」的唯一标志：
       - 0  → 新账号首次登录，要强制走一遍新手指引
       - 1  → 已经做过（或跳过了），不再强制
       - 字段不存在 → **老账号**（迁移过来的），不弹教程
     ★ 所以这里必须显式写成 0，不能靠「缺字段 = 没做过」——
       那样 2026-11-25 之前就注册的老账号（熊宇/王兴/…）也会被强制弹一遍。 */
  try {
    await env.KV.put(qState(u.name), JSON.stringify({
      state: { wrong: {}, progress: {}, exams: [], best: {}, wrongResetAt: 0, tutorialDone: 0 },
      name: u.name, at: Date.now()
    }));
  } catch (e) { /* 标记写失败只是不弹教程，不影响注册 */ }

  return json({
    ok: true, user: { name: u.name, role: u.role },
    token: sess.token, expireAt: sess.expireAt
  }, 200, { 'Set-Cookie': qSetCookie(sess.token, TTL_SESSION) });
}

/* 答题站自己的失败计数：账号级 + IP 级两把计数 */
async function bumpQFail(env, lockKey, lockIpKey) {
  try {
    const k = `q:fail:${lockKey}`;
    const n = ((Number(await env.KV.get(k)) || 0) + 1);
    await env.KV.put(k, String(n), { expirationTtl: 900 });
    if (n >= Q_LOCK_ACCOUNT_MAX) {
      await env.KV.put(lockKey, String(Date.now() + 10 * 60000), { expirationTtl: 900 });
      await env.KV.delete(k);
    }
    const ki = `q:failip:${lockIpKey}`;
    const m = ((Number(await env.KV.get(ki)) || 0) + 1);
    await env.KV.put(ki, String(m), { expirationTtl: 3600 });
    if (m >= Q_LOCK_IP_MAX) {
      await env.KV.put(lockIpKey, String(Date.now() + 30 * 60000), { expirationTtl: 3600 });
      await env.KV.delete(ki);
    }
  } catch (e) { /* 计数坏了也不能挡住登录 */ }
}

/* ---------- 答题站：免密复用（按设备优先，其次按 IP） ---------- */
/* 前端传的是字符串 '1' / '0'，JS 里 '0' 是**真值** ——
   `b.keep !== false` 恒为 true，勾不勾「保持登录」都按保持处理。 */
function parseKeep(v) {
  if (v === undefined || v === null || v === '') return true;
  const s = String(v).trim().toLowerCase();
  return !(s === '0' || s === 'false' || s === 'no' || s === 'off');
}

/* 复用会话：**只认这台设备**（q:dev:<did>）。
   ★ 为什么不能按 IP：Deno Deploy 给不出真实 IP，clientIp() 恒为 'unknown'
     → 全站共用一个 q:ip:unknown 键 → 「同 IP 免密」等于
     **任何人只要知道账号名、密码留空，就能登进别人的账号**。
     IP 记录还留着，但只给管理后台显示「谁在线」，不再参与登录授权。
   复用前要真正验签 + 确认会话记录还在，不能只看指针。 */
async function qReuseSession(env, name, did) {
  if (!did) return null;
  const rec = await env.KV.get(qDev(did), 'json');
  if (!rec || !rec.token || rec.name !== name) return null;
  const pv = await verifyToken(rec.token, env.SESSION_SECRET);
  if (!pv || pv.g || pv.n !== name || !pv.e || Date.now() > pv.e) return null;
  const sess = await env.KV.get(qSess(rec.jti), 'json');
  if (!sess || sess.jti !== rec.jti) return null;   /* 会话已被登出/改密清掉 */
  return { token: rec.token, user: pubUser(pv.n, pv.r), expireAt: pv.e };
}

/* ---------- 答题站：登录 / 会话 / 登出 ---------- */
async function handleQLogin(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  let b;
  try { b = await qReadBody(req); } catch (e) { return fail('请求体不是合法 JSON'); }
  const name = String(b.name || '').trim();
  const pwd = String(b.pwd || '');
  const did = String(b.did || '').slice(0, 64);
  const keepOn = parseKeep(b.keep);
  /* keep=true 时密码可以留空：同一台设备（或同一 IP）的会话还活着就直接进（7 天内免密） */
  if (!name) return fail('请填写账号');
  if (!pwd && !keepOn) return fail('请填写账号与密码');

  /* ★ 账号级锁：**只用账号名**（不再拼 IP —— EdgeOne 的 IP 每次都变，
     拼进去就等于没锁，2026-11-26 实测确认过）。
     IP 级计数（30 次）仍然保留作兜底。 */
  const ip = clientIp(req);
  const lockKey = qLock(name);
  const lock = await env.KV.get(lockKey);
  if (lock && Date.now() < Number(lock)) {
    return fail('失败次数过多，请 ' + Math.ceil((lock - Date.now()) / 60000) + ' 分钟后再试', 429);
  }
  const lockIpKey = qLockIp(ip);
  const lockIp = await env.KV.get(lockIpKey);
  if (lockIp && Date.now() < Number(lockIp)) {
    return fail('本机 IP 尝试次数过多，请 ' + Math.ceil((lockIp - Date.now()) / 60000) + ' 分钟后再试', 429);
  }

  /* ★ 「保持登录」：密码留空时直接复用本设备/本 IP 上还活着的会话。
     ★ 只在**密码留空**时复用 —— 填了密码就老老实实验密码，
       不然「密码写错了也照样登进去」是很糟糕的行为。
     主路径是**按设备**（q:dev）：手机换网络、换 IP 都不影响；
     同 IP 只是补充（旧数据兼容）。 */
  if (keepOn && !pwd) {
    const reuse = await qReuseSession(env, name, did);
    if (reuse) {
      return json({
        ok: true, reused: true, user: reuse.user,
        token: reuse.token, expireAt: reuse.expireAt, guest: false
      }, 200, { 'Set-Cookie': qSetCookie(reuse.token, TTL_SESSION) });
    }
    return fail('本机没有可复用的登录记录，请输入密码', 401);
  }

  const id = await env.KV.get(qName(name), 'json');
  const user = id ? await env.KV.get(qUser(id), 'json') : null;
  if (!user || !user.enabled) {
    /* ⚠ 这里原来调的是工作台的 bumpFail（单键版），
       答题站要用自己那套（账号级 + IP 级两把计数），否则计数会写错键。 */
    await bumpQFail(env, lockKey, lockIpKey);
    return fail('账号或密码不正确', 401);
  }
  const { hash } = await hashPassword(pwd, user.salt, env);
  if (!safeEqual(hash, user.pwd)) {
    await bumpQFail(env, lockKey, lockIpKey);
    return fail('账号或密码不正确', 401);
  }
  await env.KV.delete(lockKey);
  await env.KV.delete(lockIpKey);

  user.lastLoginAt = Date.now();
  await env.KV.put(qUser(id), JSON.stringify(user));

  const sess = await qIssueSession(env, Object.assign({}, user, { keep: keepOn }), req, did);
  return json({
    ok: true, user: { name: user.name, role: user.role },
    token: sess.token, expireAt: sess.expireAt
  }, 200, { 'Set-Cookie': qSetCookie(sess.token, TTL_SESSION) });
}

async function handleQSession(req, env) {
  /* ★ 支持 POST + form-urlencoded：令牌放 body 里传过来。
     这样前端发的是**简单请求**，浏览器不发 CORS 预检 —— 手机慢网下
     「GET + X-QZ-Token 头」会被预检拖超时，表现就是每次都要重新登录。 */
  let tk = '';
  if (req.method === 'POST') {
    let b = {};
    try { b = await qReadBody(req); } catch (e) { b = {}; }
    tk = String(b.tk || '').slice(0, 4000);
  }
  const s = await getQuizSession(req, env, tk);
  if (!s) return json({ ok: false, error: 'no_session' }, 401);
  return json({ ok: true, user: { name: s.name, role: s.role }, expireAt: s.expAt });
}

async function handleQLogout(req, env) {
  let did = '';
  try { const b = await qReadBody(req); did = String(b.did || '').slice(0, 64); } catch (e) {}
  const s = await getQuizSession(req, env);
  if (did) await env.KV.delete(qDev(did));
  if (s) {
    await env.KV.delete(qSess(s.jti));
    const cur = await env.KV.get(qUid(s.name), 'json');
    if (cur && cur.jti === s.jti) {
      cur.jti = '__revoked__';
      cur.iat = bumpIat(cur.iat);
      await env.KV.put(qUid(s.name), JSON.stringify(cur), { expirationTtl: TTL_SESSION });
    }
  }
  return json({ ok: true }, 200, { 'Set-Cookie': qSetCookie('', 0) });
}

/* ---------- 诊断：服务端看到的「我是谁 / 我带了什么」 ---------- */
/* 只回显**请求方自己**的请求信息（IP、UA、有没有带 Cookie/令牌），
   不含任何他人数据。用来一次性搞清楚「Deno Deploy 到底给不给真实 IP」，
   以及手机上「保持登录」到底卡在哪一环。 */
async function handleQWhereami(req, env) {
  const seen = {};
  for (const n of IP_HEADERS) {
    const v = req.headers.get(n);
    if (v) seen[n] = String(v).slice(0, 120);
  }
  return json({
    ok: true,
    ip: clientIp(req),
    ipHeaders: seen,
    ua: String(req.headers.get('User-Agent') || '').slice(0, 140),
    hasCookie: !!readCookie(req, 'qztk'),
    hasTokenHeader: !!req.headers.get('X-QZ-Token'),
    hasDevId: !!(req.headers.get('X-QZ-Dev') || ''),
    serverTime: Date.now()
  });
}

/* ---------- 答题站：答题状态（错题本 / 进度 / 成绩） ---------- */
const MAX_QUIZ_WRONG = 2000;
const MAX_QUIZ_PROGRESS_Q = 5000;
const MAX_QUIZ_EXAMS = 100;

function sanitizeQuizState(st) {
  const out = { wrong: {}, progress: {}, exams: [], best: {} };
  const str = (v, n) => String(v == null ? '' : v).replace(/[\x00-\x1F]/g, '').slice(0, n);

  /* ★ wrongResetAt：错题本被「一次性清空」的时刻。
     客户端拿它跟自己记住的比 —— 服务端更新了就说明本机缓存的错题已作废。 */
  out.wrongResetAt = Number(st.wrongResetAt) || 0;

  /* ★ tutorialDone：新手指引做完没有。
     0 = 新账号还没做（首次登录要强制走一遍）
     1 = 已做（或已跳过），不再强制
     **字段不存在** = 2026-11-25 之前注册的老账号 —— 不弹教程。
     ★ 所以这里不能写 `st.tutorialDone ? 1 : 0`（那样老账号会被当成 0 = 待做），
       必须区分「没有这个字段」和「这个字段是 0」。 */
  if (st.tutorialDone !== undefined && st.tutorialDone !== null) {
    out.tutorialDone = Number(st.tutorialDone) ? 1 : 0;
  }
  if (st.wrong && typeof st.wrong === 'object') {
    let n = 0;
    for (const qid of Object.keys(st.wrong)) {
      if (n++ >= MAX_QUIZ_WRONG) break;
      const id = str(qid, 64); if (!id) continue;
      const w = st.wrong[qid] || {};
      out.wrong[id] = {
        first: Number(w.first) || 0, last: Number(w.last) || 0,
        times: Math.max(1, Math.min(9999, Number(w.times) || 1)),
        board: str(w.board, 40)
      };
    }
  }
  if (st.progress && typeof st.progress === 'object') {
    let total = 0;
    for (const bid of Object.keys(st.progress)) {
      const b = str(bid, 40); if (!b) continue;
      const p = st.progress[bid] || {};
      out.progress[b] = {};
      for (const qid of Object.keys(p)) {
        if (total++ >= MAX_QUIZ_PROGRESS_Q) break;
        const id = str(qid, 64); if (!id) continue;
        const it = p[qid] || {};
        out.progress[b][id] = {
          chosen: Math.max(0, Math.min(3, Number(it.chosen) || 0)),
          ok: !!it.ok, at: Number(it.at) || 0
        };
      }
    }
  }
  if (Array.isArray(st.exams)) {
    for (const e of st.exams.slice(-MAX_QUIZ_EXAMS)) {
      if (!e || typeof e !== 'object') continue;
      /* boardName：板块**名字**（后台直接显示「V6X 飞控控制器」，不用拿 id 去猜）
         wrongPicks：错题对应的「他选了第几项」—— 后台要能看出
                     「他选 B，正确答案是 C」，不能只知道这题错了 */
      const wp = {};
      if (e.wrongPicks && typeof e.wrongPicks === 'object') {
        for (const wk of Object.keys(e.wrongPicks).slice(0, 500)) {
          wp[str(wk, 64)] = Math.max(0, Math.min(3, Number(e.wrongPicks[wk]) || 0));
        }
      }
      out.exams.push({
        at: Number(e.at) || 0, board: str(e.board, 40), boardName: str(e.boardName, 60),
        score: Math.max(0, Number(e.score) || 0), total: Math.max(0, Number(e.total) || 0),
        usedMs: Math.max(0, Number(e.usedMs) || 0),
        wrongIds: Array.isArray(e.wrongIds) ? e.wrongIds.slice(0, 500).map(x => str(x, 64)) : [],
        wrongPicks: wp,
        /* ★ subId / pending / reviewed **必须保留**：
           handleQReview 靠 subId 找到「哪一条考试记录」并改分，
           洗掉之后管理员复核改分永远不生效（复核页改了分，成绩也不变）。
           老记录没有 subId 就是空串，不影响。 */
        subId: str(e.subId, 64),
        pending: !!e.pending,
        reviewed: !!e.reviewed
      });
    }
  }
  if (st.best && typeof st.best === 'object') {
    for (const bid of Object.keys(st.best)) {
      const b = str(bid, 40); if (!b) continue;
      const e = st.best[bid] || {};
      out.best[b] = { score: Number(e.score) || 0, total: Number(e.total) || 0, at: Number(e.at) || 0 };
    }
  }
  return out;
}

async function handleQQuizState(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  /* ★ POST 时令牌放在 body 里（form-urlencoded）→ 简单请求，浏览器不预检。
     原来只有 GET 可用，GET + 自定义头会触发 CORS 预检，手机慢网下超时，
     结果是错题本同步不上去。 */
  let tk = '', b = null;
  if (req.method === 'POST') {
    try { b = await qReadBody(req); } catch (e) { b = null; }
    if (b) tk = String(b.tk || '').slice(0, 4000);
  }
  const s = await getQuizSession(req, env, tk);
  if (!s) return fail('登录已失效，请重新登录', 401);

  const key = qState(s.name);
  if (req.method === 'GET') {
    const rec = await env.KV.get(key, 'json');
    const st = (rec && rec.state) ? rec.state : null;
    /* ★ 下发之前先滤掉「明细已不在」的记录 ——
       不然客户端会把这些幽灵缓存推回来，用户明明删了它又冒出来。
       ★★ 2026-11-28 修：原来还有一条 `!e.subId` 的豁免 ——
          「没有 subId 就留下」 → **无 subId 的幽灵记录因此永远删不掉**：
          GET 原样下发 → 前端缓存 → POST 整份推回 → 复活。
          ★ 现在：**没有 subId 的记录一律不下发**（它们既查不到明细、也不算场次）。 */
    if (st && Array.isArray(st.exams)) {
      const live = await qLiveSubIds(env);
      if (live) st.exams = st.exams.filter(function (e) {
        return !!(e && e.subId && live[e.subId]);
      });
    }
    return json({ ok: true, state: st });
  }
  if (req.method === 'POST') {
    if (!b) return fail('请求体不是合法 JSON');
    /* op=load：只读（前端用 POST + form 传令牌，免 CORS 预检） */
    if (b.op === 'load') {
      const rec = await env.KV.get(key, 'json');
      const st = (rec && rec.state) ? rec.state : null;
      /* ★ 同 GET：没有 subId 的幽灵记录不能原样下发，
         否则前端缓存住 → 下次 persist 整份推回 → 删掉的记录又复活（2026-11-28 修）。 */
      if (st && Array.isArray(st.exams)) {
        const live = await qLiveSubIds(env);
        if (live) st.exams = st.exams.filter(function (e) {
          return !!(e && e.subId && live[e.subId]);
        });
      }
      return json({ ok: true, state: st });
    }
    /* form 传过来的 state 是 JSON 字符串，要解一次 */
    let st = b.state;
    if (typeof st === 'string') { try { st = JSON.parse(st); } catch (e) { st = null; } }
    if (!st || typeof st !== 'object') return fail('缺少 state');
    const clean = sanitizeQuizState(st);
    /* ★★ 错题本闸门：服务端清空过错题本之后，**老客户端**（本机缓存是全局的、
       没有 wrongResetAt 字段）推来的错题里，会混着清空**之前**的旧数据 ——
       它一同步就把错题推回来，「全部清空」就白清了。
       ★ 逐题判断，不要整包丢：
         错题的 first 早于清空时刻 → 清空前的旧数据 → 作废；
         晚于清空时刻 → 清空之后新做的 → **保留**（别把人家刚练出来的错题弄没）。 */
    try {
      const prevRec = await env.KV.get(key, 'json');
      const prevState = (prevRec && prevRec.state) ? prevRec.state : null;
      const prevReset = (prevState && typeof prevState.wrongResetAt === 'number')
        ? prevState.wrongResetAt : 0;
      if (prevReset > 0 && clean.wrong) {
        const w = clean.wrong;
        for (const qid of Object.keys(w)) {
          const one = w[qid] || {};
          const first = Number(one.first) || 0;
          if (first > 0 && first < prevReset) delete w[qid];
        }
      }
    } catch (e) { /* 读不到就按原样处理 */ }
    /* ★ 自动丢掉**题库里已经不存在的错题**（换版留下的孤儿）。
       不这么做的话：管理员清掉了，但每个人浏览器的 localStorage 里还有，
       下次 persist 又同步回来，后台永远清不干净。 */
    try {
      const valid = await qValidIds(env);
      if (clean.wrong) {
        for (const qid of Object.keys(clean.wrong)) {
          if (!valid[qid]) delete clean.wrong[qid];
        }
      }
    } catch (e) { /* 题库读不到就先不清 */ }
    /* ★ 考试记录是**服务端权威**，不能被前端整份覆盖。
       前端 persist() 推上来的是本地 state（本地没有服务端那条新记录），
       直接 put 的话会把刚写入的考试记录连同 subId/pending 一起抹掉，
       表现为「交卷后成绩条没了 / 复核完分数又跳回去」。
       合并规则：服务端的排前面（分数已定稿），客户端独有的追加在后面，
       按 subId 去重；老记录（没有 subId）按「时间|板块|分数」去重。 */
    /* ★★ 服务端是考试记录的**权威**：只有明细（q:sub:<id>）还在的记录才算数。
       不这么做的后果：本机 localStorage 里缓存过的**已删除记录**，
       每次 persist 都被推回服务端 → 用户明明删了，它又冒出来
       （用户反馈「我已经删掉了，为什么这个还一直存在」）。
       被丢掉的 id 会回报给客户端，让它把本机缓存也一并摘掉。 */
    const dropped = [];
    let live = await qLiveSubIds(env);
    let prev = null;
    try { prev = await env.KV.get(key, 'json'); } catch (e) { prev = null; }
    const pst = (prev && prev.state) ? prev.state : null;
    const keepOnlyLive = function (arr) {
      return (arr || []).filter(function (e) {
        /* ★★ 2026-11-28 修（幽灵记录"删了又回来"的根因）：
           原来这里 `if (!e || !e.subId) return true;` —— **没有 subId 的一律保留**。
           ★ 但「没有 subId」有两种情况，之前的代码没区分：
             ① 老数据/离线卷：明细从来没存到服务端 → 保留是合理的；
             ② **幽灵记录**：明细曾经存在、后来被删了，汇总里还留着 → **必须清掉**。
           ★ 结论：**没有 subId 的记录一律不保留**。
             它既查不到明细（管理员点开是空的）、也算不进场次，
             留着只会被前端缓存住、每次 persist 整份推回来 → 永远删不掉。
             （真正的离线卷也没有明细，保留同样没有价值。） */
        if (!e) return false;
        if (!e.subId) return false;
        if (live[String(e.subId)]) return true;
        dropped.push(String(e.subId));
        return false;
      });
    };
    if (live) {
      clean.exams = keepOnlyLive(clean.exams);
      if (pst && Array.isArray(pst.exams)) pst.exams = keepOnlyLive(pst.exams);
    }
    try {
      if (pst && Array.isArray(pst.exams) && pst.exams.length) {
        const seen = {};
        const merged = [];
        const push = function (e) {
          if (!e || typeof e !== 'object') return;
          const k = e.subId
            ? 's:' + String(e.subId)
            : 'c:' + (Number(e.at) || 0) + '|' + String(e.board || '') + '|' + (Number(e.score) || 0) + '|' + (Number(e.total) || 0);
          if (seen[k]) {
            /* ★ 同一个 subId 已经有了一份 → **合并**，别整份丢掉。
               后端写的那份以前不带 wrongIds（后端不算错题），
               前端写的那份带 —— 丢了就等于「后台说全对、点开没东西」。 */
            const old = merged[seen[k] - 1];
            const ow = (old.wrongIds && old.wrongIds.length) ? old.wrongIds : (e.wrongIds || []);
            if (ow && ow.length) old.wrongIds = ow;
            if (!old.wrongPicks || !Object.keys(old.wrongPicks).length) old.wrongPicks = e.wrongPicks || {};
            if ((Number(e.score) || 0) > (Number(old.score) || 0)) {
              old.score = e.score; old.total = e.total;
            }
            if (old.pending == null && e.pending != null) old.pending = e.pending;
            if (old.reviewed == null && e.reviewed != null) old.reviewed = e.reviewed;
            return;
          }
          seen[k] = merged.length + 1;
          merged.push(e);
        };
        for (const e of pst.exams) push(e);
        for (const e of (clean.exams || [])) push(e);
        clean.exams = merged.slice(-MAX_QUIZ_EXAMS);
      }
    } catch (e) { /* 读不到就按前端的状态写 */ }
    /* ★ 清掉「无源之水」的最佳成绩：某个板块一条考试记录都没有了，
       best 里那一项就是残留（best 只能由考试记录写出来）。
       用户反馈「记录删了，卡片上还挂着最好 120/150」——
       同步进来时顺手把它清掉，首页卡片才不会继续显示。 */
    qCleanOrphanBest(clean);
    await env.KV.put(key, JSON.stringify({ state: clean, name: s.name, at: Date.now() }));
    return json({ ok: true, saved: true, dropped: dropped });
  }
  return json({ ok: false, error: 'method_not_allowed' }, 405);
}

/* POST /api/q/admin/wrong-reset —— **一次性**清空所有账号的错题本。
   ★ 用户 2026-11-24 明确授权：「这一次你把错题本全部清空……仅这一次」。
   ★ 用完即废：执行成功后写标志进 KV，再调直接 404 ——
     不留「一键清空」的后门（用户一直反对这类批量清除能力）。
   ★ 同时写 wrongResetAt：客户端据此把**本机缓存**的错题也作废，
     否则清完服务器，本机一同步又推回去。 */
async function handleQWrongReset(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const owner = await isQuizOwner(req, env);
  if (!owner) return fail('需要拥有者权限', 403);
  const flag = await env.KV.get('q:cfg:wrong-reset-once', 'json');
  if (flag && flag.done) return fail('该一次性操作已执行过', 404);
  let b = {};
  try { b = await qReadBody(req); } catch (e) { b = {}; }
  if (String(b.token || '') !== 'WONGRESET-20261124') return fail('口令不对', 403);

  const users = await env.KV.list({ prefix: 'q:user:' });
  const at = Date.now();
  let accounts = 0, questions = 0;
  for (const k of users.keys) {
    const u = await env.KV.get(k.name, 'json');
    if (!u || !u.name) continue;
    const sk = qState(u.name);
    const rec = await env.KV.get(sk, 'json');
    const st = (rec && rec.state && typeof rec.state === 'object') ? rec.state : null;
    if (!st) continue;
    if (st.wrong) questions += Object.keys(st.wrong).length;
    st.wrong = {};
    st.wrongResetAt = at;
    accounts++;
    await env.KV.put(sk, JSON.stringify({ state: st, name: u.name, at: at }));
  }
  await env.KV.put('q:cfg:wrong-reset-once',
    JSON.stringify({ done: true, at: at, accounts: accounts, questions: questions }));
  return json({ ok: true, accounts: accounts, questions: questions, at: at });
}

/* POST /api/q/admin/wrong-reset-one —— **按账号**清空某个账号的错题本。
   ★ 用途：题库改版后，旧错题里存的「选了第几项」会跟新选项顺序错位，
     对着错题本复习反而会记错。owner 指定账号清一次即可。
   ★ 只清 st.wrong（错题本本体），**不动**：
       - st.exams 里的 wrongIds / wrongPicks（那是考试明细的历史快照）
       - st.best（最好成绩）
       - 其他任何账号
   ★ 用完即废：执行成功后写标志进 KV，再调直接 404 ——
     不留「清空某人错题本」的后门（用户一直反对这类批量清除能力）。
   ★ 同时写 wrongResetAt：客户端据此把**本机缓存**的错题也作废，
     否则清完服务器，本机一同步又推回来。 */
async function handleQWrongResetOne(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const owner = await isQuizOwner(req, env);
  if (!owner) return fail('需要拥有者权限', 403);
  const flag = await env.KV.get('q:cfg:wrong-reset-one-once', 'json');
  if (flag && flag.done) return fail('该一次性操作已执行过', 404);
  let b = {};
  try { b = await qReadBody(req); } catch (e) { b = {}; }
  if (String(b.token || '') !== 'WONGRESETONE-20261124') return fail('口令不对', 403);
  const target = String(b.name || '').trim();
  if (!target) return fail('缺少 name（要清谁的错题本）');

  const sk = qState(target);
  const rec = await env.KV.get(sk, 'json');
  const st = (rec && rec.state && typeof rec.state === 'object') ? rec.state : null;
  if (!st) return fail('该账号没有答题状态：' + target, 404);
  const before = (st.wrong && typeof st.wrong === 'object') ? Object.keys(st.wrong).length : 0;
  st.wrong = {};
  st.wrongResetAt = Date.now();
  await env.KV.put(sk, JSON.stringify({ state: st, name: target, at: Date.now() }));
  await env.KV.put('q:cfg:wrong-reset-one-once',
    JSON.stringify({ done: true, at: Date.now(), name: target, questions: before }));
  return json({ ok: true, name: target, questions: before });
}

/* ---------- 答题站：全员答题数据 ---------- */
/* 当前题库里真实存在的题号集合。
   题库换版后，老题号（v6x-001…）就成���**孤儿错题** ——
   错题本里点开是空的，但后台还按条数统计，显示与实际对不上。 */
async function qValidIds(env) {
  const out = {};
  try {
    const qb = await qLoadQbank(env);
    if (qb && qb.boards) {
      for (const b of qb.boards) {
        for (const q of (b.questions || [])) out[q.id] = 1;
      }
    }
  } catch (e) { /* 题库读不到就不过滤 */ }
  return out;
}

async function collectQuizRows(env) {
  const list = await env.KV.list({ prefix: 'q:user:' });
  const rows = [];
  const valid = await qValidIds(env);
  /* ★ 先把**现存的考试明细**列出来：汇总里那些明细已经没了的
     （删过一次 / 180 天过期）不该再计入「考试次数」——
     否则后台永远显示「考试=1」，用户点删除也说删不掉。 */
  let live = null;
  try {
    const subs = await env.KV.list({ prefix: 'q:sub:', limit: 1000 });
    /* 一次最多列 1000 条；正好满 1000 说明可能还有更多，
       这次就不过滤（宁可多显示一条，也不要误显示） */
    if (subs.keys.length < 1000) {
      live = {};
      for (const k of subs.keys) live[k.name.slice('q:sub:'.length)] = 1;
    }
  } catch (e) { live = null; }
  for (const k of list.keys) {
    const u = await env.KV.get(k.name, 'json');
    if (!u) continue;
    const rec = await env.KV.get(qState(u.name), 'json');
    const st = (rec && rec.state) ? rec.state : null;
    const examsRaw = (st && Array.isArray(st.exams)) ? st.exams : [];
    /* 明细已不存在的（孤儿汇总）不算数
       ★★ 2026-11-26 修：原来条件是 `!e || !e.subId || live[e.subId]` ——
          **没有 subId 的（明细从来没存上）反而被算进去了**，
          于是管理后台显示「考试场次 1」，而「全部记录」里那条根本不存在，
          两个数字对不上（用户 2026-11-26 反馈"总考试数量也对不上"）。
          ★ 现在：**只有明细确实存在的才算场次**。
            没 subId 的（孤儿）单独放 orphanExams —— 不计入场次，
            但**仍然要在列表里显示**，否则管理员根本看不到、也删不掉它。 */
    const orphanExams = [];
    const exams = live ? examsRaw.filter(function (e) {
      if (!e) return false;
      if (!e.subId) { orphanExams.push(e); return false; }   /* 孤儿：不计场次 */
      return !!live[e.subId];
    }) : examsRaw.filter(function (e) {
      if (!e) return false;
      if (!e.subId) { orphanExams.push(e); return false; }
      return true;
    });
    const last = exams.length ? exams[exams.length - 1] : null;
    const best = (st && st.best && last) ? (st.best[last.board] || null) : null;
    rows.push({
      name: u.name, role: u.role || 'user', enabled: !!u.enabled,
      createdAt: u.createdAt || 0, lastLoginAt: u.lastLoginAt || null,
      /* ★ 场次 = 明细确实存在的条数（与「全部记录」口径一致） */
      exams: exams.length,
      /* ★ 列表里带上孤儿记录（明细没存上的）—— 不计入场次，但要**看得见**，
         否则管理员既对不上数，也没法把它删掉（用户 2026-11-26 反馈）。 */
      examList: exams.concat(orphanExams),
      orphanCount: orphanExams.length,
      score: last ? last.score : null, total: last ? last.total : null,
      at: last ? last.at : null,
      /* 错题数只算**当前题库里还有的**那些（老题号的孤儿错题不算，
         否则后台显示 11 个、点进去却是空的） */
      wrong: (st && st.wrong)
        ? Object.keys(st.wrong).filter(function (k) { return valid[k]; }).length
        : 0,
      best: best ? { score: best.score, total: best.total, at: best.at } : null
    });
  }
  rows.sort((a, b) => (b.at || 0) - (a.at || 0));
  return rows;
}

async function handleQQuizStats(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  const rows = await collectQuizRows(env);
  return json({ ok: true, rows });
}

/* CSV 单元格：含逗号/引号/换行就加引号，内部的引号翻倍 */
function csvCell(v) {
  let s = (v == null) ? '' : String(v);
  if (/[",\r\n]/.test(s)) s = '"' + s.replace(/"/g, '""') + '"';
  return s;
}

/* 导出全员答题数据。带 UTF-8 BOM —— Excel / WPS 双击能直接认中文。 */
async function handleQQuizExport(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  const rows = await collectQuizRows(env);
  const head = ['账号', '角色', '账号状态', '考试时间', '板块', '得分', '总题数', '得分率',
    '用时(秒)', '累计考试次数', '最好成绩', '错题数', '注册时间', '最后登录'];
  const lines = [head.join(',')];
  const fmtTime = (t) => {
    if (!t) return '';
    const d = new Date(t);
    const p = (n) => (n < 10 ? '0' + n : '' + n);
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' '
      + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
  };
  const roleCn = (r) => (r === 'admin' ? '管理员' : '普通用户');

  for (const r of rows) {
    const base = [
      r.name, roleCn(r.role), r.enabled ? '正常' : '已封禁',
      fmtTime(r.at), '', r.score == null ? '' : r.score, r.total == null ? '' : r.total,
      (r.score == null || !r.total) ? '' : (Math.round(r.score * 100 / r.total) + '%'),
      '', r.exams,
      r.best ? (r.best.score + '/' + r.best.total) : '',
      r.wrong, fmtTime(r.createdAt), fmtTime(r.lastLoginAt)
    ];
    if (!r.examList.length) { lines.push(base.map(csvCell).join(',')); continue; }
    for (const e of r.examList) {
      const row = base.slice();
      row[3] = fmtTime(e.at);
      row[4] = e.boardName || e.board || '';   /* 板块名，不是 id */
      row[5] = e.score == null ? '' : e.score;
      row[6] = e.total == null ? '' : e.total;
      row[7] = e.total ? (Math.round(e.score * 100 / e.total) + '%') : '';
      row[8] = e.usedMs ? Math.round(e.usedMs / 1000) : '';
      lines.push(row.map(csvCell).join(','));
    }
  }

  const csv = '\uFEFF' + lines.join('\r\n');
  const stamp = fmtTime(Date.now()).replace(/[-: ]/g, '');
  return new Response(csv, {
    status: 200,
    headers: withCors(req, env, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': 'attachment; filename="quiz-data-' + stamp + '.csv"'
    })
  });
}

/* ---------- 答题站：账号管理（管理员） ---------- */
async function handleQAdminUsers(req, env, path) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  if (req.method === 'GET') {
    const list = await env.KV.list({ prefix: 'q:user:' });
    const users = [];
    for (const k of list.keys) {
      const u = await env.KV.get(k.name, 'json');
      if (!u) continue;
      users.push({
        id: u.id, name: u.name, role: u.role || 'user', enabled: !!u.enabled,
        createdAt: u.createdAt || 0, lastLoginAt: u.lastLoginAt || null,
        updAt: u.updAt || null, pwdAt: u.pwdAt || null
      });
    }
    users.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
    return json({ ok: true, users });
  }

  /* PUT /api/q/admin/users/:id —— 启停 / 改密码 / 改角色 */
  const id = decodeURIComponent(path.replace('/api/q/admin/users/', ''));
  if (req.method === 'PUT') {
    let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
    const u = await env.KV.get(qUser(id), 'json');
    if (!u) return fail('账号不存在', 404);
    if (u.name === admin.name && b.enabled === false) return fail('不能停用自己这个管理员', 403);
    /* ★ 拥有者不能被停用 —— 否则「拥有者有且只有这 2 个」就不成立了。
       （降级 owner 也在下面那条 role 分支里挡住了） */
    if (b.enabled === false && (u.role === 'owner' || QUIZ_OWNERS.indexOf(u.name) >= 0)) {
      return fail('拥有者不能停用', 403);
    }
    let revoke = false;
    const oldRole = u.role;
    const oldEnabled = u.enabled !== false;
    if (typeof b.enabled === 'boolean') u.enabled = b.enabled;
    if (b.role) {
      /* ★ 角色变更**只有拥有者**能做（2026-11-23）。
         拥有者身份固定（ZM1 / ZM2，有且只有 2 个）：
           既不能被降级成管理员，也不能把 owner 转给别人。 */
      if (admin.role !== 'owner') return fail('只有拥有者可以调整管理员身份', 403);
      if (u.role === 'owner' || QUIZ_OWNERS.indexOf(u.name) >= 0) {
        return fail('拥有者身份固定，不能修改', 403);
      }
      /* ★ 四档角色：owner / admin / test / user。
         test（绿底标签）= 权限**等同普通用户**，唯一区别是它交卷产生的
         「待复核」提醒**不发站外邮件**（站内通知照发）。
         isQuizAdmin 仍然只认 admin/owner，所以 test 进不了管理后台。 */
      u.role = (b.role === 'admin') ? 'admin' : (b.role === 'test') ? 'test' : 'user';
    }
    if (b.pwd) {
      if (String(b.pwd).length < 6) return fail('密码至少 6 位');
      const { hash, salt } = await hashPassword(String(b.pwd), null, env);
      u.pwd = hash; u.salt = salt;
      u.pwdAt = Date.now();
      revoke = true;
    }
    /* ★ 给当事人发站内通知（文案见 站内通知文案（2026-11-23）.md） */
    if (u.role !== oldRole) {
      const nowAdmin = u.role === 'admin';
      const nowTest = u.role === 'test';
      await qNotify(env, u.name,
        nowAdmin ? 'role_admin' : (nowTest ? 'role_test' : 'role_user'),
        nowAdmin ? '你已被设为管理员' : (nowTest ? '你已被设为测试账号' : '管理员身份已取消'),
        nowAdmin
          ? admin.name + ' 已将你设为答题库管理员，现在你可以查看全员答题数据、导出报表、管理账号。你原有的学习记录不受影响。'
          : (nowTest
            ? admin.name + ' 已将你设为测试账号。你的权限和普通用户完全一样（答题、看成绩、错题本、通知都正常），'
              + '唯一的区别是：你交卷后的「待复核」提醒只会出现在站内通知里，不会发邮件给管理员和拥有者。'
              + '你的学习记录、错题本和考试成绩都不受影响。'
            : admin.name + ' 已取消你的管理员身份。你原有的学习记录、错题本和考试成绩都不受影响，仍然可以正常答题。'),
        '#/', admin.name);
    }
    if (u.enabled === false && oldEnabled) {
      await qNotify(env, u.name, 'banned', '账号已被停用',
        admin.name + ' 已停用你的账号，暂时无法登录。如有疑问请联系管理员。', '', admin.name);
    } else if (u.enabled !== false && !oldEnabled) {
      await qNotify(env, u.name, 'unbanned', '账号已恢复',
        admin.name + ' 已恢复你的账号，可以正常登录了。', '', admin.name);
    }
    if (b.pwd) {
      await qNotify(env, u.name, 'pwd_reset', '密码已被重置',
        admin.name + ' 已重置你的密码，请用新密码登录。', '#/login', admin.name);
    }
    /* ★★★ 账号被撤销管理身份 / 被停用 → **同步关掉他的站外邮件通知**，
       并给**旧邮箱**发一封「以后不会再收到通知」的告知信（标明原因和操作人）。
       不然人已经走了（或权限没了），管理员邮箱还在收他的考试提醒，
       而本人也不知道自己的提醒已经被关了。
       删除账号是另一条路：见下面的 DELETE 分支。 */
    let mailOff = false;
    if (u.role !== oldRole && u.role !== 'admin' && u.role !== 'owner' && u.email) {
      const oldMail = u.email;
      u.email = ''; mailOff = true;
      await qSendMail(env, oldMail, qUnbindMail(u.name, oldMail, Date.now(),
        '管理员身份已被取消', admin.name, false));
    }
    if (u.enabled === false && oldEnabled && u.email) {
      const oldMail = u.email;
      u.email = ''; mailOff = true;
      await qSendMail(env, oldMail, qUnbindMail(u.name, oldMail, Date.now(),
        '账号已被停用', admin.name, false));
    }
    u.updAt = Date.now();
    await env.KV.put(qUser(id), JSON.stringify(u));
    const s = await env.KV.get(qUid(u.name), 'json');
    if (s) {
      s.iat = bumpIat(s.iat);
      s.role = u.role;
      s.enabled = u.enabled !== false;
      if (revoke) s.jti = '__revoked__';
      await env.KV.put(qUid(u.name), JSON.stringify(s), { expirationTtl: TTL_SESSION });
    }
    if (revoke) await qPurgeSessions(env, u.name);
    return json({ ok: true, revoked: revoke, mailOff: mailOff });
  }

  /* DELETE —— 删除账号 */
  if (req.method === 'DELETE') {
    const u = await env.KV.get(qUser(id), 'json');
    if (!u) return fail('账号不存在', 404);
    if (u.name === admin.name) return fail('不能删掉自己这个管理员', 403);
    /* ★ 拥有者不能被删除（用户要求：拥有者有且只有 ZM1、ZM2 两个） */
    if (u.role === 'owner' || QUIZ_OWNERS.indexOf(u.name) >= 0) {
      return fail('拥有者不能删除', 403);
    }
    const prev = await env.KV.get(qUid(u.name), 'json');
    /* ★ 删除账号前先给**旧邮箱**发一封「以后不会再收到通知」的告知信
       （标明原因=账号已被删除、操作人是谁）。
       记录马上就没了，不先发就再也发不出这封信了。 */
    if (u.email) {
      await qSendMail(env, u.email, qUnbindMail(u.name, u.email, Date.now(),
        '账号已被删除', admin.name, u.name === admin.name));
    }
    await env.KV.delete(qUser(id));
    await env.KV.delete(qName(u.name));
    await env.KV.delete(qState(u.name));
    /* ★★★ 连带删掉这个账号的**全部考试记录**（2026-11-26 修）。
       原来只删了账号本身，考试记录 q:sub: 留着 →
       待复核列表里出现一堆「账号已不存在」的幽灵记录，
       管理员点进去能改分，但成绩写不回任何人（账号都没了）。
       判分缓存 q:ai:<subId>:<qid> 也一并清掉。 */
    const subs = await qSubsOfName(env, u.name);
    /* ★ 空 id 一律跳过 —— 删 "q:sub:"（空 id）既没用又危险 */
    const realSubs = subs.filter(function (s) { return !!s; });
    for (const sid of realSubs) {
      await qDeleteSub(env, sid, u.name);
    }
    await qPurgeSessions(env, u.name);
    await env.KV.put(qUid(u.name), JSON.stringify({
      token: '', jti: '__deleted__', iat: bumpIat(prev && prev.iat), role: u.role, enabled: false
    }), { expirationTtl: TTL_SESSION });
    return json({ ok: true, removedSubs: realSubs.length });
  }

  return fail('不支持的方法', 405);
}

/* ---------- 答题站：收通知的邮箱（管理员 / 拥有者自己填） ----------
   ★ 存在**当前登录者**的 q:user:<id>.email 里 ——
     管理后台是共享页面，但每个人的邮箱只归自己，别的管理员看不到。
   ★ 账号被撤销管理身份 / 停用 / 删除时，邮箱会同步清空（见 handleQAdminUsers）。 */
async function handleQAdminEmail(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  if (req.method === 'GET') {
    const me = await env.KV.get(qUser(admin.id), 'json');
    /* 用量：几个管理员/拥有者开了邮件提醒 */
    let mailUsers = 0, total = 0;
    const list = await env.KV.list({ prefix: 'q:user:' });
    for (const k of list.keys) {
      const u = await env.KV.get(k.name, 'json');
      if (!u || u.enabled === false) continue;
      if (u.role !== 'admin' && u.role !== 'owner') continue;
      total++;
      if (qValidEmail(u.email)) mailUsers++;
    }
    /* 发件域名用量（Resend 免费版上限 3 个）——查不到就 null，前端显示「未配置」 */
    const domains = await qResendDomains(env);
    /* ★ 抑制名单：自己的邮箱在里面的话，邮件**发不出去**（Resend 静默丢弃），
       必须提前告诉管理员，否则他只会觉得「邮件没到」。 */
    const suppressedList = await qResendSuppressed(env);
    const myEmail = String((me && me.email) || '').trim();
    return json({
      ok: true,
      email: myEmail,
      mailUsers: mailUsers,
      total: total,
      domains: domains,
      suppressed: !!myEmail && suppressedList.indexOf(myEmail.toLowerCase()) >= 0,
      from: String((env && env.RESEND_FROM) || '').trim() || Q_MAIL_FROM_DEFAULT,
      configured: !!(env && env.RESEND_API_KEY),
    });
  }

  if (req.method === 'POST') {
    let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
    const em = String(b.email || '').trim();
    if (em && !qValidEmail(em)) return fail('邮箱格式不对，请检查一下');
    const u = await env.KV.get(qUser(admin.id), 'json');
    if (!u) return fail('账号不存在', 404);
    const old = String(u.email || '').trim();
    u.email = em;
    u.emailAt = Date.now();
    await env.KV.put(qUser(admin.id), JSON.stringify(u));

    /* ★★★ 绑定 / 换绑的那一刻，**立刻**给这个邮箱发一封确认信；
       取消绑定的那一刻，给**旧邮箱**发一封「以后不会再收到通知」的告知信。
       ① 告诉本人"绑好了" / "已关闭"；
       ② 顺便验证这个邮箱**真的能收到** —— 被抑制、进垃圾箱、发信报错，
          都会在这封信上暴露出来，不用等到真有考试要复核时才发现收不到。
       ★ 保存本身**不受邮件影响**：发信失败照样保存成功，只在返回值里带出去。
       ★ 邮箱没变（重复点保存）就不重复发，免得刷屏。 */
    let mail = { sent: false, skipped: true, error: '' };
    if (em && em !== old) {
      mail = await qSendMail(env, em, qBindMail(admin.name, em, u.emailAt));
    } else if (!em && old) {
      /* 本人自己把框清空 → 往旧邮箱发一封"不再通知"的信（标明是自己操作的） */
      mail = await qSendMail(env, old, qUnbindMail(admin.name, old, u.emailAt, '你本人取消了邮件通知', admin.name, true));
    }
    return json({
      ok: true, email: em, changed: em !== old,
      mailSent: !!mail.sent,
      mailSkipped: (em === old),
      mailError: mail.error || '',
    });
  }

  return fail('不支持的方法', 405);
}

/* ---------- 答题站：心跳（刷新 lastSeen） ----------
   ★ 没有它，在线判定会「5 分钟后自动掉线」：
     在线判定看 q:sess 记录的 lastSeen 是否在 Q_ONLINE_WINDOW_MIN 内，
     而 lastSeen 只在登录那一刻写过一次 —— 之后没人刷新它。
   工作台那边有 /api/ping 干这件事，答题站一开始漏了。 */
async function handleQPing(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  /* POST + form body 传令牌 → 简单请求，不预检 */
  let tk = '';
  if (req.method === 'POST') {
    let b = {};
    try { b = await qReadBody(req); } catch (e) { b = {}; }
    tk = String(b.tk || '').slice(0, 4000);
  }
  const s = await getQuizSession(req, env, tk);
  if (!s) return json({ ok: false, error: 'no_session' }, 401);

  const now = Date.now();
  const rec = await env.KV.get(qSess(s.jti), 'json');
  if (!rec) {
    /* 会话记录没了（比如 TTL 过期），补一条，免得刚登录就掉出在线列表 */
    await env.KV.put(qSess(s.jti), JSON.stringify({
      jti: s.jti, name: s.name, role: s.role, ip: s.ip, ua: '',
      guest: false, loginAt: s.loginAt || now, lastSeen: now, expAt: s.expAt
    }), { expirationTtl: TTL_SESSION });
    return json({ ok: true, lastSeen: now, revived: true });
  }
  /* 60 秒内的重复心跳不重写，省掉无谓的 KV 写 */
  if (now - (rec.lastSeen || 0) < 60000) return json({ ok: true, skipped: true });
  rec.lastSeen = now;
  await env.KV.put(qSess(s.jti), JSON.stringify(rec), { expirationTtl: TTL_SESSION });
  return json({ ok: true, lastSeen: now });
}

/* ---------- 答题站：在线情况（管理员） ---------- */
/* ★ 2026-11-25 额度优化：在线列表加 30 秒进程内缓存。
   原来每个会话要读 4 次 KV（sess + uid + name + user），
   会话一多这个接口就要 22~30 秒 —— 慢、还烧 KV 读额度。
   在线状态本来就允许几十秒延迟，缓存 30 秒完全够。 */
let Q_ONLINE_CACHE = null;
const Q_ONLINE_CACHE_MS = 30000;

async function handleQAdminOnline(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  const now = Date.now();
  if (Q_ONLINE_CACHE && (now - Q_ONLINE_CACHE.at) < Q_ONLINE_CACHE_MS) {
    return json({ ok: true, online: Q_ONLINE_CACHE.rows, cached: true });
  }

  const list = await env.KV.list({ prefix: 'q:sess:' });
  const rows = [];
  for (const k of list.keys) {
    const s = await env.KV.get(k.name, 'json');
    if (!s) continue;
    if (now > (s.expAt || 0)) { await env.KV.delete(k.name); continue; }
    const ptr = await env.KV.get(qUid(s.name), 'json');
    if (!ptr || ptr.jti !== s.jti) continue;          /* 单点登录后失效的旧会话不算 */
    const lastSeen = s.lastSeen || s.loginAt || 0;
    if (now - lastSeen > Q_ONLINE_WINDOW_MIN * 60000) continue;
    const uId = await env.KV.get(qName(s.name), 'json');
    const u = uId ? await env.KV.get(qUser(uId), 'json') : null;
    rows.push({
      jti: s.jti || k.name.slice(7), name: s.name, ip: s.ip,
      role: (u && u.role) || s.role || 'user',
      enabled: u ? !!u.enabled : true,
      lastSeen, loginAt: s.loginAt,
      leftMinutes: Math.max(0, Math.round((s.expAt - now) / 60000))
    });
  }
  rows.sort((a, b) => b.lastSeen - a.lastSeen);
  Q_ONLINE_CACHE = { at: now, rows: rows };
  return json({ ok: true, online: rows });
}

/* ---------- 答题站：初始化管理员（一次性） ----------
   首次部署时用来建 ZM1 / ZM2 两个管理员（口令按需求固定）。
   ★ 建过之后这个接口**永久关闭** —— 跟工作台 /api/init 一个套路：
     留一个「谁都能重置管理员口令」的接口等于给站点开后门。 */
async function handleQInit(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  const list = await env.KV.list({ prefix: 'q:user:' });
  for (const k of list.keys) {
    const u = await env.KV.get(k.name, 'json');
    if (u && u.role === 'admin') return fail('管理员已存在，请在管理后台操作', 409);
  }
  const ADMINS = [{ name: 'ZM1', pwd: 'ZM1' }, { name: 'ZM2', pwd: 'ZM2' }];
  const created = [];
  for (const a of ADMINS) {
    const id = token().slice(0, 12);
    const { hash, salt } = await hashPassword(a.pwd, null, env);
    await env.KV.put(qUser(id), JSON.stringify({
      id, name: a.name, pwd: hash, salt, role: 'admin', enabled: true, createdAt: Date.now()
    }));
    await env.KV.put(qName(a.name), JSON.stringify(id));
    created.push(a.name);
  }
  return json({ ok: true, msg: '管理员已创建，请用它登录', created });
}

/* ---------- 答题站：一次性运维（管理员） ----------
   建/重置 ZM1、ZM2 两个管理员；可把新站点域名加进 ALLOW_ORIGINS。
   只影响答题站账号空间，不碰工作台的任何账号。 */
async function handleQAdminSetup(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isQuizAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  /* ★ 一旦存在拥有者，setup 就**只有拥有者能调** ——
     否则普通管理员能重置 ZM1/ZM2 的密码 → 直接拿到拥有者权限（提权漏洞）。
     没有任何拥有者时（首次初始化）管理员也能调，用于把 ZM1/ZM2 升为拥有者。 */
  if (await hasQuizOwner(env) && admin.role !== 'owner') {
    return fail('只有拥有者可以执行初始化', 403);
  }
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  let b;
  try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }

  const ADMINS = [{ name: 'ZM1', pwd: 'ZM1' }, { name: 'ZM2', pwd: 'ZM2' }];
  const created = [], updated = [];
  for (const a of ADMINS) {
    const id = await env.KV.get(qName(a.name), 'json');
    const { hash, salt } = await hashPassword(a.pwd, null, env);
    if (id) {
      const u = await env.KV.get(qUser(id), 'json');
      if (!u) continue;
      /* ★ ZM1 / ZM2 是固定的两个拥有者 */
      u.pwd = hash; u.salt = salt; u.role = 'owner'; u.enabled = true;
      u.pwdAt = Date.now(); u.updAt = Date.now();
      await env.KV.put(qUser(id), JSON.stringify(u));
      updated.push(a.name);
    } else {
      const nid = token().slice(0, 12);
      await env.KV.put(qUser(nid), JSON.stringify({
        /* ★ 新建分支也要是 owner —— 之前只在「更新」分支改了 role，
           导致账号被删后重建会变成 admin，拥有者就只剩一个了。 */
        id: nid, name: a.name, pwd: hash, salt, role: 'owner', enabled: true, createdAt: Date.now()
      }));
      await env.KV.put(qName(a.name), JSON.stringify(nid));
      created.push(a.name);
    }
  }

  let allowOrigins = env.ALLOW_ORIGINS || '';
  if (b.origin) {
    const list = allowOrigins.split(',').map((x) => x.trim()).filter(Boolean);
    if (list.indexOf(b.origin) < 0) list.push(b.origin);
    allowOrigins = list.join(',');
    env.ALLOW_ORIGINS = allowOrigins;
    const cfg = await env.KV.get('config:server', 'json');
    if (cfg) {
      cfg.allowOrigins = allowOrigins;
      await env.KV.put('config:server', JSON.stringify(cfg));
    }
  }
  return json({ ok: true, created, updated, allowOrigins });
}

/* ---------- 一次性：拥有者移交（仅拥有者会话） ----------
   背景：那次误操作临时建了 ZM1 当拥有者，而系统接口既不许降级拥有者、
   也不许转移拥有者（错误信息原文就是「想移交请直接改数据库」）。
   这个接口在服务端直接改 KV 完成移交，**做完一次就永久关闭**。
   用法：POST { to: '目标账号名', remove: ['要删掉的账号名', ...] } */
async function handleOwnerTransfer(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  if (req.method !== 'POST') return fail('仅支持 POST', 405);

  const done = await env.KV.get('ops:owner_transfer', 'json');
  if (done) return fail('拥有者移交已完成，接口已关闭', 409);

  const admin = await isAdmin(req, env);
  if (!admin || !isOwner(admin)) return fail('需要拥有者权限', 403);

  let b;
  try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
  const to = String(b.to || '').trim();
  const remove = Array.isArray(b.remove) ? b.remove.map(x => String(x || '').trim()).filter(Boolean) : [];
  if (!to) return fail('缺少目标账号名');

  const targetId = await env.KV.get(kName(to), 'json');
  const target = targetId ? await env.KV.get(kUser(targetId), 'json') : null;
  if (!target) return fail('目标账号不存在：' + to, 404);

  const removed = [];
  for (const nm of remove) {
    if (nm === to) continue;
    const id = await env.KV.get(kName(nm), 'json');
    const u = id ? await env.KV.get(kUser(id), 'json') : null;
    if (!u) continue;
    await env.KV.delete(kUser(id));
    await env.KV.delete(kName(nm));
    await env.KV.delete(kUid(nm));
    await purgeUserSessions(env, nm);
    removed.push(nm);
  }

  target.role = 'owner';
  target.enabled = true;
  target.updAt = Date.now();
  await env.KV.put(kUser(targetId), JSON.stringify(target));
  /* 让目标账号的会话立刻带上新角色 */
  const s = await env.KV.get(kUid(to), 'json');
  if (s) {
    s.role = 'owner';
    await env.KV.put(kUid(to), JSON.stringify(s), { expirationTtl: TTL_SESSION });
  }

  await env.KV.put('ops:owner_transfer', JSON.stringify({ at: Date.now(), to, removed }));
  return json({ ok: true, to, removed });
}

/* ---------- 管理后台 ---------- */
async function isAdmin(req, env) {
  const s = await getSession(req, env);
  if (!s || s.guest) return null;
  const id = await env.KV.get(kName(s.name), 'json');
  const u = id ? await env.KV.get(kUser(id), 'json') : null;
  return u && u.enabled && (u.role === 'admin' || u.role === 'owner') ? u : null;
}

/* ★ 拥有者（owner）：比管理员高一级。
   非拥有者的管理员对拥有者账号一律只能看、不能改 ——
   踢下线、改密码、停用、删除、动角色，全部拦在服务端。 */
const isOwner = (u) => !!(u && u.role === 'owner');

/** 按账号名查它是不是拥有者（踢下线时用：会话里只有名字） */
async function isOwnerName(env, name) {
  const id = await env.KV.get(kName(name), 'json');
  if (!id) return false;
  const u = await env.KV.get(kUser(id), 'json');
  return isOwner(u);
}

/** 清掉某用户在 sess: 里残留的会话记录。
    只影响管理后台的「在线列表」——令牌作废靠指针 iat，不靠这里。 */
async function purgeUserSessions(env, name) {
  const list = await env.KV.list({ prefix: 'sess:' });
  for (const k of list.keys) {
    const s = await env.KV.get(k.name, 'json');
    if (s && s.name === name) await env.KV.delete(k.name);
  }
}

/* ---------- Token 用量计量 ---------- */
const kUsage = (name) => 'usage:' + name;

/** 把一次调用的 usage 累加到该账号名下。计量失败绝不能影响用户拿结果，
 *  所以内部全程吞异常，调用方也不用 await 它。 */
async function addUsage(env, name, usage) {
  try {
    if (!name || !usage) return;
    const p = Number(usage.prompt_tokens) || 0;
    const c = Number(usage.completion_tokens) || 0;
    const t = Number(usage.total_tokens) || (p + c);
    if (!t && !p && !c) return;
    const cur = (await env.KV.get(kUsage(name), 'json'))
      || { total: 0, prompt: 0, completion: 0, calls: 0, at: 0 };
    cur.total += t; cur.prompt += p; cur.completion += c;
    cur.calls += 1; cur.at = Date.now();
    await env.KV.put(kUsage(name), JSON.stringify(cur));
  } catch (e) { /* 计量是旁路，坏了也不能拖垮主流程 */ }
}

/** 流式响应：从 SSE 里捞 usage。MiniMax 会在最后一个 chunk 里带 usage，
 *  所以整段扫一遍只累加那一次。
 *  用 tee() 分一支出来扫，另一支原样回给浏览器 —— 浏览器端代码一行不用改。 */
async function scanStreamUsage(body, env, name) {
  try {
    const reader = body.getReader();
    const dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).trim();
        buf = buf.slice(i + 1);
        if (line.indexOf('data:') !== 0) continue;
        const raw = line.slice(5).trim();
        if (!raw || raw === '[DONE]') continue;
        try {
          const j = JSON.parse(raw);
          if (j && j.usage) await addUsage(env, name, j.usage);
        } catch (_) { /* 非 JSON 的心跳行，忽略 */ }
      }
    }
  } catch (_) { /* 同上，旁路 */ }
}

/** 这次调用记在谁头上。游客也耗额度，单开一个桶，
 *  否则游客白嫖的量在管理台完全看不见。 */
const usageBucket = (s) => (s && !s.guest ? s.name : '__guest__');

async function handleAdminUsers(req, env, path) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);

  if (req.method === 'GET') {
    const list = await env.KV.list({ prefix: 'user:' });
    const users = [];
    for (const k of list.keys) {
      const u = await env.KV.get(k.name, 'json');
      if (!u) continue;
      /* ★ 用量一并带出来，管理台不用再发一次请求 */
      const us = (await env.KV.get(kUsage(u.name), 'json'))
        || { total: 0, prompt: 0, completion: 0, calls: 0, at: 0 };
      users.push({
        id: u.id, name: u.name, role: u.role, enabled: !!u.enabled,
        createdAt: u.createdAt, lastLoginAt: u.lastLoginAt || null,
        /* updAt = 最后一次**任意**修改；pwdAt = 最后一次改密码。
           两者都带上，否则管理台问「密码什么时候改的」只能回答「不知道」——
           那正是之前没记录、也没暴露造成的。 */
        updAt: u.updAt || null, pwdAt: u.pwdAt || null,
        usage: { total: us.total || 0, prompt: us.prompt || 0, completion: us.completion || 0,
          calls: us.calls || 0, at: us.at || null }
      });
    }
    users.sort((a, b) => (a.createdAt || 0) - (b.createdAt || 0));
    const guest = (await env.KV.get(kUsage('__guest__'), 'json')) || null;
    return json({ ok: true, users, guestUsage: guest ? (guest.total || 0) : 0 });
  }

  if (req.method === 'POST') {
    let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
    const name = String(b.name || '').trim();
    const pwd = String(b.pwd || '');
    /* ★★ 拥有者有且只有一个，且**只能由 /api/init 首次初始化产生**。
       原来这里写的是「拥有者也能建拥有者」，于是拥有者可以无限增殖 ——
       一个人开一堆小号全塞成 owner，普通管理员完全管不动。
       现在前端不给这个选项，服务端也硬拦，两道都留。 */
    if (b.role === 'owner') {
      return fail('拥有者唯一，不可新增（拥有者由系统首次初始化时产生）', 403);
    }
    const role = (b.role === 'admin') ? 'admin' : 'user';
    /* 这里不需要再扫一遍「系统里是不是已经有拥有者」——
       上面那道 role==='owner' 的拒绝已经把唯一的造 owner 入口堵死了，
       而 handleInit 建的是 admin、PUT 那头也堵了，三条路全断。
       （曾经在这里加过一个「已有 owner 就拒绝」的兜底循环，
        结果它对**每一个**建号都生效 —— 系统里有拥有者之后连普通用户都建不出来。）*/
    if (!name || !pwd) return fail('账号与密码都要填');
    if (name.length > 32) return fail('账号太长（最多 32 字符）');
    if (pwd.length < 6) return fail('密码至少 6 位');
    if (await env.KV.get(kName(name))) return fail('这个账号已存在', 409);
    const id = token().slice(0, 12);
    const { hash, salt } = await hashPassword(pwd, null, env);
    const u = { id, name, pwd: hash, salt, role, enabled: true, createdAt: Date.now() };
    await env.KV.put(kUser(id), JSON.stringify(u));
    /* ★ 必须 JSON.stringify：读的时候用的是 get(key,'json')，
       存裸字符串的话 JSON.parse 会失败，登录就永远认不出这个账号。 */
    await env.KV.put(kName(name), JSON.stringify(id));
    return json({ ok: true, id }, 200);
  }

  /* PUT /api/admin/users/:id —— 改密码 / 改角色 / 启停 */
  const id = decodeURIComponent(path.replace('/api/admin/users/', ''));
  if (req.method === 'PUT') {
    let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
    const u = await env.KV.get(kUser(id), 'json');
    if (!u) return fail('账号不存在', 404);
    /* ★ 拥有者保护 */
    if (isOwner(u) && !isOwner(admin)) return fail('拥有者账号只能由拥有者本人修改', 403);
    if (isOwner(u) && b.role && b.role !== 'owner') return fail('不能降级拥有者账号', 403);
    if (isOwner(u) && b.enabled === false) return fail('不能停用拥有者账号', 403);
    /* ★★ 也不许把别人**升**成拥有者。升格是「新增一个拥有者」，
       和 POST 的限制是同一件事 —— 只堵新增那一头等于留了个后门：
       「先建成管理员，再改成拥有者」照样能造出第二个。
       降级方向上面已经堵了，两头都堵才真正保证「有且只有一个」。
       ------------------------------------------------------------
       ★ 2026-12-08 修正：原来这道门一刀切（谁都不能升），
       可下面那段 `self` 分支的注释写得很清楚 ——「升 owner 只允许两种人做：
       本来就是拥有者的，或者**给自己升**（首个拥有者的产生方式）」。
       两处逻辑自相矛盾：前面的门先把「给自己升」也拦死了 ⇒
       工作台**永远建不出首个拥有者**，
       「被踢 IP 名单」这类 owner 专属接口对所有 admin 都是 403（2026-12-08 实测）。
       ⇒ 改成：**给自己升** + **系统里目前还没有拥有者** 时放行，其余一律 403。
       「目前没有拥有者」这个条件是为了不出现第二个拥有者。 */
    if (!isOwner(u) && b.role === 'owner') {
      let hasOwner = false;
      if (u.name === admin.name) {
        const ul = await env.KV.list({ prefix: 'user:' });
        for (const k of ul.keys) {
          const ou = await env.KV.get(k.name, 'json');
          if (ou && ou.role === 'owner') { hasOwner = true; break; }
        }
      }
      if (!(u.name === admin.name && !hasOwner)) {
        return fail('拥有者唯一，不可新增或提升（想移交请直接改数据库）', 403);
      }
    }
    let revoke = false;
    if (typeof b.enabled === 'boolean') u.enabled = b.enabled;
    /* ★ 三档角色：owner / admin / user。
       原来只认 'admin'，传 owner 会被静默打成 user —— 升权看着成功、
       其实把人降级了，而且因为 owner 权限更大，升完之后反而什么都做不了。
       「升 owner」只允许两种人做：本来就是拥有者的，
       或者**给自己升**（首个拥有者的产生方式；给别人升一律压回 admin）。 */
    if (b.role) {
      const self = u.name === admin.name;
      u.role = (b.role === 'owner' && (isOwner(admin) || self)) ? 'owner'
        : (b.role === 'admin' ? 'admin' : 'user');
    }
    if (b.pwd) {
      if (String(b.pwd).length < 6) return fail('密码至少 6 位');
      const { hash, salt } = await hashPassword(String(b.pwd), null, env);
      u.pwd = hash; u.salt = salt;
      /* ★ 密码单独打点。之前只有 updAt，而它在下一行是**任何**修改都写的
         （改角色、停用账号都会刷），所以「密码是什么时候改的」根本查不出来 ——
         这是被用户直接问到、查了半天发现没记的。现在从这条起有据可查，
         过去的记录补不回来。 */
      u.pwdAt = Date.now();
      revoke = true;                        /* 改密码 = 旧会话全部作废 */
    }
    u.updAt = Date.now();
    await env.KV.put(kUser(id), JSON.stringify(u));

    /* 把指针时间戳往前推：已签发的令牌比它旧 → 下次请求即判失效 */
    const s = await env.KV.get(kUid(u.name), 'json');
    if (s) {
      /* 指针时间要严格新于它原先记的签发时刻（同毫秒就作废不掉，见 bumpIat） */
      s.iat = bumpIat(s.iat);
      s.role = u.role;
      s.enabled = u.enabled !== false;
      if (revoke) s.jti = '__revoked__';
      await env.KV.put(kUid(u.name), JSON.stringify(s), { expirationTtl: TTL_SESSION });
    }
    if (revoke) await purgeUserSessions(env, u.name);
    return json({ ok: true, revoked: revoke });
  }

  if (req.method === 'DELETE') {
    const u = await env.KV.get(kUser(id), 'json');
    if (!u) return fail('账号不存在', 404);
    if (isOwner(u) && !isOwner(admin)) return fail('拥有者账号不能被删除', 403);
    if (u.role === 'admin' && u.name === admin.name) return fail('不能删掉自己这个管理员');
    /* 墓碑要比「最后一次登录」新，否则同毫秒时删号作废不掉（见 bumpIat） */
    const prev = await env.KV.get(kUid(u.name), 'json');
    await env.KV.delete(kUser(id));
    await env.KV.delete(kName(u.name));
    await purgeUserSessions(env, u.name);
    /* ★ 墓碑：不能直接删指针。
       删了的话 getSession 读到 null 会「放过」，被删账号的令牌还能再用 7 天。
       写一条新时间的墓碑才能让旧令牌判失效。 */
    await env.KV.put(kUid(u.name), JSON.stringify({
      token: '', jti: '__deleted__', iat: bumpIat(prev && prev.iat), role: u.role, enabled: false
    }), { expirationTtl: TTL_SESSION });
    return json({ ok: true });
  }

  return fail('不支持的方法', 405);
}

/** 在线会话：扫 sess: 前缀。只给管理后台看，允许几十秒的最终一致延迟。 */
async function handleOnline(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  const list = await env.KV.list({ prefix: 'sess:' });
  const now = Date.now();
  const rows = [];
  let pruned = 0;
  for (const k of list.keys) {
    const s = await env.KV.get(k.name, 'json');
    if (!s) continue;
    if (now > (s.expAt || 0)) { await env.KV.delete(k.name); continue; }
    /* ★ 角色不能直接用会话里存的那份 —— 那是登录当时的快照，
       管理员升成拥有者之后会话记录还写着 admin，在线列表会把
       「不可踢」显示成「可踢」。这里按账号名回查一次真实角色。
       管理员接口本来就低频，多一次读换正确性，值。 */
    let role = s.role || 'user';
    /* ★ 这条会话还算不算数，要看单点登录指针还指着它不指着。
       sess: 记录在登录时写、只靠 TTL 自然过期，登出/踢人才删。
       但「同一账号只能在一处登录」——后来那次登录会把 uid: 指针挪到新 jti，
       旧令牌当场作废，旧 sess: 却还要在列表里挂 7 天。
       结果就是「当前在线」里同一个人七八条，「剩余 7 天」整齐划一看着像
       有很多活跃会话，其实只有最新那条能用；对着死会话点「强制下线」
       也是白点（它早就死了），白让人以为没踢成功。
       所以这里核对一次指针，指针不再指向它就当已失效，顺手清掉。 */
    if (!s.guest) {
      const ptr = await env.KV.get(kUid(s.name), 'json');
      if (!ptr || ptr.jti !== s.jti) {
        await env.KV.delete(k.name);
        pruned++;
        continue;
      }
      const uid = await env.KV.get(kName(s.name), 'json');
      if (uid) {
        const cur = await env.KV.get(kUser(uid), 'json');
        if (cur && cur.role) role = cur.role;
      }
    }
    /* ★ 真正判「在线」：看有没有心跳，不是看令牌还有没有效。
       超窗的**不列出来，但也别删记录** —— 令牌还有效，管理员想作废它
       应该用「停用 / 删除账号」，而不是对着一个离线会话点「强制下线」。
       （删掉 sess: 反而会让「踢下线」这条路对离线用户失效。） */
    const lastSeen = s.lastSeen || s.loginAt || 0;
    if (now - lastSeen > ONLINE_WINDOW_MIN * 60000) continue;
    rows.push({
      jti: s.jti || k.name.slice(5), name: s.name, ip: s.ip, guest: !!s.guest,
      role, lastSeen,
      loginAt: s.loginAt, leftMinutes: Math.max(0, Math.round((s.expAt - now) / 60000))
    });
  }
  rows.sort((a, b) => (b.loginAt || 0) - (a.loginAt || 0));
  /* pruned 告诉管理台刚才顺手清了几条失效记录，界面上给个提示，
     否则管理员会怀疑「我明明登过，怎么少了几条」。 */
  return json({ ok: true, online: rows, pruned });
}

/** 强制下线 */
async function handleKick(req, env, path) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  const jti = path.replace('/api/admin/kick/', '');
  const s = await env.KV.get(kSess(jti), 'json');
  if (!s) return json({ ok: true, note: '该会话已失效' });
  /* ★ 拥有者保护：非拥有者的管理员踢不动拥有者 */
  if (!s.guest && admin.role !== 'owner' && await isOwnerName(env, s.name)) {
    return fail('拥有者账号不能被强制下线', 403);
  }
  await env.KV.delete(kSess(jti));
  /* 这两个要报给管理员看，必须声明在 if 外面；
     尤其别在块里再 let 一遍 —— 内层会遮蔽外层，report 里就成了空字符串。 */
  let ipBanned = false;
  let why = s.guest ? '游客会话，只断开不写冷却' : '';
  if (!s.guest) {
    /* 目标是拥有者账号时只断会话、不写任何冷却。
       理由和登录侧那道豁免一样：能删冷却的只有拥有者本人，
       给自己记一条就是把自己永久锁在门外。 */
    const targetIsOwner = isOwner(s) || await isOwnerName(env, s.name);
    if (targetIsOwner) why = '目标是拥有者账号，只断会话不写冷却（否则拥有者会把自己锁死）';

    /* ★ 先判断「能不能安全地拉黑这个 IP」，再决定写哪一条冷却。
         - 拿得到真实 IP、且没有拥有者从这儿登录过 → 拉黑 IP（正常语义）
         - 拿不到真实 IP（unknown，全站共享桶）    → 不能拉黑，改按账号
         - 这个 IP 是拥有者登录过的                → 永不拉黑，改按账号
       「被踢的人换个 IP 还能登回来」是设计如此：需求就是「被强制下线的
       IP 冷却 6 小时」，封的是 IP 不是账号。账号级冷却只在 IP 不能封时兜底。 */
    if (!targetIsOwner) {
      if (!isRealIp(s.ip)) {
        why = '拿不到真实 IP（记为 unknown，这是全站共享桶），不拉黑 IP，改为按账号冷却';
      } else if (await env.KV.get(kOwnerIp(s.ip), 'json')) {
        why = '该 IP 是拥有者登录过的，永不拉黑，改为按账号冷却';
      }
    }

    const rec = {
      kind: 'ip', ip: s.ip, name: s.name, role: s.role, jti,
      at: Date.now(), until: Date.now() + KICK_COOLDOWN * 1000,
      by: admin.name
    };
    if (!why) {
      await env.KV.put(kKick(s.ip), JSON.stringify(rec), { expirationTtl: KICK_COOLDOWN });
      ipBanned = true;
    } else if (!targetIsOwner) {
      await env.KV.put(kKickName(s.name),
        JSON.stringify({ ...rec, kind: 'account' }), { expirationTtl: KICK_COOLDOWN });
    }

    await env.KV.put(kUid(s.name), JSON.stringify({
      ip: s.ip, token: '', jti: '__kicked__', iat: bumpIat(s.loginAt),
      role: s.role, enabled: true
    }), { expirationTtl: TTL_SESSION });

    /* ★ 还要清掉 kIp 里指向这个 token 的记录。
       不清的话，被踢的人重新登录会命中「同 IP 复用会话」那条捷径，
       又把那个已经作废的旧 token 递回去 → 登录成功但立刻 401，
       表现就是「被踢之后再也登不回来」。 */
    const ipRec = await env.KV.get(kIp(s.ip), 'json');
    if (ipRec && ipRec.jti === jti) {
      await env.KV.put(kIp(s.ip), JSON.stringify({
        token: '', jti: '', guest: false, name: ipRec.name,
        lastGuestAt: ipRec.lastGuestAt || 0
      }), { expirationTtl: 60 });
    }
  }
  /* 告诉管理员这次到底拦了什么，别让人以为「拉黑了 IP」却发现同事还能登 */
  return json({ ok: true, ipBanned, note: why || undefined });
}

/* ---------- 首次初始化管理员 ---------- */
async function handleInit(req, env) {
  /* 已经建过管理员就不许再建 */
  const list = await env.KV.list({ prefix: 'user:' });
  for (const k of list.keys) {
    const u = await env.KV.get(k.name, 'json');
    if (u && u.role === 'admin') return fail('管理员已存在，请用管理后台添加账号', 409);
  }
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
  const name = String(b.name || '').trim();
  const pwd = String(b.pwd || '');
  if (!name || pwd.length < 8) return fail('账号不能为空，密码至少 8 位');
  const id = token().slice(0, 12);
  const { hash, salt } = await hashPassword(pwd, null, env);
  await env.KV.put(kUser(id), JSON.stringify(
    { id, name, pwd: hash, salt, role: 'admin', enabled: true, createdAt: Date.now() }));
  await env.KV.put(kName(name), JSON.stringify(id));   /* 同上：必须 JSON */
  return json({ ok: true, msg: '管理员已创建，请用它登录', name });
}

/* ---------- 一次性引导：把服务端配置写进 KV ----------
   为什么需要：Deno 控制台的环境变量入口在这个控制台上找不到，
   而 deno deploy env add 在 0.0.9908 里是坏的（env 子命令不接受参数）。
   所以改成：启动时先读 KV，KV 里没有再等一次引导写入。
   安全模型：仓库是公开的，里面只放口令的 SHA-256；口令本身只有本地有，
   哈希不可逆，攻击者读得到代码也猜不出口令。写成功后此接口永久关闭。 */
async function handleBootstrap(req, env) {
  if (req.method !== 'POST') return fail('仅支持 POST', 405);
  let b;
  try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }

  const presented = String(b.token || '');
  if (!env.BOOTSTRAP_HASH) return fail('服务端没配引导口令哈希，引导接口不可用', 500);
  const h = await sha256Hex(presented);
  if (!safeEqual(h, String(env.BOOTSTRAP_HASH))) return fail('引导口令不对', 401);

  const exists = await env.KV.get('config:server', 'json');
  if (exists) return fail('已经初始化过了，引导接口已关闭', 409);

  const cfg = {
    sessionSecret: String(b.sessionSecret || ''),
    modelApiKey: String(b.modelApiKey || ''),
    allowOrigins: String(b.allowOrigins || ''),
    bootstrappedAt: Date.now()
  };
  if (cfg.sessionSecret.length < 32) return fail('sessionSecret 至少 32 位');
  if (!cfg.modelApiKey) return fail('modelApiKey 不能为空');

  await env.KV.put('config:server', JSON.stringify(cfg));
  return json({ ok: true, msg: '配置已写入 KV，需要重新部署一次才会生效' });
}

/* ---------- 被踢 IP 名单（仅拥有者） ---------- */

/** 列出所有处于冷却期的被踢 IP —— 只有拥有者能看/能放行。
 *  这张表是「IP 放行」这个运维动作的唯一入口，所以权限必须卡死在服务端。 */
async function handleKickedIps(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  if (!isOwner(admin)) return fail('只有拥有者可以查看和解除被踢 IP', 403);

  /* 两类冷却都要列出来：kick:（IP 级）和 kickn:（账号级）。
     拿不到真实 IP 时只有账号级会命中，只列一种会让管理台显示「名单是空的」，
     看上去像没踢，实际谁都登不回来。 */
  const rows = [];
  const now = Date.now();
  const collect = async (prefix, kind) => {
    const list = await env.KV.list({ prefix });
    for (const k of list.keys) {
      const rec = await env.KV.get(k.name, 'json');
      if (!rec || now >= (rec.until || 0)) { await env.KV.delete(k.name); continue; }
      rows.push({
        kind, ip: rec.ip || '', name: rec.name || '', by: rec.by || '',
        at: rec.at, until: rec.until,
        leftMinutes: Math.ceil((rec.until - now) / 60000)
      });
    }
  };
  await collect('kick:', 'ip');
  await collect('kickn:', 'account');

  /* 拥有者登录过的 IP 在名单里标出来：这些是真 IP，但永不会被拦，
     放行按钮对它们是空操作，标一下免得运维对着它纳闷。 */
  for (const r of rows) {
    if (r.kind === 'ip' && isRealIp(r.ip)) {
      r.ownerProtected = !!(await env.KV.get(kOwnerIp(r.ip), 'json'));
    }
  }
  rows.sort((a, b) => (b.at || 0) - (a.at || 0));
  return json({ ok: true, cooldownHours: KICK_COOLDOWN / 3600, kicked: rows });
}

/** 手动放行：既可以按 IP 放，也可以按账号放（拿不到真实 IP 时只能按账号）。 */
async function handleUnblockIp(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;
  const admin = await isAdmin(req, env);
  if (!admin) return fail('需要管理员权限', 403);
  if (!isOwner(admin)) return fail('只有拥有者可以解除被踢 IP', 403);
  if (req.method !== 'POST') return fail('仅支持 POST', 405);

  let b; try { b = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }
  const ip = String(b.ip || '').trim();
  const name = String(b.name || '').trim();
  const kind = String(b.kind || (ip ? 'ip' : name ? 'account' : '')).trim();
  if (!kind || (!ip && !name)) return fail('缺少 ip 或 name 参数');

  const hit = [];
  const cleared = [];        /* 被解掉账号的 { name, role }，用来抬单点登录指针 */
  const unblockAccount = async (nm, role) => {
    const r = await env.KV.get(kKickName(nm), 'json');
    if (r) {
      await env.KV.delete(kKickName(nm));
      hit.push(nm);
      cleared.push({ name: r.name || nm, role: r.role || role || 'user' });
    }
  };

  if (kind === 'account') {
    if (!name) return fail('按账号放行需要 name');
    await unblockAccount(name);
  } else {
    if (!ip) return fail('按 IP 放行需要 ip');
    const r = await env.KV.get(kKick(ip), 'json');
    if (r) { await env.KV.delete(kKick(ip)); hit.push(ip); }
    /* 放行 IP 时顺手把该 IP 上所有账号级冷却也清了：
       用户在管理台看到的是一行，恢复就该恢复干净。 */
    const all = await env.KV.list({ prefix: 'kickn:' });
    for (const k of all.keys) {
      const rec = await env.KV.get(k.name, 'json');
      if (rec && rec.ip === ip) await unblockAccount(rec.name || '', rec.role);
    }
    /* 顺手把该 IP 的「同 IP 复用」记录也清掉，
       否则放行之后他第一次登录还会拿到之前那条旧令牌。 */
    const ipRec = await env.KV.get(kIp(ip), 'json');
    if (ipRec) {
      await env.KV.put(kIp(ip), JSON.stringify({
        token: '', jti: '', guest: false, name: ipRec.name, lastGuestAt: ipRec.lastGuestAt || 0
      }), { expirationTtl: 60 });
    }
  }

  /* 被踢的那些账号的单点登录指针也抬一下，让他们能干净地重新登录 */
  for (const c of cleared) {
    const uid = await env.KV.get(kUid(c.name), 'json');
    if (!uid || uid.jti !== '__kicked__') continue;
    await env.KV.put(kUid(c.name), JSON.stringify({
      ip: '', token: '', jti: '__unblocked__', iat: Date.now(),
      role: c.role, enabled: true
    }), { expirationTtl: TTL_SESSION });
  }

  if (!hit.length) return json({ ok: true, note: '该记录本来就不在冷却中' });
  return json({ ok: true, msg: '已解除 ' + hit.join('、') + ' 的登录限制' });
}

/* ---------- PX4 Flight Review 上传中转 ----------
 *
 * ★ 为什么必须有这个端点：logs.px4.io 一个 CORS 头都没有
 *   （OPTIONS 直接 405，POST 的 302 里也没有 Access-Control-Allow-Origin），
 *   浏览器直接跨域 POST 会被同源策略拦死，拿不到回跳里的 log id。
 *   服务端发请求不受 CORS 限制，所以在网关这里中转一次。
 *
 * 用法：前端把 .ulg 原始字节 POST 过来，这里 multipart 转投给
 *   https://logs.px4.io/upload（redirect=true → 302 到 plot_app?log=<uuid>），
 *   把 uuid 抠出来回给前端，前端拿去 iframe ④ 区。
 *
 * 风险与限制（都写死在这里，不给前端留口子）：
 *   - 这是把用户的飞行日志转发给第三方。站点按「不脱敏」策略设计，故默认开启；
 *     若将来要改成必须用户点确认，只需在 config.js 关掉 openAutoUpload。
 *   - 单文件上限 64MB（PX4 官方单次 SDLOG_MODE 最大 1024MiB 但没意义这么大）。
 *   - 必须登录，且游客不给用（会白嫖 PX4 的服务器）。
 *   - 不缓存、不落盘：字节只在内存里过一遍，转发完就丢。
 */
const PX4_FR_UPLOAD = 'https://logs.px4.io/upload';
const PX4_MAX_UPLOAD = 64 * 1024 * 1024;

async function handlePx4Upload(req, env) {
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;

  const s = await getSession(req, env);
  if (!s) return json({ ok: false, error: '登录已失效，请重新登录' }, 401);
  /* 游客不给转发：这是白嫖第三方的服务器和带宽 */
  if (s.guest) return json({ ok: false, error: '游客体验不能上传 Flight Review，请用正式账号' }, 403);
  if (Date.now() > s.expAt) return json({ ok: false, error: '会话已到期，请重新登录' }, 401);
  if (req.method !== 'POST') return fail('仅支持 POST', 405);

  let form;
  /* ★ 必须把真实异常带出来。以前一律返回「上传内容解析失败」四个字，
     现场表现是 ④ 区弹一句没头没尾的话、日志里什么都没有 ——
     上线后第一版就踩过：前端给 FormData 请求显式写了
     `Content-Type: application/json`（浏览器不会覆盖，于是 boundary 丢失），
     req.formData() 抛的就是它。
     现在把 Content-Type 和异常原文一起回传，下一次一眼能看出是哪一类。 */
  try { form = await req.formData(); }
  catch (e) {
    return json({
      ok: false,
      error: '上传内容解析失败（网关没能读懂这个请求）',
      contentType: String(req.headers.get('content-type') || ''),
      detail: String((e && e.message) || e).slice(0, 200)
    }, 400);
  }

  const file = form.get('file');
  if (!file || typeof file === 'string') return fail('没有收到 .ulg 文件');
  const name = String(file.name || '').toLowerCase();
  if (!name.endsWith('.ulg')) return fail('只接受 .ulg 文件（收到的是 ' + (name || '无名文件') + '）');
  if (file.size > PX4_MAX_UPLOAD) {
    return json({ ok: false, error: '文件太大：' + Math.round(file.size / 1048576)
      + 'MB，上限 ' + Math.round(PX4_MAX_UPLOAD / 1048576) + 'MB' }, 413);
  }

  const buf = new Uint8Array(await file.arrayBuffer());
  /* 转发前自己先验一遍文件头，别把垃圾数据丢给 PX4 */
  const magic = String.fromCharCode(buf[0], buf[1], buf[2], buf[3]);
  if (magic !== 'ULog') {
    return fail('这不是 PX4 ULog 文件（文件头应为 "ULog"，实际是 "' + magic + '"');
  }

  /* multipart 重建：logs.px4.io 要的是 filearg / public / redirect / type / email */
  const fd = new FormData();
  fd.set('filearg', new Blob([buf], { type: 'application/octet-stream' }), file.name || 'log.ulg');
  fd.set('description', String(form.get('description') || 'via AI 测试工具工作台'));
  fd.set('feedback', '');
  fd.set('email', '');           /* 留空即可，不必收集用户邮箱 */
  fd.set('type', 'private');     /* 分享链接模式，不进公开库 */
  fd.set('public', 'false');
  fd.set('redirect', 'true');    /* ★ 不发邮件，直接 302 回 plot_app，我们从回跳里取 id */

  let up;
  try {
    up = await fetch(PX4_FR_UPLOAD, { method: 'POST', body: fd, redirect: 'manual' });
  } catch (e) {
    return json({ ok: false, error: '连不上 PX4 Flight Review：' + (e && e.message ? e.message : e) }, 502);
  }

  /* redirect: 'manual' 在 Deno 上返回 3xx 且带 Location */
  const loc = up.headers.get('location') || '';
  const m = loc.match(/[?&]log=([0-9a-f-]{36})/i);
  if (!m) {
    const txt = await up.text().catch(() => '');
    return json({ ok: false, error: 'PX4 没返回 log id（HTTP ' + up.status + '）',
      detail: txt.slice(0, 300) }, 502);
  }
  return json({
    ok: true,
    logId: m[1],
    url: 'https://logs.px4.io/plot_app?log=' + m[1],
    sizeMB: Math.round(file.size / 1048576 * 100) / 100
  });
}

/* ---------- 大模型 API 代理（★ API Key 只存在服务端）---------- */
async function handleProxy(req, env) {
  /* Cookie 现在允许跨站带了，所以每个会改状态/动用额度的接口都要先验来源 */
  const bad = assertSameOrigin(req, env);
  if (bad) return bad;

  const s = await getSession(req, env);
  if (!s) return json({ ok: false, error: '登录已失效，请重新登录' }, 401);

  let body;
  try { body = await req.json(); } catch (e) { return fail('请求体不是合法 JSON'); }

  /* 会话到期直接拦下，别让游客超时后还能白嫖 */
  if (Date.now() > s.expAt) {
    await env.KV.delete(kSess(s.jti));
    return json({ ok: false, error: '体验时间已到，请重新登录' }, 401);
  }

  const target = env.MODEL_API || 'https://api.minimax.chat/v1/text/chatcompletion_v2';
  const key = env.MODEL_API_KEY;
  if (!key) return fail('服务端没有配置 MODEL_API_KEY', 500);

  const stream = !!body.stream;
  /* ★ 模型名：**前端指定优先**。
     原来是 env.MODEL_NAME || body.model —— 服务端永远赢，
     于是工作台上那个「模型接口」设置（每账号自选模型）根本推不动，
     改了也白改。现在用户没指定时才回落到服务端默认，
     **不修改任何全局配置**，只影响这一次请求。 */
  const payload = { ...body, model: body.model || env.MODEL_NAME };
  const init = {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + key },
    body: JSON.stringify(payload)
  };

  const bucket = usageBucket(s);

  if (stream) {
    /* 流式：原样把上游响应体转回去，浏览器端代码不用改逻辑。
       ★ 用 tee() 分一支出来扫 usage：累加 token 用量是旁路，
         绝不能为了计量去动往浏览器送的那一支的字节。 */
    const up = await fetch(target, init);
    if (up.body && up.ok) {
      const [toClient, toMeter] = up.body.tee();
      /* 不 await：让计量在后台跑，不给主响应加延迟 */
      scanStreamUsage(toMeter, env, bucket);
      return new Response(toClient, {
        status: up.status,
        headers: {
          'Content-Type': up.headers.get('Content-Type') || 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
          ...withCors(req, env)
        }
      });
    }
    return new Response(up.body, {
      status: up.status,
      headers: {
        'Content-Type': up.headers.get('Content-Type') || 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        ...withCors(req, env)
      }
    });
  }

  const up = await fetch(target, init);
  const txt = await up.text();
  /* 非流式：响应体本来就要整段读，直接从 JSON 里取 usage */
  if (up.ok) {
    try {
      const j = JSON.parse(txt);
      if (j && j.usage) addUsage(env, bucket, j.usage);
    } catch (_) { /* 不是 JSON 就没用量可记 */ }
  }
  return new Response(txt, {
    status: up.status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...withCors(req, env) }
  });
}

/* ---------- 路由 ---------- */
/* ★ 函数名不能叫 fetch。
   模块级 `function fetch` 会遮蔽全局 fetch，于是 handleProxy 里那句
   `fetch(target, init)` 会调到自己 —— 传进去的是个 URL 字符串，
   字符串没有 .url → new URL(undefined) 直接抛「Invalid URL」。
   结果：代理接口只要真带着有效会话去调模型就必崩。
   （冒烟测试没抓到，是因为测的是「未带会话→401」，走不到上游那行。）
   改叫 route，全局 fetch 就露出来了。 */
async function route(req, env) {
  const url = new URL(req.url);
  const p = url.pathname;
  /* ★ 用量探针：每次调用从零开始计数，由入口（[[default]].js）取走后并入 KV。
     探针**默认关闭**（env.Q_PROBE==='1' 才开）—— 它自己会多一次读+写。 */
  qStatsReset();
  if (env.Q_PROBE === '1') env = qWrapKv(env);
  Q_STATS.calls++;

  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: withCors(req, env, {
      'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type,X-ZT-Token,X-QZ-Token'
    }) });
  }

  try {
    /* ★ /api/init 已下线。
       它是个**公开的**管理员创建接口：任何人 POST 一下就能造一个 admin 出来。
       就算前端不露入口，接口本身也在，等于给站点留后门。
       现在唯一的建号路径是管理后台（需要已有管理员会话 + Origin 白名单）。
       env.ALLOW_INIT 只在本地回归测试里为 true，生产恒为 false。 */
    if (p === '/api/init') {
      if (!env.ALLOW_INIT) return fail('该接口已下线，请在管理后台添加账号', 410);
      return withJson(await handleInit(req, env), req, env);
    }
    if (p === '/api/login')   return withJson(await handleLogin(req, env), req, env);
    /* ===== 答题站专用接口（/api/q/*）：与工作台账号空间完全隔离 ===== */
    if (p === '/api/q/init')     return withJson(await handleQInit(req, env), req, env);
    if (p === '/api/q/register') return withJson(await handleQRegister(req, env), req, env);
    if (p === '/api/q/login')    return withJson(await handleQLogin(req, env), req, env);
    if (p === '/api/q/session')  return withJson(await handleQSession(req, env), req, env);
    if (p === '/api/q/whereami') return withJson(await handleQWhereami(req, env), req, env);
    if (p === '/api/q/notices')  return withJson(await handleQNotices(req, env), req, env);
    if (p === '/api/q/retry-mine') return withJson(await handleQRetryGrading(req, env, true), req, env);
    if (p === '/api/q/admin/retry-grading') return withJson(await handleQRetryGrading(req, env, false), req, env);
    if (p === '/api/q/submit')   return withJson(await handleQSubmit(req, env), req, env);
    if (p === '/api/q/paper')    return withJson(await handleQPaper(req, env), req, env);
    if (p === '/api/q/grade-one') return withJson(await handleQGradeOne(req, env), req, env);
    if (p === '/api/q/grade-many') return withJson(await handleQGradeMany(req, env), req, env);
    if (p === '/api/q/finish')  return withJson(await handleQFinish(req, env), req, env);
    if (p === '/api/q/my/subs') return withJson(await handleQMySubs(req, env), req, env);
    if (p.startsWith('/api/q/my/subs/')) {
      const mid = decodeURIComponent(p.replace('/api/q/my/subs/', ''));
      if (req.method === 'DELETE') return withJson(await handleQMySubDelete(req, env, mid), req, env);
      return withJson(await handleQMySubDetail(req, env, mid), req, env);
    }
    if (p === '/api/q/submissions') return withJson(await handleQSubmissions(req, env, p, ''), req, env);
    if (p.startsWith('/api/q/submissions/')) {
      const sid = decodeURIComponent(p.replace('/api/q/submissions/', ''));
      if (req.method === 'POST' && sid.endsWith('/review')) {
        return withJson(await handleQReview(req, env, sid.replace(/\/review$/, '')), req, env);
      }
      if (req.method === 'DELETE') {
        return withJson(await handleQSubDelete(req, env, sid), req, env);
      }
      return withJson(await handleQSubmissions(req, env, p, sid), req, env);
    }
    if (p === '/api/q/admin/wrong-reset') return withJson(await handleQWrongReset(req, env), req, env);
    if (p === '/api/q/admin/wrong-reset-one') return withJson(await handleQWrongResetOne(req, env), req, env);
    if (p === '/api/q/admin/qbank') return withJson(await handleQAdminConfig(req, env, 'qbank'), req, env);
    if (p === '/api/q/admin/aicfg') return withJson(await handleQAdminConfig(req, env, 'aicfg'), req, env);
    if (p === '/api/q/admin/quota') return withJson(await handleQAdminQuota(req, env), req, env);
    if (p === '/api/q/ping')     return withJson(await handleQPing(req, env), req, env);
    if (p === '/api/q/logout')   return withJson(await handleQLogout(req, env), req, env);
    if (p === '/api/q/quiz/state') return withJson(await handleQQuizState(req, env), req, env);
    if (p === '/api/q/quiz/stats') return withJson(await handleQQuizStats(req, env), req, env);
    if (p === '/api/q/quiz/export') return withJson(await handleQQuizExport(req, env), req, env);
    if (p === '/api/q/admin/users') return withJson(await handleQAdminUsers(req, env, p), req, env);
    if (p.startsWith('/api/q/admin/users/')) return withJson(await handleQAdminUsers(req, env, p), req, env);
    /* ★ 用量探针读数（管理员）：rd/wr/out 分别是这次累计的读、写、输出字节 */
    if (p === '/api/q/admin/bytes') {
      const admin = await isQuizAdmin(req, env);
      if (!admin) return withJson(fail('需要管理员权限', 403), req, env);
      const cur = (await env.KV.get('q:stats:bytes', 'json')) || { rd: 0, rdN: 0, wr: 0, wrN: 0, out: 0, outN: 0, calls: 0 };
      return withJson(json({ ok: true, total: cur, last: qStatsSnapshot() }), req, env);
    }

    if (p === '/api/q/admin/email') return withJson(await handleQAdminEmail(req, env), req, env);
    /* ★★ 服务器出网状态（管理员可见）。
       ★ 2026-11-26：EdgeOne 免费版 Cloud Functions 的「数据传输」配额（5 GB / 30 天窗口）
         用满后，平台会在**出站链路**上直接拒 —— 报错是 fetch failed，
         cause 里带 OUTBOUND_RESTRICTED / egress quota。
         这时 AI 判分和站外邮件**全部失效**，但站点其它部分完全正常，
         不告诉管理员就只会看到一堆"网络异常，请人工判分"。
         这里做一次轻量探测，让管理后台能直接显示"平台配额超了"。 */
    if (p === '/api/q/admin/egress') {
      const admin = await isQuizAdmin(req, env);
      if (!admin) return withJson(fail('需要管理员权限', 403), req, env);
      const out = { ok: true, reason: '', at: Date.now() };
      try {
        const probe = await fetch('https://api.resend.com/domains', {
          headers: { 'Authorization': 'Bearer ' + (env.RESEND_API_KEY || '') },
        });
        if (!probe.ok) { out.ok = false; out.reason = '邮件服务返回 HTTP ' + probe.status; }
      } catch (e) {
        const c = e && e.cause ? String(e.cause.message || e.cause) : '';
        out.ok = false;
        out.reason = /egress|quota|OUTBOUND_RESTRICTED|PagesLimit/i.test(c)
          ? 'EdgeOne 出站配额已用满（Cloud Functions 数据传输超限）'
          : ('出网失败：' + String((e && e.message) || e).slice(0, 80));
      }
      /* ★★ 2026-11-26 修：必须用 withJson 补 CORS 头。
         原来这里直接 `return json(out)` —— 全站**唯一**一个不带 CORS 头的接口。
         浏览器从 droneerquestionbank.top 跨域调它 → 响应读不到 →
         前端 Auth.api 捕获异常 → 当成"出网失败"显示红条。
         症状：服务器出网明明正常（Resend 200），管理员却一直看到
         「⚠ 服务器出网被限制 · 出网失败」。 */
      return withJson(json(out), req, env);
    }
    if (p === '/api/q/admin/online') return withJson(await handleQAdminOnline(req, env), req, env);
    if (p === '/api/q/admin/setup')  return withJson(await handleQAdminSetup(req, env), req, env);
    if (p === '/api/guest')   return withJson(await handleGuest(req, env), req, env);
    if (p === '/api/logout')  return withJson(await handleLogout(req, env), req, env);
    if (p === '/api/session') return withJson(await handleSession(req, env), req, env);
    /* 更新通知的已读位置：跟着**账号**走，存在服务端 KV（见 kSeen 的说明）。
       缺了它，已读就只存在于「这台电脑」，换个浏览器/清缓存/换 IP 全量回红点。 */
    if (p === '/api/notify/seen') return withJson(await handleNotifySeen(req, env), req, env);
    /* 在线心跳：工作台定时打，只为刷新 lastSeen，不返回业务数据 */
    if (p === '/api/ping') return withJson(await handlePing(req, env), req, env);
    if (p === '/api/bootstrap') return withJson(await handleBootstrap(req, env), req, env);
    /* ★ 必须 await。写成 `return handleProxy(...)` 的话，Promise 会直接逃出
       上面那个 try/catch —— handleProxy 里任何异步异常（上游网络错误之类）
       都会变成未捕获的 Promise 拒绝，而不是我们准备好��� 500 JSON。 */
    if (p === '/api/proxy')   return await handleProxy(req, env);
    if (p === '/api/px4/upload') return withJson(await handlePx4Upload(req, env), req, env);
    if (p === '/api/admin/users') return withJson(await handleAdminUsers(req, env, p), req, env);
    /* 一次性：拥有者移交（善后用，做完自动关闭） */
    if (p === '/api/admin/owner-transfer') return withJson(await handleOwnerTransfer(req, env), req, env);
    if (p.startsWith('/api/admin/users/')) {
      return withJson(await handleAdminUsers(req, env, p), req, env);
    }
    if (p === '/api/admin/online') return withJson(await handleOnline(req, env), req, env);
    /* 被踢 IP 名单 + 手动放行：仅拥有者 */
    if (p === '/api/admin/kicked-ips') return withJson(await handleKickedIps(req, env), req, env);
    if (p === '/api/admin/unblock-ip') return withJson(await handleUnblockIp(req, env), req, env);
    if (p.startsWith('/api/admin/kick/')) {
      return withJson(await handleKick(req, env, p), req, env);
    }
    /* 健康检查：部署完先打这个，确认 KV 绑定正常 */
    if (p === '/api/health') {
      let kvOk = false, kvErr = '';
      try { await env.KV.get('__health__'); kvOk = true; }
      catch (e) { kvErr = (e && e.message) ? String(e.message) : String(e); }
      let admin = false;
      try { admin = !!(await isAdmin(req, env)); } catch (e) { admin = false; }
      return json({
        ok: true, kv: kvOk, kvError: kvErr || env.KV_ERROR || '',
        kvMissing: !!env.KV._dead,
        strongRead: typeof env.KV._strong === 'function' ? env.KV._strong() : null,
        configured: !!(env.SESSION_SECRET && env.MODEL_API_KEY),
        hasSecret: !!env.SESSION_SECRET, hasModelKey: !!env.MODEL_API_KEY,
        hasResend: !!env.RESEND_API_KEY,
        configSource: env.CONFIG_SOURCE || 'none',
        admin: !!admin, runtime: env.RUNTIME || 'unknown'
      });
    }
    /* ★ 404 / 500 也必须带 CORS 头。
       原来这两个兜底直接 `return json(...)` → 跨域时浏览器读不到响应体，
       只能看到笼统的「网络错误」，排查时完全看不出真实原因。 */
    return withJson(json({ ok: false, error: '没有这个接口' }, 404), req, env);
  } catch (e) {
    return withJson(json({ ok: false, error: '服务端出错：' + (e && e.message ? e.message : String(e)) }, 500), req, env);
  }
}

function withJson(resp, req, env) {
  /* 给跨域响应补上 CORS 头（登录/会话这些接口需要） */
  const h = new Headers(resp.headers);
  const o = corsOrigin(req, env);
  h.set('Access-Control-Allow-Origin', o || 'null');
  h.set('Access-Control-Allow-Credentials', 'true');
  h.set('Vary', 'Origin');
  return new Response(resp.body, { status: resp.status, headers: h });
}

export { route, kUser, kName, kSess, kIp, kUid, kLock,
         makeToken, verifyToken, TTL_SESSION, TTL_GUEST,
         qRetryAllDue, qStatsSnapshot };
