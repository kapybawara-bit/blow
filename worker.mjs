import { customerApi } from './customer-auth.mjs';
import { googleApi } from './google-auth.mjs';
import { mergePurchaseTickets, purchaseTickets } from './purchase.mjs';
import { activeOwner, auditPanelChanges, auditStatement, issueOwner, ownerTools, verifyTotp, visitorGate } from './owner-tools.mjs';
import { staffApi } from './staff.mjs';
import crypto from 'node:crypto';
import { Buffer } from 'node:buffer';

const SIG_PREFIX = 'kapyac1';
const KEY_RE = /^BLOW-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/;

function privateKey(env) {
  const pem = env.BLOW_PRIVATE_KEY;
  if (!pem || pem.indexOf('PRIVATE KEY') === -1) return null;
  return pem.replace(/\\n/g, '\n');
}
function signCanonical(canonical, env) {
  const pem = privateKey(env);
  if (!pem) return '';
  try {
    return crypto.sign('sha256', Buffer.from(canonical, 'utf8'), pem).toString('base64');
  } catch (e) {
    return '';
  }
}
function fmtDate(ms) {
  return new Date(ms).toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

function checkLicense(db, key, hostName, nowMs) {
  const result = { valid: false, reason: 'Cheie inexistenta.' };
  if (!key || !KEY_RE.test(key)) { result.reason = 'Format cheie invalid.'; result.changed = false; return result; }
  if (!db || !db.users) { result.changed = false; return result; }
  let changed = false;
  const users = db.users || {};
  for (const name of Object.keys(users)) {
    const acc = users[name] || {};
    for (const lic of (acc.licenses || [])) {
      if (lic && lic.key === key) {
        result.owner = name; result.plan = lic.plan; result.server = lic.server; result.expires = lic.expires;
        if (acc.banned) { result.reason = 'Contul proprietarului este banat.'; result.changed = changed; return result; }
        if (!lic.active) { result.reason = 'Licenta este dezactivata.'; result.changed = changed; return result; }
        if (lic.expTs && Number(lic.expTs) < nowMs) { result.reason = 'Licenta a expirat.'; result.changed = changed; return result; }
        result.valid = true; result.reason = 'OK'; result.changed = changed; return result;
      }
    }
  }
  for (const k of (db.keys || [])) {
    if (k && k.key === key) {
      result.plan = k.plan; result.owner = 'generator';
      if (!k.active) { result.reason = 'Cheia este dezactivata.'; result.changed = changed; return result; }
      if (!k.activatedTs) {
        if (!hostName) { result.reason = 'Cheia nu a fost inca pornita pe un server.'; result.changed = changed; return result; }
        k.activatedTs = nowMs;
        k.claimedBy = 'FiveM: ' + hostName;
        changed = true;
      }
      const days = k.days ? Number(k.days) : 30;
      const expires = Number(k.activatedTs) + days * 86400000;
      result.expires = fmtDate(expires);
      result.server = k.claimedBy;
      if (expires < nowMs) { result.reason = 'Licenta a expirat.'; result.changed = changed; return result; }
      result.valid = true; result.reason = 'OK'; result.changed = changed; return result;
    }
  }
  result.changed = changed;
  return result;
}

function buildLicenseResponse(db, key, hostName, nonce, nowMs, env) {
  const check = checkLicense(db, key, hostName, nowMs);
  const validFlag = check.valid ? '1' : '0';
  const exp = check.expires ? String(check.expires) : '';
  const canonical = [SIG_PREFIX, key, validFlag, exp, nonce].join('|');
  const out = {
    valid: check.valid, reason: check.reason, plan: check.plan || null,
    expires: check.expires || null, owner: check.owner || null, server: check.server || null,
    nonce: nonce, sig: signCanonical(canonical, env),
  };
  return { out, changed: check.changed };
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, x-blow-token',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Cache-Control': 'no-store',
  'Content-Type': 'application/json; charset=utf-8',
};
function json(code, obj) { return new Response(JSON.stringify(obj), { status: code, headers: CORS }); }

async function getDb(database) {
  const row = await database.prepare('SELECT data, revision FROM panel WHERE id = 1').first();
  return row ? { data: JSON.parse(row.data), revision: row.revision } : { data: null, revision: 0 };
}

async function getServers(database, nowSec) {
  const { results } = await database.prepare('SELECT data FROM server_reports WHERE ts >= ?')
    .bind(nowSec - 180).all();
  return results.map((row) => JSON.parse(row.data));
}

const OWNER_USER = 'kapy123';
const OWNER_COOKIE = '__Host-blow-owner';
const COOKIE_OPTIONS = 'Path=/; Secure; HttpOnly; SameSite=Strict';

function equalSecret(left, right) {
  const digest = (value) => crypto.createHash('sha256').update(value).digest();
  return crypto.timingSafeEqual(digest(left), digest(right));
}

async function ownerSession(request, env, nowSec) {
  if (!env.BLOW_ADMIN_TOKEN || !env.BLOW_OWNER_PASSWORD) return json(503, { error: 'Owner login indisponibil.', missing: [!env.BLOW_ADMIN_TOKEN && 'BLOW_ADMIN_TOKEN', !env.BLOW_OWNER_PASSWORD && 'BLOW_OWNER_PASSWORD'].filter(Boolean) });
  if (request.method === 'GET') return await activeOwner(request, env) ? json(200, { ok: true }) : json(403, { ok: false });
  if (request.headers.get('origin') !== new URL(request.url).origin) return json(403, { ok: false });
  if (request.method === 'DELETE') {
    const active = await activeOwner(request, env);
    if (active) await env.DB.prepare('DELETE FROM owner_sessions WHERE id = ?').bind(active.id).run();
    const response = json(200, { ok: true });
    response.headers.set('Set-Cookie', OWNER_COOKIE + '=; ' + COOKIE_OPTIONS + '; Max-Age=0');
    return response;
  }
  if (request.method !== 'POST') return json(405, { ok: false });
  let input;
  try { input = await request.json(); } catch (error) { return json(400, { ok: false }); }
  if (typeof input?.user !== 'string' || typeof input.password !== 'string' ||
      input.user.toLowerCase() !== OWNER_USER || input.password.length > 256 ||
      !equalSecret(input.password, env.BLOW_OWNER_PASSWORD)) return json(403, { ok: false });
  if (env.BLOW_OWNER_TOTP_SECRET && !input.code) return json(428, { error: 'Authenticator code required.' });
  if (!await verifyTotp(env, input.code)) return json(403, { error: 'Invalid authenticator code.' });
  const lifetime = input.remember === true ? 86400 : 3600;
  const id = await issueOwner(request, env, lifetime);
  const response = json(200, { ok: true });
  const persistent = input.remember === true ? '; Max-Age=' + lifetime : '';
  response.headers.set('Set-Cookie', OWNER_COOKIE + '=' + id + '; ' + COOKIE_OPTIONS + persistent);
  return response;
}

let schemaReady = false;

async function ensureSchema(db) {
  if (schemaReady) return;
  const statements = [
    "CREATE TABLE IF NOT EXISTS panel (id INTEGER PRIMARY KEY CHECK (id = 1), data TEXT NOT NULL, revision INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS server_reports (license_key TEXT PRIMARY KEY NOT NULL, ts INTEGER NOT NULL, data TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS server_reports_ts ON server_reports(ts)",
    "CREATE TABLE IF NOT EXISTS owner_sessions (id TEXT PRIMARY KEY, created INTEGER NOT NULL, expires INTEGER NOT NULL, browser TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS owner_sessions_expires ON owner_sessions(expires)",
    "CREATE TABLE IF NOT EXISTS owner_totp_used (step INTEGER PRIMARY KEY)",
    "CREATE TABLE IF NOT EXISTS site_visitors (id TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, visits INTEGER NOT NULL, path TEXT NOT NULL, country TEXT NOT NULL, banned INTEGER NOT NULL DEFAULT 0, reason TEXT NOT NULL DEFAULT '')",
    "CREATE INDEX IF NOT EXISTS site_visitors_last_seen ON site_visitors(last_seen DESC)",
    "CREATE TABLE IF NOT EXISTS panel_audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS panel_audit_target ON panel_audit(target, id DESC)"
  ];
  await db.batch(statements.map((statement) => db.prepare(statement)));
  schemaReady = true;
}

export default { fetch: handle };

async function handle(request, env, context) {
  const url = new URL(request.url);
  const api = url.pathname === '/api' || url.pathname.startsWith('/api/');
  if (!api) {
    try {
      await ensureSchema(env.DB);
      const blocked = await visitorGate(request, env, context);
      if (blocked) return blocked;
    } catch (error) { console.error('BLOW database setup', error); }
    return env.ASSETS.fetch(request);
  }
  const method = request.method;
  if (method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  const path = url.pathname.slice(4) || '/';
  const q = Object.fromEntries(url.searchParams);
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const ADMIN = env.BLOW_ADMIN_TOKEN || '';
  const s = env.DB;
  try {
    await ensureSchema(s);
    const blocked = await visitorGate(request, env, context);
    if (blocked) return blocked;
    if (path === '/customer-session') return await customerApi(request, env, getDb, json);
    if (path.startsWith('/google/')) return await googleApi(request, env, getDb, json);
    if (path === '/purchase-ticket') return await purchaseTickets(request, env, getDb, json);
    if (path.startsWith('/owner/')) return await ownerTools(request, env, await activeOwner(request, env), path, json);
    if (path.startsWith('/staff/')) return await staffApi(request, env, Boolean(await activeOwner(request, env)), getDb, json);
    if (path === '/owner-session') return await ownerSession(request, env, nowSec);
    if (path === '/license') {
      const key = (q.key || '').trim().toUpperCase();
      const hostName = (q.host || 'server FiveM').toString();
      const nonce = (q.nonce || '').toString();
      if (!privateKey(env)) return json(503, { error: 'BLOW_PRIVATE_KEY lipseste.' });
      for (let attempt = 0; attempt < 4; attempt++) {
        const { data, revision } = await getDb(s);
        const { out, changed } = buildLicenseResponse(data || { users: {}, keys: [] }, key, hostName, nonce, nowMs, env);
        if (!out.sig) return json(503, { error: 'Semnarea licentei a esuat.' });
        if (!changed) return json(200, out);
        const result = await s.prepare('UPDATE panel SET data = ?, revision = revision + 1 WHERE id = 1 AND revision = ?')
          .bind(JSON.stringify(data), revision).run();
        if (result.meta.changes === 1) {
          await auditStatement(s, 'FiveM', 'license.activated', key).run();
          return json(200, out);
        }
      }
      return json(503, { error: 'Baza de date este ocupata. Incearca din nou.' });
    }

    if (path === '/db') {
      if (!ADMIN) return json(503, { error: 'Seteaza BLOW_ADMIN_TOKEN in Cloudflare.' });
      const token = request.headers.get('x-blow-token') || '';
      if (!equalSecret(token, ADMIN) && !await activeOwner(request, env)) return json(403, { error: 'Token invalid.' });
      if (method === 'GET') {
        const { data } = await getDb(s);
        if (data) { delete data.staff; delete data.staffTicketMeta; delete data.purchaseAuth; for (const account of Object.values(data.users || {})) { delete account.passwordHash; delete account.passwordSalt; } }
        return json(200, data);
      }
      if (method === 'POST') {
        let parsed;
        try { parsed = await request.json(); } catch (e) { return json(400, { error: 'json invalid' }); }
        if (!parsed || !parsed.users || typeof parsed.users !== 'object' || Array.isArray(parsed.users)) return json(400, { error: 'format invalid' });
        delete parsed.staff;
        delete parsed.staffTicketMeta;
        delete parsed.purchaseAuth;
        for (let attempt = 0; attempt < 4; attempt++) {
          const { data: previous, revision } = await getDb(s);
          const candidate = structuredClone(parsed);
          mergePurchaseTickets(previous, candidate);
          for (const [user, account] of Object.entries(previous?.users || {})) {
            if (!account.googleSub && !account.passwordHash) continue;
            if (!Object.hasOwn(candidate.users, user)) candidate.users[user] = account;
            else {
              for (const field of ['googleSub', 'googleEmail', 'passwordHash', 'passwordSalt']) {
                if (account[field] !== undefined) candidate.users[user][field] = account[field];
              }
            }
          }
          const events = auditPanelChanges(s, previous, candidate);
          const save = s.prepare("INSERT INTO panel (id, data, revision) VALUES (1, ?, 1) ON CONFLICT(id) DO UPDATE SET data = json_set(excluded.data, '$.staff', json(COALESCE(json_extract(panel.data, '$.staff'), '{}')), '$.staffTicketMeta', json(COALESCE(json_extract(panel.data, '$.staffTicketMeta'), '{}')), '$.purchaseAuth', json(COALESCE(json_extract(panel.data, '$.purchaseAuth'), '{}'))), revision = panel.revision + 1 WHERE panel.revision = ?")
            .bind(JSON.stringify(candidate), revision);
          const [result] = await s.batch([save, events]);
          if (result.meta.changes === 1) return json(200, { ok: true });
        }
        return json(409, { error: 'Please retry.' });
      }
    }

    if (path === '/report' && method === 'POST') {
      let report;
      try { report = await request.json(); } catch (e) { return json(400, { error: 'json invalid' }); }
      if (!report || typeof report !== 'object' || Array.isArray(report)) return json(400, { error: 'format invalid' });
      const key = (report.key || '').toString().toUpperCase();
      const { data: db } = await getDb(s);
      const check = checkLicense(db || { users: {}, keys: [] }, key, '', nowMs);
      if (!check.valid) return json(403, { ok: false, reason: check.reason });
      report.ts = nowSec; report.owner = check.owner; delete report.key;
      await s.prepare('INSERT INTO server_reports (license_key, ts, data) VALUES (?, ?, ?) ON CONFLICT(license_key) DO UPDATE SET ts = excluded.ts, data = excluded.data WHERE excluded.ts >= server_reports.ts')
        .bind(key, nowSec, JSON.stringify(report)).run();
      return json(200, { ok: true });
    }

    if (path === '/stats') {
      const fresh = await getServers(s, nowSec);
      const sum = { online: 0, maxPlayers: 0, monitored: 0, bans: 0, detections24h: 0, detectionsTotal: 0, modulesActive: 0, modulesTotal: 0, uptime: 0, servers: fresh.length };
      for (const sv of fresh) {
        for (const f of ['online', 'maxPlayers', 'monitored', 'bans', 'detections24h', 'detectionsTotal', 'modulesActive', 'modulesTotal']) {
          if (sv[f]) sum[f] += Number(sv[f]);
        }
        if (sv.uptime && Number(sv.uptime) > sum.uptime) sum.uptime = Number(sv.uptime);
      }
      return json(200, sum);
    }
    if (path === '/bans' || path === '/detections') {
      const field = path === '/bans' ? 'recentBans' : 'recentDetections';
      const sortBy = path === '/bans' ? 'created' : 'ts';
      const all = [];
      for (const sv of await getServers(s, nowSec)) {
        for (const x of (sv[field] || [])) { if (x && x.name) all.push(x); }
      }
      all.sort((a, b) => Number(b[sortBy]) - Number(a[sortBy]));
      return json(200, all.slice(0, 50));
    }
    if (path === '/servers') {
      return json(200, await getServers(s, nowSec));
    }

    return json(404, { error: 'Nu exista' });
  } catch (e) {
    console.error('BLOW API', path, e);
    return json(500, { error: 'eroare server' });
  }
}
