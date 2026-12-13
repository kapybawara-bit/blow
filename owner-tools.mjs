import crypto from 'node:crypto';

const originMatches = (request) => request.headers.get('origin') === new URL(request.url).origin;
const now = () => Math.floor(Date.now() / 1000);

export function auditStatement(db, actor, action, target = '') {
  return db.prepare('INSERT INTO panel_audit (ts, actor, action, target) VALUES (?, ?, ?, ?)')
    .bind(now(), actor, action, String(target).slice(0, 160));
}

export function auditEvents(db, events, afterWrite = false) {
  return db.prepare("INSERT INTO panel_audit (ts, actor, action, target) SELECT ?, json_extract(value, '$[0]'), json_extract(value, '$[1]'), substr(json_extract(value, '$[2]'), 1, 160) FROM json_each(?)" + (afterWrite ? ' WHERE changes() = 1' : ''))
    .bind(now(), JSON.stringify(events));
}

export function auditPanelChanges(db, previous, next) {
  const commands = [];
  const licenses = (data) => new Map([
    ...(data?.keys || []),
    ...Object.values(data?.users || {}).flatMap((user) => user.licenses || [])
  ].filter((key) => key?.key).map((key) => [key.key, key]));
  const before = licenses(previous);
  const after = licenses(next);
  for (const [key, record] of after) {
    const old = before.get(key);
    if (!old || JSON.stringify(old) !== JSON.stringify(record)) commands.push(['Owner', old ? 'license.updated' : 'license.created', key]);
  }
  for (const key of before.keys()) if (!after.has(key)) commands.push(['Owner', 'license.removed', key]);
  const tickets = new Map((previous?.tickets || []).map((ticket) => [ticket.id, ticket]));
  for (const ticket of next.tickets || []) {
    const old = tickets.get(ticket.id);
    if (!old || JSON.stringify(old) !== JSON.stringify(ticket)) commands.push(['Owner', 'ticket.updated', String(ticket.id)]);
  }
  return auditEvents(db, commands, true);
}

function codeForStep(base32, step) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const normalized = base32.replace(/[\s=-]/g, '').toUpperCase();
  if (!/^[A-Z2-7]{16,128}$/.test(normalized)) return null;
  let buffer = 0, bits = 0;
  const bytes = [];
  for (const char of normalized) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((buffer >> bits) & 255); }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = crypto.createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
  return String((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
}

export async function verifyTotp(env, input) {
  if (!env.BLOW_OWNER_TOTP_SECRET) return true;
  if (typeof input !== 'string' || !/^\d{6}$/.test(input)) return false;
  const current = Math.floor(now() / 30);
  for (const step of [current, current - 1, current + 1]) {
    const code = codeForStep(env.BLOW_OWNER_TOTP_SECRET, step);
    if (code && crypto.timingSafeEqual(Buffer.from(input), Buffer.from(code))) {
      const result = await env.DB.prepare('INSERT OR IGNORE INTO owner_totp_used (step) VALUES (?)').bind(step).run();
      return result.meta.changes === 1;
    }
  }
  return false;
}

export function ownerCookieId(request) {
  return (request.headers.get('cookie') || '').match(/(?:^|; *)__Host-blow-owner=([a-f0-9]{64})(?:;|$)/)?.[1] || '';
}

function hash(value, secret) {
  return crypto.createHmac('sha256', secret).update(value).digest('hex');
}

export async function activeOwner(request, env) {
  const id = ownerCookieId(request);
  if (!id || !env.BLOW_ADMIN_TOKEN || !env.BLOW_OWNER_PASSWORD) return null;
  return env.DB.prepare('SELECT id FROM owner_sessions WHERE id = ? AND expires > ?')
    .bind(hash('session:' + id + ':' + env.BLOW_OWNER_PASSWORD + ':' + (env.BLOW_OWNER_TOTP_SECRET || ''), env.BLOW_ADMIN_TOKEN), now()).first();
}

export async function issueOwner(request, env, lifetime) {
  const id = crypto.randomBytes(32).toString('hex');
  const signature = hash('session:' + id + ':' + env.BLOW_OWNER_PASSWORD + ':' + (env.BLOW_OWNER_TOTP_SECRET || ''), env.BLOW_ADMIN_TOKEN);
  const timestamp = now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM owner_sessions WHERE expires <= ?').bind(timestamp),
    env.DB.prepare('INSERT INTO owner_sessions (id, created, expires, browser) VALUES (?, ?, ?, ?)').bind(signature, timestamp, timestamp + lifetime, (request.headers.get('user-agent') || '').slice(0, 220)),
    auditStatement(env.DB, 'Owner', 'session.login', signature.slice(0, 12))
  ]);
  return id;
}

function visitorId(request, env) {
  const address = request.headers.get('CF-Connecting-IP');
  if (!address || !env.BLOW_ADMIN_TOKEN) return '';
  return hash('visitor:' + address, env.BLOW_VISITOR_SECRET || env.BLOW_ADMIN_TOKEN);
}

export async function visitorGate(request, env, context) {
  const path = new URL(request.url).pathname;
  const document = ['/', '/index.html', '/panel', '/panel.html', '/staff', '/staff.html', '/purchase', '/purchase.html'].includes(path);
  const html = request.method === 'GET' && document;
  if (!document && !['/api/db', '/api/owner-session', '/api/purchase-ticket', '/api/customer-session'].includes(path) && !path.startsWith('/api/staff/')) return null;
  const id = visitorId(request, env);
  if (!id) return null;
  const db = env.DB;
  const row = await db.prepare('SELECT banned FROM site_visitors WHERE id = ?').bind(id).first();
  if (row?.banned && !await activeOwner(request, env)) {
    if (path !== '/api/owner-session') return new Response('Access to this site has been restricted.', { status: 403, headers: { 'Cache-Control': 'no-store' } });
  }
  if (html) {
    const timestamp = now();
    const update = db.prepare('INSERT INTO site_visitors (id, first_seen, last_seen, visits, path, country) VALUES (?, ?, ?, 1, ?, ?) ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen, visits = site_visitors.visits + 1, path = excluded.path, country = excluded.country')
      .bind(id, timestamp, timestamp, path.slice(0, 160), String(request.cf?.country || '').slice(0, 2)).run();
    if (context?.waitUntil) context.waitUntil(update);
    else await update;
  }
  return null;
}

export async function ownerTools(request, env, actor, path, json) {
  if (!actor) return json(403, { error: 'Owner required' });
  const url = new URL(request.url);
  const db = env.DB;
  if (request.method === 'GET') {
    if (path === '/owner/visitors') {
      const offset = Math.min(100000, Math.max(0, Number.parseInt(url.searchParams.get('offset')) || 0));
      return json(200, (await db.prepare('SELECT * FROM site_visitors ORDER BY last_seen DESC LIMIT 100 OFFSET ?').bind(offset).all()).results);
    }
    if (path === '/owner/sessions') {
      const rows = (await db.prepare('SELECT * FROM owner_sessions WHERE expires > ? ORDER BY created DESC').bind(now()).all()).results;
      return json(200, rows.map((row) => ({ ...row, current: actor.id === row.id })));
    }
    if (path === '/owner/audit') {
      const filter = (name) => String(url.searchParams.get(name) || '').slice(0, 160);
      const offset = Math.min(100000, Math.max(0, Number.parseInt(url.searchParams.get('offset')) || 0));
      return json(200, (await db.prepare('SELECT * FROM panel_audit WHERE actor LIKE ? AND action LIKE ? AND target LIKE ? AND ts >= ? AND ts <= ? ORDER BY id DESC LIMIT 100 OFFSET ?')
        .bind('%' + filter('actor') + '%', '%' + filter('action') + '%', '%' + filter('target') + '%', Number(filter('from')) || 0, Number(filter('to')) || now(), offset).all()).results);
    }
  }
  if (request.method !== 'POST' || !originMatches(request)) return json(403, { error: 'Forbidden' });
  let input;
  try { input = await request.json(); } catch { return json(400, { error: 'Invalid input' }); }
  if (typeof input?.id !== 'string' || !/^[a-f0-9]{64}$/.test(input.id)) return json(400, { error: 'Invalid ID' });
  if (path === '/owner/visitors' && typeof input.banned === 'boolean') {
    if (input.banned && input.id === visitorId(request, env)) return json(400, { error: 'You cannot ban your current connection.' });
    await db.batch([
      db.prepare('UPDATE site_visitors SET banned = ?, reason = ? WHERE id = ?').bind(Number(input.banned), input.banned ? String(input.reason || '').slice(0, 200) : '', input.id),
      auditStatement(db, 'Owner', input.banned ? 'visitor.banned' : 'visitor.unbanned', input.id)
    ]);
    return json(200, { ok: true });
  }
  if (path === '/owner/sessions') {
    await db.batch([
      db.prepare('DELETE FROM owner_sessions WHERE id = ?').bind(input.id),
      auditStatement(db, 'Owner', 'session.revoked', input.id.slice(0, 12))
    ]);
    return json(200, { ok: true });
  }
  return json(404, { error: 'Not found' });
}
