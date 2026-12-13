import { googleIdentity } from './google-auth.mjs';
import { auditEvents } from './owner-tools.mjs';
import crypto from 'node:crypto';

export const permissions = {
  all: 'All permissions', overview: 'View overview', licenses: 'View licenses',
  generate: 'Generate license', assign: 'Assign license', reveal: 'Reveal license keys', editLicense: 'Activate license', revoke: 'Revoke / deactivate license', history: 'View license history',
  tickets: 'View tickets', reply: 'Reply to tickets', closeTicket: 'Close tickets', assignTicket: 'Assign tickets', priority: 'Set ticket priority', notes: 'Read / add internal notes', transactions: 'View transactions',
  customers: 'View customers', manageCustomers: 'Suspend / restore customers',
  bans: 'View bans', addBan: 'Add bans', videos: 'View videos', manageVideos: 'Add / remove videos'
};

const cookieName = '__Host-blow-staff';
const cookieOptions = 'Path=/; Secure; HttpOnly; SameSite=Strict';

function derive(password, salt, env) {
  return crypto.createHmac('sha256', env.BLOW_ADMIN_TOKEN).update(JSON.stringify(['staff-password', salt, password])).digest('hex');
}

function equal(a, b) {
  return a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

function sign(user, expires, account, env) {
  return crypto.createHmac('sha256', env.BLOW_ADMIN_TOKEN)
    .update(JSON.stringify([user, expires, account.hash])).digest('hex');
}

function session(request, accounts, env) {
  if (!env.BLOW_ADMIN_TOKEN) return null;
  const match = (request.headers.get('cookie') || '').match(/(?:^|; *)__Host-blow-staff=([a-z0-9_.-]+)[.]([0-9]+)[.]([a-f0-9]{64})(?:;|$)/);
  if (!match) return null;
  const [, user, expiry, signature] = match;
  const account = Object.hasOwn(accounts, user) && accounts[user];
  if (!account || Number(expiry) <= Date.now() / 1000 || !equal(signature, sign(user, expiry, account, env))) return null;
  return { user, access: account.access };
}

const read = {
  overview: (db) => [{ customers: Object.keys(db.users).length, licenses: licenses(db).length, tickets: (db.tickets || []).length }],
  licenses,
  tickets: (db) => db.tickets || [],
  transactions: (db) => Object.entries(db.users).flatMap(([user, account]) => (account.invoices || []).map((invoice) => ({ user, ...invoice }))),
  customers: (db) => Object.entries(db.users).map(([user, account]) => ({ user, suspended: Boolean(account.banned), licenses: (account.licenses || []).length })),
  bans: (db) => db.bans || [],
  videos: (db) => db.videos || []
};

function licenses(db) {
  return [...(db.keys || []), ...Object.entries(db.users).flatMap(([user, account]) => (account.licenses || []).map((license) => ({ user, ...license })))];
}

const viewFor = { generate: 'licenses', assign: 'licenses', editLicense: 'licenses', revoke: 'licenses', reveal: 'licenses', history: 'licenses', reply: 'tickets', closeTicket: 'tickets', assignTicket: 'tickets', priority: 'tickets', notes: 'tickets', manageCustomers: 'customers', addBan: 'bans', manageVideos: 'videos' };

const reference = (key) => crypto.createHash('sha256').update(key).digest('hex').slice(0, 18);

function mutate(db, action, input, actor) {
  const text = (value, limit) => typeof value === 'string' ? value.trim().slice(0, limit) : '';
  const now = Date.now();
  if (action === 'generate') {
    const plan = text(input.plan, 40);
    const days = Number(input.days);
    const quantity = Number(input.quantity);
    if (!plan || !Number.isInteger(days) || days < 1 || days > 3650 || !Number.isInteger(quantity) || quantity < 1 || quantity > 500) return null;
    const used = new Set(licenses(db).map((license) => license.key));
    const keys = [];
    db.keys ||= [];
    while (keys.length < quantity) {
      const key = 'BLOW-' + crypto.randomBytes(6).toString('hex').toUpperCase().match(/.{4}/g).join('-');
      if (used.has(key)) continue;
      used.add(key);
      keys.push(key);
      db.keys.push({ key, plan, days, note: text(input.note, 200), created: new Date(now).toLocaleDateString('en-GB'), active: true, claimedBy: null });
    }
    return { keys };
  }
  if (action === 'assign') {
    const user = text(input.user, 24);
    const plan = text(input.plan, 40);
    const days = Number(input.days);
    if (!Object.hasOwn(db.users, user) || !plan || !Number.isInteger(days) || days < 1 || days > 3650) return null;
    const issued = mutate(db, 'generate', { plan, days, quantity: 1 }, actor).keys[0];
    db.keys.pop();
    const account = db.users[user];
    const expires = new Date(now + days * 86400000);
    const server = text(input.server, 100) || 'Granted server';
    const date = new Date(now).toLocaleDateString('en-GB');
    db.seq = (db.seq || 1000) + 1;
    (account.licenses ||= []).push({ key: issued, server, plan, active: true, expires: expires.toLocaleDateString('en-GB'), expTs: expires.getTime(), resets: 0, created: date });
    (account.invoices ||= []).push({ id: 'TX-' + db.seq, plan, server, key: issued, amount: 0, method: 'Staff', date, ts: now, status: 'Granted' });
    return { keys: [issued] };
  }
  if (action === 'editLicense' || action === 'revoke') {
    const selector = (license) => reference(license.key) === input.key || license.key === input.key;
    const found = [db.keys || [], ...Object.values(db.users).map((account) => account.licenses || [])].flat().filter(selector);
    if (!found.length) return null;
    for (const license of found) license.active = action === 'editLicense';
    return { target: found[0].key };
  }
  if (['reply','closeTicket','assignTicket','priority','notes'].includes(action)) {
    const ticket = (db.tickets || []).find((row) => String(row.id) === String(input.id));
    if (!ticket) return null;
    if (action === 'reply') {
      const message = text(input.message, 4000);
      if (!message) return null;
      (ticket.msgs ||= []).push({ from: 'owner', ts: now, text: message });
      ticket.status = 'answered';
      ticket.updated = now;
      ticket.seenByUser = false;
    }
    if (action === 'closeTicket') {
      ticket.status = 'closed';
      ticket.updated = now;
      ticket.seenByUser = false;
    }
    const meta = ((db.staffTicketMeta ||= {})[ticket.id] ||= {});
    if (action === 'assignTicket') {
      const assignee = text(input.assignee, 24).toLowerCase();
      if (assignee && !Object.hasOwn(db.staff || {}, assignee)) return null;
      meta.assignee = assignee || null;
    }
    if (action === 'priority') {
      if (!['low', 'normal', 'high', 'urgent'].includes(input.priority)) return null;
      meta.priority = input.priority;
    }
    if (action === 'notes') {
      const message = text(input.message, 4000);
      if (!message) return null;
      (meta.notes ||= []).push({ actor, message, ts: now });
    }
    return { target: String(ticket.id) };
  }
  if (action === 'manageCustomers' && Object.hasOwn(db.users, input.user) && typeof input.suspend === 'boolean') {
    db.users[input.user].banned = input.suspend ? { reason: text(input.reason, 200) || 'Suspended by staff', ts: now } : null;
    return {};
  }
  if (action === 'addBan' && text(input.player, 100)) {
    (db.bans ||= []).unshift({ id: crypto.randomUUID(), player: text(input.player, 100), reason: text(input.reason, 200) || 'Manual ban', server: text(input.server, 100), date: new Date(now).toLocaleDateString('en-GB'), ts: now });
    return {};
  }
  if (action === 'manageVideos') {
    db.videos ||= [];
    if (input.remove) {
      const index = db.videos.findIndex((video) => video.id === input.remove);
      if (index < 0) return null;
      db.videos.splice(index, 1);
      return {};
    }
    const title = text(input.title, 150);
    const url = URL.parse(text(input.url, 2000));
    if (!title || !url || !['https:', 'http:'].includes(url.protocol)) return null;
    db.videos.unshift({ id: crypto.randomUUID(), title, url: url.href, cat: text(input.category, 80), desc: text(input.description, 500), ts: now });
    return {};
  }
  return null;
}

export async function staffApi(request, env, owner, getDb, json) {
  const path = new URL(request.url).pathname;
  const method = request.method;
  if (method !== 'GET' && request.headers.get('origin') !== new URL(request.url).origin) return json(403, { error: 'Forbidden' });
  let input;
  if (method === 'POST') {
    try { input = await request.json(); } catch { return json(400, { error: 'Invalid input' }); }
    if (!input || typeof input !== 'object' || Array.isArray(input)) return json(400, { error: 'Invalid input' });
  }
  if (path === '/api/staff/session' && method === 'DELETE') {
    const response = json(200, {});
    response.headers.set('Set-Cookie', cookieName + '=; ' + cookieOptions + '; Max-Age=0');
    return response;
  }
  for (let attempt = 0; attempt < 4; attempt++) {
    const { data, revision } = await getDb(env.DB);
    const db = data || { users: {}, keys: [], tickets: [], bans: [], videos: [] };
    const accounts = db.staff ||= {};
    const google = googleIdentity(request, db, env);
    const linked = google && Object.hasOwn(accounts, google.user) && accounts[google.user];
    const staff = linked && linked.googleEmail === google.account.googleEmail ? { user: google.user, access: linked.access } : session(request, accounts, env);
    let response, event, targets;
    if (path === '/api/staff/session') {
      if (method === 'GET') return json(200, { owner, staff, permissions, google: Boolean(google) });
      if (method !== 'POST' || !env.BLOW_ADMIN_TOKEN) return json(403, { error: 'Forbidden' });
      const name = typeof input.user === 'string' ? input.user.trim().toLowerCase() : '';
      const account = Object.hasOwn(accounts, name) && accounts[name];
      if (!account?.hash || typeof input.password !== 'string' || input.password.length > 128 ||
          !equal(account.hash, derive(input.password, account.salt, env))) return json(403, { error: 'Invalid sign-in' });
      const expires = String(Math.floor(Date.now() / 1000) + 3600);
      const signed = json(200, {});
      signed.headers.set('Set-Cookie', cookieName + '=' + name + '.' + expires + '.' + sign(name, expires, account, env) + '; ' + cookieOptions + '; Max-Age=3600');
      return signed;
    }
    if (path === '/api/staff/admins') {
      if (!owner) return json(403, { error: 'Owner required' });
      if (method === 'GET') return json(200, Object.entries(accounts).map(([user, account]) => ({ user, access: account.access, googleEmail: account.googleEmail || '' })));
      if (method !== 'POST') return json(405, { error: 'Method not allowed' });
      const requested = typeof input.user === 'string' ? input.user.trim() : '';
      const user = Object.hasOwn(db.users, requested) ? requested : Object.keys(db.users).find((name) => name.toLowerCase() === requested.toLowerCase()) || requested.toLowerCase();
      if (!/^[a-z0-9_.-]{3,24}$/i.test(user) || user.toLowerCase() === 'kapy123' || ['__proto__', 'constructor', 'prototype'].includes(user.toLowerCase())) return json(400, { error: 'Invalid username' });
      if (input.remove === true) {
        delete accounts[user];
      } else {
        const previous = Object.hasOwn(accounts, user) ? accounts[user] : null;
        const access = Array.isArray(input.access) ? [...new Set(input.access.filter((key) => Object.hasOwn(permissions, key)))] : [];
        const password = input.password || '';
        const email = typeof input.googleEmail === 'string' ? input.googleEmail.trim().toLowerCase() : (previous?.googleEmail || db.users[user]?.googleEmail || '');
        if (email && (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254)) return json(400, { error: 'Enter a valid Google email.' });
        if (email && db.users[user]?.googleEmail && db.users[user].googleEmail !== email) return json(409, { error: 'This account has a different Google email.' });
        if (email && Object.entries(accounts).some(([name, account]) => name !== user && account.googleEmail === email)) return json(409, { error: 'Google email is already assigned.' });
        if (!access.length || typeof password !== 'string' || password.length > 128 || (password && password.length < 12) || (!email && !previous?.hash && !password)) return json(400, { error: 'Select permissions and add the Google email or an initial staff password.' });
        const salt = password ? crypto.randomBytes(16).toString('hex') : previous?.salt;
        accounts[user] = { access, salt, hash: password ? derive(password, salt, env) : previous?.hash };
        if (email) accounts[user].googleEmail = email;
      }
      response = {};
      event = input.remove ? 'staff.removed' : 'staff.permissions';
      targets = [user];
    } else {
      const action = path.slice('/api/staff/'.length);
      const can = (key) => owner || Boolean(staff && (staff.access.includes('all') || staff.access.includes(key)));
      if (method === 'GET' && action === 'history' && can(action)) {
        const ref = new URL(request.url).searchParams.get('ref');
        const license = licenses(db).find((row) => reference(row.key) === ref);
        if (!license) return json(404, { error: 'License not found' });
        const report = await env.DB.prepare('SELECT ts FROM server_reports WHERE license_key = ?').bind(license.key).first();
        const { results } = await env.DB.prepare('SELECT ts, actor, action FROM panel_audit WHERE target = ? ORDER BY id DESC LIMIT 100').bind(license.key).all();
        return json(200, { issued: license.created || results.at(-1)?.ts || null, activated: license.activatedTs || null, lastReport: report?.ts || null, expires: license.expires || (license.activatedTs && new Date(Number(license.activatedTs) + Number(license.days || 30) * 86400000).toISOString()) || null, events: results });
      }
      if (method === 'GET' && Object.hasOwn(read, action)) {
        const derived = Object.keys(viewFor).some((key) => viewFor[key] === action && can(key));
        if (!can(action) && !derived) return json(403, { error: 'Permission denied' });
        let rows = read[action](db);
        if (action === 'licenses' || action === 'transactions') rows = rows.map(({ key, ...row }) => ({ ...row, ...(key ? { ref: reference(key), ...(can('reveal') ? { key } : {}) } : {}) }));
        if (action === 'tickets') rows = rows.map((row) => {
          const meta = db.staffTicketMeta?.[row.id] || {};
          return { ...row, assignee: meta.assignee || null, priority: meta.priority || 'normal', ...(can('notes') ? { notes: meta.notes || [] } : {}) };
        });
        return json(200, rows);
      }
      if (method !== 'POST' || !Object.hasOwn(viewFor, action) || !can(action)) return json(403, { error: 'Permission denied' });
      response = mutate(db, action, input, owner ? 'Owner' : staff.user);
      if (!response) return json(400, { error: 'Invalid input or record not found' });
      event = 'staff.' + action;
      targets = response.keys || [response.target || input.user || input.player || input.remove || input.title || ''];
      delete response.target;
    }
    const update = env.DB.prepare('INSERT INTO panel (id, data, revision) VALUES (1, ?, 1) ON CONFLICT(id) DO UPDATE SET data = excluded.data, revision = panel.revision + 1 WHERE panel.revision = ?')
      .bind(JSON.stringify(db), revision);
    const audit = auditEvents(env.DB, targets.map((target) => [owner ? 'Owner' : staff.user, event, String(target)]), true);
    const [updated] = await env.DB.batch([update, audit]);
    if (updated.meta.changes === 1) return json(200, response);
  }
  return json(409, { error: 'Try again' });
}
