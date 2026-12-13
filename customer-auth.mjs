import crypto from 'node:crypto';

const cookieName = '__Host-blow-customer';
const cookieOptions = 'Path=/; Secure; HttpOnly; SameSite=Lax';
const username = /^[A-Za-z0-9_.-]{3,24}$/;
const protectedNames = ['kapy123', '__proto__', 'constructor', 'prototype'];

function legacyHash(value) {
  let first = 0xdeadbeef ^ 7;
  let second = 0x41c6ce57 ^ 7;
  for (let i = 0; i < value.length; i++) {
    const character = value.charCodeAt(i);
    first = Math.imul(first ^ character, 2654435761);
    second = Math.imul(second ^ character, 1597334677);
  }
  first = Math.imul(first ^ (first >>> 16), 2246822507) ^ Math.imul(second ^ (second >>> 13), 3266489909);
  second = Math.imul(second ^ (second >>> 16), 2246822507) ^ Math.imul(first ^ (first >>> 13), 3266489909);
  return (4294967296 * (2097151 & second) + (first >>> 0)).toString(16);
}

function hash(env, data) {
  return crypto.createHmac('sha256', env.BLOW_ADMIN_TOKEN).update(JSON.stringify(data)).digest('hex');
}

function equal(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function customerView(user, account) {
  return { user, account: { via: account.via, created: account.created, licenses: account.licenses || [], invoices: account.invoices || [] } };
}

function getSession(request, db, env) {
  const match = (request.headers.get('cookie') || '').match(/(?:^|; *)__Host-blow-customer=([A-Za-z0-9_-]+)[.]([a-f0-9]{64})(?:;|$)/);
  if (!match) return null;
  try {
    const [user, expires] = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf8'));
    const account = Object.hasOwn(db?.users || {}, user) && db.users[user];
    if (!account?.passwordHash || account.banned || expires <= Date.now() ||
        !equal(match[2], hash(env, ['customer-session', match[1], account.passwordHash]))) return null;
    return customerView(user, account);
  } catch { return null; }
}

function signedResponse(json, env, user, account, remember) {
  const lifetime = remember ? 86400 : 28800;
  const data = Buffer.from(JSON.stringify([user, Date.now() + lifetime * 1000])).toString('base64url');
  const response = json(200, customerView(user, account));
  if (remember) response.headers.set('Set-Cookie', cookieName + '=' + data + '.' + hash(env, ['customer-session', data, account.passwordHash]) + '; ' + cookieOptions + '; Max-Age=' + lifetime);
  else response.headers.set('Set-Cookie', cookieName + '=' + data + '.' + hash(env, ['customer-session', data, account.passwordHash]) + '; ' + cookieOptions);
  return response;
}

export async function customerApi(request, env, getDb, json) {
  if (!env.BLOW_ADMIN_TOKEN) return json(503, { error: 'Customer login is not configured.' });
  if (request.method === 'GET') {
    const { data } = await getDb(env.DB);
    const session = getSession(request, data, env);
    return session ? json(200, session) : json(401, {});
  }
  if (request.headers.get('origin') !== new URL(request.url).origin) return json(403, {});
  if (request.method === 'DELETE') {
    const response = json(200, {});
    response.headers.set('Set-Cookie', cookieName + '=; ' + cookieOptions + '; Max-Age=0');
    return response;
  }
  if (request.method !== 'POST') return json(405, {});
  let input;
  try { input = await request.json(); } catch { return json(400, { error: 'Invalid request.' }); }
  const user = typeof input?.user === 'string' ? input.user.trim() : '';
  const slug = user.toLowerCase();
  const password = input?.password;
  if (!username.test(user) || protectedNames.includes(slug) || slug.startsWith('google-') ||
      typeof password !== 'string' || !password || password.length > 128 ||
      !['register', 'login'].includes(input.action)) return json(400, { error: 'Enter a valid username and password.' });
  for (let attempt = 0; attempt < 4; attempt++) {
    const { data, revision } = await getDb(env.DB);
    const db = data || { users: {}, tickets: [] };
    const existing = Object.keys(db.users).find((key) => key.toLowerCase() === slug);
    const reserved = Object.keys(db.staff || {}).some((key) => key.toLowerCase() === slug && db.staff[key].googleEmail);
    const account = existing ? db.users[existing] : { via: 'password', created: Date.now(), licenses: [], invoices: [] };
    if (input.action === 'register') {
      if (existing || reserved) return json(409, { error: 'That username is already reserved.' });
      if (password.length < 8) return json(400, { error: 'Use at least 8 characters.' });
    } else {
      if (!existing) return json(404, { error: 'No shared account with that username.' });
      if (account.banned) return json(403, { error: 'This account is banned.' });
      if (account.passwordHash) {
        const supplied = hash(env, ['customer-password', account.passwordSalt, password]);
        return equal(account.passwordHash, supplied)
          ? signedResponse(json, env, existing, account, input.remember)
          : json(403, { error: 'Wrong password.' });
      }
      if (!equal(account.pass, legacyHash(slug + ':' + password))) return json(403, { error: 'Wrong password. Accounts created with Google use Continue with Google.' });
    }
    const name = existing || user;
    account.passwordSalt = crypto.randomBytes(16).toString('hex');
    account.passwordHash = hash(env, ['customer-password', account.passwordSalt, password]);
    delete account.pass;
    db.users[name] = account;
    const saved = await env.DB.prepare('INSERT INTO panel (id, data, revision) VALUES (1, ?, 1) ON CONFLICT(id) DO UPDATE SET data = excluded.data, revision = panel.revision + 1 WHERE panel.revision = ?')
      .bind(JSON.stringify(db), revision).run();
    if (saved.meta.changes === 1) return signedResponse(json, env, name, account, input.remember);
  }
  return json(409, { error: 'Please retry.' });
}
