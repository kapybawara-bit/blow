import crypto from 'node:crypto';

const clientCookie = '__Host-blow-google';
const oauthCookie = '__Host-blow-oauth';
const options = 'Path=/; Secure; HttpOnly; SameSite=Lax';
const callback = '/api/google/callback';

function cookie(request, name) {
  return (request.headers.get('cookie') || '').split(';').map((part) => part.trim())
    .find((part) => part.startsWith(name + '='))?.slice(name.length + 1);
}

function signature(data, env) {
  return crypto.createHmac('sha256', env.BLOW_ADMIN_TOKEN).update('google:' + data).digest('hex');
}

function equals(left, right) {
  if (typeof left !== 'string' || typeof right !== 'string') return false;
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function go(location, ...cookies) {
  const headers = new Headers({ Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
  for (const value of cookies) headers.append('Set-Cookie', value);
  return new Response(null, { status: 303, headers });
}

function clear(name) { return name + '=; ' + options + '; Max-Age=0'; }

export function googleIdentity(request, db, env) {
  if (!env.BLOW_ADMIN_TOKEN) return null;
  const raw = cookie(request, clientCookie);
  const match = raw?.match(/^([A-Za-z0-9_-]+)[.]([a-f0-9]{64})$/);
  if (!match || !equals(match[2], signature(match[1], env))) return null;
  try {
    const { user, sub, expires } = JSON.parse(Buffer.from(match[1], 'base64url').toString('utf8'));
    if (expires <= Date.now() || !Object.hasOwn(db?.users || {}, user)) return null;
    const account = db.users[user];
    return account.googleSub === sub && !account.banned ? { user, sub, account } : null;
  } catch { return null; }
}

function customerView(identity, db) {
  const { user, account } = identity;
  return { user, staff: db.staff?.[user]?.googleEmail === account.googleEmail, account: { via: 'google', created: account.created, licenses: account.licenses || [], invoices: account.invoices || [] } };
}

async function linkCustomer(profile, env, getDb) {
  const email = profile.email.toLowerCase();
  for (let attempt = 0; attempt < 4; attempt++) {
    const { data, revision } = await getDb(env.DB);
    const db = data || { users: {}, tickets: [] };
    const known = Object.keys(db.users).find((user) => db.users[user].googleSub === profile.sub);
    const invitation = Object.keys(db.staff || {}).filter((user) => db.staff[user].googleEmail === email);
    if (invitation.length > 1 || (known && invitation.length && known !== invitation[0])) return null;
    const user = known || invitation[0] || 'google-' + crypto.createHash('sha256').update(profile.sub).digest('hex').slice(0, 14);
    const previous = Object.hasOwn(db.users, user) ? db.users[user] : null;
    if (previous?.banned || (previous?.googleSub && previous.googleSub !== profile.sub) || (previous && !known && !invitation.length)) return null;
    if (previous?.googleSub === profile.sub && previous.googleEmail === email) return user;
    db.users[user] = { ...(previous || { via: 'google', created: Date.now(), licenses: [], invoices: [] }), googleSub: profile.sub, googleEmail: email };
    const saved = await env.DB.prepare('INSERT INTO panel (id, data, revision) VALUES (1, ?, 1) ON CONFLICT(id) DO UPDATE SET data = excluded.data, revision = panel.revision + 1 WHERE panel.revision = ?')
      .bind(JSON.stringify(db), revision).run();
    if (saved.meta.changes === 1) return user;
  }
  return null;
}

export async function googleApi(request, env, getDb, json) {
  const url = new URL(request.url);
  if (url.pathname === '/api/google/session') {
    if (request.method === 'DELETE' && request.headers.get('Origin') === url.origin) {
      const response = json(200, {});
      response.headers.set('Set-Cookie', clear(clientCookie));
      return response;
    }
    if (request.method !== 'GET') return json(405, {});
    const { data } = await getDb(env.DB);
    const identity = googleIdentity(request, data, env);
    return identity ? json(200, customerView(identity, data)) : json(401, {});
  }
  if (request.method !== 'GET') return json(405, {});
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.BLOW_ADMIN_TOKEN) return go('/panel?google=setup');
  const redirectUri = url.origin + callback;
  if (url.pathname === '/api/google/start') {
    const state = crypto.randomBytes(24).toString('base64url');
    const verifier = crypto.randomBytes(32).toString('base64url');
    const destination = url.searchParams.get('next') === 'staff' ? 'staff' : 'panel';
    const target = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    target.search = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri, response_type: 'code', scope: 'openid email', state, prompt: 'select_account', code_challenge_method: 'S256', code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url') });
    return go(target.href, oauthCookie + '=' + [state, verifier, destination].join('.') + '; ' + options + '; Max-Age=600');
  }
  if (url.pathname !== callback) return json(404, {});
  const pending = cookie(request, oauthCookie)?.split('.') || [];
  const [state, verifier, destination] = pending;
  const fail = () => go('/panel?google=failed', clear(oauthCookie));
  const code = url.searchParams.get('code');
  if (!state || !verifier || !code || !equals(url.searchParams.get('state'), state)) return fail();
  try {
    const token = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      body: new URLSearchParams({ code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: redirectUri, grant_type: 'authorization_code', code_verifier: verifier })
    });
    if (!token.ok) return fail();
    const { access_token: access } = await token.json();
    if (typeof access !== 'string' || !access) return fail();
    const response = await fetch('https://openidconnect.googleapis.com/v1/userinfo', { headers: { Authorization: 'Bearer ' + access } });
    if (!response.ok) return fail();
    const profile = await response.json();
    if (profile.email_verified !== true || typeof profile.sub !== 'string' || !profile.sub || typeof profile.email !== 'string') return fail();
    const authoritative = profile.email.toLowerCase().endsWith('@gmail.com') || Boolean(profile.hd);
    if (!authoritative) return fail();
    const user = await linkCustomer(profile, env, getDb);
    if (!user) return fail();
    const payload = Buffer.from(JSON.stringify({ user, sub: profile.sub, expires: Date.now() + 8 * 3600000 })).toString('base64url');
    return go(destination === 'staff' ? '/staff' : '/panel?google=ok', clear(oauthCookie), clientCookie + '=' + payload + '.' + signature(payload, env) + '; ' + options + '; Max-Age=28800');
  } catch (error) {
    console.error('Google sign-in failed', error);
    return fail();
  }
}
