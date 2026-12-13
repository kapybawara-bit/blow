import { createHash, createHmac } from 'node:crypto';

const plans = new Map([['starter', 'Starter'], ['pro', 'Pro'], ['network', 'Network'], ['general', 'General']]);
const message = 'Salut! Ai deschis un tichet de cumpărare pentru Blow Anticheat. Așteaptă confirmarea pachetului și a sumei de la echipă înainte să plătești. Acceptăm doar PayPal la kapybawara@gmail.com sau transfer bancar către contul Revolut cu IBAN-ul RO58 REVO 0000 1059 2781 9054. După plată, scrie aici metoda și referința tranzacției. Echipa verifică încasarea și îți trimite licența în tichet.';

export async function purchaseTickets(request, env, getDb, json) {
  const url = new URL(request.url);
  if (request.method !== 'POST' || request.headers.get('origin') !== url.origin) return json(403, { error: 'Forbidden' });
  let input;
  try { input = await request.json(); } catch { return json(400, { error: 'Invalid request' }); }
  if (typeof input?.token !== 'string' || !/^[a-f0-9]{64}$/.test(input.token)) return json(400, { error: 'Invalid ticket access' });
  const digest = createHash('sha256').update(input.token).digest('hex');
  const now = Date.now();
  const ip = request.headers.get('CF-Connecting-IP');
  const secret = env.BLOW_VISITOR_SECRET || env.BLOW_ADMIN_TOKEN;
  const source = ip && secret ? createHmac('sha256', secret).update('purchase:' + ip).digest('hex') : null;
  for (let attempt = 0; attempt < 4; attempt++) {
    const { data, revision } = await getDb(env.DB);
    const db = data || { users: {}, tickets: [] };
    const tickets = db.tickets ||= [];
    const access = db.purchaseAuth ||= {};
    const existing = Object.hasOwn(access, digest) && access[digest];
    let ticket = existing && tickets.find((item) => item.id === existing.id);
    if (input.action === 'open' && !ticket) {
      if (typeof input.user !== 'string' || !/^[A-Za-z0-9_.-]{3,24}$/.test(input.user) || !plans.has(input.plan)) {
        return json(400, { error: 'Invalid account or plan' });
      }
      if (source && Object.values(access).filter((record) => record.source === source && record.created > now - 3600000).length >= 8) {
        return json(429, { error: 'Too many purchase tickets. Try again later.' });
      }
      const plan = plans.get(input.plan);
      ticket = { id: 'buy-' + digest.slice(0, 16), user: input.user, category: 'Purchase',
        subject: plan === 'General' ? 'Blow Anticheat purchase' : 'Purchase — BLOW ' + plan,
        status: 'open', created: now, updated: now, seenByUser: true, purchase: true,
        msgs: [{ from: 'system', ts: now, text: message }] };
      tickets.push(ticket);
      access[digest] = { id: ticket.id, source, created: now };
    } else {
      if (!ticket) return json(404, { error: 'Ticket not found' });
      if (input.action === 'read' || input.action === 'open') return json(200, ticket);
      if (ticket.status === 'closed') return json(409, { error: 'This ticket is closed' });
      const reply = typeof input.message === 'string' ? input.message.trim() : '';
      if (input.action !== 'reply' || !reply || reply.length > 4000) return json(400, { error: 'Invalid message' });
      const last = ticket.msgs.at(-1);
      if (last?.from === 'user' && last.text === reply && now - last.ts < 10000) return json(200, ticket);
      if (last?.from === 'user' && now - last.ts < 1500) return json(429, { error: 'Wait before sending another message' });
      if (ticket.msgs.length >= 250) return json(409, { error: 'Ticket message limit reached' });
      ticket.msgs.push({ from: 'user', ts: now, text: reply });
      ticket.status = 'open';
      ticket.updated = now;
      ticket.seenByUser = true;
    }
    const result = await env.DB.prepare('INSERT INTO panel (id, data, revision) VALUES (1, ?, 1) ON CONFLICT(id) DO UPDATE SET data = excluded.data, revision = panel.revision + 1 WHERE panel.revision = ?')
      .bind(JSON.stringify(db), revision).run();
    if (result.meta.changes === 1) return json(200, ticket);
  }
  return json(409, { error: 'Try again' });
}

export function mergePurchaseTickets(previous, incoming) {
  if (!previous?.tickets) return;
  const current = new Map((incoming.tickets || []).map((ticket) => [ticket.id, ticket]));
  for (const ticket of previous.tickets) {
    if (!ticket.purchase) continue;
    const update = current.get(ticket.id);
    if (!update || update.updated < ticket.updated) current.set(ticket.id, ticket);
    else {
      const known = new Set((update.msgs || []).map((msg) => JSON.stringify([msg.from, msg.ts, msg.text])));
      const history = (ticket.msgs || []).filter((msg) => !known.has(JSON.stringify([msg.from, msg.ts, msg.text])));
      update.msgs = [...history, ...(update.msgs || [])].sort((a, b) => a.ts - b.ts);
      update.purchase = true;
    }
  }
  incoming.tickets = [...current.values()];
}
