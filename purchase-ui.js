const plan = new URLSearchParams(location.search).get('plan') || 'general';
const storageKey = 'blowac-checkout:' + plan;
const get = (id) => document.getElementById(id);
let access;
let lastMessages;
let busy = false;

function loadAccess() {
  const saved = localStorage.getItem(storageKey);
  if (saved) return JSON.parse(saved);
  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) => byte.toString(16).padStart(2, '0')).join('');
  const entry = { token, user: 'Guest-' + token.slice(-10) };
  localStorage.setItem(storageKey, JSON.stringify(entry));
  return entry;
}

async function request(action, message) {
  const response = await fetch('/api/purchase-ticket', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action, message, plan, ...access })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw Error(result.error || 'Tichet indisponibil (' + response.status + ').');
  return result;
}

function render(ticket) {
  get('title').textContent = ticket.subject;
  get('status').textContent = 'Tichet ' + ticket.id + (ticket.status === 'closed' ? ' · Închis' : '');
  get('ticket').hidden = false;
  get('reply').hidden = ticket.status === 'closed';
  get('retry').hidden = true;
  const snapshot = JSON.stringify(ticket.msgs);
  if (snapshot === lastMessages) return;
  lastMessages = snapshot;
  const messages = ticket.msgs.map((message) => {
    const row = document.createElement('article');
    row.dataset.author = message.from;
    const author = document.createElement('strong');
    author.textContent = message.from === 'system' ? 'Blow Anticheat Bot' : message.from === 'owner' ? 'Blow Anticheat Staff' : 'Tu';
    const text = document.createElement('p');
    text.textContent = message.text;
    row.append(author, text);
    return row;
  });
  get('messages').replaceChildren(...messages);
}

async function open() {
  if (busy) return;
  busy = true;
  get('retry').hidden = true;
  get('status').textContent = 'Se deschide tichetul…';
  try {
    access = loadAccess();
    render(await request('open'));
  } catch (error) {
    get('status').textContent = error.message;
    get('retry').hidden = false;
  } finally { busy = false; }
}

get('retry').addEventListener('click', open);
get('reply').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (busy) return;
  const input = get('message');
  const message = input.value.trim();
  if (!message) return;
  busy = true;
  const button = event.currentTarget.querySelector('button');
  button.disabled = true;
  try {
    render(await request('reply', message));
    if (input.value.trim() === message) input.value = '';
  } catch (error) { get('status').textContent = error.message; }
  finally { busy = false; button.disabled = false; }
});
setInterval(async () => {
  if (busy || get('ticket').hidden || document.hidden) return;
  busy = true;
  try { render(await request('read')); } catch { }
  finally { busy = false; }
}, 8000);
open();
