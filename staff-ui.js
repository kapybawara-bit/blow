const get = (id) => document.getElementById(id);
const show = (message) => { get('status').textContent = message; };
const create = (tag, text) => Object.assign(document.createElement(tag), { textContent: text });
const form = get('admins').querySelector('form');
const login = get('login').querySelector('form');
const views = ['overview', 'licenses', 'tickets', 'transactions', 'customers', 'bans', 'videos'];
const presets = {
  Support: ['tickets', 'reply', 'closeTicket', 'assignTicket', 'priority', 'notes'],
  'License Manager': ['licenses', 'reveal', 'generate', 'assign', 'editLicense', 'revoke', 'history'],
  Moderator: ['tickets', 'customers', 'manageCustomers', 'bans', 'addBan']
};
const ownerViews = { audit: 'Audit log', visitors: 'Site visitors', sessions: 'Owner sessions' };
const operations = {
  licenses: {
    generate: [['plan', 'Plan'], ['days', 'Days', 'number'], ['quantity', 'Quantity', 'number'], ['note', 'Note', 'optional']],
    assign: [['user', 'Customer username'], ['plan', 'Plan'], ['days', 'Days', 'number'], ['server', 'Server', 'optional']],
    editLicense: [['key', 'License reference']], revoke: [['key', 'License reference']]
  },
  tickets: { reply: [['id', 'Ticket ID'], ['message', 'Reply']], closeTicket: [['id', 'Ticket ID']], assignTicket: [['id', 'Ticket ID'], ['assignee', 'Staff username (blank to unassign)', 'optional']], priority: [['id', 'Ticket ID'], ['priority', 'low / normal / high / urgent']], notes: [['id', 'Ticket ID'], ['message', 'Internal note']] },
  customers: { manageCustomers: [['user', 'Customer username'], ['suspend', 'Suspend', 'boolean'], ['reason', 'Reason', 'optional']] },
  bans: { addBan: [['player', 'Player'], ['reason', 'Reason', 'optional'], ['server', 'Server', 'optional']] },
  videos: { manageVideos: [['title', 'Title', 'optional'], ['url', 'Video URL', 'optional'], ['category', 'Category', 'optional'], ['description', 'Description', 'optional'], ['remove', 'Video ID to remove', 'optional']] }
};
let current = '';
let session;

async function api(path, method = 'GET', payload) {
  const response = await fetch('/api/staff/' + path, {
    method,
    headers: payload ? { 'Content-Type': 'application/json' } : {},
    body: payload ? JSON.stringify(payload) : undefined
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || 'Request failed');
  return result;
}

function listen(element, action) {
  element.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = element.querySelector('button');
    button.disabled = true;
    show('');
    try { await action(new FormData(element)); } catch (error) { show(error.message); }
    finally { button.disabled = false; }
  });
}

function button(label, action) {
  const control = create('button', label);
  control.type = 'button';
  control.onclick = async () => {
    show('');
    control.disabled = true;
    try { await action(); } catch (error) { show(error.message); }
    finally { control.disabled = false; }
  };
  return control;
}

function can(key) {
  return session.owner || !!session.staff?.access.some((permission) => permission === 'all' || permission === key);
}

async function accounts() {
  const rows = await api('admins');
  get('accounts').replaceChildren(...rows.map((entry) => {
    const row = create('article', entry.user + (entry.googleEmail ? ' · ' + entry.googleEmail : '') + ' · ' + entry.access.map((permission) => session.permissions[permission]).join(', ') + ' ');
    row.append(button('Edit', () => {
      form.elements.user.value = entry.user;
      form.elements.password.value = '';
      form.elements.googleEmail.value = entry.googleEmail || '';
      for (const input of get('permissions').querySelectorAll('input')) input.checked = entry.access.includes(input.value);
      form.elements.user.focus();
    }), ' ', button('Remove', async () => {
      if (!confirm('Remove admin access for ' + entry.user + '?')) return;
      await api('admins', 'POST', { user: entry.user, remove: true });
      await accounts();
      show('Admin access removed');
    }));
    return row;
  }));
}

async function viewTab(view, rebuild = true) {
  current = view;
  const rows = await api(view);
  if (current !== view) return;
  get('view-title').textContent = session.permissions[view];
  get('rows').replaceChildren(...(rows.length ? rows.map((row) => {
    const item = create('article', '');
    item.append(create('pre', Object.entries(row).map(([key, value]) => key + ': ' + (typeof value === 'object' ? JSON.stringify(value, null, 2) : value)).join('\n')));
    if (view === 'licenses' && row.ref && can('history')) item.append(button('History', async () => {
      const history = await api('history?ref=' + encodeURIComponent(row.ref));
      let details = item.querySelector('.license-history');
      if (!details) {
        details = create('pre', '');
        details.className = 'license-history';
        item.append(details);
      }
      const date = (value) => !value ? '—' : new Date(typeof value === 'number' && value < 10000000000 ? value * 1000 : value).toLocaleString();
      details.textContent = ['Issued: ' + date(history.issued), 'Activated: ' + date(history.activated), 'Last report: ' + date(history.lastReport), 'Expires: ' + date(history.expires), ...history.events.map((event) => date(event.ts) + ' · ' + event.actor + ' · ' + event.action)].join('\n');
    }));
    return item;
  }) : [create('p', 'No records')]));
  if (!rebuild) return;
  get('actions').replaceChildren(...Object.entries(operations[view] || {}).filter(([action]) => can(action)).map(([action, fields]) => {
    const entry = document.createElement('form');
    entry.append(create('h3', session.permissions[action]));
    for (const [name, title, type] of fields) {
      const field = create('label', title);
      const input = document.createElement('input');
      input.name = name;
      input.type = type === 'boolean' ? 'checkbox' : type === 'number' ? 'number' : 'text';
      input.required = type !== 'boolean' && type !== 'optional';
      if (type === 'number') input.value = name === 'days' ? '30' : '1';
      field.append(input);
      entry.append(field);
    }
    entry.append(create('button', 'Apply'));
    listen(entry, async (values) => {
      const payload = Object.fromEntries(values);
      for (const [name, , type] of fields) if (type === 'boolean') payload[name] = values.has(name);
      const result = await api(action, 'POST', payload);
      await viewTab(view, false);
      show(result.keys ? 'Generated: ' + result.keys.join(', ') : 'Saved');
    });
    return entry;
  }));
}

async function ownerApi(view, method = 'GET', payload, query = '') {
  const response = await fetch('/api/owner/' + view + query, {
    method,
    headers: payload ? { 'Content-Type': 'application/json' } : {},
    body: payload ? JSON.stringify(payload) : undefined
  });
  const result = await response.json();
  if (!response.ok) throw Error(result.error || 'Request failed');
  return result;
}

function viewRecord(label, fields, action) {
  const entry = create('article', '');
  entry.append(create('strong', label), create('p', fields.filter(Boolean).join(' · ')));
  if (action) entry.append(action);
  return entry;
}

async function viewOwner(view) {
  current = view;
  get('view-title').textContent = ownerViews[view];
  const actions = get('actions');
  const rows = get('rows');
  actions.replaceChildren();
  rows.replaceChildren();
  const filters = new URLSearchParams();
  let offset = 0;
  const date = (ts) => new Date(ts * 1000).toLocaleString();
  async function render() {
    filters.set('offset', offset);
    const records = await ownerApi(view, 'GET', undefined, '?' + filters);
    if (current !== view) return;
    rows.replaceChildren(...records.map((row) => {
      if (view === 'audit') return viewRecord(row.action, [date(row.ts), row.actor, row.target]);
      if (view === 'visitors') {
        return viewRecord(row.id.slice(0, 12), [row.path, row.country, row.visits + ' page views', 'First ' + date(row.first_seen), 'Last ' + date(row.last_seen), row.banned ? 'Banned: ' + row.reason : 'Allowed'], button(row.banned ? 'Unban' : 'Ban', async () => {
          const reason = row.banned ? '' : prompt('Ban reason (optional)');
          if (reason === null) return;
          await ownerApi(view, 'POST', { id: row.id, banned: !row.banned, reason });
          await render();
        }));
      }
      return viewRecord(row.current ? 'Current session' : 'Owner session', [row.browser, 'Opened ' + date(row.created), 'Expires ' + date(row.expires)], button('Revoke', async () => {
        if (!confirm('Revoke this session?')) return;
        await ownerApi(view, 'POST', { id: row.id });
        if (row.current) { location.assign('/panel'); return; }
        await render();
      }));
    }));
    if (!records.length) rows.append(create('p', 'No records'));
    if (view !== 'sessions') {
      if (offset > 0) rows.append(button('Previous', async () => { offset -= 100; await render(); }));
      if (records.length === 100) rows.append(button('Next', async () => { offset += 100; await render(); }));
    }
  }
  if (view === 'audit') {
    const search = document.createElement('form');
    for (const [name, title, type] of [['actor','Admin','text'],['action','Action','text'],['target','License or ticket','text'],['from','From','date'],['to','To','date']]) {
      const label = create('label', title);
      const input = document.createElement('input');
      Object.assign(input,{ name, type });
      label.append(input);
      search.append(label);
    }
    search.append(create('button', 'Filter'));
    listen(search, async (data) => {
      for (const [name, value] of data) filters.set(name, value && (name === 'from' || name === 'to') ? String(new Date(value + (name === 'to' ? 'T23:59:59' : 'T00:00:00')).getTime() / 1000) : value);
      offset = 0;
      await render();
    });
    actions.append(search);
  }
  await render();
}

async function load() {
  session = await api('session');
  get('login').hidden = session.owner || !!session.staff;
  get('admins').hidden = !session.owner;
  get('logout').hidden = !session.staff;
  get('workspace').hidden = !session.owner && !session.staff;
  if (session.owner) {
    get('permissions').replaceChildren(...Object.entries(session.permissions).map(([key, title]) => {
      const label = create('label', title);
      const input = document.createElement('input');
      Object.assign(input, { name: 'access', type: 'checkbox', value: key });
      label.prepend(input);
      return label;
    }));
    get('presets').replaceChildren(...Object.entries(presets).map(([label, access]) => button(label, () => {
      for (const input of get('permissions').querySelectorAll('input')) input.checked = access.includes(input.value);
    })));
    await accounts();
  }
  const enabled = views.filter((view) => can(view) || Object.keys(operations[view] || {}).some(can));
  get('tabs').replaceChildren(...enabled.map((view) => button(session.permissions[view], () => viewTab(view))));
  if (session.owner) get('tabs').append(...Object.entries(ownerViews).map(([view, title]) => button(title, () => viewOwner(view))));
  if (enabled.length) await viewTab(enabled[0]);
}

listen(login, async (data) => {
  await api('session', 'POST', Object.fromEntries(data));
  login.reset();
  await load();
});
listen(form, async (data) => {
  await api('admins', 'POST', { ...Object.fromEntries(data), access: data.getAll('access') });
  form.reset();
  await accounts();
  show('Admin access saved');
});
get('logout').onclick = async () => {
  try {
    await api('session', 'DELETE');
    if (session.google) await fetch('/api/google/session', { method: 'DELETE' });
    get('actions').replaceChildren();
    get('rows').replaceChildren();
    await load();
  } catch (error) { show(error.message); }
};
load().catch((error) => show(error.message));
