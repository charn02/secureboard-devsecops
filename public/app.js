let csrfToken = '';
const $ = (selector) => document.querySelector(selector);
const notice = $('#notice');
const statusLabels = { todo: 'To do', in_progress: 'In progress', done: 'Done' };

function showNotice(message, isError = false) { notice.textContent = message; notice.className = `notice ${isError ? 'error' : 'success'}`; }
async function api(path, options = {}) {
  const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (csrfToken && options.method && options.method !== 'GET') headers['x-csrf-token'] = csrfToken;
  const response = await fetch(path, { ...options, headers, credentials: 'same-origin' });
  const data = response.status === 204 ? {} : await response.json();
  if (!response.ok) throw new Error(data.errors?.join(' ') || data.error || 'Request failed.');
  return data;
}
function taskCard(task) {
  const card = document.createElement('article'); card.className = 'task';
  const title = document.createElement('h4'); title.textContent = task.title;
  const description = document.createElement('p'); description.textContent = task.description || 'No description';
  const controls = document.createElement('div'); controls.className = 'task-controls';
  const priority = document.createElement('span'); priority.className = `priority ${task.priority}`; priority.textContent = `${task.priority} priority`;
  const select = document.createElement('select');
  Object.entries(statusLabels).forEach(([value, label]) => { const option = new Option(label, value, false, value === task.status); select.add(option); });
  select.addEventListener('change', async () => {
    try { await api(`/api/tasks/${task.id}`, { method: 'PATCH', body: JSON.stringify({ ...task, status: select.value }) }); await loadTasks(); showNotice('Task status updated.'); }
    catch (error) { showNotice(error.message, true); select.value = task.status; }
  });
  controls.append(priority, select); card.append(title, description, controls); return card;
}
function formatDate(value) { return new Date(`${value}Z`).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }); }
function renderAdmin(data) {
  $('#metric-users').textContent = data.counts.users;
  $('#metric-tasks').textContent = data.counts.tasks;
  $('#metric-audit').textContent = data.counts.auditEvents;
  const events = $('#audit-events'); events.replaceChildren();
  data.auditEvents.forEach(event => { const item = document.createElement('div'); item.className = 'activity'; const action = document.createElement('strong'); action.textContent = event.eventType.replaceAll('_', ' '); const detail = document.createElement('span'); detail.textContent = `${event.actor} · ${formatDate(event.createdAt)}`; item.append(action, detail); events.append(item); });
  const users = $('#user-directory'); users.replaceChildren();
  data.users.forEach(user => { const row = document.createElement('tr'); [user.name, user.role, user.taskCount, formatDate(user.createdAt)].forEach((value, index) => { const cell = document.createElement('td'); cell.textContent = value; if (index === 1) cell.className = `role ${value}`; row.append(cell); }); users.append(row); });
}
async function loadAdmin() { const data = await api('/api/admin/overview'); renderAdmin(data); }
async function loadTasks() {
  const { tasks } = await api('/api/tasks'); const columns = $('#columns'); columns.replaceChildren();
  Object.entries(statusLabels).forEach(([status, label]) => { const column = document.createElement('section'); column.className = 'column'; const heading = document.createElement('h3'); heading.textContent = label; column.append(heading); tasks.filter(task => task.status === status).forEach(task => column.append(taskCard(task))); columns.append(column); });
}
function signedIn(user) { $('#auth').classList.add('hidden'); $('#board').classList.remove('hidden'); $('#logout').classList.remove('hidden'); $('#welcome').textContent = `${user.name}'s board`; if (user.role === 'admin') $('#admin-toggle').classList.remove('hidden'); loadTasks().catch(error => showNotice(error.message, true)); }

$('#login-form').addEventListener('submit', async (event) => { event.preventDefault(); const form = new FormData(event.currentTarget); try { const data = await api('/api/auth/login', { method: 'POST', body: JSON.stringify(Object.fromEntries(form)) }); csrfToken = data.csrfToken; signedIn(data.user); showNotice('Signed in securely.'); } catch (error) { showNotice(error.message, true); } });
$('#register-form').addEventListener('submit', async (event) => { event.preventDefault(); const form = new FormData(event.currentTarget); try { const data = await api('/api/auth/register', { method: 'POST', body: JSON.stringify(Object.fromEntries(form)) }); csrfToken = data.csrfToken; signedIn(data.user); showNotice('Account created.'); } catch (error) { showNotice(error.message, true); } });
$('#new-task').addEventListener('click', () => $('#task-form').classList.toggle('hidden'));
$('#admin-toggle').addEventListener('click', async () => { const panel = $('#admin'); const opening = panel.classList.contains('hidden'); panel.classList.toggle('hidden'); if (opening) { try { await loadAdmin(); showNotice('Administrator console loaded.'); } catch (error) { panel.classList.add('hidden'); showNotice(error.message, true); } } });
$('#task-form').addEventListener('submit', async (event) => { event.preventDefault(); const form = event.currentTarget; try { await api('/api/tasks', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(form))) }); form.reset(); form.classList.add('hidden'); await loadTasks(); showNotice('Task created and audit logged.'); } catch (error) { showNotice(error.message, true); } });
$('#logout').addEventListener('click', async () => { try { await api('/api/auth/logout', { method: 'POST' }); window.location.reload(); } catch (error) { showNotice(error.message, true); } });
api('/api/me').then(data => { csrfToken = data.csrfToken; signedIn(data.user); }).catch(() => {});
