'use strict';
// LinuxLens dashboard. Plain JavaScript, no build step. All data comes from
// /api/snapshot, /api/history and /api/visitors on the same origin.

const REFRESH_MS = 10000;
const $ = id => document.getElementById(id);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const bytes = n => {
  if (!Number.isFinite(n) || n < 0) return '—';
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < 4) { n /= 1024; i++; }
  return `${n.toFixed(i ? 1 : 0)} ${u[i]}`;
};
const rate = n => Number.isFinite(n) && n >= 0 ? `${bytes(n)}/s` : '—';
const percent = (used, total) => total ? Math.max(0, Math.min(100, used / total * 100)) : null;
const badge = (label, type = 'neutral') => `<span class="badge ${type}">${esc(label)}</span>`;
const row = (a, b) => `<div class="row"><span>${esc(a)}</span><span>${esc(b)}</span></div>`;
const empty = (title, description, label = 'DATA UNAVAILABLE', hint = '') =>
  `<div class="empty-state"><span>${esc(label)}</span><h3>${esc(title)}</h3><p>${esc(description)}</p>${hint ? `<p class="hint">${esc(hint)}</p>` : ''}</div>`;
const table = (headers, rows) =>
  `<div class="table-scroll"><table><thead><tr>${headers.map(x => `<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
const metric = (name, value, description, p = null, status = '') =>
  `<article class="metric"><div class="metric-label"><span>${esc(name)}</span>${status ? badge(status, p >= 85 ? 'warn' : 'neutral') : ''}</div><strong>${esc(value)}</strong>${p === null ? '' : `<div class="bar"><i class="${p >= 85 ? 'warning' : ''}" style="width:${p}%"></i></div>`}<p>${esc(description)}</p></article>`;
const list = value => Array.isArray(value) && value.length ? value.join(', ') : '—';
const timeOf = t => t ? new Date(t).toLocaleTimeString() : '—';

const pages = {
  overview: ['Server overview', 'Your server at a glance.', 'Understand what is working, what needs attention, and what to check next.'],
  users: ['Users & logins', 'Who is using your server?', 'Current login sessions, SSH sign-in history, and local accounts.'],
  network: ['IPs & internet', 'Where is your server traffic coming from?', 'Open ports, current connections, website requests, and internet checks.'],
  resources: ['RAM & storage', 'How much capacity is available?', 'CPU activity, available memory, and disk space, explained simply.'],
  services: ['Apps & services', 'Which applications need attention?', 'Failed services and the programs using the most memory.'],
};

let demo = false, current = null, history = [], busy = false, timer = null;

function navigate() {
  const key = location.hash.slice(1);
  const page = pages[key] ? key : 'overview';
  document.querySelectorAll('[data-view]').forEach(el => { el.hidden = el.dataset.view !== page; });
  document.querySelectorAll('[data-page]').forEach(el => {
    const active = el.dataset.page === page;
    el.classList.toggle('active', active);
    if (active) el.setAttribute('aria-current', 'page'); else el.removeAttribute('aria-current');
  });
  $('page-label').textContent = pages[page][0];
  $('page-title').textContent = pages[page][1];
  $('page-description').textContent = pages[page][2];
  window.scrollTo(0, 0);
  filterTables();
}
window.addEventListener('hashchange', navigate);
navigate();

// sourceLine explains where a section's data came from and how fresh it is.
function sourceLine(src) {
  if (!src) return '';
  const when = src.collectedAt ? ` · as of ${timeOf(src.collectedAt)}` : '';
  const label = {ok: 'Source', partial: 'Partial data', unavailable: 'Unavailable', disabled: 'Turned off'}[src.status] || 'Source';
  const text = src.status === 'ok' ? `${src.source || ''}${when}` : `${src.reason || ''}${when}`;
  return `<p class="source-line ${esc(src.status)}"><b>${esc(label)}:</b> ${esc(text)}${src.hint && src.status !== 'ok' ? `<br>${esc(src.hint)}` : ''}</p>`;
}

function render(s) {
  const supported = Boolean(s.kernel);
  const src = s.sources || {};
  const okSource = key => supported && src[key]?.status !== 'unavailable';
  const unavailable = (subject, key) => {
    const info = src[key];
    if (!supported) return empty(`${subject} cannot be read here.`, 'This is a local preview on a non-Linux machine. Install LinuxLens on your Linux server to see real readings.', 'LINUX SERVER REQUIRED');
    return empty(`${subject} cannot be read right now.`, info?.reason || 'The data source for this section is unavailable.', 'COLLECTION UNAVAILABLE', info?.hint || '');
  };
  const sessionOK = okSource('sessions');
  const serviceOK = okSource('services');
  const peerOK = okSource('connections');
  const failures = s.serviceFailures || [];
  const critical = failures.filter(x => x.severity === 'critical');
  const warnings = failures.filter(x => x.severity === 'warning');
  const info = failures.filter(x => x.severity === 'info');
  const mem = s.memory?.total ? percent(s.memory.total - s.memory.available, s.memory.total) : null;
  const root = (s.disks || []).find(d => d.mount === '/');
  const disk = root ? percent(root.total - root.free, root.total) : null;
  const rootInodes = root && root.inodesTotal ? percent(root.inodesTotal - root.inodesFree, root.inodesTotal) : null;
  const ssh = s.ssh || {};
  const web = s.web || {};
  const probes = s.probes || {dns: s.dns, internet: s.internet};

  $('preview-banner').hidden = supported || demo;
  $('demo-banner').hidden = !demo;
  $('mode').className = 'badge ' + (demo ? 'warn' : supported ? 'good' : 'neutral');
  $('mode').textContent = demo ? 'EXAMPLE DATA' : supported ? '● Live Linux agent' : '○ Local preview only';
  $('updated').textContent = demo ? 'Example preview' : `Updated ${timeOf(s.time)}`;
  $('version').textContent = s.version ? `LinuxLens ${s.version}` : 'LinuxLens';

  // What should you check next?
  const actions = [];
  if (!supported) actions.push(['Install LinuxLens on your Linux server', 'This dashboard is a local preview. Follow the README install steps on the machine you want to monitor.', '#overview']);
  if (supported && disk >= 85) actions.push(['Root disk space is running low', `${bytes(root.free)} available. Review logs, backups, and unused files before deciding what to remove.`, '#resources']);
  if (supported && rootInodes >= 85) actions.push(['The root disk is running out of file slots (inodes)', 'Many small files (caches, sessions, mail queues) can fill a disk even when space remains.', '#resources']);
  if (supported && mem >= 90) actions.push(['Available memory is low', `${bytes(s.memory.available)} available. Review the largest programs and watch for sustained memory pressure.`, '#services']);
  if (supported && s.cpu >= 90) actions.push(['CPU usage is high', 'Usage is above 90%. Check the trend; one sample does not confirm a problem.', '#resources']);
  if (serviceOK && critical.length) actions.push(['Critical services have failed', `${critical.length} critical service(s) failed. Check their logs and availability.`, '#services']);
  if (serviceOK && warnings.length) actions.push(['Review failed services', `${warnings.length} service(s) failed. These may affect their specific feature; inspect the listed unit details.`, '#services']);
  if (serviceOK && info.length) actions.push(['Low-priority maintenance item', `${info.length} optional update-related service(s) failed. This does not by itself mean the server is unavailable.`, '#services']);
  if (supported && ssh.available && ssh.failed + ssh.probes >= 50) actions.push(['Your SSH port is being probed', `${ssh.failed} failed sign-ins and ${ssh.probes} rejected connections in 24 hours. This is common on public servers; key-only login and a firewall limit the risk.`, '#users']);
  if (supported && probes.internet === 'unreachable') actions.push(['Check external connectivity', 'The internet check failed. Check routing, firewall rules, and destination availability.', '#network']);
  const incomplete = Object.entries(src).filter(([, v]) => v.status === 'unavailable' || v.status === 'partial');
  if (supported && incomplete.length) actions.push(['Some readings are incomplete', `${incomplete.length} data source(s) are unavailable or partial. Open "Reading notes" below for what to check.`, '#overview']);
  if (!actions.length) actions.push(['No threshold alerts in the current readings', 'Keep reviewing activity and trends. These checks cover resource thresholds, not a full security or health assessment.', '#resources']);
  $('actions').innerHTML = actions.map((a, i) => `<a class="action" href="${a[2]}"><span class="number">${i + 1}</span><div><b>${esc(a[0])} →</b><p>${esc(a[1])}</p></div></a>`).join('');

  const alert = supported && (disk >= 85 || mem >= 90 || s.cpu >= 90 || (serviceOK && critical.length) || probes.internet === 'unreachable');
  const title = !supported ? 'No Linux server is connected yet.' : alert ? 'Your server needs some attention.'
    : (serviceOK && (warnings.length || info.length)) ? 'Server is running; review lower-priority items.' : 'No threshold alerts in the latest readings.';
  $('summary').className = 'summary' + (alert ? ' attention' : '');
  $('summary').innerHTML = `<div class="summary-left"><span class="summary-icon">${supported ? alert ? '!' : '✓' : '↗'}</span><div><h2>${esc(title)}</h2><p>${esc(!supported ? 'Readings are unavailable because the Linux monitoring agent is not running on this machine.' : demo ? 'Example server: low disk space and a failed service need attention.' : `${s.host} · ${sessionOK ? s.sessions.length + ' login session(s)' : 'Sessions unavailable'} · Live readings every 10 seconds, logs every minute`)}</p></div></div><small>${demo ? 'Illustrative preview' : supported ? 'Latest sample, not a full diagnosis' : 'Local preview only'}</small>`;

  // Resource cards (shared by overview and RAM & storage).
  const cpuCard = metric('CPU utilization', !supported ? '—' : s.cpu < 0 ? 'Wait…' : `${s.cpu.toFixed(1)}%`,
    !supported ? 'Connect a Linux server to see CPU usage.' : s.cpu < 0 ? 'Usage appears after the second sample (10 seconds).' : `${s.cpus} logical CPUs · load ${String(s.load || '').split(' ').slice(0, 3).join(' ')}`,
    supported && s.cpu >= 0 ? s.cpu : null);
  const memoryCard = metric('Available memory', mem === null ? '—' : bytes(s.memory.available), mem === null ? 'Memory readings are unavailable.' : `${bytes(s.memory.total)} total memory.`, mem, mem === null ? '' : `${mem.toFixed(0)}% used`);
  const diskCard = metric('Available disk space', disk === null ? '—' : bytes(root.free), disk === null ? 'Linux filesystem readings are required.' : `Root disk / · ${bytes(root.total)} total.`, disk, disk === null ? '' : disk >= 85 ? 'Low space' : `${disk.toFixed(0)}% used`);
  const sessionCard = metric('Active login sessions', sessionOK ? String(s.sessions.length) : '—', sessionOK ? 'People signed in right now. One person may have several sessions.' : 'The login data source is unavailable.');
  $('overview-cards').innerHTML = cpuCard + memoryCard + diskCard + sessionCard;
  const swapUsed = s.memory ? s.memory.swapTotal - s.memory.swapFree : NaN;
  $('resource-cards').innerHTML = cpuCard + memoryCard + diskCard +
    metric('Swap usage', supported && s.memory?.total ? (s.memory.swapTotal ? bytes(swapUsed) : 'No swap') : '—', supported && s.memory?.total ? (s.memory.swapTotal ? `${bytes(s.memory.swapTotal)} configured swap.` : 'This server has no swap configured.') : 'Linux memory readings are required.');

  const uptime = supported ? `${Math.floor(s.uptime / 86400)} days ${Math.floor(s.uptime % 86400 / 3600)} hours` : 'Not collected';
  $('identity').innerHTML = row('Machine', s.host) + row('Operating system', s.os || 'Unknown') + row('Kernel', s.kernel || 'Not collected') + row('Server uptime', uptime) + row('Server time zone', s.timeZone || '—') + row('LinuxLens version', s.version || '—');

  // Users & logins.
  const sshValue = n => ssh.available ? String(n) : '—';
  const sshNote = ssh.available ? `From ${ssh.source || 'system logs'}${ssh.truncated ? ' (partial: very busy log)' : ''}.` : 'SSH log history is unavailable.';
  $('user-cards').innerHTML = sessionCard +
    metric('Successful SSH sign-ins · 24h', sshValue(ssh.successful), sshNote) +
    metric('Failed SSH sign-ins · 24h', sshValue(ssh.failed), 'Wrong password or key for an attempted account.', null, ssh.available && ssh.failed ? 'Review' : '') +
    metric('Rejected SSH connections · 24h', sshValue(ssh.probes), 'Unknown usernames, scanners, or connections closed before a password or key was checked.', null, ssh.available && ssh.probes ? 'Common on public servers' : '') +
    metric('Unique signed-in users', sessionOK ? String(new Set(s.sessions.map(x => x.user)).size) : '—', 'Distinct usernames in current login sessions.') +
    metric('Local login accounts', supported ? String(s.accounts.length) : '—', 'Local accounts with a login shell; this is not an administrator count.');
  $('sessions-source').innerHTML = sourceLine(src.sessions);
  $('sessions').innerHTML = !sessionOK ? unavailable('Login sessions', 'sessions') : s.sessions.length
    ? table(['User', 'Connected from', 'Terminal', 'Signed in', 'Idle', 'Login PID'], s.sessions.map(x => [x.user, x.source || 'This machine / not reported', x.terminal, x.loginTime, x.idle, x.pid]))
    : empty('Nobody is signed in right now.', 'This is a live reading. Past sign-ins are listed under SSH history below.', 'NO SESSIONS');
  const sessionProcesses = sessionOK ? s.sessions.flatMap(x => !x.processesAvailable ? [[x.terminal, x.user, '—', 'Not a terminal session', '—', '—']]
    : !x.processes?.length ? [[x.terminal, x.user, '—', 'No terminal process reported', '—', '—']]
    : x.processes.map(p => [x.terminal, p.user, p.pid, p.command, p.state, p.elapsed])) : [];
  $('session-processes').innerHTML = !sessionOK ? unavailable('Terminal programs', 'sessions') : sessionProcesses.length
    ? table(['Terminal', 'User', 'PID', 'Program', 'State', 'Running for'], sessionProcesses)
    : empty('No terminal programs were reported.', 'No sessions are currently active.', 'NO ACTIVE SESSIONS');
  $('accounts').innerHTML = !supported ? unavailable('Local users', 'system') : s.accounts.length
    ? table(['Username', 'UID', 'Login shell'], s.accounts.map(a => [a.name, a.uid, a.shell]))
    : empty('No local login accounts were reported.', 'Directory-service (LDAP/SSSD) accounts are not included.');

  $('ssh-source').innerHTML = sourceLine(src.ssh);
  $('ssh-summary').innerHTML = !ssh.available ? unavailable('SSH sign-in history', 'ssh')
    : row('Successful sign-ins', ssh.successful) + row('Failed sign-ins (wrong password/key)', ssh.failed) + row('Rejected connections (unknown user, scanners)', ssh.probes) + row('Times shown in', s.timeZone || 'server time');
  $('ssh-ip').innerHTML = ssh.available && ssh.byIP?.length
    ? `<h3 class="subheading">By source IP</h3><p>Totals for the whole 24-hour window. An IP address does not identify a person or device.</p>${table(['Source IP', 'Successful', 'Failed', 'Rejected'], ssh.byIP.map(x => [x.ip, x.successful, x.failed, x.probes || 0]))}` : '';
  const resultLabel = r => ({successful: 'Signed in', failed: 'Failed', probe: 'Rejected'}[r] || r);
  $('ssh-recent').innerHTML = ssh.available && ssh.recent?.length
    ? `<h3 class="subheading">Recent events</h3><p>Up to 100 most recent events. "Rejected" groups all log lines from one connection that never reached a password or key check.</p>${table(['Time', 'Result', 'User', 'Source IP', 'Remote port', 'Method', 'Detail', 'Key fingerprint'], ssh.recent.map(x => [x.time, resultLabel(x.result), x.user || '—', x.ip, x.sourcePort || '—', x.method || '—', x.detail || '—', x.keyFingerprint ? `${x.keyType} ${x.keyFingerprint}` : '—']))}`
    : ssh.available ? empty('No SSH sign-in events in the last 24 hours.', 'The log may have rotated, or nobody connected over SSH.', 'NO EVENTS FOUND') : '';

  // IPs & internet.
  const listening = s.listening || [];
  const publicPorts = listening.filter(l => l.exposure !== 'local');
  $('network-cards').innerHTML =
    metric('Internet connection', !supported ? '—' : probes.internet === 'reachable' ? 'Reachable' : probes.internet === 'unreachable' ? 'Check failed' : probes.internet === 'disabled' ? 'Check off' : '—', probes.tcpTarget ? `TCP connection to ${probes.tcpTarget}.` : 'Connection check to an external TCP destination.') +
    metric('DNS lookup', !supported ? '—' : probes.dns === 'reachable' ? 'Working' : probes.dns === 'unreachable' ? 'Check failed' : probes.dns === 'disabled' ? 'Check off' : '—', probes.dnsTarget ? `Looks up ${probes.dnsTarget}.` : 'Checks whether a public name resolves.') +
    metric('Open ports reachable from outside', peerOK ? String(new Set(publicPorts.map(l => l.port)).size) : '—', 'TCP ports listening on a non-loopback address. A firewall may still block them.') +
    metric('Connected IPs right now', peerOK ? String(s.peersTotal ?? s.peers.length) : '—', 'Other machines with an open TCP connection, in either direction.') +
    metric('Website requests · 24h', web.available ? String(web.totalRequests) : '—', web.available ? `${web.automated || 0} from bots or scripts.` : 'Nginx/Apache access logs unavailable.');

  $('listening-source').innerHTML = sourceLine(src.connections);
  const exposure = l => l.exposure === 'all' ? 'All interfaces (reachable if the firewall allows)' : l.exposure === 'local' ? 'This machine only' : `Only on ${l.address}`;
  $('listening').innerHTML = !peerOK ? unavailable('Open ports', 'connections') : listening.length
    ? table(['Port', 'Likely service', 'Listening on'], listening.map(l => [l.port, l.service || '—', exposure(l)]))
    : empty('No listening TCP ports were reported.', 'This is the current reading.', 'CURRENT SAMPLE');

  const dirLabel = d => ({inbound: 'Into this server', outbound: 'From this server', mixed: 'Both directions'}[d] || '—');
  const shownPeers = s.peers.length < (s.peersTotal || 0) ? ` Showing ${s.peers.length} of ${s.peersTotal}.` : '';
  $('peers-note').textContent = `Live network connections, not website visits. "Into this server" means the other machine connected to one of the open ports above.${shownPeers}`;
  $('peers').innerHTML = !peerOK ? unavailable('Connections', 'connections') : s.peers.length
    ? table(['Other IP', 'Direction', 'Connections', 'Server port(s)', 'Their port(s)', 'Likely service'], s.peers.map(p => [p.ip, dirLabel(p.direction), p.connections, list(p.localPorts), list(p.remotePorts), list(p.services)]))
    : empty('No other machines are connected right now.', 'Connections to this machine itself are not shown.', 'CURRENT SAMPLE');

  $('web-source').innerHTML = sourceLine(src.web);
  $('web-summary').innerHTML = !web.available ? unavailable('Website request counts', 'web')
    : row('Requests · last 24h', web.totalRequests) + row('From bots, crawlers or scripts (approximate)', web.automated || 0) + row('Client errors (4xx)', web.errors4xx) + row('Server errors (5xx)', web.errors5xx) + row('Log files read', web.sources.join(', ') || '—');
  $('web-hits').innerHTML = web.available && web.byIP?.length
    ? `<h3 class="subheading">Top client IPs</h3>${table(['Client IP', 'Requests', 'Type', 'Browser', 'Device / OS', '4xx', '5xx'], web.byIP.map(x => [x.ip, x.requests, x.automated ? 'Includes bots/scripts' : 'Browsers', x.browser, x.device, x.errors4xx, x.errors5xx]))}`
    : web.available ? empty('No requests in the last 24 hours.', 'Counts include only log lines with timestamps in this window.', 'NO REQUESTS FOUND') : '';
  $('web-paths').innerHTML = web.available && web.topPaths?.length
    ? `<h3 class="subheading">Most requested paths</h3><p>Query strings are removed.</p>${table(['Path', 'Requests'], web.topPaths.map(p => [p.path, p.requests]))}` : '';

  $('connectivity').innerHTML = !supported ? unavailable('Internet status', 'probes')
    : probes.internet === 'disabled' ? sourceLine(src.probes)
    : row(`External connection · ${probes.tcpTarget || '1.1.1.1:443'}`, probes.internet === 'reachable' ? 'Reachable' : 'Check failed') +
      row(`DNS · ${probes.dnsTarget || 'example.com'}`, probes.dns === 'reachable' ? 'Lookup successful' : 'Lookup failed') +
      row('Last checked', timeOf(probes.checkedAt));
  $('interfaces').innerHTML = !supported ? unavailable('Network transfer', 'system') : s.network.length
    ? table(['Interface', 'Download now', 'Upload now', 'Received since start', 'Sent since start'], s.network.map(n => [n.name, rate(n.rxRate), rate(n.txRate), bytes(n.received), bytes(n.sent)]))
    : empty('Interface readings are unavailable.', 'Check that /proc/net/dev is readable.');

  // RAM & storage.
  $('disks').innerHTML = !supported ? unavailable('Storage', 'disks') : s.disks.length
    ? table(['Filesystem', 'Available space', 'Total capacity', 'Space status', 'File slots (inodes) used'], s.disks.map(d => {
      const used = percent(d.total - d.free, d.total);
      const inodes = d.inodesTotal ? percent(d.inodesTotal - d.inodesFree, d.inodesTotal) : null;
      return [d.mount, bytes(d.free), bytes(d.total), used >= 85 ? 'Less than 15% available' : 'At least 15% available', inodes === null ? 'Not reported' : `${inodes.toFixed(0)}%`];
    }))
    : unavailable('Storage', 'disks');

  // Apps & services.
  const groups = s.processGroups || [];
  $('processes').innerHTML = !supported ? unavailable('Running programs', 'system') : groups.length
    ? table(['Program', 'Copies running', 'RAM use (total)'], groups.map(g => [g.name, g.count, bytes(g.rss)]))
    : empty('Process readings are unavailable.', 'Check /proc access and hidepid restrictions.');
  $('process-list').innerHTML = supported && s.processes.length
    ? table(['Process', 'PID', 'User', 'RAM use'], s.processes.map(p => [p.name, p.pid, p.user || '—', bytes(p.rss)])) : '';
  $('services-source').innerHTML = sourceLine(src.services);
  $('services').innerHTML = !serviceOK ? unavailable('Failed services', 'services') : failures.length
    ? table(['Priority', 'Service', 'Details'], failures.map(x => [x.severity === 'critical' ? 'Critical' : x.severity === 'info' ? 'Low priority' : 'Review', x.name, x.detail]))
    : empty('No failed services were reported.', 'This is the systemd failed-state reading. It does not check the internal health of every application.', 'NO FAILURES REPORTED');

  // Reading notes: every source with its status.
  const names = {system: 'CPU, memory & processes', disks: 'Storage', sessions: 'Login sessions', ssh: 'SSH history', web: 'Website requests', services: 'Failed services', connections: 'Ports & connections', probes: 'Internet checks'};
  const notes = Object.keys(names).filter(k => src[k]).map(k => {
    const v = src[k];
    const status = {ok: '✓', partial: '◐', unavailable: '✕', disabled: '–'}[v.status] || '?';
    return `<li><b>${status} ${esc(names[k])}</b> — ${esc(v.status === 'ok' ? v.source : v.reason)}${v.hint && v.status !== 'ok' ? ` <span class="hint">${esc(v.hint)}</span>` : ''}</li>`;
  });
  $('notices').innerHTML = notes.length ? notes.join('') : (s.notices || []).map(n => `<li>${esc(n)}</li>`).join('');
  $('notes-summary').textContent = incomplete.length ? `Reading notes · ${incomplete.length} source(s) need attention` : 'Reading notes · where each number comes from';

  renderChart(supported);
  filterTables();
}

function filterTables() {
  const input = $('table-filter');
  if (!input) return;
  const page = document.querySelector('.page:not([hidden])');
  const tables = page ? [...page.querySelectorAll('table')] : [];
  $('table-filter-wrap').hidden = tables.length === 0;
  const query = input.value.trim().toLocaleLowerCase();
  let shown = 0, total = 0;
  for (const t of tables) {
    for (const r of t.tBodies[0]?.rows || []) {
      total++;
      const match = !query || r.textContent.toLocaleLowerCase().includes(query);
      r.hidden = !match;
      if (match) shown++;
    }
  }
  $('table-filter-count').textContent = query ? `${shown} of ${total} rows` : '';
}

function renderChart(supported) {
  const valid = history.filter(p => p.cpu >= 0);
  if (!supported || valid.length < 2) {
    $('chart').innerHTML = '';
    $('chart-wrap').hidden = true;
    $('chart-note').textContent = !supported ? 'Connect a Linux agent to view resource usage over time.' : 'At least two readings are needed. Samples arrive every 10 seconds.';
    return;
  }
  $('chart-wrap').hidden = false;
  const first = new Date(history[0].time).getTime(), last = new Date(history[history.length - 1].time).getTime();
  const series = [['cpu', '#638bd2'], ['memoryUsed', '#54a58c'], ['diskUsed', '#d5a253']];
  $('chart').innerHTML = series.map(([key, color]) => {
    const points = history.filter(p => key === 'cpu' ? p.cpu >= 0 : key === 'memoryUsed' ? p.memory?.total > 0 : p.diskUsed >= 0).map(p => {
      const x = (new Date(p.time).getTime() - first) / Math.max(last - first, 1) * 600;
      const pct = key === 'cpu' ? p.cpu : key === 'memoryUsed' ? 100 * (p.memory.total - p.memory.available) / p.memory.total : p.diskUsed;
      return `${x.toFixed(1)},${(150 - Math.max(0, Math.min(100, pct)) * 1.5).toFixed(1)}`;
    });
    return points.length > 1 ? `<polyline points="${points.join(' ')}" fill="none" stroke="${color}" stroke-width="2.5"/>` : '';
  }).join('');
  $('chart-note').textContent = demo ? 'Example resource trends — simulated history.' : `${new Date(first).toLocaleTimeString()} → ${new Date(last).toLocaleTimeString()} · ${valid.length} samples · history resets when LinuxLens restarts.`;
}

async function loadHistory() {
  // Fetch only points newer than the last one we have.
  const lastTime = history.length ? history[history.length - 1].time : '';
  const res = await fetch(lastTime ? `/api/history?since=${encodeURIComponent(lastTime)}` : '/api/history');
  if (!res.ok) return;
  const points = await res.json();
  history = history.concat(points).slice(-360);
}

async function refresh(force = false) {
  if (busy || demo) return;
  busy = true;
  $('refresh').disabled = true;
  $('refresh').textContent = force ? '↻ Updating…' : '↻ Refresh';
  try {
    const res = await fetch(force ? '/api/snapshot?refresh=1' : '/api/snapshot');
    if (res.status === 503) { $('updated').textContent = 'LinuxLens is starting…'; setTimeout(() => refresh(), 2000); return; }
    if (!res.ok) throw Error(res.status === 403 ? 'this address is not allowed' : `HTTP ${res.status}`);
    current = await res.json();
    try { await loadHistory(); } catch { /* chart keeps previous points */ }
    if (!demo) {
      $('error').hidden = true;
      render(current);
      if (force && res.headers.get('X-LinuxLens-Refresh') === 'throttled') $('updated').textContent += ' · refreshed recently, showing latest';
      await refreshVisitors();
    }
  } catch (e) {
    if (!demo) {
      $('error').hidden = false;
      $('error').textContent = `Unable to reach LinuxLens (${e.message}). The readings shown may be out of date. Retrying every 10 seconds.`;
      $('mode').className = 'badge bad';
      $('mode').textContent = 'Disconnected · data stale';
      $('updated').textContent = current ? `Last update ${timeOf(current.time)}` : 'Connection lost';
    }
  } finally {
    busy = false;
    $('refresh').disabled = demo;
    $('refresh').textContent = '↻ Refresh';
  }
}

async function refreshVisitors() {
  try {
    const res = await fetch('/api/visitors');
    if (!res.ok) throw Error(`HTTP ${res.status}`);
    const visitors = await res.json();
    $('dashboard-visitors').innerHTML = visitors.length
      ? table(['Source IP', 'Browser', 'Device / OS', 'Page loads', 'Last seen'], visitors.map(v => [v.ip, v.browser, v.device, v.pageLoads, new Date(v.lastSeen).toLocaleString()]))
      : empty('No browser page loads recorded yet.', 'This list starts when the LinuxLens service starts.', 'NO VISITORS YET');
  } catch {
    $('dashboard-visitors').innerHTML = empty('Browser details are unavailable.', 'Refresh the dashboard to try again.', 'DATA UNAVAILABLE');
  }
}

// Poll only while the tab is visible; refresh straight away when it comes back.
function schedule() {
  clearInterval(timer);
  timer = null;
  if (document.visibilityState === 'visible') timer = setInterval(refresh, REFRESH_MS);
}
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') refresh();
  schedule();
});

function sample() {
  const now = new Date().toISOString();
  const okSrc = source => ({status: 'ok', source, collectedAt: now});
  return {
    time: now, version: 'v1.0.0 (example)', timeZone: 'UTC (UTC+00:00)', host: 'production-web-01 · EXAMPLE', os: 'Ubuntu 24.04 LTS', kernel: '6.8.0-example', cpus: 4, cpu: 23.4, uptime: 1044540, load: '0.82 0.61 0.44',
    memory: {total: 8589934592, available: 3489660928, swapTotal: 2147483648, swapFree: 2147483648},
    disks: [{mount: '/', total: 107374182400, free: 12884901888, inodesTotal: 6553600, inodesFree: 5100000}, {mount: '/data', total: 214748364800, free: 150323855360, inodesTotal: 13107200, inodesFree: 13000000}],
    accounts: [{name: 'root', uid: '0', shell: '/bin/bash'}, {name: 'deploy', uid: '1000', shell: '/bin/bash'}, {name: 'ops', uid: '1001', shell: '/bin/bash'}],
    sessions: [
      {user: 'deploy', terminal: 'pts/0', loginTime: '2026-11-27 18:20', idle: 'Under 1 min', pid: '1842', source: '192.0.2.10', processesAvailable: true, processes: [{pid: '1842', user: 'deploy', state: 'S', elapsed: '01:10:12', command: 'bash'}, {pid: '2901', user: 'deploy', state: 'S', elapsed: '00:02:14', command: 'vim'}]},
      {user: 'ops', terminal: 'pts/1', loginTime: '2026-11-27 19:05', idle: '00:04', pid: '2413', source: '198.51.100.24', processesAvailable: true, processes: [{pid: '2413', user: 'ops', state: 'S', elapsed: '00:25:10', command: 'bash'}]}],
    ssh: {available: true, windowHours: 24, successful: 14, failed: 3, probes: 212, source: 'systemd journal', byIP: [{ip: '203.0.113.99', successful: 0, failed: 0, probes: 180}, {ip: '198.51.100.24', successful: 4, failed: 3, probes: 0}, {ip: '192.0.2.10', successful: 10, failed: 0, probes: 0}],
      recent: [{time: '2026-11-27 19:06:10', user: 'admin', ip: '203.0.113.99', sourcePort: '40022', result: 'probe', method: '—', detail: 'Unknown username'}, {time: '2026-11-27 19:05:00', user: 'ops', ip: '198.51.100.24', sourcePort: '60210', result: 'failed', method: 'password'}]},
    web: {available: true, windowHours: 24, totalRequests: 1250, errors4xx: 12, errors5xx: 2, automated: 310, sources: ['access.log'],
      byIP: [{ip: '203.0.113.40', requests: 920, errors4xx: 8, errors5xx: 0, browser: 'Chrome', device: 'Desktop/other · macOS'}, {ip: '66.249.66.1', requests: 300, errors4xx: 4, errors5xx: 2, automated: true, browser: 'Bot / script', device: 'Desktop/other · Unknown OS'}],
      topPaths: [{path: '/', requests: 600}, {path: '/pricing', requests: 210}, {path: '/robots.txt', requests: 40}]},
    serviceFailures: [{name: 'backup.service', detail: 'backup.service loaded failed failed Nightly backup', severity: 'warning'}, {name: 'fwupd-refresh.service', detail: 'fwupd-refresh.service loaded failed failed Refresh fwupd metadata', severity: 'info'}],
    listening: [{port: 22, address: 'All interfaces', exposure: 'all', service: 'SSH'}, {port: 443, address: 'All interfaces', exposure: 'all', service: 'HTTPS'}, {port: 5432, address: '127.0.0.1', exposure: 'local', service: 'PostgreSQL'}],
    peersTotal: 3,
    peers: [{ip: '203.0.113.40', connections: 8, direction: 'inbound', localPorts: [443], remotePorts: [50810], services: ['Inbound: HTTPS']}, {ip: '192.0.2.10', connections: 3, direction: 'inbound', localPorts: [22], remotePorts: [52134], services: ['Inbound: SSH']}, {ip: '151.101.0.223', connections: 1, direction: 'outbound', localPorts: [41200], remotePorts: [443], services: ['Outbound: HTTPS']}],
    network: [{name: 'eth0', received: 18436898611, sent: 7823451021, rxRate: 120400, txRate: 845000}, {name: 'lo', received: 14332512, sent: 14332512, rxRate: 0, txRate: 0}],
    processes: [{pid: '1124', name: 'postgres', user: 'postgres', rss: 893386752}, {pid: '994', name: 'node', user: 'deploy', rss: 346030080}],
    processGroups: [{name: 'postgres', count: 7, rss: 1293386752}, {name: 'node', count: 1, rss: 346030080}, {name: 'nginx', count: 5, rss: 98234496}],
    probes: {dns: 'reachable', internet: 'reachable', dnsTarget: 'example.com', tcpTarget: '1.1.1.1:443', checkedAt: now},
    sources: {system: okSrc('/proc'), disks: okSrc('/proc/mounts + statfs'), sessions: okSrc('who -u (utmp)'), ssh: okSrc('systemd journal'), web: okSrc('access.log'), services: okSrc('systemctl --failed'), connections: okSrc('/proc/net/tcp'), probes: okSrc('DNS example.com, TCP 1.1.1.1:443')},
    notices: ['EXAMPLE DATA: all names, addresses and readings in this preview are illustrative.'],
  };
}

$('refresh').addEventListener('click', () => { if (!demo) refresh(true); });
$('table-filter').addEventListener('input', filterTables);
$('show-demo').addEventListener('click', () => {
  demo = true;
  history = Array.from({length: 30}, (_, i) => ({time: new Date(Date.now() - (29 - i) * 10000).toISOString(), cpu: 20 + Math.sin(i * 0.7) * 9 + i % 4, memory: {total: 8, available: 3 + Math.sin(i * 0.4) * 0.2}, diskUsed: 55 + i * 0.1}));
  render(sample());
  $('refresh').disabled = true;
  location.hash = 'overview';
});
$('exit-demo').addEventListener('click', () => {
  demo = false;
  history = [];
  $('refresh').disabled = false;
  $('demo-banner').hidden = true;
  if (current) render(current);
  refresh();
});

refresh();
schedule();
