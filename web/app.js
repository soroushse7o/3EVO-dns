const $ = (id) => document.getElementById(id);
const $rules = $("rules");
let current = null;
let devices = [];
let nodes = [];
let exits = [];
let groups = [];
let rules = [];
let agents = [];
let defaultAction = "allow";
let users = [];

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function toast(message) {
  const t = $("toast");
  t.textContent = message;
  t.classList.remove("hidden");
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => t.classList.add("hidden"), 3200);
}

async function api(path, options = {}) {
  const opts = { credentials: "same-origin", ...options };
  if (opts.body && typeof opts.body !== "string") opts.body = JSON.stringify(opts.body);
  if (opts.body && !opts.headers) opts.headers = {};
  if (opts.body) opts.headers["Content-Type"] = "application/json";
  const res = await fetch(path, opts);
  if (res.status === 401) {
    showLogin();
    throw new Error("unauthorized");
  }
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch (_) {}
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return res.json();
}

function showLogin() {
  $("app-view").classList.add("hidden");
  $("login-view").classList.remove("hidden");
  $("password").value = "";
  $("login-error").textContent = "";
}

function showApp() {
  $("login-view").classList.add("hidden");
  $("app-view").classList.remove("hidden");
  $("who").textContent = current ? `${current.username} · ${current.role}` : "";
  $("who-top").textContent = current ? `${current.username} · ${current.role}` : "";
  applyRole();
}

function setError(message) {
  $("login-error").textContent = message || "";
}

function canManage() {
  return current?.role === "admin" || current?.role === "operator";
}

function applyRole() {
  const manage = canManage();
  const hide = (id, hidden) => { const el = $(id); if (el) el.classList.toggle("hidden", hidden); };
  $("device-form").classList.toggle("hidden", !manage);
  $("rule-form").classList.toggle("hidden", !manage);
  $("exit-form").classList.toggle("hidden", !manage);
  $("settings-form").classList.toggle("hidden", !manage);
  $("group-form").classList.toggle("hidden", !manage);
  $("agent-form").classList.toggle("hidden", !manage);
  hide("users-card", current?.role !== "admin");
  hide("users-section", current?.role !== "admin");
  hide("nav-users", current?.role !== "admin");
  hide("quick-actions", !manage);
}

function showPanel(name) {
  const panel = $(name + "-panel");
  if (!panel) return;
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("hidden", p !== panel));
  document.querySelectorAll("[data-nav]").forEach((b) => b.classList.toggle("active", b.dataset.nav === name));
  const titles = {
    overview: "Overview",
    devices: "Devices",
    exits: "Exits & agents",
    policies: "Groups & rules",
    logs: "Query logs",
    users: "Users & roles",
  };
  $("page-title").textContent = titles[name] || name;
  if (name === "logs") loadLogs();
}

function renderOverview() {
  const block = defaultAction === "block";
  $("overview-policy").textContent = block ? "Block (whitelist)" : "Allow";
  $("overview-policy").className = "badge " + (block ? "block" : "allow");
  $("overview-default").textContent = block ? "Block (whitelist)" : "Allow";
  $("overview-devices").textContent = devices.length;
  $("overview-exits").textContent = exits.length;
  $("overview-groups").textContent = groups.length;
  const hasPositive = rules.some((r) => ["allow", "proxy", "exit", "l4"].includes(r.action) && r.enabled);
  const items = [
    { ok: devices.length > 0, text: devices.length ? `${devices.length} device(s) enrolled` : "No devices yet — add one and copy its enrollment values." },
    { ok: exits.length > 0, text: exits.length ? `${exits.length} exit(s) configured` : "No exits yet — SmartDNS exit rules need at least one exit." },
    { ok: agents.length > 0, text: agents.length ? `${agents.length} agent(s) configured` : "No agents yet — optional if you only need SmartDNS DNS answers." },
    { ok: groups.length > 0, text: groups.length ? `${groups.length} group(s) configured` : "No groups yet — rules can cover the same patterns." },
    { ok: !block || hasPositive, text: block ? (hasPositive ? "Whitelist mode has allow/proxy/exit/L4 rules." : "Whitelist mode has no allow/proxy/exit/L4 rule yet; unmatched queries will NXDOMAIN.") : "Open resolver: unmatched queries are allowed." },
  ];
  $("checklist").innerHTML = items.map((i) => `
    <div class="checklist-item ${i.ok ? "ok" : "warn"}"><span class="tick">${i.ok ? "✓" : "!"}</span><span>${esc(i.text)}</span></div>
  `).join("");
}

function renderStats(s) {
  $("stats").innerHTML = `
    <div class="stat"><span>Devices</span><strong>${s.devices}</strong><small>${canManage() ? "manageable" : "read-only"}</small></div>
    <div class="stat"><span>Queries</span><strong>${Number(s.queries).toLocaleString()}</strong><small>seen by panel</small></div>
    <div class="stat"><span>Blocked</span><strong>${Number(s.blocked).toLocaleString()}</strong><small>NXDOMAIN responses</small></div>
    <div class="stat"><span>Rules</span><strong>${s.rules}</strong><small>global + device rules</small></div>
    <div class="stat"><span>Exits</span><strong>${exits.length}</strong><small>SmartDNS destinations</small></div>
    <div class="stat"><span>Agents</span><strong>${agents.length}</strong><small>mTLS SNI/L4 peers</small></div>
    <div class="stat"><span>Groups</span><strong>${groups.length}</strong><small>domain patterns</small></div>
    <div class="stat"><span>Default</span><strong>${defaultAction === "block" ? "Block" : "Allow"}</strong><small>unmatched queries</small></div>
  `;
}

function renderDevices(list) {
  devices = list;
  const box = $("devices");
  if (!list.length) {
    box.innerHTML = '<p class="muted">No devices yet. Add one, then enroll the device with its token.</p>';
    return;
  }
  box.innerHTML = list.map((d) => `
    <div class="device" data-id="${esc(d.id)}">
      <div class="device-main">
        <div class="row"><strong class="device-name">${esc(d.name)}</strong>
                          <span class="badge">${esc(d.platform || "other")}</span>
                          ${canManage() ? `<label class="switch"><input type="checkbox" data-action="toggle" ${d.enabled ? "checked" : ""}><span></span></label>` : `<span class="muted small">${d.enabled ? "enabled" : "disabled"}</span>`}
                        </div>
        <small class="muted">ID ${esc(d.id)} · ${d.queries} queries · ${d.blocked} blocked · ${d.rule_count} device rules</small>
        <small class="muted">last seen ${esc(d.last_seen || "—")}</small>
      </div>
      <div class="row">
        ${current?.role === "admin" ? '<button class="ghost small" data-action="certificate">DoT cert</button>' : ""}
        ${canManage() ? '<button class="ghost small" data-action="rotate">Rotate token</button>' : ""}
        ${canManage() ? '<button class="danger small" data-action="delete">Delete</button>' : ""}
      </div>
    </div>
  `).join("");
}

function renderRules(list) {
  rules = list;
  const box = $("rules");
  if (!rules.length) {
    box.innerHTML = '<p class="muted">No rules yet. With no rules, all domains are allowed.</p>';
    return;
  }
  box.innerHTML = rules.map((r) => `
    <div class="rule" data-id="${esc(r.id)}">
      <div class="rule-main">
        <div class="row">
          <span class="badge ${esc(r.action)}">${esc(r.action)}</span>
          <strong>${esc(r.pattern)}</strong>
          <small class="muted">${esc(r.scope)}${r.device_name ? " · " + esc(r.device_name) : ""}</small>
        </div>
        <small class="muted">priority ${r.priority} · ${r.enabled ? "enabled" : "disabled"}${r.node_name ? " · node " + esc(r.node_name) : ""}${r.exit_node_name ? " · exit " + esc(r.exit_node_name) : ""}${r.action === "l4" ? " · L4 " + esc(r.l4_protocol) + " → " + esc(r.l4_destination) + " : " + r.l4_port : ""}${r.note ? " · " + esc(r.note) : ""}</small>
      </div>
      <div class="row">
              ${canManage() ? `<label class="switch"><input type="checkbox" data-action="rule-toggle" ${r.enabled ? "checked" : ""}><span></span></label>` : `<span class="muted small">${r.enabled ? "enabled" : "disabled"}</span>`}
              ${canManage() ? '<button class="danger small" data-action="rule-delete">Delete</button>' : ""}
            </div>
    </div>
  `).join("");
}

function renderAgents(list) {
  agents = list;
  const box = $("agents");
  if (!list.length) {
    box.innerHTML = '<p class="muted">No agents yet. Add an agent, issue its certificate, then run the exit agent binary with the cert/key.</p>';
    return;
  }
  box.innerHTML = list.map((a) => `
    <div class="rule" data-id="${esc(a.id)}">
      <div class="rule-main">
        <div class="row"><span class="badge ${a.enabled ? "allow" : "block"}">${esc(a.name)}</span>
          <small class="muted">exit ${esc(a.exit_name || a.exit_id)} · ${a.enabled ? "enabled" : "disabled"}</small>
        </div>
        <small class="muted">last seen ${esc(a.last_seen || "—")} · version ${esc(a.version || "—")}</small>
      </div>
      <div class="row">
        ${canManage() ? '<button class="ghost small" data-action="agent-cert">Certificate</button>' : ""}
        ${canManage() ? '<label class="switch"><input type="checkbox" data-action="agent-toggle" ${a.enabled ? "checked" : ""}><span></span></label>' : '<span class="muted small">' + (a.enabled ? "enabled" : "disabled") + '</span>'}
        ${canManage() ? '<button class="danger small" data-action="agent-delete">Delete</button>' : ""}
      </div>
    </div>
  `).join("");
}

function renderGroups(list) {
  groups = list;
  const box = $("groups");
  if (!list.length) {
    box.innerHTML = '<p class="muted">No groups yet. Groups are a convenience layer; explicit rules still win.</p>';
    return;
  }
  box.innerHTML = list.map((g) => `
    <div class="rule" data-id="${esc(g.id)}">
      <div class="rule-main">
        <div class="row"><span class="badge ${g.enabled ? "allow" : "block"}">${esc(g.name)}</span>
          <small class="muted">${esc(g.pattern || g.regex || g.geosite || "—")}</small>
        </div>
        <small class="muted">exits: ${g.exit_names.map((n) => esc(n)).join(", ") || "—"} · priority ${g.priority} · ${g.enabled ? "enabled" : "disabled"}${g.l4_protocol ? " · L4 " + esc(g.l4_protocol) + " → " + esc(g.l4_destination) + " : " + g.l4_port : ""}</small>
      </div>
      <div class="row">
        ${canManage() ? `<label class="switch"><input type="checkbox" data-action="group-toggle" ${g.enabled ? "checked" : ""}><span></span></label>` : `<span class="muted small">${g.enabled ? "enabled" : "disabled"}</span>`}
        ${canManage() ? `<button class="danger small" data-action="group-delete">Delete</button>` : ""}
      </div>
    </div>
  `).join("");
}

function renderNodes(list) {
  nodes = list;
  const box = $("nodes");
  if (!list.length) {
    box.innerHTML = '<p class="muted">No nodes yet. Add a DoH endpoint, then create a proxy rule.</p>';
    return;
  }
  box.innerHTML = list.map((n) => `
    <div class="rule" data-id="${esc(n.id)}">
      <div class="rule-main">
        <div class="row"><strong>${esc(n.name)}</strong>
          ${n.enabled ? '<span class="badge allow">enabled</span>' : '<span class="badge block">disabled</span>'}
        </div>
        <small class="muted"><code>${esc(n.url)}</code> · priority ${n.priority}</small>
      </div>
      <div class="row">
        ${canManage() ? `<label class="switch"><input type="checkbox" data-action="node-toggle" ${n.enabled ? "checked" : ""}><span></span></label>` : `<span class="muted small">${n.enabled ? "enabled" : "disabled"}</span>`}
        ${canManage() ? '<button class="danger small" data-action="node-delete">Delete</button>' : ""}
      </div>
    </div>
  `).join("");
}

function renderExits(list) {
  exits = list;
  const box = $("exits");
  if (!list.length) {
    box.innerHTML = '<p class="muted">No exits yet. Add a separate exit IP for SmartDNS exit rules.</p>';
    return;
  }
  box.innerHTML = list.map((n) => `
    <div class="rule" data-id="${esc(n.id)}">
      <div class="rule-main">
        <div class="row"><strong>${esc(n.name)}</strong>
          ${n.enabled ? '<span class="badge allow">enabled</span>' : '<span class="badge block">disabled</span>'}
        </div>
        <small class="muted"><code>${esc(n.address)}</code> · port 443 · priority ${n.priority} · ${n.rule_count} exit rules</small>
      </div>
      <div class="row">
        ${canManage() ? `<label class="switch"><input type="checkbox" data-action="exit-toggle" ${n.enabled ? "checked" : ""}><span></span></label>` : `<span class="muted small">${n.enabled ? "enabled" : "disabled"}</span>`}
        ${canManage() ? '<button class="danger small" data-action="exit-delete">Delete</button>' : ""}
      </div>
    </div>
  `).join("");
}

function renderSettings(settings) {
  defaultAction = settings.default_action === "block" ? "block" : "allow";
  $("default-action").value = defaultAction;
  $("policy-state").textContent = defaultAction === "block"
    ? "Whitelist-only: unmatched queries are blocked."
    : "Open resolver: unmatched queries are allowed.";
  $("settings-form").classList.toggle("hidden", !canManage());
}

function renderUsers(list) {
  users = list;
  const box = $("users");
  if (!users.length) {
    box.innerHTML = '<p class="muted">No users yet.</p>';
    return;
  }
  box.innerHTML = users.map((u) => `
    <div class="rule" data-id="${esc(u.id)}">
      <div class="rule-main">
        <div class="row"><strong>${esc(u.username)}</strong>
          <span class="badge ${esc(u.role)}">${esc(u.role)}</span>
          <small class="muted">${u.active ? "active" : "disabled"}</small>
        </div>
        <small class="muted">last login ${esc(u.last_login || "—")}</small>
      </div>
      <div class="row">
        <select data-action="user-role">
          <option value="admin" ${u.role === "admin" ? "selected" : ""}>admin</option>
          <option value="operator" ${u.role === "operator" ? "selected" : ""}>operator</option>
          <option value="viewer" ${u.role === "viewer" ? "selected" : ""}>viewer</option>
        </select>
        <label class="switch"><input type="checkbox" data-action="user-active" ${u.active ? "checked" : ""}><span></span></label>
        ${canManage() ? '<button class="ghost small" data-action="user-password">Reset password</button>' : ""}
        ${current?.role === "admin" ? `<button class="ghost small" data-action="user-totp">${u.totp_enabled ? "TOTP off" : "TOTP enroll"}</button>` : ""}
        ${canManage() ? '<button class="danger small" data-action="user-delete">Delete</button>' : ""}
      </div>
    </div>
  `).join("");
}

function populateRuleDevices(selected = "") {
  const sel = $("rule-device");
  sel.innerHTML = '<option value="">Device</option>' + devices.map((d) =>
    `<option value="${esc(d.id)}" ${d.id === selected ? "selected" : ""}>${esc(d.name)} (${esc(d.id.slice(0, 8))})</option>`
  ).join("");
  syncRuleDevice();
}

function populateRuleNodes(selected = "") {
  const sel = $("rule-node");
  sel.innerHTML = '<option value="">No node</option>' + nodes.filter((n) => n.enabled).map((n) =>
    `<option value="${esc(n.id)}" ${n.id === selected ? "selected" : ""}>${esc(n.name)}</option>`
  ).join("");
}

function populateRuleExits(selected = "") {
  const sel = $("rule-exit");
  sel.innerHTML = '<option value="">No exit</option>' + exits.filter((n) => n.enabled).map((n) =>
    `<option value="${esc(n.id)}" ${n.id === selected ? "selected" : ""}>${esc(n.name)} (${esc(n.address)})</option>`
  ).join("");
}

function populateGroupExits() {
  const sel = $("group-exits");
  sel.innerHTML = exits.filter((n) => n.enabled).map((n) =>
    `<option value="${esc(n.id)}">${esc(n.name)} (${esc(n.address)})</option>`
  ).join("");
}

function populateAgentExits() {
  const sel = $("agent-exit");
  sel.innerHTML = '<option value="">Exit</option>' + exits.filter((n) => n.enabled).map((n) =>
    `<option value="${esc(n.id)}">${esc(n.name)} (${esc(n.address)})</option>`
  ).join("");
}

function syncRuleAction() {
  const action = $("rule-action").value;
  const isProxy = action === "proxy";
  const isExit = action === "exit";
  const isL4 = action === "l4";
  $("rule-node").disabled = !isProxy;
  $("rule-exit").disabled = !(isExit || isL4);
  $("rule-l4-protocol").disabled = !isL4;
  $("rule-l4-destination").disabled = !isL4;
  $("rule-l4-port").disabled = !isL4;
  if (!isProxy) $("rule-node").value = "";
  if (!isExit && !isL4) $("rule-exit").value = "";
  if (!isL4) {
    $("rule-l4-protocol").value = "tcp";
    $("rule-l4-destination").value = "";
    $("rule-l4-port").value = "";
  }
}

function syncRuleDevice() {
  const scope = $("rule-scope").value;
  $("rule-device").disabled = scope !== "device";
  if (scope === "global") $("rule-device").value = "";
}

function renderLogs(logs) {
  const box = $("logs");
  if (!logs.length) {
    box.innerHTML = '<tr><td colspan="7" class="muted">No queries yet.</td></tr>';
    return;
  }
  box.innerHTML = logs.map((l) => `
    <tr>
      <td class="nowrap">${esc(l.ts)}</td>
      <td>${esc(l.device)}</td>
      <td><code>${esc(l.domain)}</code></td>
      <td>${esc(l.qtype)}</td>
      <td><span class="badge ${esc(l.action)}">${esc(l.action)}</span></td>
      <td class="muted small">${esc(l.rule_pattern || (l.rule_id === "default" ? "default" : l.rule_id || "—"))}</td>
      <td class="muted small">${esc(l.upstream || "—")}</td>
    </tr>
  `).join("");
}

async function loadLogs() {
  const params = new URLSearchParams();
  const device = $("log-device").value;
  const action = $("log-action").value;
  if (device) params.set("device", device);
  if (action) params.set("action", action);
  params.set("limit", "200");
  renderLogs(await api(`/api/logs?${params}`));
}

async function loadAll() {
  const [summary, list, rules, logs, nodeList, exitList, settings, groupList, agentList] = await Promise.all([
    api("/api/summary"),
    api("/api/devices"),
    api("/api/rules"),
    api("/api/logs?limit=1"),
    api("/api/nodes"),
    api("/api/exits"),
    api("/api/settings"),
    api("/api/groups"),
    api("/api/agents"),
  ]);
  renderSettings(settings);
  renderExits(exitList);
  renderGroups(groupList);
  renderAgents(agentList);
  renderDevices(list);
  renderRules(rules);
  renderNodes(nodeList);
  if (current?.role === "admin") renderUsers(await api("/api/users"));
  populateRuleDevices();
  populateRuleNodes();
  populateRuleExits();
  populateGroupExits();
  populateAgentExits();
  $("log-device").innerHTML = '<option value="">All devices</option>' + list.map((d) =>
    `<option value="${esc(d.id)}">${esc(d.name)}</option>`
  ).join("");
  await loadLogs();
}

function platformHelp(platform, device, token) {
  const server = `${location.origin}/dns-query`;
  const id = device ? device.id : "";
  switch (platform) {
    case "ios":
      return "iOS: use a DoH client app that supports HTTP Basic auth (e.g. AdGuard for iOS with custom DoH, if your version has username/password fields). Server: " + server + "\nUsername (device ID): " + id + "\nPassword (device token): " + token + "\nNative iOS DNS profiles generally do not support Basic auth/custom headers; use an app that does.";
    case "android":
      return "Android: use a DoH client app that supports custom DoH + HTTP Basic auth (e.g. AdGuard for Android). Server: " + server + "\nUsername: " + id + "\nPassword: " + token + "\nIf the app only accepts one URL, you can test https://" + encodeURIComponent(id) + ":" + encodeURIComponent(token) + "@" + location.host + "/dns-query as a last resort; URLs/userinfo can leak into logs/history, so prefer separate fields.";
    case "linux":
      return "Linux: run the local agent with the server and token, then point the OS resolver at 127.0.0.1:53:\ndevdns -agent-only -agent-server '" + server + "' -agent-token '" + token + "'\n(or use a DoH client that supports HTTP Basic auth). Keep the agent running and test with a blocked domain.";
    case "windows":
      return "Windows: run the agent as a scheduled task/service with the server and token, then point the DNS resolver at 127.0.0.1:53:\ndevdns -agent-only -agent-server '" + server + "' -agent-token '" + token + "'\n(or use a DoH client that supports HTTP Basic auth). Test on Wi-Fi and any VPN split-tunnel settings.";
    default:
      return "Enrollment: server " + server + "\nUsername (device ID): " + id + "\nPassword (device token): " + token + "\nUse any DoH client that supports HTTP Basic auth, or run the local agent with these values.";
  }
}

function showTotp(data) {
  $("totp-qr").src = data.image;
  $("totp-secret").value = data.secret;
  $("totp-uri").value = data.url;
  $("totp-modal").classList.remove("hidden");
}

function showCert(data) {
  $("cert-pre").value = data.cert_pem + "\n\n" + data.key_pem;
  $("cert-modal").classList.remove("hidden");
}

function showToken(title, device, token) {
  $("token-title").textContent = title;
  $("token-server").value = `${location.origin}/dns-query`;
  $("token-username").value = device.id;
  $("token-value").value = token;
  $("agent-command").textContent = `devdns -agent-only -agent-server "${location.origin}/dns-query" -agent-token "${token}"`;
  const help = $("token-platform-help");
  help.style.whiteSpace = "pre-line";
  help.textContent = platformHelp(device.platform || "other", device, token);
  $("token-modal").classList.remove("hidden");
}

async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    toast("Copied");
  } catch (_) {
    toast("Copy failed; select the text manually");
  }
  if (button) {
    const old = button.textContent;
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = old; }, 1200);
  }
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setError("");
  try {
    const me = await api("/api/login", {
      method: "POST",
      body: { username: $("username").value, password: $("password").value, totp: $("totp").value },
    });
    current = me;
    showApp();
    await loadAll();
  } catch (err) {
    setError(err.message);
  }
});

$("logout")?.addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (_) {}
  current = null;
  showLogin();
});

$("device-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const result = await api("/api/devices", { method: "POST", body: { name: $("device-name").value, platform: $("device-platform").value } });
    $("device-name").value = "";
    showToken("Device added — copy the enrollment values", result.device, result.token);
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("devices").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.closest("[data-id]").dataset.id;
  try {
    if (btn.dataset.action === "certificate") {
      const data = await api(`/api/devices/${encodeURIComponent(id)}/certificate`, { method: "POST" });
      showCert(data);
    } else if (btn.dataset.action === "rotate") {
      const result = await api(`/api/devices/${encodeURIComponent(id)}/rotate`, { method: "POST" });
      showToken("Token rotated — update the device with the new values", result.device, result.token);
    } else if (btn.dataset.action === "delete") {
      if (!confirm("Delete this device, its rules and its tokens?")) return;
      await api(`/api/devices/${encodeURIComponent(id)}`, { method: "DELETE" });
      await loadAll();
    }
  } catch (err) {
    toast(err.message);
  }
});

document.addEventListener("change", async (e) => {
  const box = e.target.closest('input[data-action="group-toggle"]');
  if (!box) return;
  const id = box.closest("[data-id]").dataset.id;
  try {
    const g = (await api(`/api/groups/${encodeURIComponent(id)}`, { method: "GET" }));
    await api(`/api/groups/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: { name: g.name, pattern: g.pattern, regex: g.regex, geosite: g.geosite, exit_ids: g.exit_ids, l4_protocol: g.l4_protocol, l4_destination: g.l4_destination, l4_port: g.l4_port, priority: g.priority, enabled: box.checked, note: g.note },
    });
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

document.addEventListener("click", async (e) => {
  const btn = e.target.closest('button[data-action="group-delete"]');
  if (!btn) return;
  if (!confirm("Delete this group?")) return;
  const id = btn.closest("[data-id]").dataset.id;
  try {
    await api(`/api/groups/${encodeURIComponent(id)}`, { method: "DELETE" });
    await loadAll();
    toast("Group deleted");
  } catch (err) {
    toast(err.message);
  }
});

document.addEventListener("change", async (e) => {
  const box = e.target.closest('input[data-action="agent-toggle"]');
  if (!box) return;
  const id = box.closest("[data-id]").dataset.id;
  try {
    await api(`/api/agents/${encodeURIComponent(id)}`, { method: "PATCH", body: { enabled: box.checked } });
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

document.addEventListener("click", async (e) => {
  const certBtn = e.target.closest('button[data-action="agent-cert"]');
  if (certBtn) {
    const id = certBtn.closest("[data-id]").dataset.id;
    try {
      const d = await api(`/api/agents/${encodeURIComponent(id)}/certificate`, { method: "POST" });
      $("cert-title").textContent = "Agent certificate (shown once)";
      $("cert-pre").value = d.cert_pem + "\n" + d.key_pem;
      $("cert-modal").classList.remove("hidden");
    } catch (err) {
      toast(err.message);
    }
    return;
  }
  const del = e.target.closest('button[data-action="agent-delete"]');
  if (!del) return;
  if (!confirm("Delete this agent?")) return;
  const id = del.closest("[data-id]").dataset.id;
  try {
    await api(`/api/agents/${encodeURIComponent(id)}`, { method: "DELETE" });
    await loadAll();
    toast("Agent deleted");
  } catch (err) {
    toast(err.message);
  }
});

$("devices").addEventListener("change", async (e) => {
  const box = e.target.closest('input[data-action="toggle"]');
  if (!box) return;
  const id = box.closest("[data-id]").dataset.id;
  try {
    await api(`/api/devices/${encodeURIComponent(id)}`, { method: "PATCH", body: { enabled: box.checked } });
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("rule-scope").addEventListener("change", () => {
  syncRuleDevice();
  if ($("rule-scope").value === "global") $("rule-device").value = "";
});
$("rule-action").addEventListener("change", syncRuleAction);

$("rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const scope = $("rule-scope").value;
  const body = {
    scope,
    device_id: scope === "device" ? $("rule-device").value : "",
    action: $("rule-action").value,
    node_id: $("rule-action").value === "proxy" ? $("rule-node").value : "",
    exit_node_id: ($("rule-action").value === "exit" || $("rule-action").value === "l4") ? $("rule-exit").value : "",
    l4_protocol: $("rule-action").value === "l4" ? $("rule-l4-protocol").value : "",
    l4_destination: $("rule-action").value === "l4" ? $("rule-l4-destination").value : "",
    l4_port: $("rule-action").value === "l4" ? Number($("rule-l4-port").value || 0) : 0,
    pattern: $("rule-pattern").value,
    priority: Number($("rule-priority").value || 0),
    note: $("rule-note").value,
  };
  if (body.action === "proxy" && !body.node_id) {
    toast("Choose a node for a proxy rule");
    return;
  }
  if (body.action === "exit" && !body.exit_node_id) {
    toast("Choose an exit for an exit rule");
    return;
  }
  if (body.action === "l4") {
    if (!body.exit_node_id) {
      toast("Choose an exit for an L4 rule");
      return;
    }
    if (!body.l4_destination || !body.l4_port || body.l4_port < 1 || body.l4_port > 65535) {
      toast("Enter a valid destination host:port and exit port");
      return;
    }
  }
  try {
    await api("/api/rules", { method: "POST", body });
    $("rule-pattern").value = "";
    $("rule-note").value = "";
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("group-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const exitIDs = Array.from($("group-exits").selectedOptions).map((o) => o.value);
  if (!exitIDs.length) {
    toast("Choose at least one exit");
    return;
  }
  try {
    await api("/api/groups", {
      method: "POST",
      body: {
        name: $("group-name").value,
        pattern: $("group-pattern").value,
        regex: $("group-regex").value,
        geosite: $("group-geosite").value,
        exit_ids: exitIDs,
        priority: Number($("group-priority").value || 0),
        enabled: true,
      },
    });
    $("group-name").value = "";
    $("group-pattern").value = "";
    $("group-regex").value = "";
    $("group-geosite").value = "";
    await loadAll();
    toast("Group added");
  } catch (err) {
    toast(err.message);
  }
});

$("agent-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/agents", { method: "POST", body: { name: $("agent-name").value, exit_id: $("agent-exit").value } });
    $("agent-name").value = "";
    await loadAll();
    toast("Agent added. Issue its certificate and run the agent binary.");
  } catch (err) {
    toast(err.message);
  }
});

$("settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/settings", {
      method: "PATCH",
      body: { default_action: $("default-action").value },
    });
    await loadAll();
    toast("Default policy updated");
  } catch (err) {
    toast(err.message);
  }
});

$("exit-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/exits", {
      method: "POST",
      body: {
        name: $("exit-name").value,
        address: $("exit-address").value,
        priority: Number($("exit-priority").value || 0),
      },
    });
    $("exit-name").value = "";
    $("exit-address").value = "";
    $("exit-priority").value = "0";
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("node-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/nodes", {
      method: "POST",
      body: {
        name: $("node-name").value,
        url: $("node-url").value,
        priority: Number($("node-priority").value || 0),
      },
    });
    $("node-name").value = "";
    $("node-url").value = "";
    $("node-priority").value = "0";
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("exits").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.closest("[data-id]").dataset.id;
  try {
    if (btn.dataset.action === "exit-delete") {
      if (!confirm("Delete this exit? Exit rules referencing it will be invalidated.")) return;
      await api(`/api/exits/${encodeURIComponent(id)}`, { method: "DELETE" });
    }
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("exits").addEventListener("change", async (e) => {
  const box = e.target.closest('input[data-action="exit-toggle"]');
  if (!box) return;
  const id = box.closest("[data-id]").dataset.id;
  try {
    await api(`/api/exits/${encodeURIComponent(id)}`, { method: "PATCH", body: { enabled: box.checked } });
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("nodes").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.closest("[data-id]").dataset.id;
  try {
    if (btn.dataset.action === "node-delete") {
      if (!confirm("Delete this node? Existing proxy rules will be invalidated.")) return;
      await api(`/api/nodes/${encodeURIComponent(id)}`, { method: "DELETE" });
    }
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("nodes").addEventListener("change", async (e) => {
  const box = e.target.closest('input[data-action="node-toggle"]');
  if (!box) return;
  const id = box.closest("[data-id]").dataset.id;
  try {
    await api(`/api/nodes/${encodeURIComponent(id)}`, { method: "PATCH", body: { enabled: box.checked } });
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$rules.addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.closest("[data-id]").dataset.id;
  try {
    if (btn.dataset.action === "rule-delete") {
      if (!confirm("Delete this rule?")) return;
      await api(`/api/rules/${encodeURIComponent(id)}`, { method: "DELETE" });
    }
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$rules.addEventListener("change", async (e) => {
  const box = e.target.closest('input[data-action="rule-toggle"]');
  if (!box) return;
  const id = box.closest("[data-id]").dataset.id;
  try {
    await api(`/api/rules/${encodeURIComponent(id)}`, { method: "PATCH", body: { enabled: box.checked } });
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/users", {
      method: "POST",
      body: {
        username: $("user-username").value,
        password: $("user-password").value,
        role: $("user-role").value,
      },
    });
    $("user-username").value = "";
    $("user-password").value = "";
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("users").addEventListener("change", async (e) => {
  const row = e.target.closest("[data-id]");
  if (!row) return;
  const id = row.dataset.id;
  try {
    if (e.target.dataset.action === "user-role") {
      await api(`/api/users/${encodeURIComponent(id)}`, { method: "PATCH", body: { role: e.target.value } });
    } else if (e.target.dataset.action === "user-active") {
      await api(`/api/users/${encodeURIComponent(id)}`, { method: "PATCH", body: { active: e.target.checked } });
    }
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("users").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn) return;
  const id = btn.closest("[data-id]").dataset.id;
  const u = users.find((x) => x.id === id);
  try {
    if (btn.dataset.action === "user-delete") {
      if (!confirm("Delete this user?")) return;
      await api(`/api/users/${encodeURIComponent(id)}`, { method: "DELETE" });
    } else if (btn.dataset.action === "user-totp") {
      if (u.totp_enabled) {
        if (!confirm("Disable TOTP for this user? They will need to enroll again.")) return;
        await api(`/api/users/${encodeURIComponent(id)}/totp`, { method: "DELETE" });
      } else {
        showTotp(await api(`/api/users/${encodeURIComponent(id)}/totp`, { method: "POST" }));
      }
    } else if (btn.dataset.action === "user-password") {
      const pw = prompt("New password for this user (8+ characters):");
      if (!pw) return;
      await api(`/api/users/${encodeURIComponent(id)}/password`, { method: "POST", body: { password: pw } });
    }
    await loadAll();
  } catch (err) {
    toast(err.message);
  }
});

$("logout-top").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST" }); } catch (_) {}
  current = null;
  showLogin();
});

document.querySelectorAll(".modal").forEach((modal) => {
  modal.addEventListener("click", (e) => { if (e.target === modal) modal.classList.add("hidden"); });
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") document.querySelectorAll(".modal:not(.hidden)").forEach((m) => m.classList.add("hidden"));
});

document.querySelectorAll("[data-nav]").forEach((btn) => {
  btn.addEventListener("click", () => showPanel(btn.dataset.nav));
});

document.querySelectorAll("[data-jump]").forEach((btn) => {
  btn.addEventListener("click", () => {
    showPanel(btn.dataset.jump);
    setTimeout(() => {
      const target = btn.dataset.jump === "devices" ? "device-name"
        : btn.dataset.jump === "exits" ? "exit-name"
        : "rule-pattern";
      $(target)?.focus();
    }, 0);
  });
});

$("refresh-logs").addEventListener("click", loadLogs);
$("log-device").addEventListener("change", loadLogs);
$("log-action").addEventListener("change", loadLogs);

$("copy-server").addEventListener("click", (e) => copy($("token-server").value, e.target));
$("copy-token").addEventListener("click", (e) => copy($("token-value").value, e.target));
$("close-token").addEventListener("click", () => $("token-modal").classList.add("hidden"));

$("copy-totp-secret").addEventListener("click", (e) => copy($("totp-secret").value, e.target));
$("close-totp").addEventListener("click", () => $("totp-modal").classList.add("hidden"));
$("copy-cert").addEventListener("click", (e) => copy($("cert-pre").value, e.target));
$("close-cert").addEventListener("click", () => $("cert-modal").classList.add("hidden"));

(async function init() {
  try {
    current = await api("/api/me");
    showApp();
    await loadAll();
  } catch (_) {
    showLogin();
  }
})();