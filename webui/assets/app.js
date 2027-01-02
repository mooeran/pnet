(() => {
  "use strict";

  const SNIPPETS = {
    resource: `\nresources:\n  - name: app-api\n    type: tcp\n    target: 127.0.0.1:8080\n    allowed_groups: [ops]\n`,
    ftun: `\nftun:\n  - listen: 127.0.0.1:18080\n    target: $web-01/web-http\n`,
    socks5: `\nsocks5:\n  enabled: true\n  listen: 127.0.0.1:1080\n`,
    "vpn-client": `\nvpn:\n  enabled: true\n  role: client\n  gateway_peername: gw-sh\n  address: 10.88.0.10/32\n  routes:\n    - 10.88.0.0/24\n`,
    sni: `\nsni_proxy:\n  enabled: true\n  listen: 0.0.0.0:443\n  routes:\n    - sni: app.example.com\n      backend: $web-01/web-http\n`
  };

  const ACL_SNIPPETS = {
    "acl-accept": `  - action: accept\n    src:\n      - group:temp\n    dst:\n      - peer:center:control`,
    "acl-deny": `  - action: deny\n    src:\n      - group:temp\n    dst:\n      - group:prod:*`,
    "acl-groups": `groups:\n  temp:\n    - node-01`
  };

  function insertIntoYAMLSection(text, sectionKey, entryBlock) {
    const lines = text.split("\n");
    const sectionRe = new RegExp("^" + sectionKey + "\\s*:(.*)$");
    const topLevelRe = /^[A-Za-z0-9_-]+\s*:/;
    const startIdx = lines.findIndex(line => sectionRe.test(line));
    if (startIdx === -1) {
      return null;
    }
    const rawRest = lines[startIdx].match(sectionRe)[1] || "";
    const rest = rawRest.replace(/#.*$/, "").trim();
    if (rest === "[]" || rest === "{}") {
      lines[startIdx] = sectionKey + ":";
      lines.splice(startIdx + 1, 0, ...entryBlock.split("\n"));
      return lines.join("\n").replace(/\n*$/, "\n");
    }
    let endIdx = startIdx + 1;
    while (endIdx < lines.length && !topLevelRe.test(lines[endIdx])) {
      endIdx++;
    }
    // Insert right after the last non-blank line inside the section.
    let insertAt = endIdx;
    while (insertAt > startIdx + 1 && lines[insertAt - 1].trim() === "") {
      insertAt--;
    }
    lines.splice(insertAt, 0, ...entryBlock.split("\n"));
    return lines.join("\n").replace(/\n*$/, "\n");
  }

  function nextUniqueGroupName(text) {
    const lines = text.split("\n");
    const topLevelRe = /^[A-Za-z0-9_-]+\s*:/;
    const startIdx = lines.findIndex(line => /^groups\s*:/.test(line));
    const existing = new Set();
    if (startIdx !== -1) {
      for (let i = startIdx + 1; i < lines.length; i++) {
        if (topLevelRe.test(lines[i])) break;
        const m = lines[i].match(/^\s+(?:["']([^"']+)["']|([^\s:#]+))\s*:/);
        if (m) {
          existing.add((m[1] || m[2]).toLowerCase());
        }
      }
    }
    if (!existing.has("team")) {
      return "team";
    }
    let idx = 2;
    while (existing.has("team-" + idx)) {
      idx++;
    }
    return "team-" + idx;
  }

  function insertACLSnippet(text, key) {
    const base = text || "";
    if (key === "acl-groups") {
      if (/^groups\s*:/m.test(base)) {
        const groupName = nextUniqueGroupName(base);
        return insertIntoYAMLSection(base, "groups", `  ${groupName}:\n    - node-02`);
      }
      const lines = base.split("\n");
      const aclsIdx = lines.findIndex(line => /^acls\s*:/.test(line));
      if (aclsIdx !== -1) {
        const block = ACL_SNIPPETS["acl-groups"].split("\n");
        lines.splice(aclsIdx, 0, ...block, "");
        return lines.join("\n").replace(/\n*$/, "\n");
      }
      return (base.trimEnd() ? base.trimEnd() + "\n\n" : "") + ACL_SNIPPETS["acl-groups"] + "\n";
    }
    const rule = ACL_SNIPPETS[key];
    if (!rule) return base;
    const spliced = insertIntoYAMLSection(base, "acls", rule);
    if (spliced !== null) {
      return spliced;
    }
    return (base.trimEnd() ? base.trimEnd() + "\n\n" : "") + "acls:\n" + rule + "\n";
  }

  const ACL_STARTER_YAML = `# config_dir/_acl.yml — 全局访问控制列表（接收端强制校验）
# default_policy: same-group (默认：同组互通) | deny (默认拒绝，仅显式 accept 放行)
default_policy: same-group

# 动态逻辑分组（与证书 groups 合并生效，无需重签证书）
# groups:
#   temp:
#     - temp.example.test

# 规则优先级: deny -> accept -> default_policy
# src: "*" | "group:<name>" | "peer:<name>"
# dst: "*" | "*:<cap>" | "group:<name>:<cap>" | "peer:<name>:<cap>"
# 能力 <cap>: "*" | "control" | "vpn" | "<resource_name>"
acls: []
`;

  const state = {
    authenticated: false,
    authModes: [],
    overview: null,
    nodes: [],
    enroll: { enabled: false, pending: [], authkeys: [], revoked: [], crl_number: 0, default_groups: [] },
    configs: { has_config_dir: false, has_config_admin: false, has_acl: false, nodes: [], groups: [], has_control: false, control_name: "" },
    loadedFiles: {}, // key -> { scope, name, path_label, readonly, content, isNew? }
    drafts: {},      // key -> string
    activeFileKey: null,
    lastRenderedFileKey: null,
    activeTab: "nodes",
    pendingApproveId: null,
    revokeTargetPeer: null,
    editingNodePeer: null,
    newFileScope: "node",
    applyGroupName: null,
    drawerReqSeq: 0,
    pollTimer: null
  };

  const $ = (id) => document.getElementById(id);

  // ─── Safe escaping & formatting ───────────────────────────────────────────
  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  const YAML_TAB_TO_SPACES = "  ";

  function yamlTabsToSpaces(text) {
    return String(text == null ? "" : text).replace(/\t/g, YAML_TAB_TO_SPACES);
  }

  /** Match textarea line endings before tab expansion (paste / incoming edits). */
  function normalizeYamlEditorIncomingText(text) {
    return yamlTabsToSpaces(String(text == null ? "" : text).replace(/\r\n/g, "\n").replace(/\r/g, "\n"));
  }

  /** Map byte offset after expanding each U+0009 to two spaces (prefix only). */
  function yamlOffsetAfterTabExpansion(text, offset) {
    let extra = 0;
    const end = Math.min(offset, text.length);
    for (let i = 0; i < end; i++) {
      if (text.charCodeAt(i) === 9) extra++;
    }
    return offset + extra;
  }

  function shortPeerId(id) {
    if (!id) return "-";
    if (id.length <= 20) return id;
    return id.slice(0, 12) + "…" + id.slice(-4);
  }

  function formatDateTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function formatPresence(node) {
    if (!node || (node.status !== "online" && node.status !== "offline") || !node.status_since) return "-";
    const start = new Date(node.status_since).getTime();
    if (!Number.isFinite(start)) return "-";
    let sec = Math.max(0, Math.floor((Date.now() - start) / 1000));
    const day = Math.floor(sec / 86400);
    sec %= 86400;
    const hr = Math.floor(sec / 3600);
    sec %= 3600;
    const min = Math.floor(sec / 60);
    let span = `${sec}秒`;
    if (day > 0) span = hr > 0 ? `${day}天${hr}小时` : `${day}天`;
    else if (hr > 0) span = min > 0 ? `${hr}小时${min}分` : `${hr}小时`;
    else if (min > 0) span = `${min}分`;
    return (node.status === "online" ? "在线 " : "离线 ") + span;
  }

  function formatRelativeAge(iso) {
    if (!iso) return "-";
    const sec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    if (sec < 60) return `${sec}s`;
    const min = Math.floor(sec / 60);
    if (min < 60) return `${min}m ${sec % 60}s`;
    const hr = Math.floor(min / 60);
    return `${hr}h ${min % 60}m`;
  }

  function formatCertExpiry(node) {
    if (node.status === "revoked") return "已吊销";
    if (!node.not_after) return "-";
    const ms = new Date(node.not_after).getTime() - Date.now();
    const days = Math.ceil(ms / 86400000);
    const suffix = node.enrolled ? " (自动续期)" : " (离线签发)";
    if (days <= 0) return "已过期";
    return `${days} 天后${suffix}`;
  }

  function fileKey(scope, name) {
    return `${scope}:${name}`;
  }

  // ─── Theme ────────────────────────────────────────────────────────────────
  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("pnet_webui_theme", theme); } catch (_) {}
  }

  function initTheme() {
    let saved = "";
    try { saved = localStorage.getItem("pnet_webui_theme") || ""; } catch (_) {}
    if (saved === "dark" || saved === "light") {
      applyTheme(saved);
    } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      applyTheme("dark");
    } else {
      applyTheme("light");
    }
  }

  function toggleTheme() {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    applyTheme(isDark ? "light" : "dark");
  }

  // ─── Toast & Backdrops ────────────────────────────────────────────────────
  let toastTimer = null;
  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2800);
  }

  function openBackdrop(id) { $(id).classList.add("open"); }
  function closeBackdrop(id) {
    $(id).classList.remove("open");
    if (id === "node-drawer-backdrop") stopConnectionView();
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => fallbackCopy(text));
      return;
    }
    fallbackCopy(text);
  }

  function fallbackCopy(text) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
  }

  // ─── API Client ───────────────────────────────────────────────────────────
  async function api(method, path, body, signal) {
    const headers = {};
    if (method !== "GET" && method !== "HEAD") {
      headers["X-Requested-With"] = "pnet-webui";
    }
    let payload;
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      payload = JSON.stringify(body);
    }
    const res = await fetch(path, {
      method,
      headers,
      body: payload,
      signal,
      credentials: "same-origin"
    });
    let data = null;
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      try { data = await res.json(); } catch (_) {}
    }
    if (res.status === 401 && path !== "/api/v1/auth/login" && path !== "/api/v1/auth/status") {
      enterLoginGate("会话已过期，请重新登录");
      throw new Error("unauthorized");
    }
    if (!res.ok) {
      const msg = (data && data.error) ? data.error : `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = data?.code;
      throw err;
    }
    return data;
  }

  // ─── Auth Flow ────────────────────────────────────────────────────────────
  function clearSensitiveStateAndDOM() {
    stopConnectionView();
    state.overview = null;
    state.nodes = [];
    state.enroll = { enabled: false, pending: [], authkeys: [], revoked: [], crl_number: 0, default_groups: [] };
    state.configs = { has_config_dir: false, has_config_admin: false, has_acl: false, nodes: [], groups: [], has_control: false, control_name: "" };
    state.loadedFiles = {};
    state.drafts = {};
    state.activeFileKey = null;
    state.lastRenderedFileKey = null;
    state.pendingApproveId = null;
    state.revokeTargetPeer = null;
    state.editingNodePeer = null;
    state.applyGroupName = null;
    state.drawerReqSeq++;

    const clearText = [
      "brand-peername", "authkey-result-key", "authkey-result-cmd",
      "join-cmd-preview", "apply-group-targets", "editor-filename",
      "edit-node-modal-title", "edit-node-groups-disabled-hint",
      "approve-modal-title", "approve-conflict-box", "approve-template-hint",
      "apply-group-title", "apply-group-desc", "node-count-label"
    ];
    clearText.forEach(id => { const el = $(id); if (el) el.textContent = ""; });
    const clearHtml = [
      "stats-grid", "nodes-tbody", "pending-tbody", "authkeys-tbody",
      "revoked-tbody", "settings-grid", "file-tree", "yaml-highlight",
      "drawer-node-title", "drawer-node-body", "drawer-node-foot",
      "edit-node-group-chips", "approve-group-chips", "authkey-group-chips",
      "revoke-modal-msg", "delete-file-msg"
    ];
    clearHtml.forEach(id => { const el = $(id); if (el) el.innerHTML = ""; });
    [
      "yaml-textarea", "edit-node-display-name", "edit-node-cert-peername", "edit-node-cert-peername-section", "edit-node-extra-groups",
      "node-search", "approve-extra-groups", "authkey-extra-groups",
      "authkey-desc", "join-name-input", "newfile-name"
    ].forEach(id => {
      const el = $(id);
      if (el) el.value = "";
    });
    const grpFilter = $("node-group-filter");
    if (grpFilter) grpFilter.innerHTML = `<option value="">全部分组</option>`;
    const stFilter = $("node-status-filter");
    if (stFilter) stFilter.value = "";
    if ($("crl-pill")) $("crl-pill").textContent = "CRL #0";
    if ($("crl-num-tag")) $("crl-num-tag").textContent = "CRL #0";
    if ($("pending-badge")) {
      $("pending-badge").textContent = "0";
      $("pending-badge").classList.add("zero");
    }
  }

  function enterLoginGate(errorMsg) {
    state.authenticated = false;
    stopPolling();
    clearSensitiveStateAndDOM();
    $("app-shell").classList.add("hidden");
    $("login-gate").classList.remove("hidden");
    document.querySelectorAll(".backdrop.open").forEach(b => b.classList.remove("open"));
    updateLoginHint();
    const errEl = $("login-error");
    if (errorMsg) {
      errEl.textContent = errorMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
    $("login-credential").value = "";
    setTimeout(() => $("login-credential").focus(), 40);
  }

  function updateLoginHint() {
    const modes = state.authModes || [];
    const sub = $("login-sub");
    const label = $("login-label");
    const inp = $("login-credential");
    if (modes.includes("password") && modes.includes("token")) {
      sub.textContent = "请输入管理员密码或静态访问令牌";
      label.textContent = "密码或 Token";
      inp.placeholder = "输入密码或静态 Token";
    } else if (modes.includes("token")) {
      sub.textContent = "请输入静态访问令牌以访问控制面板";
      label.textContent = "访问令牌 (Token)";
      inp.placeholder = "输入静态 Token";
    } else {
      sub.textContent = "请输入管理员密码以访问控制面板";
      label.textContent = "管理员密码";
      inp.placeholder = "输入密码";
    }
  }

  async function enterAppShell() {
    state.authenticated = true;
    $("login-gate").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    await refreshAll(true);
    startPolling();
  }

  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(() => {
      if (state.authenticated && !document.hidden) {
        refreshAll(false);
      }
    }, 15000);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  async function checkAuthOnLoad() {
    try {
      const status = await api("GET", "/api/v1/auth/status");
      state.authModes = status.auth_modes || [];
      if (status.authenticated) {
        await enterAppShell();
      } else {
        enterLoginGate("");
      }
    } catch (err) {
      enterLoginGate("无法连接到控制服务：" + err.message);
    }
  }

  // ─── Data Loading ─────────────────────────────────────────────────────────
  async function refreshAll(initial) {
    try {
      const [overview, nodesRes, enrollRes, configsRes] = await Promise.all([
        api("GET", "/api/v1/overview"),
        api("GET", "/api/v1/nodes"),
        api("GET", "/api/v1/enroll/state"),
        api("GET", "/api/v1/configs")
      ]);
      state.overview = overview;
      state.nodes = (nodesRes && nodesRes.nodes) || [];
      state.enroll = enrollRes || { enabled: false, pending: [], authkeys: [], revoked: [] };
      state.configs = configsRes || { has_config_dir: false, has_config_admin: false, has_acl: false, nodes: [], groups: [], has_control: false };

      // Evict clean (non-dirty, non-new) cached files so external edits or newly
      // seeded configs are picked up on refresh without losing unsaved drafts.
      let activeCleanFile = null;
      Object.entries(state.loadedFiles).forEach(([k, f]) => {
        const isDirty = state.drafts[k] !== undefined && (f.isNew || state.drafts[k] !== f.content);
        if (!isDirty && !f.isNew) {
          if (k === state.activeFileKey) {
            activeCleanFile = { scope: f.scope, name: f.name };
          }
          delete state.loadedFiles[k];
        }
      });

      renderTopbar();
      renderStats();
      syncGroupFilterOptions();
      renderNodes();
      renderEnroll();
      renderSettings();
      renderFileTree();

      if (initial) {
        await ensureDefaultActiveFile();
      } else if (activeCleanFile) {
        await selectFile(activeCleanFile.scope, activeCleanFile.name);
      } else if (state.activeFileKey && state.loadedFiles[state.activeFileKey]) {
        renderEditorChrome();
      }
      return true;
    } catch (err) {
      if (err.message !== "unauthorized") {
        showToast("刷新失败: " + err.message);
      }
      return false;
    }
  }

  async function ensureDefaultActiveFile() {
    if (state.activeFileKey) return;
    if (state.configs.has_acl) {
      await selectFile("acl", "_acl.yml");
    } else if (state.configs.nodes.length > 0) {
      await selectFile("node", state.configs.nodes[0].name);
    } else if (state.configs.groups.length > 0) {
      await selectFile("group", state.configs.groups[0].name);
    } else if (state.configs.has_control) {
      await selectFile("control", state.configs.control_name || "control");
    } else {
      renderEditor();
    }
  }

  // ─── Navigation ───────────────────────────────────────────────────────────
  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".view").forEach(v => v.classList.toggle("active", v.id === "view-" + tab));
    if (tab === "configs") {
      if (!state.activeFileKey) {
        ensureDefaultActiveFile();
      } else {
        renderEditor();
      }
    }
  }

  // ─── Render Topbar ────────────────────────────────────────────────────────
  function renderTopbar() {
    const ov = state.overview;
    if (!ov) return;
    $("brand-peername").textContent = ov.peername || "-";

    const adminPill = $("cap-config-admin");
    adminPill.classList.toggle("ok", !!ov.capabilities.has_config_admin);
    adminPill.textContent = ov.capabilities.has_config_admin ? "config-admin" : "no config-admin";

    const enrollPill = $("cap-enroll");
    enrollPill.classList.toggle("ok", !!ov.capabilities.has_enroll);
    enrollPill.textContent = ov.capabilities.has_enroll ? "enroll_server" : "enroll:off";

    const crlNum = state.enroll.enabled ? (state.enroll.crl_number || 0) : (ov.crl_number || 0);
    $("crl-pill").textContent = "CRL #" + crlNum;
    $("crl-num-tag").textContent = "CRL #" + crlNum;

    $("btn-open-join").classList.toggle("hidden", !state.enroll.enabled);
  }

  // ─── Render Stats & Nodes ─────────────────────────────────────────────────
  function renderStats() {
    const activeNodes = state.nodes.filter(n => n.status !== "revoked");
    const online = activeNodes.filter(n => n.status === "online").length;
    const direct = activeNodes.filter(n => n.status === "online" && n.transport === "direct").length;
    const relay = activeNodes.filter(n => n.status === "online" && n.transport === "relay").length;
    const pendingCount = state.enroll.enabled ? (state.enroll.pending || []).length : 0;
    const revokedCount = state.enroll.enabled ? (state.enroll.revoked || []).length : 0;
    const crlNum = state.enroll.enabled ? (state.enroll.crl_number || 0) : (state.overview ? state.overview.crl_number : 0);

    $("stats-grid").innerHTML = `
      <div class="stat-card">
        <div class="stat-label">在线节点</div>
        <div class="stat-value">${online} <span class="stat-meta">/ ${activeNodes.length} 台有效</span></div>
      </div>
      <div class="stat-card clickable" data-goto-tab="enroll">
        <div class="stat-label">待审批入网 <span style="color:var(--accent)">查看 →</span></div>
        <div class="stat-value">${state.enroll.enabled ? pendingCount : "-"} <span class="stat-meta">${state.enroll.enabled ? (pendingCount ? "条等待核对" : "已清空") : "未启用"}</span></div>
      </div>
      <div class="stat-card">
        <div class="stat-label">传输路径</div>
        <div class="stat-value">${direct} <span class="stat-meta">直连 · ${relay} 中继</span></div>
      </div>
      <div class="stat-card clickable" data-goto-tab="enroll">
        <div class="stat-label">吊销 / CRL</div>
        <div class="stat-value">CRL #${escapeHtml(crlNum)} <span class="stat-meta">${revokedCount} 证书吊销</span></div>
      </div>
    `;

    const badge = $("pending-badge");
    const inline = $("pending-count-inline");
    badge.textContent = String(pendingCount);
    inline.textContent = String(pendingCount);
    badge.classList.toggle("zero", pendingCount === 0);
    inline.classList.toggle("zero", pendingCount === 0);
  }

  function getAvailableGroups() {
    const set = new Set();
    if (state.overview && Array.isArray(state.overview.groups)) {
      state.overview.groups.forEach(g => g && set.add(g));
    }
    if (state.enroll && Array.isArray(state.enroll.default_groups)) {
      state.enroll.default_groups.forEach(g => g && set.add(g));
    }
    state.nodes.forEach(n => (n.groups || []).forEach(g => g && set.add(g)));
    (state.configs.groups || []).forEach(g => g.name && set.add(g.name));
    return [...set].sort();
  }

  function syncGroupFilterOptions() {
    const sel = $("node-group-filter");
    const prev = sel.value;
    const groups = getAvailableGroups();
    sel.innerHTML = `<option value="">全部分组</option>` +
      groups.map(g => `<option value="${escapeHtml(g)}">${escapeHtml(g)}</option>`).join("");
    if (groups.includes(prev)) sel.value = prev;
  }

  function shortVersion(v) {
    if (!v) return "";
    const s = String(v).trim();
    const m = s.match(/^(v?\d+\.\d+\.\d+)(?:\.\d+)?(?:\+.+)?$/);
    if (m) return m[1];
    const plus = s.indexOf("+");
    return plus > 0 ? s.slice(0, plus) : s;
  }

  function renderNodes() {
    const q = $("node-search").value.trim().toLowerCase();
    const grp = $("node-group-filter").value;
    const st = $("node-status-filter").value;

    const filtered = state.nodes.filter(n => {
      if (st && n.status !== st) return false;
      if (grp && !(n.groups || []).includes(grp)) return false;
      if (q) {
        const hay = `${n.peername} ${n.display_name || ""} ${n.peerid} ${n.version || ""} ${n.conn_summary} ${n.hostname || ""} ${(n.remote_addrs || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    $("node-count-label").textContent = `${filtered.length} / ${state.nodes.length} nodes`;
    const tbody = $("nodes-tbody");

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="empty-row">没有匹配的节点</td></tr>`;
      return;
    }

    const canEditYaml = !!(state.overview && state.overview.capabilities.has_config_dir);

    tbody.innerHTML = filtered.map(n => {
      const statusLabel = n.status === "online" ? (n.is_local ? "在线 (本机)" : "在线") : n.status === "offline" ? "离线" : "已吊销";
      const statusTag = n.status === "online" ? "green" : n.status === "revoked" ? "red" : "";
      const dotCls = n.status === "online" ? "online" : n.status === "revoked" ? "revoked" : "offline";
      const verHtml = n.version
        ? `<span class="tag" title="${escapeHtml(n.version)}">${escapeHtml(shortVersion(n.version))}</span>`
        : `<span style="color:var(--ink-3)">-</span>`;
      const cfgTag = n.is_local
        ? `<span style="color:var(--ink-3)">-</span>`
        : n.has_config
        ? `<span class="tag green">✓ 已配置</span>`
        : `<span style="color:var(--ink-3)">无</span>`;
      const peerAttr = escapeHtml(n.peername);
      const primaryName = n.display_name ? n.display_name : n.peername;
      const subText = n.display_name
        ? `${n.peername} · ${shortPeerId(n.peerid)}`
        : shortPeerId(n.peerid);
      const groupsHtml =
        ((n.groups || []).map(g => `<span class="tag">${escapeHtml(g)}</span>`).join("") || `<span style="color:var(--ink-3)">-</span>`) +
        (n.pending_renew ? `<span class="tag amber" title="旧证书已吊销，等待客户端自动续签新分组证书">待重签</span>` : "");
      const canRevoke = state.enroll.enabled && !n.is_local && n.enrolled && n.status !== "revoked";

      return `
        <tr>
          <td>
            <button type="button" class="node-link" data-action="drawer" data-peer="${peerAttr}">
              <span class="dot ${dotCls}"></span>
              <span>${escapeHtml(primaryName)}</span>
            </button>
            <div class="node-sub">${escapeHtml(subText)}</div>
          </td>
          <td><span class="tag ${statusTag}">${escapeHtml(statusLabel)}</span></td>
          <td style="font-size:12.5px;color:var(--ink-2)" title="${escapeHtml(n.status_since ? formatDateTime(n.status_since) : "")}">${escapeHtml(formatPresence(n))}</td>
          <td>${verHtml}</td>
          <td>${groupsHtml}</td>
          <td class="node-path">
            <div class="mono">${escapeHtml(n.conn_summary || "-")}</div>
            ${connectionButton(n)}
          </td>
          <td style="font-size:12.5px;color:${n.status === "revoked" ? "var(--red)" : "var(--ink-2)"}">${escapeHtml(formatCertExpiry(n))}</td>
          <td>${cfgTag}</td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn btn-sm btn-ghost" data-action="edit-node" data-peer="${peerAttr}">编辑</button>
              ${canEditYaml && !n.is_local && n.status !== "revoked"
                ? `<button type="button" class="btn btn-sm" data-action="edit-yaml" data-peer="${peerAttr}">${n.has_config ? "编辑 YAML" : "+ YAML"}</button>`
                : ""}
              ${!n.is_local && n.status === "online"
                ? `<button type="button" class="btn btn-sm btn-ghost" data-action="ping" data-peer="${peerAttr}">Ping</button>`
                : ""}
              ${canRevoke
                ? `<button type="button" class="btn btn-sm btn-danger" data-action="revoke" data-peer="${peerAttr}">吊销</button>`
                : `<button type="button" class="btn btn-sm btn-ghost" data-action="drawer" data-peer="${peerAttr}">详情</button>`}
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  async function pingNode(peername, btn) {
    const orig = btn.textContent;
    btn.textContent = "…";
    btn.disabled = true;
    try {
      const res = await api("POST", `/api/v1/nodes/${encodeURIComponent(peername)}/ping`);
      const ms = Number(res.rtt_ms).toFixed(1);
      btn.textContent = `${ms}ms`;
      showToast(`Ping ${peername}: ${ms} ms`);
      setTimeout(() => { btn.textContent = orig; }, 3500);
    } catch (err) {
      btn.textContent = orig;
      showToast(`Ping ${peername} 失败: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  }

  function connectionButton(n) {
    if (n.status === "revoked") return "";
    const localOnly = !n.is_local && !state.overview.capabilities.has_config_admin;
    const label = localOnly ? "查看本机连接" : "查看连接";
    return `<button type="button" class="path-link" data-action="connections" data-peer="${escapeHtml(n.peername)}" aria-label="${label} · ${escapeHtml(n.peername)}">${label} ›</button>`;
  }

  function connectionTime(iso) {
    if (!iso || !Number.isFinite(Date.parse(iso))) return "未知";
    return formatDateTime(iso) + ":" + String(new Date(iso).getSeconds()).padStart(2, "0");
  }

  function describePath(conn, names) {
    const addr = conn.remote_addr || "";
    const layers = addr.split("/");
    const relay = layers.includes("p2p-circuit") || conn.transport === "p2p-circuit";
    const relayID = addr.match(/\/p2p\/([^/]+)\/p2p-circuit(?:\/|$)/)?.[1];
    const via = relayID ? names.get(relayID) || shortPeerId(relayID) : "中继节点";
    const transport = conn.transport || (layers.includes("quic-v1") ? "quic-v1" : layers.includes("tcp") ? "tcp" : "");
    const inbound = conn.direction === "Inbound";
    const outbound = conn.direction === "Outbound";
    const arrow = inbound ? "←" : outbound ? "→" : "—";
    const direction = inbound ? "入站" : outbound ? "出站" : "方向未知";
    const peer = conn.peername || names.get(conn.peerid) || shortPeerId(conn.peerid);
    return { conn, peer, relay, via, arrow, direction, transport };
  }

  function connectionFields(fields) {
    return `<dl>${fields.map(([key, value]) =>
      `<dt>${escapeHtml(key)}</dt><dd>${escapeHtml(value === "" || value == null ? "—" : value)}</dd>`
    ).join("")}</dl>`;
  }

  function directionalStreams(counts) {
    if (!counts) return "0 / 0 / 0";
    return [counts.inbound || 0, counts.outbound || 0, counts.unknown || 0].join(" / ");
  }

  function connectionFacts(path) {
    const { conn, relay, direction, transport } = path;
    const fields = [
      ["观察端连接引用", conn.conn_ref], ["对端 PeerID", conn.peerid], ["连接方向", direction],
      ["本端实连地址", conn.local_addr], ["远端实连地址", conn.remote_addr],
      ["本端传输外层", conn.local_layer], ["远端传输外层", conn.remote_layer],
      ["传输协议", transport], ["连接形态", relay ? "libp2p 中继" : "直连"],
      ["内层安全协议", conn.security || "未报告"], ["多路复用", conn.muxer],
      ["Limited", conn.limited == null ? "未报告" : conn.limited ? "是" : "否"],
      ["建立时间", connectionTime(conn.opened_at)], ["当前流总数", conn.streams]
    ];
    if (conn.managed) fields.push(["受管连接", "隔离 QUIC"]);
    if (conn.diag_observed) fields.push(["诊断标记", "查询期间首次观测，可能由本次查询建立"]);
    if (conn.pair_status) fields.push(["配对状态", labelFor(diagnosticLabels, conn.pair_status)]);
    if (conn.dcutr_trigger) {
      fields.push(["原生 DCUtR 入口", conn.dcutr_trigger === "inbound_relay"
        ? "符合入站中继入口，协议是否就绪见历史"
        : conn.dcutr_trigger === "ineligible" ? "此连接不触发原生打洞" : conn.dcutr_trigger]);
    }
    const classes = conn.stream_classes;
    if (classes && !classes.incomplete) {
      const labels = { tunnel: "隧道", vpn: "VPN", control: "控制", diagnostics: "诊断", other: "其他", negotiating: "协商中" };
      fields.push(...Object.entries(labels).map(([key, label]) => [label, directionalStreams(classes[key])]));
    }
    if (classes?.incomplete) fields.push(["流分类", "已达到本次扫描上限，仅显示流总数"]);
    const business = conn.business;
    if (business) {
      fields.push(["已接通隧道", directionalStreams(business.tunnel)], ["已接通 VPN", directionalStreams(business.vpn)]);
      if (business.last_success) fields.push(["最近成功开流", connectionTime(business.last_success)]);
      if (business.last_outbound) fields.push(["最近成功出站业务", connectionTime(business.last_outbound)]);
    }
    return `${connectionFields(fields)}${classes || business
      ? '<p class="path-detail-note">分类及业务计数依次为入站 / 出站 / 方向未知。</p>' : ""}`;
  }

  function connectionRow(source, path) {
    const { conn, peer, relay, via, arrow, direction, transport } = path;
    return `<details class="connection-row">
      <summary>
        <span class="path-route">
          <strong>${escapeHtml(source)}</strong>
          <span class="path-arrow">${arrow}</span>
          ${relay ? `<span class="path-hop">${escapeHtml(via)}</span><span class="path-arrow">${arrow}</span>` : ""}
          <strong>${escapeHtml(peer)}</strong>
        </span>
        <span class="path-meta">
          <span class="tag ${relay ? "amber" : "accent"}">${relay ? "中继" : "直连"}</span>
          ${direction} · ${escapeHtml(transport.toUpperCase() || "协议未知")} · ${escapeHtml(conn.streams)} 条流
        </span>
      </summary>
      ${connectionFacts(path)}
    </details>`;
  }

  function matchesPath(path, query) {
    return !query || [path.peer, path.conn.peerid, path.conn.remote_addr, path.conn.local_addr, path.conn.conn_ref, path.relay ? path.via : ""]
      .some(value => value && value.toLowerCase().includes(query));
  }

  function renderConnections(snapshot, query, target, limit = 50) {
    const names = new Map(state.nodes.filter(n => n.peerid).map(n => [n.peerid, n.peername]));
    for (const c of snapshot.connections) {
      if (c.peername) names.set(c.peerid, c.peername);
    }
    const q = query.trim().toLowerCase();
    const paths = snapshot.connections.map(c => describePath(c, names)).filter(p => {
      if (target && query === target.peername) {
        return target.peerid ? p.conn.peerid === target.peerid : p.peer === target.peername;
      }
      return matchesPath(p, q);
    });
    const relays = paths.filter(p => p.relay).length;
    $("path-count").textContent = `${q ? "匹配 " : ""}${paths.length} 条连接 · 直连 ${paths.length - relays} · 中继 ${relays}`;
    $("path-list").innerHTML = paths.slice(0, limit).map(p => connectionRow(snapshot.peername, p)).join("");
    if (!paths.length) {
      $("path-list").textContent = q ? "未找到匹配的活跃连接。请核对对端名称或清空搜索。" : "该节点当前没有活跃连接。";
    }
    return paths.length;
  }

  const diagnosticLabels = {
    ok: "快照已读取", denied: "缺少权限", unsupported: "当前版本不支持或未开启",
    timeout: "查询超时", over_budget: "快照超出预算", busy: "读取频率已达上限",
    unavailable: "快照不可用", closed: "连接已经关闭",
    paired: "两端已配对", one_sided: "单侧可见", unpaired: "没有匹配的连接配对键",
    duplicate: "配对键重复", old_peer: "该端未报告配对字段", unknown: "未知",
    observed: "有已记录事件", expired: "快照已过期", pending: "配对待完成",
    identity_failed: "身份核验失败", disabled: "配对已关闭", queue_full: "配对队列已满"
  };

  const sourceLabels = {
    boot: "本地 boot_addrs", announced: "签名公告", registry: "注册表缓存",
    listening: "本地监听", peerstore: "peerstore（可含 Identify 地址）"
  };

  const connectionNotes = {
    remote_unsampled: "另一端快照未收到对应的连接记录。",
    tcp_same_endpoint: "同一 IP 和端口的 TCP 候选可能使普通拨号器过滤此 WS/WSS 地址。"
  };

  const eventLabels = {
    dial: "普通拨号", DirectDial: "原生 DCUtR · 先行直拨", ProtocolError: "原生 DCUtR · 协议错误",
    StartHolePunch: "原生 DCUtR · 协调开始", HolePunchAttempt: "原生 DCUtR · 同时拨号",
    EndHolePunch: "原生 DCUtR · 协调结束"
  };

  const resultLabels = {
    boot_input: "本轮 boot 配置输入", boot_attempt: "交给拨号器", already_connected: "已有普通连接，补充地址",
    eligible: "通过拨号过滤", filtered: "拨号过滤", queued: "进入拨号队列", started: "开始",
    cancelled: "已取消", connected: "普通连接已建立", timeout: "超时", backoff: "退避中",
    identity_failed: "身份核验失败", failed: "失败", won: "拨号选中该连接",
    attempt: "尝试", success: "成功", protocol_error: "协议错误", protocol_unsupported: "未协商到协议"
  };

  function labelFor(labels, key, fallback = "未知") {
    return Object.hasOwn(labels, key) ? labels[key] : key || fallback;
  }

  function renderConnectionSide(side) {
    const status = labelFor(diagnosticLabels, side.status);
    return `<section class="path-side-status">
      <strong>${escapeHtml(side.peername)}</strong>
      <span>${escapeHtml(status)}${side.collected_at ? ` · ${connectionTime(side.collected_at)}` : ""}</span>
    </section>`;
  }

  function renderPathInfo(side) {
    const info = side.path_info;
    if (!info) {
      const code = side.path_info_status && side.path_info_status !== "ok" ? side.path_info_status
        : side.status === "ok" ? "unknown" : side.status;
      return `<p class="path-detail-note">${escapeHtml(side.peername)} · 候选与事件${escapeHtml(labelFor(diagnosticLabels, code))}</p>`;
    }
    const candidates = (info.candidates || []).map(c => `<li>
      <strong>${escapeHtml(labelFor(sourceLabels, c.source))}</strong>
      ${escapeHtml(c.transport || "协议未知")} <code>${escapeHtml(c.addr)}</code>
      ${c.note ? `<span>${escapeHtml(labelFor(connectionNotes, c.note))}</span>` : ""}
    </li>`).join("");
    const events = (info.events || []).map(e => `<li>
      <time>${connectionTime(e.at)}</time> <strong>${escapeHtml(labelFor(eventLabels, e.kind))}</strong>
      ${escapeHtml(labelFor(resultLabels, e.result, ""))} ${escapeHtml(e.transport || "")}
      ${e.elapsed_ms == null ? "" : escapeHtml(e.elapsed_ms) + " ms"}
      ${e.round > 0 ? `· 第 ${escapeHtml(e.round)} 轮拨号` : ""}
      ${e.attempt > 0 ? `· 第 ${escapeHtml(e.attempt)} 次` : ""}
      ${e.addr ? `<code>${escapeHtml(e.addr)}</code>` : ""}
      ${e.conn_ref ? `<code>${escapeHtml(e.conn_ref)}</code>` : ""}
    </li>`).join("");
    return `<details class="connection-row path-evidence-row">
      <summary>${escapeHtml(side.peername)} 的地址来源与事件</summary>
      <div class="path-evidence">
        <h4>地址来源</h4>
        ${candidates ? `<ul>${candidates}</ul>` : "<p>没有可显示的候选地址。</p>"}
        <h4>拨号与原生 DCUtR 记录</h4>
        <p>普通拨号 · ${escapeHtml(labelFor(diagnosticLabels, info.dial_history))}
          <br>原生 DCUtR · ${escapeHtml(labelFor(diagnosticLabels, info.dcutr_history))}</p>
        ${events ? `<ul>${events}</ul>` : "<p>历史未知。</p>"}
        ${info.truncated ? "<p>达到诊断预算，已截断。</p>" : ""}
      </div>
    </details>`;
  }

  function websocketLayerMismatch(a, b) {
    const layers = path => [path?.conn.local_layer, path?.conn.remote_layer];
    const [aa, bb] = [layers(a), layers(b)];
    return (aa.includes("wss") && bb.includes("ws")) || (aa.includes("ws") && bb.includes("wss"));
  }

  function pairedConnectionRow(pair, row, a, b) {
    const side = (data, view) => view ? `<section class="path-pair-column">
      <h4>${escapeHtml(data.peername)} · ${escapeHtml(view.direction)}</h4>
      ${connectionFacts(view)}
    </section>` : `<section class="path-pair-column">
      <h4>${escapeHtml(data.peername)}</h4>
      <p class="path-detail-note">${escapeHtml(data.status === "ok" ? "快照没有可配对的记录。" : labelFor(diagnosticLabels, data.status))}</p>
    </section>`;
    const mismatch = row.status === "paired" && (row.note === "ws_tls_boundary" || websocketLayerMismatch(a, b));
    const view = a || b;
    return `<details class="connection-row">
      <summary>
        <span class="path-route">${escapeHtml(pair.observer.peername)} ↔ ${escapeHtml(pair.target.peername)}</span>
        <span class="path-meta">
          <span class="tag ${row.status === "paired" ? "accent" : "amber"}">${escapeHtml(labelFor(diagnosticLabels, row.status))}</span>
          ${view?.relay ? "中继" : "直连"} · ${escapeHtml([a, b].filter(Boolean).map(p => p.transport.toUpperCase() || "协议未知").join(" / "))}
          ${mismatch ? " · WebSocket 外层不同" : ""}
        </span>
      </summary>
      <div class="path-pair-grid">${side(pair.observer, a)}${side(pair.target, b)}</div>
      ${mismatch ? '<p class="path-detail-note">这一差异与代理终止外层 TLS 后转交 WS 相符。代理身份和原始来源未知。</p>' : ""}
      ${row.note && row.note !== "ws_tls_boundary" ? `<p class="path-detail-note">${escapeHtml(labelFor(connectionNotes, row.note))}</p>` : ""}
    </details>`;
  }

  function renderConnectionPair(pair, query, limit = 50) {
    const names = new Map(state.nodes.filter(n => n.peerid).map(n => [n.peerid, n.peername]));
    const q = query.trim().toLowerCase();
    const rows = (pair.rows || []).map(row => ({
      row,
      a: row.observer ? describePath(row.observer, names) : null,
      b: row.target ? describePath(row.target, names) : null
    })).filter(({ a, b }) => [a, b].some(path => path && matchesPath(path, q)));
    const matched = rows.filter(({ row }) => row.status === "paired").length;
    const delta = pair.sample_delta_ms;
    $("path-count").textContent = `${q ? "筛选后 · " : ""}已配对 ${matched} 条 · 单侧可见 ${rows.length - matched} 条`;
    $("path-time").textContent = Number.isFinite(delta) ? `采样相差 ${Math.abs(delta) < 1000
      ? `${Math.abs(delta)} ms` : `${(Math.abs(delta) / 1000).toFixed(1)} 秒`}` : "";
    $("path-sides").innerHTML = [pair.observer, pair.target].map(renderConnectionSide).join("");
    $("path-sides").hidden = false;
    $("path-evidence").innerHTML = [pair.observer, pair.target].map(renderPathInfo).join("");
    const list = $("path-list");
    list.innerHTML = rows.slice(0, limit).map(({ row, a, b }) => pairedConnectionRow(pair, row, a, b)).join("");
    if (!rows.length) list.textContent = q ? "没有符合筛选条件的连接。" : "这两个节点之间没有可显示的连接记录。";
    return rows.length;
  }

  let connectionViewController;

  function stopConnectionView() {
    connectionViewController?.abort();
    connectionViewController = null;
    $("node-drawer-backdrop")?.classList.remove("path-compare");
  }

  const nodeAPIPath = peername => `/api/v1/nodes/${encodeURIComponent(peername)}`;

  function connectionNodeOptions(nodes, selected) {
    return nodes.map(n => `<option value="${escapeHtml(n.peername)}"${n.peername === selected ? " selected" : ""}>${escapeHtml(n.peername)}${n.is_local ? "（本机）" : ""}</option>`).join("");
  }

  function openConnections(peername, observer = state.overview?.peername, compare = observer !== peername) {
    if (!state.nodes.some(n => n.peername === peername)) return;
    stopConnectionView();
    const controller = new AbortController();
    connectionViewController = controller;
    const seq = ++state.drawerReqSeq;
    const body = $("drawer-node-body");
    const local = state.overview.peername;
    const canQueryRemote = state.overview.capabilities.has_config_admin;
    const source = compare ? observer : peername;
    const pathPeer = compare && source === local ? peername : compare && peername === local ? source : "";
    const peers = state.nodes.filter(n => n.status !== "revoked");
    const targets = peers.filter(n => n.peername !== source);
    $("drawer-node-title").textContent = compare ? `连接 · ${source} ↔ ${peername}` : `连接 · ${source}`;
    body.innerHTML = `
      <div class="path-scope">
        ${compare && canQueryRemote ? `<label>观察节点<select class="input" id="path-observer">${connectionNodeOptions(peers.filter(n => n.peername !== peername), source)}</select></label>` : ""}
        ${targets.length ? `<label>比较对端<select class="input" id="path-target">
          ${!compare ? '<option value="" selected disabled>选择节点</option>' : ""}
          ${connectionNodeOptions(targets, compare ? peername : "")}
        </select></label>` : ""}
      </div>
      <div class="path-toolbar">
        <input class="input" type="search" id="path-search" aria-label="筛选连接" placeholder="搜索对端、PeerID、中继或地址">
        <button class="btn" type="button" id="path-refresh">刷新</button>
      </div>
      <p class="path-note">${compare ? canQueryRemote
        ? "双端分别采集。查询可能建立到远程观察节点的诊断连接。"
        : "查看远程快照需要本机 config-admin 角色和远程节点的 control 权限。"
        : "箭头表示建连方向。展开连接查看本端观测到的实连地址和业务流。"}</p>
      <div class="path-status" role="status"><strong id="path-count"></strong><span id="path-time"></span></div>
      <div class="path-pair-grid" id="path-sides" hidden></div>
      <div id="path-list"></div>
      <button type="button" class="btn btn-sm" id="path-more" hidden>显示更多连接</button>
      <div id="path-evidence"></div>
      ${pathPeer ? '<details class="connection-row path-evidence-row" id="path-operations"><summary>本机路径操作</summary><div class="path-evidence" id="path-operation-body"></div></details>' : ""}
      ${compare && (source === local || canQueryRemote) ? `<button type="button" class="path-link" id="path-local">查看 ${escapeHtml(source)} 的全部连接 ›</button>` : ""}
      ${compare && canQueryRemote && peername !== local ? `<button type="button" class="path-link" id="path-remote">查看 ${escapeHtml(peername)} 的全部连接 ›</button>` : ""}
    `;
    body.scrollTop = 0;
    $("drawer-node-foot").innerHTML = `
      <button type="button" class="btn" data-drawer-action="details" data-peer="${escapeHtml(peername)}">节点详情</button>
      <button type="button" class="btn" data-close="node-drawer-backdrop">关闭</button>`;
    $("node-drawer-backdrop").classList.toggle("path-compare", compare);
    openBackdrop("node-drawer-backdrop");
    const input = $("path-search");
    const list = $("path-list");
    const refresh = $("path-refresh");
    const more = $("path-more");
    const active = () => !controller.signal.aborted && state.drawerReqSeq === seq;
    const operations = pathPeer ? mountPathOperations(pathPeer, controller.signal) : null;
    let snapshot;
    let limit = 50;
    function render() {
      if (!snapshot) return;
      const count = compare ? renderConnectionPair(snapshot, input.value, limit) : renderConnections(snapshot, input.value, null, limit);
      more.hidden = limit >= count;
    }
    input.addEventListener("input", () => {
      limit = 50;
      render();
    });
    more.addEventListener("click", () => {
      limit += 50;
      render();
    });
    async function load() {
      snapshot = null;
      refresh.disabled = true;
      $("path-count").textContent = "正在读取连接…";
      $("path-time").textContent = "";
      list.textContent = "";
      $("path-sides").hidden = true;
      $("path-sides").textContent = "";
      $("path-evidence").textContent = "";
      more.hidden = true;
      const path = compare ? `connection-pair?target=${encodeURIComponent(peername)}` : "connections";
      try {
        snapshot = await api("POST", `${nodeAPIPath(source)}/${path}`, undefined, controller.signal);
        if (!active()) return;
        if (!compare) $("path-time").textContent = connectionTime(snapshot.collected_at);
        render();
      } catch (err) {
        if (!active()) return;
        $("path-count").textContent = "查询失败";
        list.textContent = err.message;
      } finally {
        refresh.disabled = false;
      }
    }
    input.focus();
    refresh.addEventListener("click", () => { load(); operations?.refresh(); });
    $("path-local")?.addEventListener("click", () => openConnections(source, source, false));
    $("path-remote")?.addEventListener("click", () => openConnections(peername, peername, false));
    $("path-observer")?.addEventListener("change", event => openConnections(peername, event.target.value, true));
    $("path-target")?.addEventListener("change", event => openConnections(event.target.value, source, true));
    load();
  }

  const pathActionLabels = {
    probe: "只探测 QUIC", optimize: "优化新流", restore: "恢复默认", resume_auto: "恢复自动选优"
  };
  const pathReasonLabels = {
    off: "关闭自动选优", observe: "观察模式，后台不主动拨号", auto: "自动选优",
    disabled: "未启用主动路径操作", denied: "身份或策略未授权", unsupported: "本机或对端未启用隔离 QUIC",
    no_candidate: "没有符合条件的候选地址", no_baseline: "没有已验证的普通基线连接",
    no_recent_business: "该连接最近没有已接通的出站业务", baseline_inactive: "基线当前没有可比较的出站业务",
    backoff: "拨号退避中", cooldown: "测量冷却中", rate_limited: "达到频率上限", busy: "已有任务运行",
    draining: "受管连接正在排空", debounce: "等待触发条件稳定", waiting: "等待触发条件稳定",
    relay_wait: "等待原生 DCUtR", paused: "此节点的自动选优已暂停", healthy_quic: "已有健康 QUIC 业务路径",
    ready: "可以操作", idle: "暂无操作", pending: "已排队", queued: "已排队", probing: "探测中", running: "执行中",
    verifying: "验证中", measuring: "测量中",
    eligible: "符合自动触发条件", would_probe: "符合自动触发条件", skipped: "已跳过",
    timeout: "超时", cancelled: "已取消", stale: "连接或候选已更新", failed: "失败",
    identity_failed: "身份核验失败", baseline_failed: "基线测量失败", sample_failed: "未取得足够的有效测量样本",
    insufficient_samples: "有效样本不足", resource_limit: "已达到资源上限", closed: "连接已关闭", dial_failed: "拨号失败",
    unsafe_route: "无法确认目标绕过 VPN TUN", black_hole: "QUIC 地址受黑洞检测抑制",
    path_error: "首选连接无法开流", receiver_disabled: "对端已关闭路径接收能力", inactive: "首选连接已空闲释放",
    quality_regression: "首选连接质量持续下降", health_failed: "首选连接健康检查连续失败",
    verified: "候选可达，探测完成", kept: "候选可达，保持原路径",
    preferred: "已设为新流首选", used: "新业务流已命中", reverted: "已回退到原生选路",
    quality: "两个窗口的收益未达到切换标准", restored: "已恢复默认", resumed: "已恢复自动选优"
  };

  function pathReason(reason) {
    return labelFor(pathReasonLabels, reason, "—");
  }

  function pathMeasurements(label, windows) {
    if (!Array.isArray(windows) || !windows.some(window => Array.isArray(window) && window.length)) return "";
    return `<div><strong>${label}</strong><ol class="path-samples">${windows.map(window =>
      `<li>${(window || []).map(ms => Number.isFinite(ms) ? ms.toFixed(2) + " ms" : "—").join(" / ") || "无有效样本"}</li>`
    ).join("")}</ol></div>`;
  }

  function renderPathTask(task) {
    const summary = [
      labelFor(pathActionLabels, task.action, "路径评估"),
      task.source === "auto" ? "自动" : task.source === "manual" ? "手动" : "",
      pathReason(task.status)
    ].filter(Boolean);
    const fields = [["任务号", task.id]];
    if (task.started_at) fields.push(["开始", connectionTime(task.started_at)]);
    if (task.finished_at) fields.push(["结束", connectionTime(task.finished_at)]);
    if (task.reason && task.reason !== task.status) fields.push(["原因", pathReason(task.reason)]);
    if (task.baseline_ref) fields.push(["基线连接", task.baseline_ref]);
    if (task.candidate_ref) fields.push(["候选连接", task.candidate_ref]);
    if (task.candidate_source) fields.push(["候选来源", pathCandidateSource(task.candidate_source)]);
    if (task.handshake_ms > 0) fields.push(["握手耗时", Number(task.handshake_ms).toFixed(2) + " ms"]);
    if (task.used_at) fields.push(["首条已接通新业务", connectionTime(task.used_at)]);
    if (task.draining) fields.push(["排空连接", task.draining]);
    return `<details class="connection-row path-task">
      <summary>${summary.map(escapeHtml).join(" · ")}</summary>
      ${connectionFields(fields)}
      ${task.baseline_ms?.some(window => window?.length) || task.candidate_ms?.some(window => window?.length)
        ? `<div class="path-test-windows">${pathMeasurements("基线 RTT", task.baseline_ms)}
          ${pathMeasurements("候选 RTT", task.candidate_ms)}</div>` : ""}
    </details>`;
  }

  function pathCandidateSource(source) {
    return source === "registry" ? "签名公告" : labelFor(sourceLabels, source);
  }

  function renderPathStatus(status, busy, selected) {
    const fields = [
      ["本机自动模式", pathReason(status.mode || "off")],
      ["主动操作", status.enabled ? "已开启" : "已关闭"], ["接收能力", status.accept ? "已开启" : "已关闭"],
      ["隔离 QUIC", status.supported ? "支持" : "当前构建不支持"],
      ["排空连接", status.draining ?? 0]
    ];
    if (status.paused) fields.push(["节点自动选优", "已暂停"]);
    if (status.reason) fields.push(["当前状态", pathReason(status.reason)]);
    if (status.preferred_ref) {
      fields.push(["新流首选", status.preferred_ref], ["实际命中", status.used ? "已有新业务流实际接通" : "等待首条新业务流"]);
    } else {
      fields.push(["新流首选", "原生选路"]);
    }
    if (status.last_reason) fields.push(["上次决策", status.mode === "observe" && status.last_reason === "ready"
      ? "符合自动触发条件" : pathReason(status.last_reason)]);
    if (status.next_allowed) fields.push(["下次允许时间", connectionTime(status.next_allowed)]);
    if (status.last_fallback) fields.push(["最后回退原因", pathReason(status.last_fallback)]);
    const baselines = status.baselines || [];
    const baseline = baselines.find(b => b.conn_ref === selected) || baselines[0];
    const baselineReason = baseline?.reason || (baseline?.can_probe && !baseline.can_optimize ? "no_recent_business" : "");
    const btn = (action, ref, enabled) => `<button type="button" class="btn btn-sm" data-path-action="${action}" data-path-ref="${escapeHtml(ref || "")}"${enabled && ref && !busy ? "" : " disabled"}>${pathActionLabels[action]}</button>`;
    const hasActions = baseline || status.restore_ref;
    return `${connectionFields(fields)}
      ${baseline ? `
        <label class="path-baseline">基线连接
          <select class="input" id="path-baseline">
            ${baselines.map(b => `<option value="${escapeHtml(b.conn_ref)}"${b === baseline ? " selected" : ""}>${escapeHtml([b.transport, b.direction === "Inbound" ? "入站" : b.direction === "Outbound" ? "出站" : b.direction, b.conn_ref].filter(Boolean).join(" · "))}</option>`).join("")}
          </select>
        </label>
        <p class="path-detail-note">当前 ${escapeHtml(baseline.streams || 0)} 条流 · 候选 ${escapeHtml(baseline.candidates || 0)} 条${(baseline.sources || []).length
          ? " · " + baseline.sources.map(source => escapeHtml(pathCandidateSource(source))).join("、") : ""}
          ${baselineReason ? " · " + escapeHtml(pathReason(baselineReason)) : ""}</p>` : ""}
      ${hasActions ? `<div class="path-operation-buttons">
        ${baseline ? btn("probe", baseline.ref, baseline.can_probe) + btn("optimize", baseline.ref, baseline.can_optimize) : ""}
        ${status.restore_ref && (status.preferred_ref || (!status.paused && status.mode === "auto"))
          ? btn("restore", status.restore_ref, true) : ""}
        ${status.restore_ref && status.paused ? btn("resume_auto", status.restore_ref, true) : ""}
      </div>` : ""}`;
  }

  function mountPathOperations(peername, signal) {
    const section = $("path-operations");
    const body = $("path-operation-body");
    body.innerHTML = `<p id="path-operation-message" class="path-detail-note" role="status"></p>
      <div id="path-operation-status"></div>
      <div class="path-history-heading"><h4>本机任务历史</h4><button type="button" class="btn btn-sm" id="path-history-refresh">刷新状态与历史</button></div>
      <div id="path-history"></div>`;
    const message = $("path-operation-message");
    const statusPanel = $("path-operation-status");
    const history = $("path-history");
    const base = nodeAPIPath(peername);
    let status;
    let selected;
    let running = false;
    let loading = false;
    let requestedAgain = false;
    let pollTimer;
    let retry;
    let renderedStatus;
    let renderedTasks;
    let watches = 0;

    function active() { return section.open && !signal.aborted; }
    function schedule() {
      clearTimeout(pollTimer);
      if (active() && watches < 20) {
        watches++;
        pollTimer = setTimeout(refresh, 1500);
      }
    }
    function reload() {
      watches = 0;
      return refresh();
    }
    function renderStatus() {
      const content = status ? renderPathStatus(status, running, selected) : "";
      if (content === renderedStatus) return;
      renderedStatus = content;
      const hadFocus = document.activeElement?.id === "path-baseline";
      statusPanel.innerHTML = content;
      if (hadFocus) $("path-baseline")?.focus();
      $("path-baseline")?.addEventListener("change", event => {
        selected = event.target.value;
        renderStatus();
      });
    }
    async function refresh() {
      if (!active()) return;
      if (loading) {
        requestedAgain = true;
        return;
      }
      loading = true;
      clearTimeout(pollTimer);
      try {
        const [stateResult, historyResult] = await Promise.allSettled([
          api("GET", base + "/path-status", undefined, signal),
          api("GET", base + "/path-history", undefined, signal)
        ]);
        if (!active()) return;
        if (stateResult.status === "fulfilled") {
          status = stateResult.value;
          if (!status?.baselines?.some(b => b.conn_ref === selected)) selected = status?.baselines?.[0]?.conn_ref;
          renderStatus();
        } else {
          status = null;
          renderStatus();
          statusPanel.textContent = stateResult.reason.message;
          renderedStatus = undefined;
        }
        if (historyResult.status === "fulfilled") {
          const tasks = historyResult.value || [];
          const content = tasks.length ? tasks.map(renderPathTask).join("") : "<p>暂无任务记录。</p>";
          if (content !== renderedTasks) {
            renderedTasks = content;
            const expanded = new Set([...history.querySelectorAll(".path-task[open]")].map(el => el.dataset.task));
            history.innerHTML = content;
            history.querySelectorAll(".path-task").forEach((el, i) => {
              el.dataset.task = tasks[i].id;
              el.open = expanded.has(tasks[i].id);
            });
          }
          const pending = tasks.some(task => !task.finished_at && ["queued", "running", "probing", "verifying", "measuring", "pending"].includes(task.status));
          if (pending || (status?.preferred_ref && !status.used)) schedule();
        } else {
          history.textContent = historyResult.reason.message;
          renderedTasks = undefined;
        }
      } finally {
        loading = false;
        if (requestedAgain) {
          requestedAgain = false;
          refresh();
        }
      }
    }

    body.addEventListener("click", async event => {
      const btn = event.target.closest("[data-path-action]");
      if (!btn || btn.disabled || running || !active()) return;
      const { pathAction: action, pathRef: ref } = btn.dataset;
      if (!ref || !Object.hasOwn(pathActionLabels, action)) return;
      if (!retry || retry.action !== action || retry.ref !== ref) {
        const nonce = crypto.getRandomValues(new Uint8Array(16));
        retry = { action, ref, request_id: [...nonce].map(n => n.toString(16).padStart(2, "0")).join("") };
      }
      running = true;
      renderStatus();
      message.textContent = "正在提交路径操作…";
      try {
        const task = await api("POST", base + "/path-actions", retry, signal);
        retry = null;
        if (active()) message.textContent = `${pathReason(task.status)} · 任务 ${task.id}`;
      } catch (err) {
        if (err.status) retry = null;
        if (active()) message.textContent = err.message;
      } finally {
        running = false;
        if (active()) {
          renderStatus();
          reload();
        }
      }
    });
    $("path-history-refresh").addEventListener("click", reload);
    section.addEventListener("toggle", () => {
      if (active()) reload();
      else clearTimeout(pollTimer);
    });
    signal.addEventListener("abort", () => clearTimeout(pollTimer), { once: true });
    return { refresh: reload };
  }

  async function openNodeDrawer(peername) {
    const n = state.nodes.find(x => x.peername === peername);
    if (!n) return;
    stopConnectionView();

    const dotCls = n.status === "online" ? "online" : n.status === "revoked" ? "revoked" : "offline";
    const titleLabel = n.display_name || n.peername;
    $("drawer-node-title").innerHTML = `
      <span style="display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap">
        <span class="dot ${dotCls}"></span>
        <span>${escapeHtml(titleLabel)}</span>
        ${n.display_name ? `<span class="tag mono">${escapeHtml(n.peername)}</span>` : ""}
        ${(n.groups || []).map(g => `<span class="tag">${escapeHtml(g)}</span>`).join("")}
        ${n.pending_renew ? `<span class="tag amber">待重签</span>` : ""}
      </span>
    `;

    const remoteAddrText = (n.remote_addrs && n.remote_addrs.length) ? n.remote_addrs.join("\n") : "-";
    const hostOs = [n.hostname, n.os].filter(Boolean).join(" · ") || "-";
    const canEditYaml = !!(state.overview && state.overview.capabilities.has_config_dir);
    const canRevoke = state.enroll.enabled && !n.is_local && n.enrolled && n.status !== "revoked";

    let yamlPreview = "# 暂无独立下发配置";
    if (!n.is_local && n.has_config && canEditYaml) {
      yamlPreview = "加载中…";
    }

    $("drawer-node-body").scrollTop = 0;
    $("drawer-node-body").innerHTML = `
      <div class="node-path-actions">${connectionButton(n)}</div>
      <div class="kv-list" style="padding:0 0 14px">
        <div class="kv-row"><span class="kv-key">显示名称</span><span class="kv-val">${escapeHtml(n.display_name || "-")}</span></div>
        <div class="kv-row"><span class="kv-key">PeerName</span><span class="kv-val">${escapeHtml(n.peername || "-")}</span></div>
        <div class="kv-row"><span class="kv-key">PeerID</span><span class="kv-val">${escapeHtml(n.peerid || "-")}</span></div>
        <div class="kv-row"><span class="kv-key">客户端版本</span><span class="kv-val">${escapeHtml(n.version || "-")}</span></div>
        <div class="kv-row"><span class="kv-key">主机 / 系统</span><span class="kv-val">${escapeHtml(hostOs)}</span></div>
        <div class="kv-row"><span class="kv-key">本机连接路径</span><span class="kv-val">${escapeHtml(n.conn_summary || "-")}</span></div>
        ${n.status === "online" || n.status === "offline" ? `<div class="kv-row"><span class="kv-key">${n.status === "online" ? "在线时长" : "离线时长"}</span><span class="kv-val" title="${escapeHtml(n.status_since ? formatDateTime(n.status_since) : "")}">${escapeHtml(formatPresence(n))}</span></div>` : ""}
        <div class="kv-row"><span class="kv-key">${n.is_local ? "本机地址" : n.conns?.length ? "连接地址" : "注册地址"}</span><span class="kv-val node-addrs">${escapeHtml(remoteAddrText)}</span></div>
        <div class="kv-row"><span class="kv-key">证书序列号</span><span class="kv-val">${escapeHtml(n.serial || "-")}</span></div>
        <div class="kv-row"><span class="kv-key">证书有效期</span><span class="kv-val">${escapeHtml(formatCertExpiry(n))}${n.not_after ? " (" + escapeHtml(formatDateTime(n.not_after)) + ")" : ""}</span></div>
      </div>
      ${!n.is_local && canEditYaml ? `
        <div style="font-size:12px;font-weight:600;color:var(--ink-2);margin:6px 0">当前下发配置 (${escapeHtml(n.peername)}.yml)</div>
        <div class="code-box" id="drawer-yaml-preview" style="max-height:240px;overflow:auto">${escapeHtml(yamlPreview)}</div>
      ` : ""}
    `;

    const peerAttr = escapeHtml(n.peername);
    $("drawer-node-foot").innerHTML = `
      ${canRevoke ? `<button type="button" class="btn btn-danger" data-drawer-action="revoke" data-peer="${peerAttr}">吊销证书</button>` : ""}
      <button type="button" class="btn" data-drawer-action="edit-node" data-peer="${peerAttr}">编辑名称/分组</button>
      ${!n.is_local && n.status !== "revoked" && canEditYaml
        ? `<button type="button" class="btn btn-primary" data-drawer-action="edit-yaml" data-peer="${peerAttr}">编辑 YAML 配置 →</button>`
        : `<button type="button" class="btn" data-close="node-drawer-backdrop">关闭</button>`}
    `;

    const reqSeq = ++state.drawerReqSeq;
    openBackdrop("node-drawer-backdrop");

    if (!n.is_local && n.has_config && canEditYaml) {
      try {
        const res = await api("GET", `/api/v1/configs/node/${encodeURIComponent(n.peername)}`);
        if (state.drawerReqSeq !== reqSeq) return;
        const box = $("drawer-yaml-preview");
        if (box) box.textContent = res.content || "# 空配置文件";
      } catch (err) {
        if (state.drawerReqSeq !== reqSeq) return;
        const box = $("drawer-yaml-preview");
        if (box) box.textContent = "# 读取失败: " + err.message;
      }
    }
  }

  async function openNodeYaml(peername) {
    const k = fileKey("node", peername);
    const exists = (state.configs.nodes || []).some(item => item.name === peername);
    if (exists) {
      await selectFile("node", peername);
    } else {
      state.loadedFiles[k] = {
        scope: "node",
        name: peername,
        path_label: peername + ".yml",
        readonly: false,
        content: `# config_dir/${peername}.yml\n# 可按需配置 resources / ftun / socks5 / vpn\n`,
        isNew: true
      };
      state.drafts[k] = state.loadedFiles[k].content;
      state.activeFileKey = k;
    }
    switchTab("configs");
  }

  // ─── Render Enroll ────────────────────────────────────────────────────────
  function renderEnroll() {
    const enabled = !!state.enroll.enabled;
    $("enroll-disabled-banner").classList.toggle("hidden", enabled);
    $("enroll-content").classList.toggle("hidden", !enabled);
    $("enroll-head-actions").classList.toggle("hidden", !enabled);
    if (!enabled) return;

    const pending = state.enroll.pending || [];
    const pBody = $("pending-tbody");
    if (!pending.length) {
      pBody.innerHTML = `<tr><td colspan="6" class="empty-row">当前没有待审批的入网请求</td></tr>`;
    } else {
      pBody.innerHTML = pending.map(p => {
        const idAttr = escapeHtml(p.id);
        const hostOs = [p.hostname, p.os].filter(Boolean).join(" · ") || "-";
        return `
          <tr>
            <td><span class="code-pill">${escapeHtml(p.code)}</span></td>
            <td>
              <strong>${escapeHtml(p.peername)}</strong>
              ${p.conflict ? `<div class="conflict-note">⚠ ${escapeHtml(p.conflict)}</div>` : ""}
            </td>
            <td class="mono" style="font-size:12.5px;color:var(--ink-2)">${escapeHtml(hostOs)}</td>
            <td class="mono" style="font-size:12.5px;color:var(--ink-2)">${escapeHtml(p.remote || "-")}</td>
            <td class="mono" style="font-size:12.5px;color:var(--ink-3)">${escapeHtml(formatRelativeAge(p.created_at))}</td>
            <td>
              <div class="row-actions">
                <button type="button" class="btn btn-sm ${p.conflict ? "" : "btn-primary"}" data-enroll-action="approve" data-id="${idAttr}">
                  ${p.conflict ? "⚠ 覆盖批准" : "批准"}
                </button>
                <button type="button" class="btn btn-sm btn-ghost" data-enroll-action="reject" data-id="${idAttr}">拒绝</button>
              </div>
            </td>
          </tr>
        `;
      }).join("");
    }

    const keys = state.enroll.authkeys || [];
    const kBody = $("authkeys-tbody");
    if (!keys.length) {
      kBody.innerHTML = `<tr><td colspan="7" class="empty-row">暂无预授权密钥</td></tr>`;
    } else {
      kBody.innerHTML = keys.map(k => `
        <tr>
          <td class="mono" style="font-weight:600">${escapeHtml(k.id)}</td>
          <td>${(k.groups || []).map(g => `<span class="tag">${escapeHtml(g)}</span>`).join("") || `<span class="tag">default</span>`}</td>
          <td><span class="tag ${k.reusable ? "accent" : ""}">${k.reusable ? "可复用" : "一次性"}</span></td>
          <td class="mono">${escapeHtml(k.uses)}</td>
          <td class="mono" style="font-size:12.5px;color:var(--ink-2)">${escapeHtml(formatDateTime(k.expires_at))}</td>
          <td style="color:var(--ink-2)">${escapeHtml(k.description || "-")}</td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn btn-sm btn-danger" data-enroll-action="delete-key" data-id="${escapeHtml(k.id)}">删除</button>
            </div>
          </td>
        </tr>
      `).join("");
    }

    const revoked = state.enroll.revoked || [];
    const rBody = $("revoked-tbody");
    if (!revoked.length) {
      rBody.innerHTML = `<tr><td colspan="4" class="empty-row">暂无已吊销证书</td></tr>`;
    } else {
      rBody.innerHTML = revoked.map(r => `
        <tr>
          <td>
            <strong>${escapeHtml(r.peername || "-")}</strong>
            ${r.reason === "group-change" ? ` <span class="tag amber">变更分组</span>` : ""}
          </td>
          <td class="mono" style="font-size:12.5px;color:var(--ink-2)">${escapeHtml(r.serial)}</td>
          <td class="mono" style="font-size:12.5px;color:var(--ink-2)">${escapeHtml(formatDateTime(r.revoked_at))}</td>
          <td class="mono" style="font-size:12.5px;color:var(--ink-3)">${escapeHtml(formatDateTime(r.not_after))}</td>
        </tr>
      `).join("");
    }
  }

  function renderGroupChips(containerId, defaultSelected) {
    const container = $(containerId);
    const set = new Set(getAvailableGroups());
    (defaultSelected || []).forEach(g => g && set.add(g));
    const groups = [...set].sort();
    const defaults = new Set(defaultSelected || []);
    container.innerHTML = groups.map(g => `
      <button type="button" class="group-chip ${defaults.has(g) ? "selected" : ""}" data-group="${escapeHtml(g)}">${escapeHtml(g)}</button>
    `).join("");
  }

  function sameStringArray(a, b) {
    const la = [...new Set((a || []).map(x => String(x).trim()).filter(Boolean))].sort();
    const lb = [...new Set((b || []).map(x => String(x).trim()).filter(Boolean))].sort();
    if (la.length !== lb.length) return false;
    return la.every((v, i) => v === lb[i]);
  }

  function collectSelectedGroups(containerId, extraInputId) {
    const set = new Set();
    document.querySelectorAll(`#${containerId} .group-chip.selected`).forEach(el => {
      if (el.dataset.group) set.add(el.dataset.group);
    });
    const extra = $(extraInputId).value.trim();
    if (extra) {
      extra.split(",").map(s => s.trim()).filter(Boolean).forEach(g => set.add(g));
    }
    return [...set];
  }

  function openApproveModal(id) {
    const p = (state.enroll.pending || []).find(x => x.id === id);
    if (!p) return;
    state.pendingApproveId = id;
    $("approve-modal-title").textContent = `批准 ${p.peername} (${p.code})`;

    const conflictBox = $("approve-conflict-box");
    const forceWrap = $("approve-force-wrap");
    const forceCheck = $("approve-force-check");
    if (p.conflict) {
      conflictBox.textContent = "⚠ " + p.conflict;
      conflictBox.classList.remove("hidden");
      forceWrap.classList.remove("hidden");
      forceCheck.checked = false;
    } else {
      conflictBox.classList.add("hidden");
      forceWrap.classList.add("hidden");
      forceCheck.checked = false;
    }

    const defaults = (state.enroll.default_groups && state.enroll.default_groups.length)
      ? state.enroll.default_groups
      : (state.overview && state.overview.groups ? state.overview.groups.slice(0, 1) : []);
    renderGroupChips("approve-group-chips", defaults);
    $("approve-extra-groups").value = "";
    updateApproveTemplateHint();
    openBackdrop("approve-modal-backdrop");
  }

  function updateApproveTemplateHint() {
    const selected = collectSelectedGroups("approve-group-chips", "approve-extra-groups");
    const groupNames = new Set((state.configs.groups || []).map(g => g.name));
    const firstWithTpl = selected.find(g => groupNames.has(g));
    const hint = $("approve-template-hint");
    if (firstWithTpl) {
      hint.textContent = `✓ 将自动复制模板 _groups/${firstWithTpl}.yml 初始化该节点配置`;
    } else {
      hint.textContent = "未匹配到分组模板，批准后可在「配置编辑」创建 YAML";
    }
  }

  async function confirmApprove() {
    const p = (state.enroll.pending || []).find(x => x.id === state.pendingApproveId);
    if (!p) return;
    const force = $("approve-force-check").checked;
    if (p.conflict && !force) {
      showToast("存在同名节点冲突，请先勾选 --force");
      return;
    }
    const groups = collectSelectedGroups("approve-group-chips", "approve-extra-groups");
    const btn = $("btn-confirm-approve");
    btn.disabled = true;
    try {
      await api("POST", "/api/v1/enroll/approve", { ref: p.id, groups, force });
      closeBackdrop("approve-modal-backdrop");
      showToast(`已批准 ${p.peername}`);
      await refreshAll(false);
    } catch (err) {
      showToast("批准失败: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function rejectPending(id) {
    const p = (state.enroll.pending || []).find(x => x.id === id);
    if (!p) return;
    try {
      await api("POST", "/api/v1/enroll/reject", { ref: id, reason: "rejected via web ui" });
      showToast(`已拒绝 ${p.peername}`);
      await refreshAll(false);
    } catch (err) {
      showToast("拒绝失败: " + err.message);
    }
  }

  async function deleteAuthKey(id) {
    try {
      await api("DELETE", `/api/v1/enroll/authkeys/${encodeURIComponent(id)}`);
      showToast(`已删除预授权密钥 ${id}`);
      await refreshAll(false);
    } catch (err) {
      showToast("删除失败: " + err.message);
    }
  }

  // ─── Join Command Modal ───────────────────────────────────────────────────
  function openJoinModal() {
    if (!state.enroll.enabled) {
      showToast("当前节点未启用 enroll_server");
      return;
    }
    updateJoinCmd();
    openBackdrop("join-modal-backdrop");
  }

  function updateJoinCmd() {
    const name = $("join-name-input").value.trim();
    const dir = $("join-dir-input").value.trim() || "/etc/pnet";
    const tok = state.enroll.join_token || "";
    const nameFlag = name ? ` --name ${shellQuoteSafe(name)}` : "";
    const dirFlag = ` --dir ${shellQuoteSafe(dir)}`;
    $("join-cmd-preview").textContent = `sudo pnet join${dirFlag}${nameFlag} \\\n  '${tok}'`;
  }

  function shellQuoteSafe(s) {
    if (/^[a-zA-Z0-9_./:-]+$/.test(s)) return s;
    return "'" + s.replace(/'/g, "'\\''") + "'";
  }

  // ─── AuthKey Create Modal ─────────────────────────────────────────────────
  function openAuthKeyModal() {
    $("authkey-form-body").classList.remove("hidden");
    $("authkey-result-body").classList.add("hidden");
    $("authkey-desc").value = "";
    $("authkey-extra-groups").value = "";
    $("authkey-reusable").checked = true;
    $("authkey-modal-foot").innerHTML = `
      <button type="button" class="btn" data-close="authkey-modal-backdrop">取消</button>
      <button type="button" class="btn btn-primary" id="btn-create-authkey">生成密钥</button>
    `;
    const defaults = (state.enroll.default_groups && state.enroll.default_groups.length)
      ? state.enroll.default_groups
      : (state.overview && state.overview.groups ? state.overview.groups.slice(0, 1) : []);
    renderGroupChips("authkey-group-chips", defaults);
    openBackdrop("authkey-modal-backdrop");
  }

  async function submitCreateAuthKey() {
    const groups = collectSelectedGroups("authkey-group-chips", "authkey-extra-groups");
    const ttl = $("authkey-ttl").value;
    const description = $("authkey-desc").value.trim();
    const reusable = $("authkey-reusable").checked;
    const btn = $("btn-create-authkey");
    if (btn) btn.disabled = true;
    try {
      const res = await api("POST", "/api/v1/enroll/authkeys", { groups, reusable, ttl, description });
      const cmd = `sudo pnet join --dir /etc/pnet '${res.token}'`;
      $("authkey-form-body").classList.add("hidden");
      $("authkey-result-body").classList.remove("hidden");
      $("authkey-result-cmd").textContent = cmd;
      $("authkey-result-key").textContent = res.key;
      $("authkey-modal-foot").innerHTML = `
        <button type="button" class="btn" data-close="authkey-modal-backdrop">完成</button>
        <button type="button" class="btn btn-primary" id="btn-copy-authkey-cmd">复制 Join 命令</button>
      `;
      await refreshAll(false);
    } catch (err) {
      showToast("生成密钥失败: " + err.message);
      if (btn) btn.disabled = false;
    }
  }

  // ─── Edit Node Modal (Display Name & Groups) ─────────────────────────────
  function canEditNodeGroups(n) {
    return !!(n && state.enroll.enabled && !n.is_local && n.enrolled && n.status !== "revoked");
  }

  function editNodeDisabledReason(n) {
    if (!state.enroll.enabled) return "当前节点未启用 enroll_server，仅可修改显示名称。";
    if (n.is_local) return "控制节点自身证书不通过 enroll_server 在线调整分组，仅可修改显示名称。";
    if (n.status === "revoked") return "已吊销节点无法在线修改证书分组，仅可调整显示名称。";
    return "该节点为离线签发证书（非 enroll_server 纳管），仅可通过 _acl.yml 分配逻辑组或重新签发证书。";
  }

  function openEditNodeModal(peername) {
    const n = state.nodes.find(x => x.peername === peername);
    if (!n) return;
    state.editingNodePeer = peername;
    $("edit-node-modal-title").textContent = `编辑节点 · ${n.peername}`;
    const nameInput = $("edit-node-display-name");
    nameInput.value = n.display_name || "";
    nameInput.placeholder = n.peername;

    const editable = canEditNodeGroups(n);
    $("edit-node-cert-peername-section").classList.toggle("hidden", !editable);
    const certPeerInput = $("edit-node-cert-peername");
    certPeerInput.value = n.peername;
    certPeerInput.disabled = !editable;
    $("edit-node-groups-section").classList.toggle("hidden", !editable);
    const hint = $("edit-node-groups-disabled-hint");
    hint.classList.toggle("hidden", editable);
    if (editable) {
      renderGroupChips("edit-node-group-chips", n.groups || []);
      $("edit-node-extra-groups").value = "";
    } else {
      hint.textContent = editNodeDisabledReason(n);
    }
    openBackdrop("edit-node-modal-backdrop");
  }

  async function confirmEditNode() {
    const peername = state.editingNodePeer;
    const n = state.nodes.find(x => x.peername === peername);
    if (!n) return;

    const newDisplayName = $("edit-node-display-name").value.trim();
    const oldDisplayName = (n.display_name || "").trim();
    const displayNameChanged = newDisplayName !== oldDisplayName;

    const editable = canEditNodeGroups(n);
    const newCertPeer = editable ? $("edit-node-cert-peername").value.trim() : n.peername;
    const certPeerChanged = editable && newCertPeer !== "" && newCertPeer !== n.peername;

    const newGroups = editable ? collectSelectedGroups("edit-node-group-chips", "edit-node-extra-groups") : [];
    const groupsChanged = editable && !sameStringArray(n.groups || [], newGroups);

    if (editable && groupsChanged && newGroups.length === 0) {
      showToast("请至少保留一个分组");
      return;
    }
    if (!displayNameChanged && !certPeerChanged && !groupsChanged) {
      closeBackdrop("edit-node-modal-backdrop");
      showToast("无变更");
      return;
    }

    const btn = $("btn-confirm-edit-node");
    btn.disabled = true;
    let updatedDisplayName = false;
    let renamedPeer = null;
    let groupsPeer = peername;
    try {
      if (certPeerChanged) {
        const rec = await api("PUT", `/api/v1/nodes/${encodeURIComponent(peername)}/peername`, { peername: newCertPeer });
        renamedPeer = rec;
        groupsPeer = rec.peername || newCertPeer;
      }
      if (displayNameChanged) {
        await api("PUT", `/api/v1/nodes/${encodeURIComponent(groupsPeer)}/display-name`, { display_name: newDisplayName });
        updatedDisplayName = true;
      }
      if (groupsChanged) {
        await api("PUT", `/api/v1/nodes/${encodeURIComponent(groupsPeer)}/groups`, { groups: newGroups });
      }
      closeBackdrop("edit-node-modal-backdrop");
      if (renamedPeer && groupsChanged && updatedDisplayName) {
        showToast("已重命名证书 PeerName、显示名称与分组；等待节点自动续签");
      } else if (renamedPeer && groupsChanged) {
        showToast("已重命名证书 PeerName 并更新分组；等待节点自动续签");
      } else if (renamedPeer) {
        showToast(`已将证书 PeerName 改为 ${groupsPeer}；等待节点自动续签`);
      } else if (groupsChanged && updatedDisplayName) {
        showToast("已更新显示名称与分组，旧证书已吊销，等待节点自动续签");
      } else if (groupsChanged) {
        showToast("已更新分组并吊销旧证书，等待节点自动续签");
      } else {
        showToast(newDisplayName ? `已将 ${groupsPeer} 显示名称设为「${newDisplayName}」` : `已清除 ${groupsPeer} 的显示名称`);
      }
      await refreshAll(false);
    } catch (err) {
      if (renamedPeer) {
        state.editingNodePeer = renamedPeer.peername || groupsPeer;
      }
      await refreshAll(false);
      if (renamedPeer && groupsChanged) {
        const refreshed = state.nodes.find(x => x.peername === (renamedPeer.peername || groupsPeer));
        const srvGroups = (refreshed?.groups || renamedPeer.groups || n.groups || []).join(",");
        closeBackdrop("edit-node-modal-backdrop");
        showToast(`部分成功：证书 PeerName 已改为 ${renamedPeer.peername}，但分组未更新（当前分组：${srvGroups}）。${err.message}`);
      } else if (renamedPeer) {
        closeBackdrop("edit-node-modal-backdrop");
        showToast(`证书 PeerName 已改为 ${renamedPeer.peername}，但后续保存失败: ${err.message}`);
      } else {
        showToast((updatedDisplayName ? "显示名称已更新，但其它修改失败: " : "保存失败: ") + err.message);
      }
    } finally {
      btn.disabled = false;
    }
  }

  // ─── Revoke Modal ─────────────────────────────────────────────────────────
  function openRevokeModal(peername) {
    state.revokeTargetPeer = peername;
    const n = state.nodes.find(x => x.peername === peername);
    const aliasNote = n && n.display_name ? `（显示名：<strong>${escapeHtml(n.display_name)}</strong>）` : "";
    const msg = $("revoke-modal-msg");
    msg.innerHTML =
      `确认吊销节点 <strong>${escapeHtml(peername)}</strong>${aliasNote} 的所有未过期证书吗？<br><br>` +
      `<span style="color:var(--ink-2)">操作将签发新的 CRL 并通过 member-sync 广播到全网，立即断开该节点的活跃连接。</span>`;
    openBackdrop("revoke-modal-backdrop");
  }

  async function confirmRevoke() {
    if (!state.revokeTargetPeer) return;
    const peername = state.revokeTargetPeer;
    const btn = $("btn-confirm-revoke");
    btn.disabled = true;
    try {
      await api("POST", "/api/v1/enroll/revoke", { peername });
      closeBackdrop("revoke-modal-backdrop");
      showToast(`已吊销 ${peername} 并广播 CRL`);
      await refreshAll(false);
    } catch (err) {
      showToast("吊销失败: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  // ─── Configs YAML Workspace ───────────────────────────────────────────────
  function renderConfigsNotice() {
    const banner = $("configs-notice-banner");
    if (!state.configs.has_config_dir) {
      banner.textContent = "当前节点未配置 p2p.config_dir，仅支持只读查看控制节点主配置。";
      banner.classList.remove("hidden");
    } else if (!state.configs.has_config_admin) {
      banner.textContent = "当前节点未持有 config-admin 证书角色：编辑的 YAML 会保存到 config_dir，但不会自动推送到远端节点。";
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }
  }

  function renderFileTree() {
    renderConfigsNotice();
    const nodesMap = new Map();
    (state.configs.nodes || []).forEach(item => nodesMap.set(fileKey("node", item.name), { scope: "node", name: item.name, label: item.label, readonly: false }));
    const groupsMap = new Map();
    (state.configs.groups || []).forEach(item => groupsMap.set(fileKey("group", item.name), { scope: "group", name: item.name, label: item.label, readonly: false }));

    // Include newly created unsaved files in the tree.
    Object.entries(state.loadedFiles).forEach(([k, f]) => {
      if (f.scope === "node" && !nodesMap.has(k)) {
        nodesMap.set(k, { scope: "node", name: f.name, label: f.path_label, readonly: false });
      } else if (f.scope === "group" && !groupsMap.has(k)) {
        groupsMap.set(k, { scope: "group", name: f.name, label: f.path_label, readonly: false });
      }
    });

    const aclKey = fileKey("acl", "_acl.yml");
    const hasAclItem = !!state.configs.has_acl || !!state.loadedFiles[aclKey];
    const aclItems = hasAclItem
      ? [{ scope: "acl", name: "_acl.yml", label: "_acl.yml", readonly: false }]
      : [];

    const sections = [
      {
        title: "全局 ACL (config_dir/)",
        addScope: null,
        isACL: true,
        items: aclItems
      },
      {
        title: "节点配置 (config_dir/)",
        addScope: state.configs.has_config_dir ? "node" : null,
        items: [...nodesMap.values()].sort((a, b) => a.name.localeCompare(b.name))
      },
      {
        title: "分组模板 (_groups/)",
        addScope: state.configs.has_config_dir ? "group" : null,
        items: [...groupsMap.values()].sort((a, b) => a.name.localeCompare(b.name))
      },
      {
        title: "控制节点",
        addScope: null,
        items: state.configs.has_control
          ? [{ scope: "control", name: state.configs.control_name || "control", label: (state.configs.control_name || "pnet.yml") + " (只读)", readonly: true }]
          : []
      }
    ];

    $("file-tree").innerHTML = sections.map(sec => `
      <div>
        <div class="tree-group-head">
          <span>${escapeHtml(sec.title)}</span>
          ${sec.addScope ? `<button type="button" class="tree-add" data-new-scope="${escapeHtml(sec.addScope)}">+ 新建</button>` : ""}
        </div>
        ${sec.items.length ? sec.items.map(item => {
          const k = fileKey(item.scope, item.name);
          const loaded = state.loadedFiles[k];
          const isDirty = loaded && state.drafts[k] !== undefined && (loaded.isNew || state.drafts[k] !== loaded.content);
          return `
            <button type="button" class="tree-item ${k === state.activeFileKey ? "active" : ""}" data-select-scope="${escapeHtml(item.scope)}" data-select-name="${escapeHtml(item.name)}">
              <span>${escapeHtml(item.label)}</span>
              ${isDirty ? `<span class="dirty-dot" title="未保存修改"></span>` : (item.readonly ? `<span class="tree-meta">RO</span>` : "")}
            </button>
          `;
        }).join("") : (sec.isACL && state.configs.has_config_dir
          ? `<button type="button" class="tree-item" data-create-acl="1"><span>+ 创建 _acl.yml</span></button>`
          : `<div class="tree-empty">暂无文件</div>`)}
      </div>
    `).join("");
  }

  function createACLDraft() {
    const k = fileKey("acl", "_acl.yml");
    if (!state.loadedFiles[k]) {
      state.loadedFiles[k] = {
        scope: "acl",
        name: "_acl.yml",
        path_label: "_acl.yml",
        readonly: false,
        content: ACL_STARTER_YAML,
        isNew: true
      };
      state.drafts[k] = ACL_STARTER_YAML;
    }
    state.activeFileKey = k;
    renderEditor(true);
    showToast("已创建 _acl.yml 草稿，点击保存写入磁盘并生效");
  }

  function renderSnippetBar(file) {
    const bar = $("snippet-bar");
    if (!bar) return;
    const listEl = bar.querySelector(".snippet-list");
    const hintEl = bar.querySelector(".local-wins-hint");
    if (file && file.scope === "acl") {
      if (listEl) {
        listEl.innerHTML = `
          <span class="snippet-label">插入片段:</span>
          <button type="button" class="snippet-pill" data-snippet="acl-accept">+ accept</button>
          <button type="button" class="snippet-pill" data-snippet="acl-deny">+ deny</button>
          <button type="button" class="snippet-pill" data-snippet="acl-groups">+ groups</button>
        `;
      }
      if (hintEl) {
        hintEl.textContent = "规则顺序: deny → accept → default_policy (same-group / deny)，仅在接收端强制校验";
      }
    } else {
      if (listEl) {
        listEl.innerHTML = `
          <span class="snippet-label">插入片段:</span>
          <button type="button" class="snippet-pill" data-snippet="resource">+ resource</button>
          <button type="button" class="snippet-pill" data-snippet="ftun">+ ftun</button>
          <button type="button" class="snippet-pill" data-snippet="socks5">+ socks5</button>
          <button type="button" class="snippet-pill" data-snippet="vpn-client">+ vpn client</button>
          <button type="button" class="snippet-pill" data-snippet="sni">+ sni_proxy</button>
        `;
      }
      if (hintEl) {
        hintEl.textContent = "合并语义: local-wins（节点本地已启用项优先）";
      }
    }
  }

  async function selectFile(scope, name) {
    const k = fileKey(scope, name);
    if (!state.loadedFiles[k]) {
      try {
        const res = await api("GET", `/api/v1/configs/${encodeURIComponent(scope)}/${encodeURIComponent(name)}`);
        state.loadedFiles[k] = res;
      } catch (err) {
        if (state.activeFileKey === k) {
          state.activeFileKey = null;
          renderEditor();
        }
        showToast("加载配置失败: " + err.message);
        return;
      }
    }
    state.activeFileKey = k;
    renderEditor();
  }

  function renderEditorChrome() {
    renderFileTree();
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    if (!file) return;
    const k = state.activeFileKey;
    const isDirty = state.drafts[k] !== undefined && (file.isNew || state.drafts[k] !== file.content);
    const tag = $("editor-state-tag");
    if (file.readonly) {
      tag.className = "tag";
      tag.textContent = "只读 · 已脱敏";
    } else if (isDirty) {
      tag.className = "tag amber";
      tag.textContent = file.isNew ? "新建未保存" : "未保存修改";
    } else {
      tag.className = "tag green";
      tag.textContent = file.scope === "group" ? "分组模板" : (state.configs.has_config_admin ? "已同步" : "已保存");
    }
    $("btn-reset-yaml").classList.toggle("hidden", !isDirty);
    $("btn-delete-yaml").classList.toggle("hidden", file.readonly || !!file.isNew);
    $("btn-apply-template").classList.toggle("hidden", file.scope !== "group" || !!file.isNew);
  }

  function renderEditor(resetStatus = false) {
    renderFileTree();
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    const ta = $("yaml-textarea");
    if (!file) {
      state.lastRenderedFileKey = null;
      $("editor-filename").textContent = "未选择文件";
      $("editor-state-tag").className = "tag";
      $("editor-state-tag").textContent = "-";
      ta.value = "";
      ta.readOnly = true;
      $("snippet-bar").classList.add("hidden");
      $("btn-save-yaml").disabled = true;
      $("btn-validate-yaml").disabled = true;
      $("btn-reset-yaml").classList.add("hidden");
      $("btn-delete-yaml").classList.add("hidden");
      $("btn-apply-template").classList.add("hidden");
      ta.scrollTop = 0;
      ta.scrollLeft = 0;
      updateGutterAndMetrics();
      setValidateStatus("idle", "请在左侧选择或新建配置文件");
      return;
    }

    const k = state.activeFileKey;
    const switchedFile = state.lastRenderedFileKey !== k;
    let text = state.drafts[k] !== undefined ? state.drafts[k] : file.content;
    let tabConvertedOnOpen = false;
    if (!file.readonly && text.includes("\t")) {
      text = yamlTabsToSpaces(text);
      state.drafts[k] = text;
      tabConvertedOnOpen = true;
    }
    $("editor-filename").textContent = file.path_label;
    if (switchedFile || ta.value !== text) {
      ta.value = text;
    }
    if (switchedFile) {
      ta.scrollTop = 0;
      ta.scrollLeft = 0;
    }
    ta.readOnly = !!file.readonly;
    renderSnippetBar(file);
    $("snippet-bar").classList.toggle("hidden", !!file.readonly);
    $("btn-save-yaml").disabled = !!file.readonly;
    $("btn-save-yaml").textContent = ((file.scope === "node" || file.scope === "acl") && state.configs.has_config_admin) ? "保存并推送" : "保存";
    $("btn-validate-yaml").disabled = !!file.readonly;

    renderEditorChrome();
    updateGutterAndMetrics();
    if (tabConvertedOnOpen) {
      showToast("已将制表符替换为两个空格");
      setValidateStatus("idle", "已将制表符替换为两个空格");
    } else if (switchedFile || resetStatus) {
      setValidateStatus("idle", file.readonly ? "控制节点主配置只读查看（敏感凭据已脱敏）" : "就绪 · Ctrl/Cmd+S 保存 · Ctrl/Cmd+/ 注释");
    }
    state.lastRenderedFileKey = k;
  }

  // ─── Lightweight YAML Syntax Highlighter ──────────────────────────────────
  function splitYAMLInlineComment(val) {
    let quote = null;
    for (let i = 0; i < val.length; i++) {
      const ch = val[i];
      if (quote) {
        if (ch === "\\" && quote === '"') {
          i++;
          continue;
        }
        if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'") {
        quote = ch;
        continue;
      }
      if (ch === "#" && (i === 0 || /\s/.test(val[i - 1]))) {
        return [val.slice(0, i), val.slice(i)];
      }
    }
    return [val, ""];
  }

  function highlightYAMLScalar(raw) {
    const trimmedStart = raw.trimStart();
    if (!trimmedStart) return escapeHtml(raw);
    const lead = escapeHtml(raw.slice(0, raw.length - trimmedStart.length));
    const core = trimmedStart.trimEnd();
    const trail = escapeHtml(trimmedStart.slice(core.length));
    const esc = escapeHtml(core);

    if (/^(?:true|false|null|~|yes|no)$/i.test(core)) {
      return `${lead}<span class="tok-bool">${esc}</span>${trail}`;
    }
    if (/^[&*][A-Za-z0-9_.-]+$/.test(core) || core === "<<") {
      return `${lead}<span class="tok-ref">${esc}</span>${trail}`;
    }
    if (/^(?:\$[^/\s]+\/\S+|@[A-Za-z0-9._-]+|(?:group|peer):[^\s]+)$/.test(core)) {
      return `${lead}<span class="tok-ref">${esc}</span>${trail}`;
    }
    if (/^-?(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?(?:ms|s|m|h|d)?)$/.test(core) ||
        /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2}|:\d{1,5})?$/.test(core)) {
      return `${lead}<span class="tok-number">${esc}</span>${trail}`;
    }
    if (/^[|>][+-]?\d*$/.test(core)) {
      return `${lead}<span class="tok-punct">${esc}</span>${trail}`;
    }
    return `${lead}<span class="tok-string">${esc}</span>${trail}`;
  }

  function highlightYAMLValue(val) {
    if (!val) return "";
    const [code, comment] = splitYAMLInlineComment(val);
    let out = "";
    let i = 0;
    let buf = "";
    const flushBuf = () => {
      if (!buf) return;
      out += highlightYAMLScalar(buf);
      buf = "";
    };
    while (i < code.length) {
      const ch = code[i];
      if (ch === '"' || ch === "'") {
        flushBuf();
        const quote = ch;
        let j = i + 1;
        while (j < code.length) {
          if (quote === '"' && code[j] === "\\") {
            j += 2;
            continue;
          }
          if (code[j] === quote) {
            j++;
            break;
          }
          j++;
        }
        out += `<span class="tok-string">${escapeHtml(code.slice(i, j))}</span>`;
        i = j;
        continue;
      }
      if (ch === "[" || ch === "]" || ch === "{" || ch === "}" || ch === ",") {
        flushBuf();
        out += `<span class="tok-punct">${escapeHtml(ch)}</span>`;
        i++;
        continue;
      }
      buf += ch;
      i++;
    }
    flushBuf();
    if (comment) {
      out += `<span class="tok-comment">${escapeHtml(comment)}</span>`;
    }
    return out;
  }

  function highlightYAMLLine(line) {
    if (!line) return "";
    if (/^\s*#/.test(line)) {
      return `<span class="tok-comment">${escapeHtml(line)}</span>`;
    }
    if (/^\s*(?:---|\.\.\.)(?:\s|$)/.test(line)) {
      return `<span class="tok-punct">${escapeHtml(line)}</span>`;
    }
    let out = "";
    let rest = line;
    const indentMatch = rest.match(/^(\s*)/);
    if (indentMatch && indentMatch[1]) {
      out += escapeHtml(indentMatch[1]);
      rest = rest.slice(indentMatch[1].length);
    }
    while (/^-(?:\s+|$)/.test(rest)) {
      const dm = rest.match(/^(-)(\s*)/);
      out += `<span class="tok-punct">-</span>${escapeHtml(dm[2])}`;
      rest = rest.slice(dm[0].length);
    }
    if (!rest) return out;
    if (rest.startsWith("#")) {
      return out + `<span class="tok-comment">${escapeHtml(rest)}</span>`;
    }
    if (rest.includes(":")) {
      // Quoted mapping key: "key": or 'key':
      const qKeyMatch = rest.match(/^("(?:\\.|[^"\\])*"|'(?:''|[^'])*')(\s*:)(\s.*|$)/);
      if (qKeyMatch) {
        out += `<span class="tok-key">${escapeHtml(qKeyMatch[1])}</span>`;
        out += `<span class="tok-punct">${escapeHtml(qKeyMatch[2])}</span>`;
        out += highlightYAMLValue(qKeyMatch[3]);
        return out;
      }
      // Unquoted mapping key: key: value (colon must be followed by whitespace or EOL).
      // Split trailing spaces before ':' explicitly to avoid overlapping whitespace backtracking.
      const keyMatch = rest.match(/^([^:#\[\]{}"'\s][^:#\[\]{}\n]*?)(:)(\s.*|$)/);
      if (keyMatch) {
        const rawKey = keyMatch[1];
        const trimmedKey = rawKey.trimEnd();
        const wsBeforeColon = rawKey.slice(trimmedKey.length);
        if (!/^https?$/.test(trimmedKey)) {
          out += `<span class="tok-key">${escapeHtml(trimmedKey)}</span>`;
          out += `<span class="tok-punct">${escapeHtml(wsBeforeColon + keyMatch[2])}</span>`;
          out += highlightYAMLValue(keyMatch[3]);
          return out;
        }
      }
    }
    return out + highlightYAMLValue(rest);
  }

  function highlightYAML(text) {
    const src = String(text || "");
    const lines = src.split("\n");
    const html = lines.map(highlightYAMLLine).join("\n");
    return src.endsWith("\n") ? html + " " : html;
  }

  function syncEditorScroll() {
    const ta = $("yaml-textarea");
    if (!ta) return;
    const gutter = $("editor-gutter");
    if (gutter) gutter.scrollTop = ta.scrollTop;
    const hl = $("yaml-highlight");
    if (hl) hl.style.transform = `translate3d(${-ta.scrollLeft}px, ${-ta.scrollTop}px, 0)`;
  }

  function syncEditorHighlight() {
    const ta = $("yaml-textarea");
    const hl = $("yaml-highlight");
    if (!ta || !hl) return;
    hl.innerHTML = highlightYAML(ta.value);
    syncEditorScroll();
  }

  // ─── Editor Text Mutations (Undo-friendly) ────────────────────────────────
  function replaceTextareaRange(ta, start, end, replacement, nextSelStart, nextSelEnd) {
    const prevTop = ta.scrollTop;
    const prevLeft = ta.scrollLeft;
    const orig = ta.value;
    const expected = orig.slice(0, start) + replacement + orig.slice(end);
    ta.focus();
    ta.setSelectionRange(start, end);
    let inserted = false;
    try {
      if (document.execCommand) {
        inserted = replacement === ""
          ? document.execCommand("delete", false)
          : document.execCommand("insertText", false, replacement);
      }
    } catch (_) {
      inserted = false;
    }
    if (ta.value !== expected) {
      if (ta.value === orig && typeof ta.setRangeText === "function") {
        ta.setRangeText(replacement, start, end);
      } else {
        ta.value = expected;
      }
      ta.dispatchEvent(new Event("input"));
    } else if (!inserted) {
      ta.dispatchEvent(new Event("input"));
    }
    ta.setSelectionRange(nextSelStart, nextSelEnd);
    ta.scrollTop = prevTop;
    ta.scrollLeft = prevLeft;
    syncEditorHighlight();
  }

  function ensureYamlEditorNoTabs(ta) {
    if (!ta || ta.readOnly) return false;
    const val = ta.value;
    if (!val.includes("\t")) return false;
    const selStart = ta.selectionStart;
    const selEnd = ta.selectionEnd;
    const converted = yamlTabsToSpaces(val);
    const nextStart = yamlOffsetAfterTabExpansion(val, selStart);
    const nextEnd = selStart === selEnd ? nextStart : yamlOffsetAfterTabExpansion(val, selEnd);
    replaceTextareaRange(ta, 0, val.length, converted, nextStart, nextEnd);
    return true;
  }

  function getSelectedLineBlock(val, selStart, selEnd) {
    const effectiveEnd = (selEnd > selStart && val[selEnd - 1] === "\n") ? selEnd - 1 : selEnd;
    const blockStart = selStart === 0 ? 0 : val.lastIndexOf("\n", selStart - 1) + 1;
    let blockEnd = val.indexOf("\n", effectiveEnd);
    if (blockEnd === -1) blockEnd = val.length;
    return { blockStart, blockEnd };
  }

  // Computes updated [nextStart, nextEnd] given per-line single-point edits
  // { col, delta } where delta > 0 inserts at col and delta < 0 deletes -delta at col.
  function computeBlockSelection(selStart, selEnd, blockStart, blockEnd, lines, edits) {
    const applyLineEdit = (col, edit, isRangeStart) => {
      if (!edit || edit.delta === 0) return 0;
      if (edit.delta > 0) {
        if (isRangeStart && col === 0 && edit.col === 0) return 0;
        return col >= edit.col ? edit.delta : 0;
      }
      const removed = -edit.delta;
      return col > edit.col ? -Math.min(removed, col - edit.col) : 0;
    };

    const firstDelta = applyLineEdit(selStart - blockStart, edits[0], selStart !== selEnd);
    const nextStart = Math.max(blockStart, selStart + firstDelta);
    if (selStart === selEnd) {
      return [nextStart, nextStart];
    }

    let totalDelta = 0;
    let priorDelta = 0;
    let lastLineStart = blockStart;
    for (let i = 0; i < lines.length; i++) {
      const d = edits[i] ? edits[i].delta : 0;
      totalDelta += d;
      if (i < lines.length - 1) {
        priorDelta += d;
        lastLineStart += lines[i].length + 1;
      }
    }

    if (selEnd > blockEnd) {
      // Selection ended at column 0 of the line following the block (right after '\n').
      return [nextStart, Math.max(nextStart, selEnd + totalDelta)];
    }

    const lastEdit = edits[lines.length - 1];
    const endCol = selEnd - lastLineStart;
    let lastDelta = 0;
    if (lastEdit && lastEdit.delta !== 0) {
      if (lastEdit.delta > 0) {
        lastDelta = endCol > lastEdit.col ? lastEdit.delta : 0;
      } else {
        const removed = -lastEdit.delta;
        lastDelta = endCol > lastEdit.col ? -Math.min(removed, endCol - lastEdit.col) : 0;
      }
    }
    return [nextStart, Math.max(nextStart, selEnd + priorDelta + lastDelta)];
  }

  function toggleYAMLComment(ta) {
    if (!ta || ta.readOnly) return;
    const val = ta.value;
    const selStart = ta.selectionStart;
    const selEnd = ta.selectionEnd;
    const { blockStart, blockEnd } = getSelectedLineBlock(val, selStart, selEnd);
    const origBlock = val.slice(blockStart, blockEnd);
    const lines = origBlock.split("\n");
    const nonEmpty = lines.filter((l) => l.trim() !== "");
    const allCommented = nonEmpty.length > 0 && nonEmpty.every((l) => /^\s*#/.test(l));

    const edits = lines.map(() => ({ col: 0, delta: 0 }));
    let newLines;

    if (nonEmpty.length === 0) {
      // Blank line(s): toggle comment on the first line
      newLines = lines.map((l, idx) => {
        if (idx !== 0) return l;
        edits[idx] = { col: 0, delta: 2 };
        return "# " + l;
      });
    } else if (allCommented) {
      newLines = lines.map((l, idx) => {
        const m = l.match(/^(\s*)(# ?)/);
        if (!m) return l;
        const removed = m[2].length;
        const pos = m[1].length;
        edits[idx] = { col: pos, delta: -removed };
        return m[1] + l.slice(pos + removed);
      });
    } else {
      const minIndent = Math.min(...nonEmpty.map((l) => l.match(/^\s*/)[0].length));
      newLines = lines.map((l, idx) => {
        if (l.trim() === "") return l;
        edits[idx] = { col: minIndent, delta: 2 };
        return l.slice(0, minIndent) + "# " + l.slice(minIndent);
      });
    }

    const newBlock = newLines.join("\n");
    if (newBlock === origBlock) return;
    const [nextStart, nextEnd] = computeBlockSelection(selStart, selEnd, blockStart, blockEnd, lines, edits);
    replaceTextareaRange(ta, blockStart, blockEnd, newBlock, nextStart, nextEnd);
  }

  function indentYAMLLines(ta, outdent) {
    if (!ta || ta.readOnly) return;
    const val = ta.value;
    const selStart = ta.selectionStart;
    const selEnd = ta.selectionEnd;
    if (!outdent && selStart === selEnd) {
      replaceTextareaRange(ta, selStart, selEnd, "  ", selStart + 2, selStart + 2);
      return;
    }
    const { blockStart, blockEnd } = getSelectedLineBlock(val, selStart, selEnd);
    const origBlock = val.slice(blockStart, blockEnd);
    const lines = origBlock.split("\n");
    const edits = lines.map(() => ({ col: 0, delta: 0 }));
    const newLines = lines.map((l, idx) => {
      if (outdent) {
        const m = l.match(/^( {1,2}|\t)/);
        if (!m) return l;
        const removed = m[1].length;
        edits[idx] = { col: 0, delta: -removed };
        return l.slice(removed);
      }
      edits[idx] = { col: 0, delta: 2 };
      return "  " + l;
    });
    const newBlock = newLines.join("\n");
    if (newBlock === origBlock) return;
    const [nextStart, nextEnd] = computeBlockSelection(selStart, selEnd, blockStart, blockEnd, lines, edits);
    replaceTextareaRange(ta, blockStart, blockEnd, newBlock, nextStart, nextEnd);
  }

  function updateGutterAndMetrics() {
    const ta = $("yaml-textarea");
    const lines = ta.value.split("\n").length;
    let nums = "";
    for (let i = 1; i <= lines; i++) nums += i + "\n";
    $("editor-gutter").textContent = nums;
    $("editor-metrics").textContent = `${lines} 行 · ${new Blob([ta.value]).size} B`;
    syncEditorHighlight();
  }

  function setValidateStatus(kind, msg) {
    const el = $("validate-status");
    el.className = "validate-status " + kind;
    el.textContent = msg;
  }

  async function validateActiveYaml() {
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    if (!file || file.readonly) return false;
    try {
      const res = await api("POST", "/api/v1/configs/validate", {
        scope: file.scope,
        content: $("yaml-textarea").value
      });
      if (res.valid) {
        const validatorName = file.scope === "acl" ? "config.ValidateACLFile" : "config.ValidateSupplement";
        setValidateStatus("ok", `✓ 校验通过 (${validatorName} OK)`);
        return true;
      }
      setValidateStatus("err", "✗ " + (res.error || "校验失败"));
      return false;
    } catch (err) {
      setValidateStatus("err", "✗ " + err.message);
      return false;
    }
  }

  async function saveActiveYaml() {
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    if (!file || file.readonly) return;
    const content = $("yaml-textarea").value;
    const btn = $("btn-save-yaml");
    btn.disabled = true;
    try {
      const res = await api("PUT", `/api/v1/configs/${encodeURIComponent(file.scope)}/${encodeURIComponent(file.name)}`, { content });
      file.content = content;
      file.isNew = false;
      delete state.drafts[state.activeFileKey];
      renderEditorChrome();
      await refreshAll(false);
      if (res.push_error) {
        setValidateStatus("err", `已保存 ${file.path_label}，但推送失败: ${res.push_error}`);
        showToast("已保存，但推送失败");
      } else if (res.pushed) {
        setValidateStatus("ok", `✓ 已原子写入 ${file.path_label} 并触发 member-sync 推送`);
        showToast(`已保存并推送 ${file.path_label}`);
      } else {
        setValidateStatus("ok", `✓ 已原子写入 ${file.path_label}`);
        showToast(`已保存 ${file.path_label}`);
      }
    } catch (err) {
      setValidateStatus("err", "✗ " + err.message);
      showToast("保存失败: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function openDeleteFileModal() {
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    if (!file || file.readonly || file.isNew) return;
    $("delete-file-msg").innerHTML = `确认删除配置文件 <strong>${escapeHtml(file.path_label)}</strong> 吗？此操作不可撤销。`;
    openBackdrop("delete-file-modal-backdrop");
  }

  async function confirmDeleteFile() {
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    if (!file || file.readonly) return;
    const k = state.activeFileKey;
    const btn = $("btn-confirm-delete-file");
    btn.disabled = true;
    try {
      await api("DELETE", `/api/v1/configs/${encodeURIComponent(file.scope)}/${encodeURIComponent(file.name)}`);
      delete state.loadedFiles[k];
      delete state.drafts[k];
      state.activeFileKey = null;
      closeBackdrop("delete-file-modal-backdrop");
      showToast(`已删除 ${file.path_label}`);
      await refreshAll(false);
      await ensureDefaultActiveFile();
    } catch (err) {
      showToast("删除失败: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  async function openApplyGroupModal() {
    const file = state.activeFileKey ? state.loadedFiles[state.activeFileKey] : null;
    if (!file || file.scope !== "group") return;
    const k = state.activeFileKey;
    if (state.drafts[k] !== undefined && state.drafts[k] !== file.content) {
      showToast("请先保存当前分组模板修改，再执行同步");
      return;
    }
    try {
      const preview = await api("POST", `/api/v1/configs/group/${encodeURIComponent(file.name)}/apply`, { dry_run: true });
      state.applyGroupName = file.name;
      $("apply-group-title").textContent = `同步分组模板 _groups/${file.name}.yml`;
      const targets = preview.targets || [];
      $("apply-group-desc").textContent = targets.length
        ? `以下 ${targets.length} 个属于分组 ${file.name} 的活跃节点将被覆盖写入并触发推送：`
        : `当前没有找到属于分组 ${file.name} 的远端活跃节点。`;
      $("apply-group-targets").textContent = targets.length ? targets.join(", ") : "(无匹配节点)";
      $("btn-confirm-apply-group").disabled = targets.length === 0;
      openBackdrop("apply-group-modal-backdrop");
    } catch (err) {
      showToast("预览目标节点失败: " + err.message);
    }
  }

  async function confirmApplyGroup() {
    if (!state.applyGroupName) return;
    const name = state.applyGroupName;
    const btn = $("btn-confirm-apply-group");
    btn.disabled = true;
    try {
      const res = await api("POST", `/api/v1/configs/group/${encodeURIComponent(name)}/apply`, { dry_run: false });
      closeBackdrop("apply-group-modal-backdrop");
      const applied = (res.applied || []).length;
      const errCount = res.errors ? Object.keys(res.errors).length : 0;
      // Clear cached node files so editor reflects overwritten content
      (res.applied || []).forEach(p => { delete state.loadedFiles[fileKey("node", p)]; });
      showToast(errCount ? `已同步 ${applied} 台，${errCount} 台出现错误` : `已将 _groups/${name}.yml 同步至 ${applied} 台节点`);
      await refreshAll(false);
    } catch (err) {
      showToast("同步失败: " + err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function openNewFileModal(scope) {
    state.newFileScope = scope;
    $("newfile-title").textContent = scope === "node" ? "新建节点配置" : "新建分组模板";
    $("newfile-label").textContent = scope === "node" ? "节点名称 (peername)" : "分组名称 (group)";
    const inp = $("newfile-name");
    inp.value = "";
    inp.placeholder = scope === "node" ? "例如 web.example.test" : "例如 corp_ops";
    openBackdrop("newfile-modal-backdrop");
    setTimeout(() => inp.focus(), 50);
  }

  function confirmNewFile() {
    const raw = $("newfile-name").value.trim().replace(/\.yml$/i, "");
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(raw) || raw.includes("..") || raw.endsWith(".")) {
      showToast("名称仅允许字母、数字、点、下划线和连字符，不能含 .. 或以符号开头/点结尾");
      return;
    }
    const scope = state.newFileScope;
    const k = fileKey(scope, raw);
    if (!state.loadedFiles[k]) {
      const label = scope === "node" ? `${raw}.yml` : `_groups/${raw}.yml`;
      const initial = scope === "node" ? `# config_dir/${raw}.yml\n` : `# _groups/${raw}.yml\n`;
      state.loadedFiles[k] = {
        scope,
        name: raw,
        path_label: label,
        readonly: false,
        content: initial,
        isNew: true
      };
      state.drafts[k] = initial;
    }
    state.activeFileKey = k;
    closeBackdrop("newfile-modal-backdrop");
    renderEditor();
    showToast(`已创建草稿 ${state.loadedFiles[k].path_label}，点击保存写入磁盘`);
  }

  // ─── Render Settings ──────────────────────────────────────────────────────
  function renderSettings() {
    const ov = state.overview;
    if (!ov) return;
    const s = ov.settings || {};
    const es = s.enroll_server || {};
    const p2p = s.p2p || {};
    const paths = p2p.path_optimization;
    const ui = s.web_ui || {};

    $("btn-view-center-yaml").classList.toggle("hidden", !state.configs.has_control);

    $("settings-grid").innerHTML = `
      <div class="card">
        <div class="card-head"><h2 class="card-title">本机身份与角色</h2></div>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">PeerName</span><span class="kv-val">${escapeHtml(ov.peername || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">PeerID</span><span class="kv-val">${escapeHtml(ov.peerid || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">Groups</span><span class="kv-val">${escapeHtml((ov.groups || []).join(", ") || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">Roles (离线证书)</span><span class="kv-val">${escapeHtml((ov.roles || []).join(", ") || "无")}</span></div>
          <div class="kv-row"><span class="kv-key">ConfigDir</span><span class="kv-val">${escapeHtml(p2p.config_dir || "未配置")}</span></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <h2 class="card-title">入网服务 (enroll_server)</h2>
          <span class="tag ${es.enabled ? "green" : ""}">${es.enabled ? "运行中" : "未启用"}</span>
        </div>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">Listen</span><span class="kv-val">${escapeHtml(es.enabled ? (es.listen || "-") : "-")}</span></div>
          <div class="kv-row"><span class="kv-key">PublicAddr</span><span class="kv-val">${escapeHtml(es.enabled ? ((es.public_addr || "-") + (es.public_tls ? " (tls=1)" : "")) : "-")}</span></div>
          <div class="kv-row"><span class="kv-key">在线签发 CA</span><span class="kv-val">${escapeHtml(es.enabled ? (es.ca_cert_file || "-") : "-")}</span></div>
          <div class="kv-row"><span class="kv-key">证书周期 / 待审超时</span><span class="kv-val">${escapeHtml(es.enabled ? `${es.cert_days || 30}d / ${es.pending_ttl || "1h"}` : "-")}</span></div>
          <div class="kv-row"><span class="kv-key">默认分组</span><span class="kv-val">${escapeHtml(es.enabled ? ((es.default_groups || []).join(", ") || "-") : "-")}</span></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h2 class="card-title">P2P 与中继</h2></div>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">ListenAddrs</span><span class="kv-val">${escapeHtml((p2p.listen_addrs || []).join(", ") || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">ExternalAddrs</span><span class="kv-val">${escapeHtml((p2p.external_addrs || []).join(", ") || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">Obfs (TCP/WS 混淆)</span><span class="kv-val">${p2p.obfs_enabled ? (p2p.obfs_key_set ? "开启 (obfs_key 已设置)" : "开启 (CA 派生)") : "关闭"}</span></div>
          <div class="kv-row"><span class="kv-key">StreamsPerPeer</span><span class="kv-val">${escapeHtml(p2p.streams_per_peer || 1024)}</span></div>
          <div class="kv-row"><span class="kv-key">RelayService</span><span class="kv-val">${p2p.relay_enabled ? `开启 (max_circuits=${escapeHtml(p2p.relay_max_circuits || 512)})` : "关闭"}</span></div>
          ${paths ? `
            <div class="kv-row"><span class="kv-key">隔离 QUIC</span><span class="kv-val">${paths.supported ? "支持" : "当前构建不支持"}</span></div>
            <div class="kv-row"><span class="kv-key">主动路径操作</span><span class="kv-val">${paths.enabled ? "已开启" : "已关闭"}</span></div>
            <div class="kv-row"><span class="kv-key">接收路径连接</span><span class="kv-val">${paths.accept ? "已开启" : "已关闭"}</span></div>
            <div class="kv-row"><span class="kv-key">自动选优模式</span><span class="kv-val">${escapeHtml(pathReason(paths.mode || "off"))}</span></div>
          ` : ""}
        </div>
      </div>

      <div class="card">
        <div class="card-head"><h2 class="card-title">Web UI 访问安全</h2></div>
        <div class="kv-list">
          <div class="kv-row"><span class="kv-key">Listen</span><span class="kv-val">${escapeHtml(ui.listen || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">认证方式</span><span class="kv-val">${escapeHtml((ui.auth_modes || []).join(" / ") || "-")}</span></div>
          <div class="kv-row"><span class="kv-key">Session TTL</span><span class="kv-val">${escapeHtml(ui.session_ttl || "24h")}</span></div>
          <div class="kv-row"><span class="kv-key">交付形态</span><span class="kv-val">go:embed 单二进制内置</span></div>
        </div>
      </div>
    `;
  }

  // ─── Event Wiring ─────────────────────────────────────────────────────────
  function bindEvents() {
    $("theme-toggle").addEventListener("click", toggleTheme);
    $("login-theme-toggle").addEventListener("click", toggleTheme);

    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const cred = $("login-credential").value;
      const errEl = $("login-error");
      const btn = $("btn-login-submit");
      errEl.classList.add("hidden");
      btn.disabled = true;
      try {
        await api("POST", "/api/v1/auth/login", { credential: cred });
        await enterAppShell();
      } catch (err) {
        errEl.textContent = err.status === 429
          ? "登录失败次数过多，请稍后再试"
          : (err.status === 401 ? "凭据无效，请重试" : err.message);
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    $("btn-logout").addEventListener("click", async () => {
      try { await api("POST", "/api/v1/auth/logout"); } catch (_) {}
      enterLoginGate("");
      showToast("已退出登录");
    });

    $("btn-refresh-all").addEventListener("click", async () => {
      if (await refreshAll(false)) {
        showToast("已刷新");
      }
    });

    document.querySelectorAll(".tab-btn").forEach(btn => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    // Global delegated handlers for backdrops & close buttons
    document.addEventListener("click", (e) => {
      const closeBtn = e.target.closest("[data-close]");
      if (closeBtn) {
        closeBackdrop(closeBtn.dataset.close);
        return;
      }
      if (e.target.classList && e.target.classList.contains("backdrop")) {
        closeBackdrop(e.target.id);
        return;
      }
      const gotoCard = e.target.closest("[data-goto-tab]");
      if (gotoCard) {
        switchTab(gotoCard.dataset.gotoTab);
        return;
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        document.querySelectorAll(".backdrop.open").forEach(b => closeBackdrop(b.id));
      }
    });

    // Nodes filters & delegated table actions
    $("node-search").addEventListener("input", renderNodes);
    $("node-group-filter").addEventListener("change", renderNodes);
    $("node-status-filter").addEventListener("change", renderNodes);

    $("nodes-tbody").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-action]");
      if (!btn) return;
      const peer = btn.dataset.peer;
      const action = btn.dataset.action;
      if (action === "drawer") openNodeDrawer(peer);
      else if (action === "connections") openConnections(peer);
      else if (action === "edit-node") openEditNodeModal(peer);
      else if (action === "edit-yaml") openNodeYaml(peer);
      else if (action === "ping") pingNode(peer, btn);
      else if (action === "revoke") openRevokeModal(peer);
    });

    $("drawer-node-body").addEventListener("click", (e) => {
      const btn = e.target.closest('[data-action="connections"]');
      if (btn) openConnections(btn.dataset.peer);
    });

    $("drawer-node-foot").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-drawer-action]");
      if (!btn) return;
      const peer = btn.dataset.peer;
      if (btn.dataset.drawerAction === "details") return openNodeDrawer(peer);
      closeBackdrop("node-drawer-backdrop");
      if (btn.dataset.drawerAction === "revoke") openRevokeModal(peer);
      else if (btn.dataset.drawerAction === "edit-node") openEditNodeModal(peer);
      else if (btn.dataset.drawerAction === "edit-yaml") openNodeYaml(peer);
    });

    // Enroll delegated table actions
    $("pending-tbody").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-enroll-action]");
      if (!btn) return;
      if (btn.dataset.enrollAction === "approve") openApproveModal(btn.dataset.id);
      else if (btn.dataset.enrollAction === "reject") rejectPending(btn.dataset.id);
    });

    $("authkeys-tbody").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-enroll-action]");
      if (!btn) return;
      if (btn.dataset.enrollAction === "delete-key") deleteAuthKey(btn.dataset.id);
    });

    // Group chip toggles
    $("approve-group-chips").addEventListener("click", (e) => {
      const chip = e.target.closest(".group-chip");
      if (!chip) return;
      chip.classList.toggle("selected");
      updateApproveTemplateHint();
    });
    $("approve-extra-groups").addEventListener("input", updateApproveTemplateHint);
    $("btn-confirm-approve").addEventListener("click", confirmApprove);

    $("authkey-group-chips").addEventListener("click", (e) => {
      const chip = e.target.closest(".group-chip");
      if (chip) chip.classList.toggle("selected");
    });

    $("edit-node-group-chips").addEventListener("click", (e) => {
      const chip = e.target.closest(".group-chip");
      if (chip) chip.classList.toggle("selected");
    });
    $("btn-confirm-edit-node").addEventListener("click", confirmEditNode);
    const onEditNodeEnter = (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter") {
        e.preventDefault();
        if (!$("btn-confirm-edit-node").disabled) confirmEditNode();
      }
    };
    $("edit-node-display-name").addEventListener("keydown", onEditNodeEnter);
    $("edit-node-extra-groups").addEventListener("keydown", onEditNodeEnter);

    $("authkey-modal-foot").addEventListener("click", (e) => {
      if (e.target.closest("#btn-create-authkey")) submitCreateAuthKey();
      else if (e.target.closest("#btn-copy-authkey-cmd")) {
        copyText($("authkey-result-cmd").textContent);
        showToast("已复制带密钥的 join 命令");
      }
    });

    // Join & AuthKey & Revoke buttons
    $("btn-open-join").addEventListener("click", openJoinModal);
    $("btn-open-join-2").addEventListener("click", openJoinModal);
    $("join-name-input").addEventListener("input", updateJoinCmd);
    $("join-dir-input").addEventListener("input", updateJoinCmd);
    $("btn-copy-join-cmd").addEventListener("click", () => {
      copyText($("join-cmd-preview").textContent);
      showToast("已复制 pnet join 命令");
    });

    $("btn-open-authkey").addEventListener("click", openAuthKeyModal);
    $("btn-confirm-revoke").addEventListener("click", confirmRevoke);

    // Configs workspace events
    $("file-tree").addEventListener("click", (e) => {
      const createAclBtn = e.target.closest("[data-create-acl]");
      if (createAclBtn) {
        createACLDraft();
        return;
      }
      const addBtn = e.target.closest("[data-new-scope]");
      if (addBtn) {
        openNewFileModal(addBtn.dataset.newScope);
        return;
      }
      const itemBtn = e.target.closest("[data-select-scope]");
      if (itemBtn) {
        selectFile(itemBtn.dataset.selectScope, itemBtn.dataset.selectName);
      }
    });

    const yamlTA = $("yaml-textarea");
    yamlTA.addEventListener("paste", (e) => {
      if (!state.activeFileKey || yamlTA.readOnly) return;
      const clip = e.clipboardData && e.clipboardData.getData("text");
      if (!clip || !clip.includes("\t")) return;
      e.preventDefault();
      const start = yamlTA.selectionStart;
      const end = yamlTA.selectionEnd;
      const insert = normalizeYamlEditorIncomingText(clip);
      replaceTextareaRange(yamlTA, start, end, insert, start + insert.length, start + insert.length);
    });
    yamlTA.addEventListener("input", () => {
      if (!state.activeFileKey) return;
      if (ensureYamlEditorNoTabs(yamlTA)) {
        state.drafts[state.activeFileKey] = yamlTA.value;
        updateGutterAndMetrics();
        renderEditorChrome();
        return;
      }
      state.drafts[state.activeFileKey] = yamlTA.value;
      updateGutterAndMetrics();
      renderEditorChrome();
    });
    yamlTA.addEventListener("scroll", syncEditorScroll);
    yamlTA.addEventListener("keydown", (e) => {
      if (e.key === "Tab" && !e.ctrlKey && !e.metaKey && !e.altKey && !yamlTA.readOnly) {
        e.preventDefault();
        indentYAMLLines(yamlTA, e.shiftKey);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && !e.altKey && (e.key === "/" || e.code === "Slash")) {
        e.preventDefault();
        if (!yamlTA.readOnly) toggleYAMLComment(yamlTA);
        return;
      }
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        if (!yamlTA.readOnly) saveActiveYaml();
      }
    });

    $("snippet-bar").addEventListener("click", (e) => {
      const btn = e.target.closest(".snippet-pill");
      if (!btn || yamlTA.readOnly) return;
      const key = btn.dataset.snippet;
      if (ACL_SNIPPETS[key]) {
        yamlTA.value = insertACLSnippet(yamlTA.value, key);
        yamlTA.dispatchEvent(new Event("input"));
        yamlTA.scrollTop = yamlTA.scrollHeight;
        syncEditorScroll();
        yamlTA.focus();
        return;
      }
      const snip = SNIPPETS[key];
      if (!snip) return;
      yamlTA.value = yamlTA.value.trimEnd() + "\n" + snip;
      yamlTA.dispatchEvent(new Event("input"));
      yamlTA.scrollTop = yamlTA.scrollHeight;
      syncEditorScroll();
      yamlTA.focus();
    });

    $("btn-validate-yaml").addEventListener("click", validateActiveYaml);
    $("btn-save-yaml").addEventListener("click", saveActiveYaml);
    $("btn-reset-yaml").addEventListener("click", () => {
      if (!state.activeFileKey) return;
      const f = state.loadedFiles[state.activeFileKey];
      if (f && f.isNew) {
        delete state.loadedFiles[state.activeFileKey];
        delete state.drafts[state.activeFileKey];
        state.activeFileKey = null;
        ensureDefaultActiveFile();
      } else {
        delete state.drafts[state.activeFileKey];
        renderEditor(true);
      }
      showToast("已恢复到上次保存的内容");
    });
    $("btn-copy-yaml").addEventListener("click", () => {
      copyText(yamlTA.value);
      showToast("已复制 YAML 内容");
    });
    $("btn-delete-yaml").addEventListener("click", openDeleteFileModal);
    $("btn-confirm-delete-file").addEventListener("click", confirmDeleteFile);
    $("btn-apply-template").addEventListener("click", openApplyGroupModal);
    $("btn-confirm-apply-group").addEventListener("click", confirmApplyGroup);
    $("btn-confirm-newfile").addEventListener("click", confirmNewFile);
    $("newfile-name").addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter") {
        e.preventDefault();
        confirmNewFile();
      }
    });

    $("btn-view-center-yaml").addEventListener("click", async () => {
      await selectFile("control", state.configs.control_name || "control");
      switchTab("configs");
    });
  }

  initTheme();
  bindEvents();
  checkAuthOnLoad();
})();
