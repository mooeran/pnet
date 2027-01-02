import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

// Run the production renderers without starting login, polling or a browser.
const src = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
const css = readFileSync(new URL("../assets/style.css", import.meta.url), "utf8");
assert.match(css, /#drawer-node-body\s+\[hidden\]\s*\{\s*display:\s*none\s*;?\s*\}/);
const elements = new Map();
const document = {
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, {});
    return elements.get(id);
  },
};
const app = { document };
const start = src.lastIndexOf("  initTheme();");
assert.ok(start > 0);
vm.runInNewContext(src.slice(0, start) + "Object.assign(globalThis, {renderConnections, renderConnectionPair, renderPathStatus, renderPathTask, openConnections, stopConnectionView, state}); })();", app);
app.state.nodes = [{ peername: "relay-1", peerid: "id-r" }];

const snapshot = {
  peername: "a",
  connections: [
    { peername: "b", peerid: "id-b", direction: "Outbound", streams: 0,
      remote_addr: "/ip4/192.0.2.1/udp/1234/quic-v1", transport: "quic-v1" },
    { peername: "b", peerid: "id-b", direction: "Inbound", streams: 2,
      remote_addr: "/ip4/192.0.2.2/tcp/1234/p2p/id-r/p2p-circuit", transport: "p2p-circuit" },
    { peername: "<em>peer</em>", peerid: "id-c", direction: "Unknown", streams: 0,
      remote_addr: "/ip4/192.0.2.3/tcp/1234", security: "<unsafe>" },
  ],
};
const list = document.getElementById("path-list");
const count = document.getElementById("path-count");
app.renderConnections(snapshot, "");
assert.match(count.textContent, /3 条连接 · 直连 2 · 中继 1/);
assert.doesNotMatch(list.innerHTML, /<em>|<unsafe>/);
assert.match(list.innerHTML, /&lt;unsafe&gt;/);
assert.match(list.innerHTML, /方向未知/);

app.renderConnections(snapshot, "id-b");
assert.match(count.textContent, /2 条连接 · 直连 1 · 中继 1/);
app.renderConnections(snapshot, "RELAY-1");
assert.match(count.textContent, /1 条连接 · 直连 0 · 中继 1/);
assert.match(list.innerHTML.replace(/<[^>]*>|\s/g, ""), /a←relay-1←b/);
app.renderConnections(snapshot, "192.0.2.1");
assert.match(list.innerHTML.replace(/<[^>]*>|\s/g, ""), /a→b直连出站·QUIC-V1·0条流/);

// A relay hop is not itself a connection to the selected peer.
app.renderConnections(snapshot, "relay-1", app.state.nodes[0]);
assert.match(list.textContent, /未找到匹配/);
app.renderConnections({ peername: "a", connections: [] }, "");
assert.match(list.textContent, /没有活跃连接/);

const wss = {
  ...snapshot.connections[0], transport: "websocket", conn_ref: "a-connection",
  local_layer: "wss", remote_layer: "wss", dcutr_trigger: "ineligible",
  remote_addr: "/dns4/edge.example.test/tcp/443/wss", security: "/pnet/biztls/1.0.0",
  stream_classes: { diagnostics: { inbound: 0, outbound: 1 } },
  business: { tunnel: { inbound: 0, outbound: 2 }, last_outbound: "2027-01-01T01:00:00Z" }
};
const ws = {
  ...snapshot.connections[0], direction: "Inbound", transport: "websocket", conn_ref: "b-connection",
  local_addr: "/ip4/127.0.0.1/tcp/1234/ws", local_layer: "ws", remote_layer: "ws", limited: false,
  stream_classes: { incomplete: true }
};
const pair = {
  observer: {
    peername: "a", status: "ok", collected_at: "2027-01-01T01:00:00Z", path_info: {
      dial_history: "observed", dcutr_history: "unknown", truncated: true,
      candidates: [
        { source: "announced", addr: "/ip4/192.0.2.1/udp/1234/quic-v1", transport: "quic-v1" },
        { source: "boot", addr: "<script>candidate</script>", transport: "wss", note: "tcp_same_endpoint" }
      ],
      events: [{ kind: "DirectDial", result: "success", conn_ref: "a-connection", addr: "<raw>", elapsed_ms: 4 }]
    }
  },
  target: { peername: "<b>", status: "ok", collected_at: "2027-01-01T01:00:01Z", path_info_status: "unsupported" },
  sample_delta_ms: 1200,
  rows: [
    { observer: snapshot.connections[0], status: "one_sided", note: "remote_unsampled" },
    { observer: wss, target: ws, status: "paired", note: "ws_tls_boundary" }
  ]
};
app.renderConnectionPair(pair, "");
assert.match(count.textContent, /已配对 1 条 · 单侧可见 1 条/);
assert.match(document.getElementById("path-time").textContent, /相差 1\.2 秒/);
assert.match(list.innerHTML, /WebSocket 外层不同/);
assert.match(list.innerHTML, /代理身份和原始来源未知/);
assert.match(list.innerHTML, /此连接不触发原生打洞/);
assert.match(list.innerHTML, /已接通隧道<\/dt><dd>0 \/ 2 \/ 0/);
assert.match(list.innerHTML, /流分类<\/dt><dd>已达到本次扫描上限/);
assert.match(list.innerHTML, /Limited<\/dt><dd>否/);
assert.match(list.innerHTML, /另一端快照未收到对应的连接记录/);
assert.doesNotMatch(list.innerHTML, /<b>/);
assert.match(list.innerHTML, /&lt;b&gt;/);
const evidence = document.getElementById("path-evidence");
assert.match(evidence.innerHTML, /签名公告/);
assert.match(evidence.innerHTML, /过滤此 WS\/WSS/);
assert.match(evidence.innerHTML, /原生 DCUtR · 先行直拨/);
assert.match(evidence.innerHTML, /诊断预算，已截断/);
assert.doesNotMatch(evidence.innerHTML, /<script>|<raw>/);
app.renderConnectionPair(pair, "a-connection");
assert.match(count.textContent, /已配对 1 条 · 单侧可见 0 条/);
app.renderConnectionPair({ ...pair, target: { peername: "b", status: "denied" },
  rows: [{ observer: wss, status: "one_sided" }] }, "");
assert.match(list.innerHTML, /缺少权限/);
assert.doesNotMatch(list.innerHTML, /b-connection|127\.0\.0\.1/);

const status = {
  mode: "auto", enabled: true, accept: false, supported: true, preferred_ref: "candidate-ref",
  restore_ref: "restore-ref", last_reason: "preferred", last_fallback: "path_error", draining: 1,
  next_allowed: "2027-01-01T01:05:00Z", baselines: [
    { conn_ref: "a-connection", ref: "baseline-ref", transport: "wss", direction: "Outbound", streams: 3,
      candidates: 2, sources: ["registry"], can_probe: true, can_optimize: false, reason: "no_recent_business" }
  ]
};
const statusHTML = app.renderPathStatus(status, false);
assert.match(statusHTML, /等待首条新业务流/);
assert.match(statusHTML, /当前 3 条流 · 候选 2 条 · 签名公告/);
assert.match(statusHTML, /data-path-action="probe" data-path-ref="baseline-ref">只探测 QUIC/);
assert.match(statusHTML, /data-path-action="optimize" data-path-ref="baseline-ref" disabled/);
assert.match(statusHTML, /data-path-action="restore" data-path-ref="restore-ref">恢复默认/);
assert.match(app.renderPathStatus({ ...status, paused: true }, false), /data-path-action="resume_auto"/);
assert.match(app.renderPathStatus({ ...status, used: true }, false), /已有新业务流实际接通/);
assert.match(app.renderPathStatus(status, true), /data-path-action="probe" data-path-ref="baseline-ref" disabled/);

const taskHTML = app.renderPathTask({ id: "fixture-task", action: "optimize", status: "kept", source: "auto",
  candidate_source: "registry", handshake_ms: 12, baseline_ms: [[40, 41, 42], [47, 48, 49]],
  candidate_ms: [[20, 21, 22], [44, 45, 46]], reason: "<private-error>" });
assert.match(taskHTML, /自动 · 候选可达，保持原路径/);
assert.match(taskHTML, /握手耗时<\/dt><dd>12\.00 ms/);
assert.match(taskHTML, /40\.00 ms \/ 41\.00 ms \/ 42\.00 ms/);
assert.match(taskHTML, /44\.00 ms \/ 45\.00 ms \/ 46\.00 ms/);
assert.doesNotMatch(taskHTML, /<private-error>/);

// Open the real drawer and exercise the event handlers against a local API fixture.
const calls = [];
let comparison = { ...pair, rows: pair.rows.slice(1) };
let observedTask;
let failFirstWrite = true;
const timers = new Map();
let nextTimer = 0;
Object.assign(app, {
  AbortController,
  crypto: globalThis.crypto,
  fetch: async (url, opts) => {
    calls.push({ url, ...opts });
    let result;
    if (url.includes("connection-pair")) result = comparison;
    else if (url.endsWith("/path-status")) result = status;
    else if (url.endsWith("/path-history")) result = observedTask ? [observedTask] : [];
    else if (url.endsWith("/path-actions")) {
      if (failFirstWrite) {
        failFirstWrite = false;
        throw new TypeError("fixture connection lost");
      }
      result = observedTask = { id: "probe-task", status: "pending", action: "probe", source: "manual" };
    } else throw new Error("unexpected request " + url);
    return { ok: true, headers: { get: () => "application/json" }, json: async () => result };
  },
  setTimeout: fn => { timers.set(++nextTimer, fn); return nextTimer; },
  clearTimeout: id => timers.delete(id)
});
const drawerElements = new Map();
const makeElement = () => ({
  value: "",
  open: false,
  events: new Map(),
  classList: { add() {}, remove() {}, toggle() {} },
  focus() {},
  querySelectorAll: () => [],
  addEventListener(name, fn) { this.events.set(name, fn); }
});
document.getElementById = id => {
  if (!drawerElements.has(id)) drawerElements.set(id, makeElement());
  return drawerElements.get(id);
};
const drawerElement = id => document.getElementById(id);
const turn = () => new Promise(setImmediate);
app.state.nodes = [
  { peername: "local", is_local: true, status: "online" },
  { peername: "a", status: "online" },
  { peername: "b", status: "online" }
];
app.state.overview = { peername: "local", capabilities: { has_config_admin: true } };
app.openConnections("b");
const more = drawerElement("path-more");
const sides = drawerElement("path-sides");
assert.equal(more.hidden, true);
assert.equal(sides.hidden, true);
await turn();
assert.equal(more.hidden, true);
assert.equal(sides.hidden, false);
assert.equal(calls.length, 1);
assert.equal(calls[0].url, "/api/v1/nodes/local/connection-pair?target=b");
assert.equal(calls[0].headers["X-Requested-With"], "pnet-webui");
assert.match(drawerElement("drawer-node-body").innerHTML, /本机路径操作/);
const section = drawerElement("path-operations");
section.open = true;
section.events.get("toggle")();
await turn();
assert.equal(calls.filter(call => call.url.endsWith("/path-history")).length, 1);
const click = drawerElement("path-operation-body").events.get("click");
const probe = { disabled: false, dataset: { pathAction: "probe", pathRef: "baseline-ref" } };
const event = { target: { closest: () => probe } };
await click(event);
await turn();
assert.match(drawerElement("path-operation-message").textContent, /fixture connection lost/);
await click(event);
await turn();
const writes = calls.filter(call => call.url.endsWith("/path-actions"));
assert.equal(writes.length, 2);
assert.equal(writes[0].body, writes[1].body);
assert.deepEqual(Object.keys(JSON.parse(writes[1].body)).sort(), ["action", "ref", "request_id"]);
assert.equal(writes[1].headers["X-Requested-With"], "pnet-webui");
assert.match(drawerElement("path-history").innerHTML, /已排队/);
assert.equal(timers.size, 1);
const continuation = [...timers.values()][0];
observedTask = { ...observedTask, finished_at: "2027-01-01T01:00:00Z", status: "verified" };
await continuation();
assert.match(drawerElement("path-history").innerHTML, /候选可达，探测完成/);

app.openConnections("b", "a");
await turn();
assert.equal(calls[0].signal.aborted, true);
assert.doesNotMatch(drawerElement("drawer-node-body").innerHTML, /本机路径操作/);
assert.equal(calls.at(-1).url, "/api/v1/nodes/a/connection-pair?target=b");
comparison = { ...pair, rows: Array.from({ length: 51 }, () => pair.rows[1]) };
drawerElement("path-refresh").events.get("click")();
assert.equal(more.hidden, true);
assert.equal(sides.hidden, true);
await turn();
assert.equal(sides.hidden, false);
assert.equal(more.hidden, false);
assert.equal(drawerElement("path-list").innerHTML.match(/<details/g).length, 50);
more.events.get("click")();
assert.equal(more.hidden, true);
assert.equal(drawerElement("path-list").innerHTML.match(/<details/g).length, 51);
app.stopConnectionView();
assert.equal(calls.at(-1).signal.aborted, true);
