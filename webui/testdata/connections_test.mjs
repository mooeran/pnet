import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

// Run the production renderers without starting login, polling or a browser.
const src = readFileSync(new URL("../assets/app.js", import.meta.url), "utf8");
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
vm.runInNewContext(src.slice(0, start) + "Object.assign(globalThis, {renderConnections, state}); })();", app);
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
