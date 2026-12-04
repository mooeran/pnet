import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appPath = path.join(__dirname, "..", "assets", "app.js");
const src = fs.readFileSync(appPath, "utf8");
const startEdit = src.indexOf("function openEditNodeModal");
const endEdit = src.indexOf("async function confirmEditNode", startEdit);
const startConfirm = src.indexOf("async function confirmEditNode");
const endConfirm = src.indexOf("// ─── Revoke Modal", startConfirm);
if (startEdit < 0 || startConfirm < 0) {
  console.error("edit/confirm handlers not found in app.js");
  process.exit(1);
}
const openEditNodeModalSource = src.slice(startEdit, endEdit);
const confirmEditNodeSource = src.slice(startConfirm, endConfirm);

const apiCalls = [];
let lastToast = "";
let modalOpen = false;
const state = {
  editingNodePeer: "leaf-a",
  nodes: [{ peername: "leaf-a", enrolled: true, status: "active", groups: ["ops"] }],
};
const dom = {
  "edit-node-modal-backdrop": { classList: { _hidden: false, toggle(cls, on) { this._hidden = on; } } },
  "edit-node-display-name": { value: "" },
  "edit-node-cert-peername": { value: "leaf-a", disabled: false },
  "edit-node-extra-groups": { value: "db" },
  "edit-node-group-chips": { textContent: "", groups: ["ops"] },
  "edit-node-modal-title": { textContent: "" },
  "edit-node-cert-peername-section": { classList: { toggle() {} } },
  "edit-node-groups-section": { classList: { toggle() {} } },
  "edit-node-groups-disabled-hint": { classList: { toggle() {} }, textContent: "" },
  "btn-confirm-edit-node": { disabled: false },
};

function $(id) {
  if (!dom[id]) dom[id] = { value: "", disabled: false, classList: { toggle() {}, _hidden: false }, textContent: "" };
  const el = dom[id];
  if (!el.classList) el.classList = { _hidden: false, toggle() {} };
  return el;
}

async function api(method, path, body) {
  apiCalls.push({ method, path, body });
  if (path.includes("/peername")) {
    return { peername: "leaf-b-ok", groups: ["ops"] };
  }
  if (path.includes("/groups")) {
    throw new Error("groups backend down");
  }
  return {};
}

function showToast(msg) {
  lastToast = msg;
}
function closeBackdrop(id) {
  if (id === "edit-node-modal-backdrop") modalOpen = false;
}
function openBackdrop(id) {
  if (id === "edit-node-modal-backdrop") modalOpen = true;
}
function canEditNodeGroups() {
  return true;
}
function renderGroupChips(id, groups) {
  const el = $(id);
  el.groups = groups.slice();
  el.textContent = groups.map((g) => `[${g}]`).join(" ");
}
function collectSelectedGroups(chipId, extraId) {
  const chips = $(chipId).groups || [];
  const extra = ($(extraId).value || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return [...chips, ...extra];
}
function sameStringArray(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}
function editNodeDisabledReason() {
  return "";
}
async function refreshAll() {
  state.nodes = [{ peername: "leaf-b-ok", enrolled: true, status: "active", groups: ["ops"] }];
}

const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const openEditNodeModal = new AsyncFunction(
  "$",
  "state",
  "canEditNodeGroups",
  "renderGroupChips",
  "editNodeDisabledReason",
  "openBackdrop",
  "__peerArg",
  openEditNodeModalSource + "\nreturn await openEditNodeModal(__peerArg);"
);
const confirmEditNode = new AsyncFunction(
  "$",
  "state",
  "api",
  "showToast",
  "closeBackdrop",
  "canEditNodeGroups",
  "collectSelectedGroups",
  "sameStringArray",
  "refreshAll",
  confirmEditNodeSource + "\nreturn confirmEditNode();"
);

await openEditNodeModal($, state, canEditNodeGroups, renderGroupChips, editNodeDisabledReason, openBackdrop, "leaf-a");
$("edit-node-cert-peername").value = "leaf-b-draft";
renderGroupChips("edit-node-group-chips", ["ops"]);
$("edit-node-extra-groups").value = "db";

await confirmEditNode($, state, api, showToast, closeBackdrop, canEditNodeGroups, collectSelectedGroups, sameStringArray, refreshAll);

const renameCall = apiCalls.find((c) => c.method === "PUT" && c.path.includes("/peername"));
const groupsCall = apiCalls.find((c) => c.method === "PUT" && c.path.includes("/groups"));
if (!renameCall) {
  console.error("missing rename API call");
  process.exit(1);
}
if (renameCall.body.peername !== "leaf-b-draft") {
  console.error("rename body should use draft peername, got", renameCall.body);
  process.exit(1);
}
if (!groupsCall || !groupsCall.path.includes("leaf-b-ok")) {
  console.error("groups call should use server-confirmed peername, calls=", JSON.stringify(apiCalls));
  process.exit(1);
}
if (modalOpen) {
  console.error("edit modal should close after partial save");
  process.exit(1);
}
if (state.editingNodePeer !== "leaf-b-ok") {
  console.error("editor state peer=", state.editingNodePeer);
  process.exit(1);
}
const listed = state.nodes.find((n) => n.peername === "leaf-b-ok");
if (!listed || listed.groups.join(",") !== "ops") {
  console.error("nodes list should show confirmed peername and server groups", state.nodes);
  process.exit(1);
}
if (!lastToast.includes("部分成功") || !lastToast.includes("leaf-b-ok") || !lastToast.includes("ops")) {
  console.error("toast=", lastToast);
  process.exit(1);
}

await openEditNodeModal($, state, canEditNodeGroups, renderGroupChips, editNodeDisabledReason, openBackdrop, "leaf-b-ok");
if ($("edit-node-cert-peername").value !== "leaf-b-ok") {
  console.error("reopened editor cert peername=", $("edit-node-cert-peername").value);
  process.exit(1);
}
const chips = $("edit-node-group-chips").groups || [];
if (chips.includes("db") || chips.join(",") !== "ops") {
  console.error("reopened editor groups=", chips);
  process.exit(1);
}
if (!$("edit-node-modal-title").textContent.includes("leaf-b-ok")) {
  console.error("modal title=", $("edit-node-modal-title").textContent);
  process.exit(1);
}
console.log("ok");