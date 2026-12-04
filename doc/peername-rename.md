# 已入网节点在线 PeerName 重命名

本文描述 **pnet join 纳管节点** 在 **PeerID 不变** 的前提下，将证书 CN（`peername`）与 `config_dir/<peername>.yml` 同步改名的设计方案。实现时以现有 `set-groups` / 续期链路为模板，**不引入第二套身份体系**。

**读者**：实现者与运维；假设已阅读 [enroll.md](enroll.md) 中分组变更与自动续期行为。

**范围（不变）**：仅证书 CN + `config_dir` 下节点配置文件名；PeerID 不变；ACL、`relay_peernames`、`config_sync_peer`、其它节点配置、display_name 等均 **手动**。

---

## 1. 背景与目标

| 项 | 说明 |
|----|------|
| 现状 | `state_file` 中 `Nodes` 以 **peername** 为键；`handleRenew` 用证书 CN 查 `s.state.Nodes[identity.PeerName]`；客户端 `doRenewCertificateWithStatus` 要求续回证书 CN 与本地一致。 |
| 先例 | `UpdateGroups` 将未过期叶子证迁入 `SupersededCerts` 并清空 `Certs`、写入 CRL（`reason: group-change`），节点经 `/v1/renew-check` 自动换新证，无需重启。 |
| 目标 | 运维发起 rename：服务端迁移 enroll 记录、supersede 旧证、重命名 `config_dir/<old>.yml` → `<new>.yml`；节点在既有续期循环上 **验明管理员授权的换名** 后安装新证并热生效。 |

### 1.1  rollout 前提（客户端版本）

- **在对任一节点执行管理员 rename 之前**，全网中 **将被改名的节点** 必须已运行 **理解 rename 授权校验** 的 pnet 版本。  
- **未升级的旧客户端**：即使服务端已迁移 state 并吊销旧证，续期返回的新 CN 也会被客户端拒绝；节点持续持被吊销旧证直至运维用 §3.5 手工补办。  
- 控制节点 enroll_server 可先升级；**被改名 leaf 节点后升级、再执行 rename** 是推荐顺序。

---

## 2. 显式不在范围内

1. `config_dir/_acl.yml` 与各节点 ACL 中的 peername 引用。  
2. 任意 YAML 中的 `relay_peernames`、`config_sync_peer`、隧道拨号名、VPN `gateway_peername` 等。  
3. 不在本 `enroll_server` `state_file` 中的离线签发节点。  
4. Web UI `display_name`（`NodeMetaStore` 仍按旧 peername 键；运维自行处理）。  
5. 待批 `Pending` 中写的旧 peername。  
6. 多 `enroll_server` 副本 / 共享状态。  
7. **自动** 清理其它节点 `memberSync.regCache` 中的旧 peername 键（见 §7：占用与 resolve **拆开** 描述；**本设计不承诺** 在固定 TTL 后释放 `peerNameInUse`，除非实现 §7.3 的可选改动）。

---

## 3. 运维流程

### 3.1 发起人

在运行 `enroll_server` 的控制节点上具备 enroll 管理权限的运维（与 `approve` / Web UI 改分组相同）。

### 3.2 操作入口

| 入口 | 形态 |
|------|------|
| CLI | `pnet enroll rename -c <daemon.yml> --name <new> <old>`（flag 写在位置参数前） |
| IPC | `POST /v1/enroll-admin/rename-peer`，body：`{"peername":"<old>","new_peername":"<new>"}` |
| Web UI | 编辑节点弹窗（§6.3）：**证书 PeerName** 字段，与 display_name 分离 |

### 3.3 服务端立即效果

在 `s.mu` 内完成校验 → supersede → 迁移 `state.Nodes` 键 → **受保护的** 配置文件重命名（§4.3，返回是否实际移动）→ `regenerateCRLLocked` → `saveLocked`；成功后再 `publishCRL`。失败回滚见 §4.4。

### 3.4 被改名节点（`auto_renew` 开启，daemon 已运行）

**在线换证**（与 `set-groups` 相同）：`service/run.go` 仅在启动时、当 `enroll.auto_renew` 为真时 `go certRenewLoop`；循环内 `renewScheduler.runWithCheck` 周期性调用 `/v1/renew-check`。rename 后由服务端返回带 rename 授权的 bundle；客户端按 §5 校验 **叶证** 后热写 `node_cert_file` 并 `Reload`，**无需重启**。

### 3.5 恢复路径（按场景）

当前 `enroll()` **只**按 CSR 的 CN 查 `state.Nodes[peerName]`，再比对 `existing.PeerID == peerID`（**不会** 仅凭 PeerID 查找已迁移记录）。rename 成功后 state 键为 **新名**。

以下均在原入网目录执行，**保留** `pnet.yml`（不加 `--force-config`），**保留** `node.key`：

```bash
pnet join --dir <dir> --name <新 peername> '<pnetjoin token>'
```

`pnet join` 不覆盖已有 `pnet.yml`，会更新 `node.crt` / CA（[enroll.md](enroll.md) §4）。**`enroll` 重签不要求旧证已过期**：只要 `state.Nodes[新名]` 存在且 `PeerID` 匹配，即走 `re-issued certificate for known key`。

| 场景 | 路径 |
|------|------|
| **`auto_renew` 开启，daemon 运行中，旧证仍有效** | **不要** join。等 `/v1/renew-check` 拉取 rename 授权续期（§3.4）。 |
| **`auto_renew` 开启，daemon 未运行，旧证仍有效（未过期、链仍信）** | 管理员 rename **可先于** 节点进程提交（state/CRL 已迁）。**下次启动**时：`service/run.go` 在拉起 `certRenewLoop` **之前**对本地叶证做 `pki.VerifyCertificate`（含 `policy.crl_files`）。若启动时 CRL **已**把旧 serial 判为吊销 → **启动失败**，**不会**进入续期循环 → 须走 §3.5 **`pnet join --name <新>`** 再用新名启动。若启动校验仍通过（例如 CRL 尚未下发到本机配置），则 `certRenewLoop` / 启动期 `tryStartupRenewCheck` 可按 §3.4 在线换证。 |
| **`auto_renew` 开启，旧证已过期** | 续期链校验失败。执行上式 `--name <新>`；成功后 **若 daemon 已在跑**，需 **重启** `pnet` 让 `certholder` 从磁盘重载新叶证（join 进程不会替运行中 daemon 热加载）。 |
| **`auto_renew: false`（旧证仍有效或已吊销/过期）** | 运行中 daemon **没有** 续期循环（`certRenewLoop` 仅在 `service/run.go` 启动时按配置决定是否启动；运行期改 YAML **不会** 拉起该 loop）。**当前可行手工路径**：① 在节点上执行上式 `pnet join --name <新>`（旧证是否过期均可，只要未被 **revoke** 且 state 为新名+同 PeerID）；② **停止并再启动** `pnet -c <dir>/pnet.yml`，使新叶证进入运行时与握手。此为 **手工补办 + 重启**，区别于 §3.4 的在线热替换。若曾被 **revoke**，join 仍 forbidden，须运维离线处理。 |
| **误用 `--name <旧>`** | `state.Nodes[旧]` 已删除 → 待批 / 冲突 / 并非 re-issue。 |

---

## 4. 服务端

### 4.0 可执行接口契约（实现必须对齐）

| 位置 | 签名 / 行为 |
|------|-------------|
| `enroll/server.go` | `func (s *Server) RenamePeer(old, new string) (*NodeRecord, error)` — 持 `s.mu`；成功返回迁移后的 `NodeRecord`（`PeerName == new`）；错误为 `ErrNotFound` / `ErrConflict` / `ErrInvalid` 等现有语义。 |
| `enroll.Server` 注入（与 `OnApproved` 同级） | 见下文 **`NodeConfigRenameSession`**；**不是**无状态的 `(old, new string)` 单次回调。 |
| `enroll/admin.go` | `POST /v1/enroll-admin/rename-peer` → 解析 body 后调用 `RenamePeer`。 |
| `cli/enroll.go` | `rename` 子命令 → 同一 IPC。 |
| `webui/types.go` | `Backend.RenameNodePeer(old, new string) (*enroll.NodeRecord, error)` |
| `service/webui.go` | 委托运行时 enroll 服务上的 `RenamePeer`。 |

`state.clone()` / `cloneNodeRecord` **必须** 深拷贝 `RenameSupersededSerials`（§6.2），否则回滚会丢 rename 追踪。

**`NodeConfigRenameSession`（`service/enroll.go` 实现，enroll 包定义接口或具体类型）**

| 方法 | 行为 |
|------|------|
| `Begin(old, new string) (sess *Session, moved bool, snap FileSnapshot, err error)` | `config_dir` 为空 → `sess==nil`、`moved=false`、零 `snap`。否则在 **取得 § 节点 yml 互斥租约** 之后（见下，须覆盖 `old` 与 `new` 两路径）、读取 `old.yml` 填 `snap`，再于 session 目录 `fd` 上 `renameat2(..., RENAME_NOREPLACE)`；成功则 `moved=true`。`sess` 持有 `root`、目录 `*os.File` 与租约，直至 `Commit`/`Close`。 |
| `Rollback(sess *Session, snap FileSnapshot) (reverseMoved bool, rollbackFinished bool, err error)` | 仅当正向 `moved==true` 时调用（§4.4）。`reverseMoved`：**仅**表示逆方向 `renameat2` 是否成功；`rollbackFinished`：逆移成功 **且** 迁回后校验通过。syscall 成功但事后校验失败 → `reverseMoved==true`、`rollbackFinished==false`。未通过迁前确认而未调用 syscall → `reverseMoved==false`。 |
| `Commit(sess *Session)` / `Close` | `saveLocked` 成功 → `Commit`；任一事务结束路径 **必须** `Close`（关目录 `fd`、释放租约）。 |

`RenamePeer` 持 `s.mu` 且自申请租约起至 `Close` 持有 `sess`，逆移动与正向共用 **同一目录 `fd`**（见 §6.2）。

**目录 `fd`（Go API）**：`os.OpenRoot` 后 `root.Open(".")` 得 `dir *os.File`（停留在受限根内），`syscall.renameat2` 使用 `dir.Fd()` 作为两行路径的 `dirfd`。**不得**假设 `os.Root` 暴露 `Fd()`；**不得**用 `os.Root.Rename`（无 `RENAME_NOREPLACE`）。

**节点 yml 互斥租约（`configNodeYAMLLease`，`nodeRuntime` 上实现）**

单次「仅检查 inflight 集合」不足：写者可在通过检查后挂起，rename 在迁回前确认通过后被 `WriteFileAtomic` 替换 `new.yml`，再被 `RENAME_NOREPLACE` 误迁到 `old.yml`。

| 角色 | 持锁区间 |
|------|----------|
| **rename** | 自 **读取正向 `snapshot` 之前** 申请覆盖 `<old>.yml` 与 `<new>.yml` 的租约，直至 `Commit` 或 `Rollback` 结束且 `session.Close` 释放（含逆移动 syscall 与事后校验全程）。 |
| **写者** | `ConfigStore.Write`、`ConfigStore.Delete`（`scope=node` 的 `<peer>.yml`）、`seedEnrolledNodeConfig` 在写入/删除 **目标路径之前** 申请该路径租约，**持锁直至** `WriteFileAtomic` / `Remove` **完成**（成功或错误返回）才释放。 |

写者与 rename **共用**同一把互斥（或对两路径做等价「联锁」），保证二者不会交叉持有「检查通过但未落盘 / 未迁回」窗口。rename 在写者已持锁时 **`Begin` 阻塞**（或带实现定义超时后 `ErrConflict`）；写者在 rename 持锁时 **阻塞**或立即 `ErrConflict`——须与测试一致。

`enroll.s.mu` **不**替代此租约（`seedEnrolledNodeConfig`、Web UI 均可在锁外运行）。

`FileSnapshot`（**必填**以区分同内容替换）：`SHA256`、`Size`、`Inode`、`Dev`（及平台可用的 `Mtime`/`Gen`）；正向迁出 **前** 自 `old.yml` 填充。仅凭哈希无法区分「同内容、新 inode」的 `WriteFileAtomic` 覆盖。

### 4.1 `RenamePeer(old, new)`

在 `enroll/server.go` 新增 `RenamePeer`，整体模式复制 `UpdateGroups`，并增加下列 **硬规则**。

**规范化与保留名**

- `new` 与 `parseEnrollCSR` 相同：`name_pattern`、禁止 `/\`、`..`、等于 `ServerPeerName`。  
- `old` **不得** 等于 `ServerPeerName`（禁止把控制节点 enroll 身份当作 **源** 记录做 rename）。  
- **禁止** peername 为 `_acl`、`_groups` 及任何会映射到 `config_dir/_acl.yml` 或 `config_dir/_groups/` 下路径的名字。  
- `old == new`：**先** 确认 `state.Nodes[old]` 存在且 `Status == NodeActive`；满足则 **幂等** 返回该记录（不写 CRL、不碰文件、不 mutate）；源不存在或非 Active → `ErrNotFound` / `ErrConflict`。

**目标节点**

- `state.Nodes[old]` 存在且 `Status == NodeActive`；否则 `ErrNotFound` / `ErrConflict`。

**与 `UpdateGroups` 相同的吊销边界（`node-crl` 约束）**

supersede **之前**，对 `record.Certs` 中每个仍有效的 serial 调用 `isSerialRevokedOutsideGroupChangeLocked`（**未**经 `group-change` / `peername-rename` 的 supersede 写入的 CRL 视为独立吊销）。任一命中 → **`ErrConflict`**，不 mutate 记录 / 文件。

**目标名占用（含同 PeerID）**

- `state.Nodes[new]` **已存在**（无论 `PeerID`）→ **`ErrConflict`**。  
- `PeerNameInUse(new, record.PeerID)` → `ErrConflict`（§7.3）。  
- 待批 `Pending` 占用 `new` 且非同 PeerID → `ErrConflict`。

**supersede、`RenameSupersededSerials` 与 map 迁移**

`issueLocked` 续期成功后会保留未过期的 `SupersededCerts`，并把新 serial 追加到 `Certs`（见 `enroll/server.go`）。因此 rename 瞬间经常出现 **`Certs` 与 `SupersededCerts` 同时非空**（例如 state 上已有 **S2**，节点因响应丢失或安装失败仍持 **S1**）。

1. 对 `record.Certs` 中每个仍有效 serial：`peername-rename` supersede；serial 写入 **`RenameSupersededSerials`**。  
2. 对 `record.SupersededCerts` 中每个 **仍可依 superseded 规则续期** 的 serial（含仅因 `group-change` 入表者）：若尚未在 `RenameSupersededSerials` 中，则 **追加** 到 `RenameSupersededSerials`；**不得** 再次写入 CRL、**不得** 改写既有 `group-change` 审计 Reason。  
3. 上述 1、2 **独立执行**，不以「`Certs` 是否为空」为条件；任一仍可再生老的旧证 serial 都必须能凭 rename 授权换名。  
4. `record.PeerName = new`；`delete(state.Nodes, old)`；`state.Nodes[new] = record`。

**不在 rename 时 `issueLocked`**；新叶证由节点续期签发。

**组合顺序（先改分组、后改名、最后续期）**

1. `set-groups` 将 **S1** 以 `group-change` supersede；节点可能仍持 **S1**；若另一次续期已成功，state 上亦可同时有 **S2** ∈ `Certs`。  
2. `RenamePeer`：对 `Certs` 做 `peername-rename`；对仍可续期的 `SupersededCerts`（含 **S1**）只做 `RenameSupersededSerials` 登记并保留 `group-change` CRL。  
3. 节点用 **请求中所持 serial**（**S1** 或 **S2** 均可）续期：仅当 serial ∈ `RenameSupersededSerials` 且 `record.PeerName != oldCN` 时带 rename 授权；新叶证 CN 为 **新名**，`PeerID` 不变，groups 为 state 当前值。

### 4.2 续期：选取 `NodeRecord` 与签发 rename 授权

**选取算法（持锁）**

1. `oldCN` = 客户端叶证 **Subject.CommonName**（见 §5.2，不用扩展覆盖后的逻辑名查表前先取 raw CN）；`serial` = 叶证序列号；`pid` = PeerID（扩展或 CSR 一致）。  
2. 若 `rec := state.Nodes[oldCN]` 且 `rec.PeerID == pid` 且 serial 在 `Certs`/`SupersededCerts` 且 `Active` → 用 `rec`。  
3. 否则在 `Nodes` 中 **唯一**匹配：`Active` + 同 `pid` + serial 在 `Certs`/`SupersededCerts`。零条或多条 → `403`。  
4. `revoked && !isSuperseded` → 拒绝；superseded serial 可续期。

**`needsRenew`**：`oldCN != record.PeerName`，或 groups 漂移，或 superseded，或常规续期窗口。

**签发前拒绝（CN 漂移且无 rename 授权）**

在调用 `issueLocked` **之前**：若将签发的叶证 CN（`record.PeerName`）与客户端出示的 `oldCN` 不同，而客户端 `serial` **不在** `record.RenameSupersededSerials` 中 → **403**，不签发、不改 `state`。避免「state 已新名、客户端仍持仅 group-change 的 serial」却拿到无授权的新 CN 证。

**rename 授权是否附带**

- 当且仅当：`record.PeerName != oldCN` **且** 客户端出示的 `serial` ∈ `record.RenameSupersededSerials`。

**签发顺序（禁止先签后补字段）**

`issueLocked` 内在构造 `bundleAuth` / 调用 `bundlePayload` **之前** 必须已确定：

- 新 CN（`record.PeerName`）、groups、叶证 PEM；  
- 若需 rename 授权：`rename_from_peername == oldCN`、`rename_from_serial == 客户端 serial`（与签名 JSON 字段一致）。

然后 **一次** 序列化改名/普通载荷 → `signBytes` 写 `bundle.Signature` → 返回 `Bundle`。续期 handler 在 `saveLocked` 成功后，再对 **外层** `RenewResponse` 做 `writeSigned`（`purposeRenew` + 时间戳），与 join 的 `purposeEnroll` 路径分离。

**禁止** `issueLocked` 返回后再向 bundle 追加 `rename_from_*` 并指望客户端验签通过。

### 4.3 配置文件重命名（目标保护与操作结果）

由 §4.0 **`NodeConfigRenameSession`** 实现：`session.Begin` 返回的 `moved == true` **当且仅当** 在 **该 session 已打开的目录 `fd`** 上，`renameat2`+`RENAME_NOREPLACE` 将 `<old>.yml`→`<new>.yml` 成功。syscall 未执行、失败或被拒绝 → `moved == false`（**禁止** syscall 已成功却报 `moved == false`）。

实现落点：`service/enroll.go`（`renameEnrolledNodeConfig` / session）；`OpenRoot` 与 Web UI `ConfigStore` 同根；**不得**用 `os.Root.Rename` 代替 `renameat2`；不得对逃逸路径 `os.Rename`。逆移动在 **同一 session、同一 `fd`** 上由 `Rollback` 完成（§4.4）。

**平台契约**

- Linux：`renameat2(dirFD, old, dirFD, new, RENAME_NOREPLACE)`（或等价 wrapper）。  
- 其它平台：须提供 **语义等价** 的 no-overwrite 原子 rename；**若运行时检测到不具备该能力**（含文件系统不支持 `RENAME_NOREPLACE`）→ 返回 **明确错误**（实现定义，如 `ErrUnsupported` / 包装 `syscall.ENOTSUP`），**禁止** 回退到可覆盖的普通 `rename`。  
- **不得** 仅用「事先 `Lstat`」代替 no-overwrite syscall。

**`config_dir` 未配置或目录不存在**

| 情况 | 行为 |
|------|------|
| `p2p.config_dir == ""` | 与 `seedEnrolledNodeConfig` 一致：**跳过** 文件重命名；`moved == false`；**不** 作为 rename 事务错误；仅迁移 `state`（若已配置 enroll_server）。Config **读取**路径本来就可以在无 `config_dir` 下工作。 |
| `config_dir` 非空但目录不存在 | `OpenRoot(..., createIfMissing=false)` 失败 → 返回 **明确错误**，**不** 在 `RenamePeer` 内隐式 `mkdir`；`moved == false`；state 事务按 §4.4 回滚。运维创建目录后重试，或接受「仅 state/证书改名、无 yml 文件」。

**竞态**：`RENAME_NOREPLACE` 仅防 **目标路径覆盖**；内容替换靠 §4.0 **`configNodeYAMLLease`** 与 §4.4 迁前校验。

| 条件 | 行为 | `moved` |
|------|------|--------|
| 目标 `<new>.yml` 已存在（含竞态下刚被创建） | `ErrConflict` | `false` |
| 源 `<old>.yml` 存在且 no-overwrite rename 成功 | — | `true` |
| 源不存在 | 无文件操作 | `false` |
| 平台无 no-overwrite | 明确错误 | `false` |

正向 `moved == true` 时 `Begin` 返回的 `FileSnapshot` 须含 §4.0 必填字段，供 `Rollback` **迁回前** 校验 `new.yml` 身份与内容。

### 4.4 失败、回滚与运维恢复

**提交顺序（持锁）**：`previous := state.clone()`；`previousCRL := currentCRL` → supersede + 迁 map → `(sess, moved, snapshot, err) := session.Begin(old, new)` → `regenerateCRLLocked` → `saveLocked`；`fileMoved := moved`。

`saveLocked` 成功 → `session.Commit(sess)`（`Close` 释放 `configNodeYAMLLease`）。

任一步失败 → 还原 `state` + `currentCRL`；**仅当 `fileMoved == true` 且 `sess != nil`** 时调用 `session.Rollback(sess, snapshot)`：

**自动逆移动（必须先确认源文件，再 syscall）**

在 **同一 `sess` 目录 `fd`** 上，**不得**先 `rename` 再验内容：

1. **确认 `new.yml` 仍是迁出的那个文件**：`fstat`/`stat` 得 `Inode`+`Dev` **等于** `snapshot`；读全文 SHA-256 **等于** `snapshot.SHA256`；`Size` 一致。任一不满足（含 Web UI 已 `WriteFileAtomic` 替换、`new.yml` 不存在）→ **不执行** rename；`rollback_finished=false`；**保持**当前路径布局（可能仅 `new.yml`、或 `new`+他人 `old`）。  
2. **确认目标 `old.yml` 不存在**（no-overwrite 要求）。若已存在 → **不移动**；报告目标冲突；`rollback_finished=false`。  
3. 仅当 1–2 通过，才 `renameat2` `new → old` + `RENAME_NOREPLACE`。  
4. 成功后再次读取 `old.yml`，身份与哈希仍须与 `snapshot` 一致；否则 `reverseMoved==true`、`rollback_finished=false`（须人工 § split-brain；租约应已避免常见窗口，此处为防御性断言）。

**禁止** 在 `fileMoved == false` 时调用 `Rollback`。

| 失败点 | 内存 / CRL | 文件逆操作 |
|--------|------------|------------|
| 校验 / `RenameNodeConfig` 错误 | 未提交 | 否 |
| `regenerateCRLLocked` 错误 | 还原 | **仅** `fileMoved` + 快照校验 |
| `saveLocked` 错误 | 还原 | **仅** `fileMoved` + 快照校验 |

**为何不能仅靠「两路径是否存在」**

存在性只说明 **哪个文件名在盘上**；`ConfigStore.Write` 可在 enroll 锁外 **原子覆盖** `<new>.yml` 的字节，或在回滚窗口创建 **另一份** `<old>.yml`。回滚是否成功必须以 **迁出前快照** 与逆移后 `old.yml` 内容是否一致为准；两文件 **同时存在** 时更不能假设哪一份是「原名下的原文件」。

错误返回运维时必须包含：`fileMoved`、**`reverseMoved`**（逆 syscall 是否发生）、`rollback_finished`、`snapshot` 摘要、两路径存在性、两文件 SHA-256（若可读）。

**split-brain 安全重试（运维手工步骤）**

1. **读 `state_file`**：`Nodes` 键为 `<old>` 还是 `<new>`；记录内 `PeerName` 与 `PeerID`。  
2. **两路径并存时**：**同时保留** `old.yml` 与 `new.yml`，分别计算 SHA-256，与运维笔记 / 错误里的 `snapshot` 对照，弄清哪份是 rename 前内容、哪份是误写或 Web UI 覆盖后的内容；**禁止** 在未对照前 `mv -f`。  
3. **备份**两份文件到带时间戳路径。  
4. **state 已为 `<new>` 键（提交成功）**：期望 **`new.yml` 存在** 且内容与业务一致；若仅有 `old.yml` 或内容不对，用快照/备份 **修复正确的 `<new>.yml`**（无覆盖地先改名备份再写入），**不要** 仅凭文件名猜 state 应回滚。  
5. **state 仍为 `<old>` 键（事务失败）**：若 `new.yml` 仍在，**先**确认其 `Inode`/`Dev`+SHA-256 **与正向 `snapshot` 一致**，且 `old.yml` 不存在，再 **no-overwrite** 迁回；若 `new.yml` 已被替换（inode 或哈希与 `snapshot` 不同）→ **不要** 迁回；保留 `new.yml` 与任何已存在的 `old.yml`，对照备份与 `snapshot` 人工处置。  
6. 仅当 state、路径、**身份与内容哈希** 与上面对照规则一致后，再重试 `rename-peer`。

`publishCRL` 仅在 `saveLocked` 成功之后。

---

## 5. 客户端：rename 授权与叶证一致性

### 5.1 为何不能只用 `wasRevoked` 或 `bundle.PeerName`

- `wasRevoked` 在普通 revoke、`group-change` 时亦为真，**不**授权改 CN。  
- 守护进程 **安装的是 `bundle.CertPEM` 中的叶证**；`pki.ExtractIdentity` 在存在 `OIDPeerName` 扩展时会 **用扩展值覆盖** `Subject.CommonName` 作为 `Identity.PeerName`（见 `pki/pki.go`）。换名决策不能只读扩展或只读 JSON。  
- `verifyBundleSignature` 只保证 **payload 字节** 与签名一致，**不**保证 JSON 与叶证各字段一致。

### 5.2 校验顺序（每次续期写盘前全部满足）

1. **Renew 响应**验签（`purposeRenew` + 时间戳）。  
2. **Bundle 载荷**验签（§6.1；普通续期与改名续期字节规则不同）。  
3. 链与吊销：`pki.VerifyCertificatePEM(bundle.CertPEM, pki.VerifyOptions{...})` 成功。`VerifyResult` **不含** 叶证指针，实现须在验链后用 **`pki.ParseCertificates([]byte(bundle.CertPEM))[0]`** 取得 `leaf *x509.Certificate`。  
4. 命名（**普通续期与换名共用**）：`leafCN` = `leaf.Subject.CommonName`；`extName` = `pki.ExtractIdentity(leaf).PeerName`；`authName` = 验签 payload 的 `peername`。**必须** `leafCN == extName == authName`。  
5. **PeerID**（续期叶证 **必须** 带 `OIDPeerID` 扩展，与入网签发一致）：`keyPID` = `pki.PeerIDFromPublicKey(leaf.PublicKey)`；`extPID` = `ExtractIdentity(leaf).PeerID`；`localPID` = 本机 key/host。**必须** `extPID != ""` 且 `extPID == keyPID == localPID`。缺扩展或三者任一不等 → 拒绝。  
6. **换名授权（仅当 `authName != 本地当前 PeerName`）**：步骤 4–5 通过后，要求 `rename_from_*` 与本地旧名、当前 serial 一致。  
7. **未换名**：沿用 serial / NotAfter 规则；payload **不得** 含 `rename_from_*`。  
8. 通过后才 `WriteFileAtomic`、`Reload`、`updateLocalIdentity`。

任一失败 → **磁盘叶证 serial / CN 不变**，运行时 identity 不变。

### 5.3 热生效

在 §5.2 换名分支成功且叶证 CN 实际变化后，执行与 `groupsChanged || wasRevoked` 相同的 `registerSelf`、断连、`enforcePolicy`、`TriggerAnnounce`。

### 5.4 负向测试（必须自动化）

| 用例 | 预期 |
|------|------|
| 无 rename 授权 / 错 serial | 验签通过仍拒绝；磁盘与 identity 不变 |
| **分裂 A（元数据 vs 叶证 CN）** | renew 与 bundle 签名均有效；payload `peername` 仍为 **旧名**，`rename_from_*` 看似合法，但 **`CertPEM` 叶证 `Subject.CommonName` 已是新名**（或反之）→ 拒绝；磁盘与 identity 不变 |
| **分裂 B（扩展/payload vs DN）** | 双签名有效；`extName` 与 payload `peername` 一致且符合授权；**`Subject.CommonName` 不同** → 拒绝；磁盘与 identity 不变 |
| **分裂 C（签名目标 vs 叶证仍旧名）** | 双签名有效；`leafCN == extName ==` 本地旧名；payload `peername` 为 **新名** → 拒绝 |
| **公钥 PeerID 不一致** | `extPID` 与本地一致，但 `PeerIDFromPublicKey(leaf.PublicKey) != localPID` → 拒绝 |
| **缺 PeerID 扩展** | 叶证无 `OIDPeerID` 或 `extPID == ""` → 拒绝 |
| group-change 续期 | `leafCN == extName == authName ==` 本地旧名；payload **无** rename 键（§6.1） |

### 5.5 服务端组合测试

见 §8.2「set-groups → rename → 晚续期（持 S1）」。

---

## 6. 实现清单（可执行）

### 6.1 签名载荷：普通续期 / join 与改名续期兼容

**签名 JSON 与传输 JSON 分离**

- `encoding/json` 对 **string** 字段：`omitempty` 会在值为 `""` 时 **省略该键**。风险 **不是**「空 rename 字符串仍进 JSON」，而是把 `rename_from_*` 放进 **签名用** `bundleAuth` 会改变字段集合/顺序，或误用 `map` 破坏字节级兼容。  
- **Join、普通续期、`set-groups` 续期**：`bundlePayload` 仍用 **与 feature 前相同的** `bundleAuth`（**不含** rename 字段）；`go test` golden **签名 payload 字节**不变。  
- **改名续期**：专用 `bundleAuthRename`（或等价）在签前一次性写入 rename 字段。

**传输层 `Bundle`（HTTP JSON）**

- `enroll/types.go` 的 `Bundle` 增加 `RenameFromPeerName`、`RenameFromSerial`，标签 `json:"...,omitempty"`。  
- **普通 join、普通续期、`set-groups` 续期**：签发/序列化时 **必须** 保持两 `RenameFrom*` 字段为 **空字符串**（或不设置），使 `omitempty` **从传输 JSON 省略** 这两键；transport golden 与 feature 前 **字节相等** 以此为先决条件。  
- **改名续期**：两字段非空，传输 JSON 含 `rename_from_*`。  
- 测试对 **签名 `bundlePayload` 字节** 与 **传输 `Bundle` JSON 字节**（`RenewResponse`/`EnrollResponse` 内嵌 `bundle`，口径与 golden 固定一致）**分别** golden；二者不是同一串。

| 场景 | 签名 `bundlePayload` | 传输 `Bundle` JSON |
|------|---------------------|-------------------|
| Join / 普通续期 / group-change | 遗留 `bundleAuth` 无 rename 键 | `RenameFrom*` 为空 → JSON **无** rename 键；body golden |
| rename 后续期 | `bundleAuthRename` 含 rename 键 | 非空 `RenameFrom*` |

**禁止** 对遗留 **签名** 路径改用 `map[string]any`（键序与 struct 不同）。

**版本前提**：见 §1.1；旧 daemon 不能完成在线改名。

### 6.2 Enroll 与运行时

| 文件 | 改动 |
|------|------|
| `enroll/store.go` | `NodeRecord.RenameSupersededSerials []string`；`cloneNodeRecord` / `State.clone` 深拷贝该切片 |
| `enroll/types.go` | `Bundle.RenameFrom*` 传输字段（`omitempty`）；与签名 struct 分离 |
| `enroll/sign.go` | 双路径 `bundlePayload`；普通路径 `Bundle.RenameFrom*` 保持 `""` |
| `enroll/server.go` | `RenamePeer`（`session.Begin`/`Rollback`/`Commit`）；续期选取；签发前 CN/`RenameSupersededSerials`；`issueLocked` 签前 rename 字段；双表 serial 登记 |
| `enroll/admin.go` | `rename-peer` |
| `service/enroll.go` | `NodeConfigRenameSession`：`OpenRoot` → `root.Open(".")` → `dir.Fd()` + `renameat2`；`configNodeYAMLLease`；`seedEnrolledNodeConfig` 写盘前持租约；`doRenewCertificateWithStatus` §5.2 |
| `webui/server.go` | `ConfigStore.Write` / `Delete`：持租约直至原子写/删结束 |
| `service/webui.go` | 向 `ConfigStore` 注入租约回调（或共享 `nodeRuntime` 锁） |
| `cli/enroll.go` | `rename` 子命令 |

### 6.3 Web UI

| 文件 | 改动 |
|------|------|
| `webui/types.go` | `Backend.RenameNodePeer(old, new string) (*enroll.NodeRecord, error)` |
| `service/webui.go` | 实现 |
| `webui/server.go` | `PUT /api/v1/nodes/{peername}/peername` |
| `webui/assets/index.html` | `edit-node-cert-peername` 输入框 |
| `webui/assets/app.js` | 保存顺序：**先** `peername` **后** `groups`；rename 成功后第二步 **必须** 使用服务端返回记录中的 **`PeerName`（新名）** 调用 set-groups，**不得** 仅用表单里未确认的草稿名；若 groups 步失败，**保留 rename 已成功结果**，UI 提示 **部分成功**（证书名已改、分组未更新），并展示当前服务端 `Groups` |

---

## 7. 冲突、解析占用与连通性

### 7.1 管理操作冲突（摘要）

`new` 被占用（含非同 `PeerID` 的 state / Pending / `PeerNameInUse`）、`old == ServerPeerName`、`node-crl` 独立吊销、`new` 命中 `_acl` / 保留名、**竞态下** `<new>.yml` 已存在（§4.3）、节点 `revoked` 等 → `ErrConflict` / `ErrNotFound` / `ErrInvalid`，且不写盘。

### 7.2 节点仍持旧证

CRL 生效后，新握手 / 注册拒绝旧证；须完成 rename 授权续期或 §3.5 手工 join。

### 7.3 旧名：`resolve` 与 `peerNameInUse` **不是同一机制**

| 机制 | 代码位置 | 行为 |
|------|----------|------|
| **`centerRegistry.get`** | `service/node.go` | 按 `registryRecordTTL`（**20 分钟**）丢弃 **过期** resolve 记录 → **`resolve(old)` 可能已失败**。 |
| **`peerNameInUse`** | `service/enroll.go` | 在 `registry.get` 之后仍读 **`memberSync.regCache[peerName]`**，**无 TTL、无 ExpiresAt 判断**；只要条目存在且 `Record.PeerID !=` 申请的 PeerID → 视为占用。 |

因此：**旧 peername 可以已经不能 resolve，但仍阻塞另一 PeerID 的普通 enroll / authkey**（直到该 `regCache` 条目被 **覆盖** 或 **进程重启等导致缓存丢失**）。**本设计不承诺** 「约 20 分钟后自动释放占用」。

**若产品上要自动释放占用**（**非**本最小范围，需单独立项）：在 `peerNameInUse` 读 `regCache` 时增加与 `centerRegistry` 类似的 **时效 / registry 版本** 判断，或在 rename 后由 config-admin 推送「删除 digest」——**未采用则不改 `peerNameInUse`**。

rename 目标名检查：对 **本节点** `record.PeerID` 占用旧名 regCache 条目时 **豁免**（仅 state 已迁走、同名仍缓存的常见情况）。

### 7.4 隧道与验收口径

- 不保证旧名 resolve 立即可用或不可用（两缓存分离，§7.3）。  
- CRL 生效 + 对端仍持吊销旧证 → 新握手失败（现有逻辑）。  
- rename 续期完成后，本机叶证 CN 为 new，`registerSelf` / 公告使用新名。

---

## 8. 测试计划

### 8.1 命令

```bash
go test ./enroll/... -count=1
go test ./service/... -count=1
go test ./cli/... -count=1
go test ./webui/... -count=1
make test
```

### 8.2 `enroll` 包

| 用例 | 断言 |
|------|------|
| Rename happy path | 读 `state_file`：`Nodes[new]` 存在、`Nodes[old]` 不存在；`Nodes[new].PeerName == new`；`PeerID` 与改前相同；`RenameSupersededSerials` 含被 supersede 的 serial；CRL 含对应 `peername-rename`（若来自 `Certs`） |
| 续期 rename 授权 | 仅当 serial ∈ `RenameSupersededSerials` 且 `oldCN != record.PeerName` 时签名 payload 含 rename 键；**已在新 CN 上的普通续期**：签名 payload + 传输 JSON 双 golden |
| **set-groups → rename → 晚续期（持 S1）** | 全程 **不** 在中间 renew；`UpdateGroups` 后 `Certs` 空、`SupersededCerts` 含 S1、CRL Reason=`group-change`；`RenamePeer` 后 S1 ∈ `RenameSupersededSerials` 且 S1 的 CRL Reason **仍** 为 `group-change`；最后用 **S1** renew：rename 授权；叶证三角名为 **new**；`PeerID` 不变；`Groups` 等于 set-groups 后的值 |
| **双表非空 → rename → 持 S1 renew** | `UpdateGroups` 后已成功签发 **S2**（CN 仍为 **旧名**）：`Certs` 含 S2、`SupersededCerts` 含 S1；节点用 **S1** renew → rename 授权，新 CN；S1 的 CRL Reason 仍为 `group-change` |
| **双表非空 → rename → 持 S2 renew** | 同上 setup，`RenamePeer` 后 S2 ∈ `RenameSupersededSerials` 且 S2 经 `peername-rename` CRL；节点用 **S2**（叶证 CN 仍为 **旧名**）renew → **必须** 带绑定 S2 的 rename 授权，签发新 CN；**不得** 走无 rename 键的普通载荷 |
| **已在新 CN 下的普通续期** | 节点磁盘叶证已是 **新名**（rename 续期已成功至少一次）；再 renew → 签名 payload **无** `rename_from_*`、**bundlePayload golden** 与 feature 前一致；传输 body golden 与 feature 前一致 |
| **续期 CN 变无授权** | state 已 `PeerName=new`，客户端 serial 仅在 `SupersededCerts`、**不在** `RenameSupersededSerials` → `serveRenew` **403**，未调用 `issueLocked` |
| group-change 续期 | payload **无** `rename_from_*`；golden 字节不变 |
| `node-crl` | 叶证 serial 仅在 **非** supersede 路径被 `revoke` / 外部 `Revocations` 标记时：`RenamePeer` 返回 `ErrConflict`；`state.Nodes[old]` 未改；`RenameSupersededSerials` 仍为空 |
| 目标名占用 | `state.Nodes[new]` 已存在 **或** Pending 占 `new` **或** `PeerNameInUse(new, otherPID)` → `ErrConflict`；`Nodes[old]` 仍在原键 |
| 双配置文件 | `config_dir/old.yml` 与 `config_dir/new.yml` **同时**存在时 forward rename → `ErrConflict`；state 未迁移 |
| **文件** forward 失败 | 注入 `RenameNodeConfig` 返回 error；`state_file` JSON 与调用前 **字节相同**（或 deep equal `Nodes` 键集） |
| **源缺失** + `saveLocked` 失败 + 期间他人创建 `new.yml` | 正向 `moved==false`；回滚 **不** 调用逆移动；`new.yml` 仍在；state 键仍为 `old` |
| **`regenerateCRLLocked` 失败** 且正向 `moved==true` | state/CRL 回滚；`Rollback` 前校验通过后 `new.yml` 不存在、`old.yml` 身份+哈希等于 `snapshot` |
| **竞态：预检后 Write 创建 new.yml** | 模拟 no-overwrite rename 失败 → 整个 `RenamePeer` 失败且无 state 迁移（或事务回滚后一致） |
| Admin `rename-peer` | HTTP 200 + body 含新 `peername`；非法 `old==ServerPeerName` → 4xx `ErrInvalid`；`old==new` 且 Active → 200 且无 CRL 版本递增 |

### 8.3 `service` 包

| 用例 | 断言 |
|------|------|
| 授权续期 | 续期后读 `node_cert_file`：叶证 CN=`new`；`pki.VerifyCertificate` 的 `PeerID` 与改前相同；`ExtractIdentity` 的 groups 与 server 一致 |
| 无授权 / 分裂 A / B / C / 公钥 PeerID | **磁盘** 叶证 serial、CN 不变；`certholder` identity 不变 |
| `NodeConfigRenameSession` | `root.Open(".")` 的 `Fd()` 用于正/逆 `renameat2`；租约覆盖 `Write`/`Delete`/`seed` |
| **写者先持租约，rename 后启动** | goroutine A 持锁写入 `new.yml` 中途阻塞；`RenamePeer` 在 `Begin` 阻塞直至 A 完成；回滚路径不出现「确认后被覆盖」 |

### 8.4 `cli` / `webui`

| 用例 | 断言 |
|------|------|
| CLI rename | IPC 发出 body `peername`/`new_peername` 与 flag 一致；退出码 0 时 stdout/JSON 含新名 |
| `PUT .../peername` | 200 后 `GET` 节点列表键名为 **new**；`config_dir` 文件名同步（若原有 `old.yml`） |
| Web 先 rename 后 groups |  mock：rename 返回 `PeerName=newA`；后续 set-groups 请求 path/body 使用 **newA**；若 set-groups 返回 500，前端仍显示 peername=newA，groups 为改前服务端值，文案含「部分成功」 |

### 8.5 解析占用与连通性（分开测）

1. **Resolve TTL**：在测试 harness 中向 `centerRegistry` 写入 `old` → 快进超过 `registryRecordTTL` → `registry.get(old)` 为 false（**resolve 不再命中**）。  
2. **Occupancy**：同一 `old` 在 `memberSync.regCache` 中仍指向原 PeerID → `peerNameInUse(old, otherPeerID)` **仍为 true**，即使步骤 1 已失败。  
3. **CRL + 握手**：B 被 rename、CRL 到 A、B 未续期 → A 新握手 B **失败**（可选 e2e）。  
4. **续期完成后**：`resolve(new)` 得同一 PeerID；**不断言** `resolve(old)` 与占用同时释放。

### 8.6 失败逆移动

| 用例 | 断言 |
|------|------|
| 逆移动时 `old.yml` 已被他人创建（目标冲突） | `saveLocked` 失败；`state_file`：`Nodes` **仅** `<old>`；`reverseMoved==false`（syscall 未成功或 no-overwrite 拒绝）；**外部写入的 `old.yml` 字节完整保留**；**`new.yml` 仍为正向迁出后、替换前的原始字节**（等于 `snapshot`）；`rollback_finished=false` |
| **迁前确认失败**（inode/哈希 ≠ `snapshot`，模拟无租约泄露） | `reverseMoved==false`；不移动；`new.yml` 保持当前内容 |
| syscall 成功但事后校验失败 | `reverseMoved==true`、`rollback_finished=false` |

### 8.7 端到端验收（管理员 rename → 在线换证 → 解析）

在 `service` 测试（或 `//go:build e2e` 扩展）中串行：

1. 三节点 harness：控制节点 enroll_server + 被改名 leaf（`auto_renew`）+ 观察者。  
2. 管理员对 leaf 执行 `RenamePeer(old, new)`；断言 `state_file`、`config_dir` 文件名（若启用）。  
3. leaf **进程已运行**；触发 `/v1/renew-check`（或等待 loop）；断言磁盘叶证 **三角名** 为 `new`、`PeerIDFromPublicKey` 与改前相同、`certholder.Reload` 已生效（identity 热更新）。  
4. 观察者对 **`new`** 做 member resolve，得到 **同一 PeerID**；对 **`old`** 不断言与占用同步释放（§7.3）。

---

## 9. 流程图

```mermaid
sequenceDiagram
  participant Op as 运维
  participant ES as enroll_server
  participant FS as config_dir
  participant Node as 被改名节点

  Op->>ES: rename-peer
  ES->>ES: supersede, RenameSupersededSerials, 迁 state
  ES->>FS: renameat2 NOREPLACE
  ES->>ES: CRL, saveLocked
  Node->>ES: renew（旧 serial, 可为 S1）
  ES->>Node: 改名 payload（签前含 rename_from）+ 新叶证
  Node->>Node: 三角名+公钥 PeerID, 写盘 Reload
```

---

## 10. 实现检查清单

- [ ] 签名 payload + 传输 JSON 双 golden；join/普通续期（已在新 CN）  
- [ ] `root.Open(".")` → `Fd()` + `renameat2`；`configNodeYAMLLease` 覆盖 Write/Delete/seed  
- [ ] `Rollback` 返回 `reverseMoved` 与 `rollbackFinished`；迁回前 snapshot 校验  
- [ ] `RenameSupersededSerials`：`Certs`+`SupersededCerts` 全量仍可续期 serial；双表非空 + 持 S1  
- [ ] `serveRenew` 签发前：CN 变但 serial 无 rename 授权 → 403  
- [ ] `issueLocked` 签前写入 rename 字段  
- [ ] 客户端：三角名；`extPID` 必填且 `extPID==keyPID==localPID`；分裂 A/B/C  
- [ ] `config_dir` 空/缺失语义  
- [ ] §8.7 端到端；§3.5 停机 + 启动 CRL 拒绝 → join 新名  
- [ ] §7.3 resolve vs `peerNameInUse`；§8.5 分开测试  
- [ ] §3.5 `auto_renew: false` join + **重启**；§1.1 版本前提  
- [ ] Web UI：groups 步用服务端新名；部分失败文案  
- [ ] `cloneNodeRecord` 拷贝 `RenameSupersededSerials`  

---

*本文仅设计；未改动 Go 代码。实现后运行 `make test` 及 §8.1。*