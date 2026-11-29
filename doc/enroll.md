# 节点入网（enroll）

`pnet join` 用来自动接入新节点，体验类似 Tailscale 连接 Headscale：新节点提交申请，服务端批准后自动签发证书、下发引导配置，之后证书自动续期，吊销结果会同步到全网。整个过程不需要手工拷贝证书。

## 1. 流程

```
新节点                                     控制节点（pnet daemon + enroll_server）
  │ pnet join <token>                             │
  │ ① 本地生成 ed25519 私钥（私钥不离开本机）       │
  │ ② CSR ──── HTTP POST /v1/enroll ──▶ pending，返回 id + 校验码
  │    显示「verification code: 7F3K-Q9WD」          │
  │ ③ 长轮询 GET /v1/enroll/{id} ◀───────────────── │ pnet enroll approve --group ops 7F3K-Q9WD
  │                                               │  → 中间 CA 签发证书
  │                                               │  → 按 _groups/<group>.yml 生成 config_dir/<peer>.yml
  │ ④ 收到证书链 + CA + CRL + 引导配置 ◀────────────┘
  │ ⑤ 写入 node.key / node.crt / ca.crt / pnet.yml
  │ ⑥ pnet -c pnet.yml 启动；业务配置由 member-sync 下发
  │ ⑦ 证书用掉 2/3 寿命后，用当前私钥对 POST /v1/renew 签名，自动续期
  │ ⑧ 吊销：CRL 由 CA 签名，通过 member-sync gossip 同步到全网
```

## 2. 安全模型

| 风险 | 措施 |
|------|------|
| 首次连接被中间人攻击 | 入网走 HTTP。成功响应和 bundle 都由在线中间 CA 签名；join token 带 `ca=sha256:<根证书指纹>`，客户端只接受能追溯到这个根的签发 CA（`IsCA` 且 `KeyUsageCertSign`）的签名，不看传输层证书。bundle 里多出来的 CA 只当中间证书，不能当信任锚 |
| 其他成员节点冒充入网服务 | token 带 `peer=<服务端 peername>`；这个名字写在被签名的响应里，对不上就拒绝。普通成员证书没有签发权，签不出客户端会接受的响应 |
| 重放入网响应或旧证书 | 每次 `pnet join` 自选 nonce，入网和轮询响应的签名必须带回这个 nonce；续期签名带回本次请求的时间戳。续期只安装比当前叶子更晚过期、且不在本地 CRL 里的证书 |
| 抢注同名申请 | 两端都显示由 peerID 推导的**校验码**，管理员批准前核对；同名但不同密钥的申请会标记 `conflict`，必须加 `--force` 才能批准 |
| 冒用离线签发节点的 peername | 入网服务同时查询 member-sync 注册表：若该名已由其他 peerID 公告，预授权 key 直接拒绝，人工审批也标记 `conflict` 并要求 `--force`（强制接管后需离线吊销旧证书） |
| 通过 CSR 夹带权限 | 服务端忽略 CSR 里的 subject 和扩展，peername、groups 由服务端决定；**在线签发永远不写 roles**，`config-admin` / `policy-admin` 只能离线签发 |
| 在线 CA 泄露 | 根 CA 保持离线，`enroll_server` 只持有 `pathlen=0` 的中间 CA；泄露后用根 CA 吊销该中间 CA 即可 |
| 私钥泄露 | 私钥只在新节点本地生成，CSR 自签名证明持有私钥；续期要求 CSR 公钥与当前证书一致 |
| 恶意刷申请 | 每 IP 每分钟最多 20 次申请；每 IP 最多 5 个待批申请；全局上限 `max_pending`；待批申请 `pending_ttl` 后过期 |
| 吊销延迟 | 证书默认 30 天有效期；CRL 通过 gossip 秒级扩散，收到后立即断开被吊销节点的已有连接，并拒绝其注册记录 |

## 3. 服务端准备

```bash
# 根 CA（离线保管，已有可跳过）
pnet cert gen-ca --peername root --group ops --out-cert root.crt --out-key root.key --days 3650

# 在线中间 CA：pathlen=0，只能签叶子证书
pnet cert gen-intermediate-ca --peername issuer --group ops \
  --ca-cert root.crt --ca-key root.key \
  --out-cert /etc/pnet/issuer.crt --out-key /etc/pnet/issuer.key --max-path-len 0 --days 730
```

控制节点自己的证书仍离线签发，并带上 `config-admin` 角色，以便下发业务配置：

```bash
pnet cert issue --peername center --group ops --roles config-admin \
  --ca-cert root.crt --ca-key root.key --out-cert center.crt --out-key center.key
```

```yaml
# center.yml
p2p:
  ca_files: [/etc/pnet/root.crt]
  node_cert_file: /etc/pnet/center.crt
  node_key_file: /etc/pnet/center.key
  listen_addrs: [/ip4/0.0.0.0/tcp/4101, /ip4/0.0.0.0/udp/4101/quic-v1]
  external_addrs: [/dns4/ctl.example.com/tcp/4101]
  config_dir: /etc/pnet/node-configs

enroll_server:
  enabled: true
  listen: 0.0.0.0:8443              # HTTP
  public_addr: ctl.example.com:8443 # 写进 join token 的地址
  # public_tls: true                # 前面有 TLS 终结（Cloudflare 等）时打开；服务端仍是 HTTP
  ca_cert_file: /etc/pnet/issuer.crt
  ca_key_file: /etc/pnet/issuer.key
  state_file: /var/lib/pnet/enroll.json
  cert_days: 30                    # 默认 30
  pending_ttl: 1h                  # 默认 1h
  max_pending: 100                 # 默认 100
  default_groups: [ops]            # approve 不带 --group 时使用
  # name_pattern: '^[a-z0-9][a-z0-9-]{0,62}$'
  # boot_addrs: [...]              # 下发给客户端的 boot_addrs；默认取本节点公网地址 + /p2p/<id>
  # client_template_file: /etc/pnet/client-template.yml
```

`enroll_server` 不支持热重载，修改后需重启 daemon。

### 前面加 TLS（Cloudflare 等）

入网服务只提供 HTTP。认证在响应签名里，不依赖外层证书。要经过 Cloudflare 时，橙色云代理的源站协议选 HTTP，指到 `listen`；客户端访问的是 Cloudflare 的 HTTPS 地址，所以打开 `public_tls`。客户端会连 `https://`，并且不校验外层证书。

```yaml
enroll_server:
  listen: 127.0.0.1:8443
  public_addr: ctl.example.com:443
  public_tls: true
```

join token 里会多一个 `tls=1`。源站到 Cloudflare 这一段如果是明文，预授权 key、轮询 token 和引导配置里的 `obfs_key` 在这一段可见；中间人仍然换不了证书和配置。经代理后，服务端看到的来源 IP 是代理地址，按 IP 限流会退化为全局限流。

### 引导配置

客户端拿到的 `pnet.yml` 由以下几部分组成：

1. `client_template_file`（可选）：一份完整的 pnet.yml 模板，用来预置 listen_addrs、obfs、socks5 等；
2. 自动补全：`boot_addrs`（模板为空时）、`config_sync_peer`（本节点有 `config-admin` 时填本节点）、`obfs` / `obfs_key`（与服务端一致）；
3. 客户端写入：`ca_files`、`node_cert_file`、`node_key_file`、`enroll.server`、`enroll.server_peername`。

CA 文件按原样逐字节下发，两端由 CA 推导出的 obfs 密钥因此保持一致。

### 按组生成业务配置

在 `config_dir/_groups/<group>.yml` 放组模板。节点被批准时，如果 `config_dir/<peername>.yml` 还不存在，就复制第一个匹配组的模板，随后由现有的 config-admin 发布循环加密下发（见 [pnet.md 模式三](pnet.md#模式三配置分发config_dir--config_sync_peer)）。

## 4. 接入新节点

管理员在控制节点上执行（必须与 daemon 同一个系统用户，通过本机 IPC 通信；**flag 必须写在位置参数之前**）：

```bash
pnet enroll token -c center.yml
# pnetjoin://ctl.example.com:8443?ca=sha256%3A...&peer=center
```

在新节点上执行：

```bash
sudo pnet join --dir /etc/pnet --name web-01 'pnetjoin://ctl.example.com:8443?ca=...&peer=center'
# peername:          web-01
# peerid:            12D3KooW...
# verification code: 7F3K-Q9WD
# waiting for approval; on the server run:
#   pnet enroll approve --group <group> 7F3K-Q9WD
```

回到控制节点：

```bash
pnet enroll list -c center.yml
# CODE       PEERNAME  HOSTNAME  REMOTE        AGE  NOTE
# 7F3K-Q9WD  web-01    web-01    203.0.113.5   12s
pnet enroll approve -c center.yml --group ops 7F3K-Q9WD
```

新节点随即写入文件并提示 `start with: pnet -c /etc/pnet/pnet.yml`。

- `--name` 默认取主机名并做规范化；
- 已存在的 `pnet.yml` 不会被覆盖（证书和 CA 会更新），需要重新生成时加 `--force-config`；
- 同一私钥再次执行 join（证书丢失、离线太久已过期）会**直接重签**，不需要再次批准；被吊销的节点除外。
- 待批申请超过 `pending_ttl` 后不能再批准，需要客户端重新执行 join。
- 审批（包括 `--force` 替换同名节点）只有在状态文件写入成功后才生效；配置生成或落盘失败时保留原节点、证书记录和待批申请，修复错误后可重试。

### 预授权 key（批量部署 / CI）

```bash
pnet enroll authkey create -c center.yml --group ci --ttl 24h [--reusable] --desc "runner pool"
# id:    a1b2c3d4
# key:   pnetkey-...
# token: pnetjoin://...&key=pnetkey-...
pnet join --name runner-07 '<token>'          # 自动批准
pnet enroll authkey list -c center.yml
pnet enroll authkey delete -c center.yml <id>
```

服务端只保存 key 的哈希，明文仅在创建时显示一次。非 `--reusable` 的 key 只能用一次；预授权 key 不能抢占已被占用的 peername。

## 5. 续期

`pnet join` 写入的配置包含：

```yaml
enroll:
  server: ctl.example.com:8443
  server_peername: center
  # tls: true           # 仅当前面有 TLS 终结时由 join 写入
  # auto_renew: false   # 关闭自动续期
```

daemon 会在证书用掉 2/3 寿命时续期（30 天证书大约在第 20 天）。续期请求用当前私钥签名，并带上当前证书；服务端核对签名、证书链和吊销状态后再签发。失败按 5 分钟到 1 小时指数退避重试。新证书原子写回 `node_cert_file`，并热替换进 TCP/WS/QUIC 握手和 member-sync 公告，不需要重启。已建立的连接不受影响，新连接使用新证书。

`pnet join` 在前面有 TLS 终结时会把 `enroll.tls: true` 写进配置，续期沿用同样的拨号方式。

- 带 roles 的证书不参与自动续期（服务端也会拒绝），需要离线续签；
- 如需在线修改已入网节点的分组，可在 Web UI 编辑节点或在服务端执行 `pnet enroll set-groups -c center.yml --group <group> <peername>`：服务端会立即吊销该节点当前证书并广播 CRL，节点保持原有 `PeerID` 并通过 `/v1/renew-check` 自动获取新分组证书后热生效，无需人工 SSH 重启；
- 节点离线超过证书有效期后，直接用同一私钥重新执行 `pnet join` 即可。

## 6. 吊销与修改分组

```bash
pnet enroll set-groups -c center.yml --group ops --group db web-01
pnet enroll revoke -c center.yml web-01
pnet enroll nodes -c center.yml
```

吊销会把该节点所有未过期证书的序列号写入新 CRL（v2，带递增 CRL Number）。控制节点应用这份 CRL 后，通过 member-sync 摘要（`crls` 字段）和 `/pnet/crl-fetch/v1` 扩散到全网。各节点收到后：

1. 校验 CRL 签名，以及签发者证书链能否追溯到本地 `ca_files`；
2. 只接受 CRL Number 更大的版本，防止回滚；
3. 立即断开被吊销节点的连接，后续握手、注册记录、已缓存的身份一律拒绝；
4. 持久化到 `p2p.crl_cache_dir`（默认 `<node_cert_file 所在目录>/crl-cache`），重启后仍然有效。

离线 `pnet cert gen-crl` 生成的 CRL 现在也带 CRL Number。放进 `policy.crl_files` 后，只要签发者在 `ca_files` 中，同样会被 gossip 到全网。

## 7. 状态文件与运维

- `state_file`：JSON 格式，权限 0600，原子写入。记录节点、待批申请、预授权 key 哈希、吊销列表和 CRL Number。**需要备份**；丢失后已签发的证书仍然有效，但无法续期，也无法吊销。
- 控制节点每 24 小时重签一次 CRL（有效期 7 天），并清理已过期的吊销条目。
- 同一批节点只运行一个 `enroll_server`；多副本共享状态暂不支持。
