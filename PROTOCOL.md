# KSV 帧协议 v1

本文件是 agent / App / PC 三端通信的唯一规范。改协议先改这里，再改三端实现。

## 0. 拓扑

```
┌──────────────┐   A 通道：TCP 7022 或 unix socket   ┌───────────┐   B 通道：am start + abstract socket   ┌──────────────┐
│ PC 端        │ ──────────────────────────────────> │ ksv-agent │ ────────────────────────────────────> │ App          │
│ KsvApkSigner │ <────────────────────────────────── │  (root)   │ <──────────────────────────────────── │ SignActivity │
└──────────────┘        KSV 帧 / SSH agent 协议      └───────────┘        KSV 帧（原始字节回传）          └──────────────┘
```

- **A 通道**：PC ↔ agent。SSH 场景下说的是 OpenSSH 的 agent 协议（本规范不改它）；
  APK 签名与证书查询用 KSV 帧。
- **B 通道**：agent ↔ App。请求用 `am start` 的 Intent extra 送，响应由 App 主动连
  agent 开的 abstract unix socket 写回。
- **私钥永远不离开 App 进程**，A/B 通道只传待签数据与签名结果。

## 1. 外层判别

连接建立后第一件事：**阻塞读满 4 字节**，不 poll、不 peek、不设超时。

| 前 4 字节 | 走的协议 |
|---|---|
| `4B 53 56 01` (`"KSV"` + 版本 1) | KSV 帧协议，之后每一帧都是第 2 节的结构 |
| 其余 | OpenSSH agent 协议，这 4 字节就是包长（大端 u32） |

判别是安全的，不靠概率：

- SSH agent 包长上限 1 MiB = `0x00100000`，而魔数 `0x4B535601` 是它的 1200 多倍，
  任何合法 SSH 客户端都发不出这个长度。
- 反过来魔数是常量，SSH 解析器不会把它当长度。

不要用"先等 500ms 看有没有数据、再看前几个字节像不像某个前缀"的做法——TCP 分段、
慢链路都会让判别失败，而且前缀判别和 SSH 的二进制度量混在同一处，加一个消息就要加一个前缀。

## 2. 帧格式

帧头 16 字节，全部大端：

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 3 | magic | `"KSV"` |
| 3 | 1 | version | 当前 `0x01` |
| 4 | 1 | opcode | 见第 4 节 |
| 5 | 1 | status | 请求帧必须为 `0x00`；响应帧见第 5 节 |
| 6 | 2 | flags | 保留，必须 `0x0000` |
| 8 | 4 | request_id | 响应原样回填请求里的值 |
| 12 | 4 | payload_len | `<= 1048576`（1 MiB） |
| 16 | payload_len | payload | TLV 序列，见第 3 节 |

一个连接上可以连续发多帧。任何一帧解析失败或长度越界，**直接关连接**，不发错误帧
（此时无法确定对端还能不能正确解帧）。

## 3. TLV

```
tag   u8
len   u16 大端
value len 字节
```

- 顺序不要求，同名字段重复时按出现顺序（`CERT` 允许重复）。
- **未知 tag 必须跳过**。这是后加字段不破坏旧实现的唯一依据。
- 未知 opcode 回 `ERR / EOPNOTSUPP`。

## 4. opcode

| 值 | 名 | 方向 | payload |
|---|---|---|---|
| `0x01` | HELLO | 请求 | `CLIENT`, `SCOPE` |
| `0x02` | SIGN | 请求 | `SCOPE`, `ALG`, `KEY` 或 `PUBBLOB`, `DATA`, 可选 `HOSTKEY` `SESSION_ID` `BIND_SIG` `TARGET` |
| `0x03` | CERT | 请求 | `KEY` |
| `0x04` | PING | 请求 | 空 |
| `0x05` | LIST_APK | 请求 | 空 |
| `0x10` | BYE | 请求 | 空，agent 收到直接关连接 |
| `0x80` | SIGN_OK | 响应 | `SIG` |
| `0x81` | CERT_OK | 响应 | `CERT` × N |
| `0x82` | PING_OK | 响应 | `CLIENT` |
| `0x83` | HELLO_OK | 响应 | `CLIENT`, `SCOPE`, 可选 `MSG` |
| `0x85` | LIST_APK_OK | 响应 | `APK_ENTRY` × N |
| `0xFF` | ERR | 响应 | `MSG`，可选 `REASON` |

请求-响应严格配对：一帧请求对应一帧响应，响应 opcode 必须是上表配对的类型。
不配对的响应视为内部错误。

## 5. status

| 值 | 名 | 含义 | PC 端该怎么做 |
|---|---|---|---|
| `0x00` | OK | 成功 | |
| `0x01` | EBADREQ | 帧头或 TLV 不合法 | 客户端有 bug |
| `0x02` | EOPNOTSUPP | 未知 opcode | 升级对端 |
| `0x03` | ENOKEY | 找不到条目 | 检查 `--agent-key` |
| `0x04` | EALG | 算法不在白名单 | 检查证书的公钥类型 |
| `0x05` | EDENIED | 用户拒绝或生物识别失败 | 提示重按指纹 |
| `0x06` | ETIMEOUT | 等待超时 | 检查手机是否亮屏、网络是否通 |
| `0x07` | EINTERNAL | agent / App 内部异常 | 看 `/tmp/ksv-agent.log` |
| `0x08` | ETOOBIG | 超过第 8 节的上限 | 换小包或分片 |
| `0x09` | EPEER | 对端身份校验失败 | 安全拒绝，不要重试 |
| `0x0A` | EVERSION | 协议版本不支持 | 升级对端 |
| `0x0B` | EVERIFY | 请求未通过校验（SSH 服务器身份对不上等） | 不要重试，检查 hostkey / session-bind |

`status` 是给程序判断的，`MSG` 是给人看的。两者都要填，不要只在 `MSG` 里写原因。

## 6. tag

| 值 | 名 | 类型 | 出现处 |
|---|---|---|---|
| `0x01` | ALG | utf8，JCA 算法名 | SIGN |
| `0x02` | KEY | utf8，条目 id 或 label（id 优先） | SIGN（APK）、CERT、LIST_APK（id） |
| `0x03` | DATA | raw | SIGN |
| `0x04` | SIG | raw | SIGN_OK |
| `0x05` | SCOPE | u8 位图 | HELLO、SIGN |
| `0x06` | PEER | utf8 | 请求（agent 填，客户端忽略） |
| `0x07` | HOSTKEY | raw | SIGN（SSH） |
| `0x08` | SESSION_ID | raw | SIGN（SSH） |
| `0x09` | BIND_SIG | raw | SIGN（SSH） |
| `0x0A` | TARGET | utf8 | SIGN（SSH），v1 保留空串 |
| `0x0B` | CERT | raw，可重复 | CERT_OK |
| `0x0C` | MSG | utf8，单行 | ERR、HELLO_OK |
| `0x0D` | CLIENT | utf8 | HELLO、PING_OK、HELLO_OK |
| `0x0E` | REASON | u8 | ERR，细分原因（v1 未使用） |
| `0x10` | PUBBLOB | raw，SSH 公钥 blob | SIGN（SSH） |
| `0x11` | APK_ENTRY | 嵌套 TLV，可重复 | LIST_APK_OK；内层含 `KEY`(id)、`LABEL`、`ALG`、`CERT`×N |
| `0x12` | LABEL | utf8，条目展示名 | LIST_APK（APK_ENTRY 内层） |

SCOPE 位图：bit0 = SSH，bit1 = APK。

- SSH 签名用 `PUBBLOB` 定位条目（公钥 blob 自身就是唯一标识）。
- APK 签名和证书查询用 `KEY`（文本 keyref）。

`MSG` 里不能出现 `\n`、`\r`（发送方负责替换成空格）。

## 7. 典型交互

### 7.1 APK 远程签名

```
PC → agent : SIGN  rid=1  { SCOPE=APK, ALG="SHA256withRSA", KEY="ArmPro", DATA=<v2 signed data> }
agent      : 校验 ALG 白名单、DATA 长度、SCOPE 含 APK
agent → App: SIGN  rid=<agent 生成的随机 id>  { 原 TLV + PEER="192.168.2.10" }
App        : 查条目 → 指纹 → 解密私钥 → 签名 → 清零
App → agent: SIGN_OK rid=<原样>  { SIG=<签名> }
agent → PC : SIGN_OK rid=1  { SIG=<签名> }
```

agent 只做转发与校验，不接触私钥；PC 端拿到 SIG 后自己拼签名块。

失败时任意一跳返回 `ERR`，agent 把 `status` 和 `MSG` 原样转给 PC。

### 7.2 证书查询

```
PC → agent : CERT rid=2 { KEY="ArmPro" }
agent → App: CERT rid=<新 id> { KEY, PEER }
App → agent: CERT_OK rid=<原样> { CERT × N }   // 每张证书一条，DER 原始字节
agent → PC : CERT_OK rid=2 { CERT × N }
```

证书查询不碰私钥、不弹指纹。

### 7.3 APK 证书列表

```
PC → agent : LIST_APK rid=3 {}          // 请求为空
agent      : 读 keys.xml 的 entry_<id> 公开字段（id/type/label/sigAlg/cert）→ 过滤 type=="apk"
agent → PC : LIST_APK_OK rid=3 { APK_ENTRY × N }
             // 每个 APK_ENTRY 是嵌套 TLV：
             //   KEY   = 条目 id（utf8）
             //   LABEL = 条目展示名（utf8，可缺省）
             //   ALG   = 签名算法（utf8，可缺省）
             //   CERT  = 证书链，每张证书 DER 原始字节（可重复，按链顺序）
```

这一请求由 agent 直接回答，不转发 App、不经过 TEE、不弹指纹。agent 只读公开条目
目录（与 SSH identities 共用同一份 keys.xml 解析），不维护第二份索引。没有条目时
返回空 payload 的 `LIST_APK_OK`。旧版 agent 回 `ERR / EOPNOTSUPP`，客户端提示升级。

### 7.4 SSH 签名

SSH agent 协议（OpenSSH 标准）原样保留：

- `SSH2_AGENTC_REQUEST_IDENTITIES` → 读 App 的 `/data/user/0/com.dsh.keystore/shared_prefs/keys.xml` 明文公钥：逐条读取 `entry_<id>` 的 JSON，仅在 integer `vault_storage_version=2` 时返回 SSH 条目。不读取或迁移旧 `ssh_vault.xml`，密钥由用户重新导入。新增和删除只提交对应条目，不维护共享列表或索引。
- `SSH_AGENTC_EXTENSION` + `session-bind@openssh.com` → 记下 hostkey / session_id /
  服务器签名，供 App 侧验证"请求确实来自这台服务器"
- `SSH2_AGENTC_SIGN_REQUEST` → 转成 KSV 帧 `SIGN`，scope=SSH，载荷带上
  `HOSTKEY` `SESSION_ID` `BIND_SIG`，拿到 `SIG` 后包成
  `SSH2_AGENT_SIGN_RESPONSE` 回给 SSH 客户端

### 7.5 探活

`PING` → `PING_OK`（`CLIENT` 填 agent 版本串），不拉 App，不弹指纹。

## 8. 上限

| 项 | 上限 | 原因 |
|---|---|---|
| 帧 payload | 1 MiB | 防止内存放大 |
| `DATA` | 32 KiB | agent → App 走 `am` 命令行，bionic 的 `ARG_MAX` 是 128 KiB，base64 后还要放得下其他参数 |
| Intent extra `ksv`（base64 后） | 64 KiB | 同上 |
| `SIG` / `CERT` 单条 | 16 KiB | 远超实际（RSA 2048 签名 256B，证书 1~2KB） |
| TLV 条数 | 64 | 防止畸形包 |

超限一律回 `ERR / ETOOBIG`，不要截断后继续。

## 9. 安全模型

| 环节 | 机制 |
|---|---|
| agent 是 root | App 回传时用 `SO_PEERCRED` 校验对端 uid == 0，否则丢弃结果 |
| App 是唯一私钥持有者 | agent 用 `stat(/data/data/com.dsh.keystore)` 的 uid 校验回传 socket 的对端 uid |
| 请求方身份 | agent 在 `PEER` 里填 TCP 对端 IP，App 显示给用户看；不参与授权 |
| SSH 服务器身份 | `session-bind@openssh.com` 的签名必须验签通过；hostbound 认证数据的 session ID、hostkey 必须与绑定一致，公钥必须与选定条目一致；消息类型、service、method、签名标志、算法和末尾边界均须校验，否则 fail closed |
| 指纹 | `setUserAuthenticationRequired` + `setUserAuthenticationValidityDurationSeconds(-1)`，每次签名都要指纹，没有免验证窗口 |
| 传输 | 局域网明文。私钥不出手机；签名的价值受 APK 内容与 SSH 登录目标约束，不做额外加密 |

## 10. 版本策略

- 帧头 `version` 变化才算 breaking change；加 tag、加 opcode 不算。
- 对端版本不支持时回 `ERR / EVERSION`，然后关连接。
- v1 起不再兼容历史上的文本行协议（`KSVAPK` / `KSVCERT` / `KSV_TARGET`）。
  那些前缀没有任何发送方或只有单向实现，留着只会让判别逻辑继续分裂。
