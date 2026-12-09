# 跨仓 wire 契约（权威）

本目录与 `testdata/wire/vN/` 是 **07 / 08 跨仓控制帧的唯一权威**。  
08 只允许持有**脚本同步的副本**（byte-identical，并记录所同步的 07 git rev）。禁止 git submodule、禁止 Go `require` / `replace` / `go.work use` 对方、禁止口头「记得拷贝」。

同步脚本在 08：`scripts/sync_wire_vectors.sh <07 仓库路径>`。它拷贝本目录与 `testdata/wire/`，做 byte-identical 校验，再写入 **08** 的 `docs/wire/SOURCE_REV` 两行：`REV=<40 位 HEAD>` 与 `DIRTY=0|1`（`git status --porcelain -- docs/wire testdata/wire` 非空则为 1）。`SOURCE_REV` 只属于 08 副本，不在 07 权威树里。首次把向量合入提交之后必须再跑一次同步，使 `DIRTY=0`。

方案全文：[07 / 08 仓库零依赖独立化](../architecture/07-08-repo-independence-plan.md)（§3.1–§3.3、§5 Phase 1）。

里程碑进行中：**禁止新增** 07↔08 Go 依赖。

## 权威范围

| 树 | 角色 |
| --- | --- |
| 07 `docs/wire/` | 契约正文（本目录） |
| 07 `testdata/wire/vN/` | 该世代的整帧黄金向量 |
| 08 副本 | 脚本从指定 07 git rev 拷贝；失败即红 |

`wire/vN` 是某一 **protocol id 世代** 的快照目录，不自动等于 attempt 路径里的数字。当前快照是 `testdata/wire/v1/`。生产控制面仍是 `/moatsign/attempt/1`，目录名里的 v1 不是 attempt id 的数字。

## Protocol id

| id | 常量 | 角色 |
| --- | --- | --- |
| `/moatsign/attempt/1` | `ctrlwire.ControlProtocol`（08 客户端仍名 `nodewire.ControlProtocol`） | **生产** Host↔node 控制面。列 A，进入跨仓向量 |
| `/moatsign/round/1` | `nodeproc.RoundProtocol` | **07 成员间** round（`nodeproc.RoundEnvelope`）。列 B，**不进**跨仓向量 |
| `/moatsign/mpc/1.0.0` | 08 `p2p.ProtocolID` | smoke（08 `protocol.*Frame`）。列 C，**不是**生产控制面，**不进**跨仓向量 |

生产控制面只认 `/moatsign/attempt/1`。不要把 smoke Frame 或成员间 Round 写成与 attempt 同一套跨仓 schema。

## 长度前缀帧

现行实现（07 服务端，行为与原先长度前缀帧一致）：

- `internal/wireframe.WriteFrame` / `ReadFrame`（`SendFrame` / `RecvFrame` 是薄封装）
- 上限常量 **`wireframe.MaxFramePayload`** = `1 << 20`（**1 MiB = 1048576 字节**）
- 生产控制类型在 `internal/ctrlwire`（`Request` / `Response`，`ControlProtocol` = `/moatsign/attempt/1`）
- 成员间 round id 在 `nodeproc.RoundProtocol` = `/moatsign/round/1`（列 B）
- EVM 充值路径：`ctrlwire.NormalizeEVMDepositPath`
- 08 客户端仍是 `protocol.WriteFrame` / `protocol.ReadFrame`，须与本仓整帧向量一致

帧布局：

1. **4 字节** `uint32` **大端**长度（`encoding/binary.BigEndian`），值 = 紧随其后的 JSON body 字节数。这 4 字节**不计入** `MaxFramePayload`。
2. JSON body：`encoding/json.Marshal` 的输出（`WriteFrame` 未改 `SetEscapeHTML`）。

拒绝规则（与 `ReadFrame` / `WriteFrame` 一致）：

- `WriteFrame`：`len(payload) > MaxFramePayload` 则拒绝写出。
- `ReadFrame`：长度 `n == 0` **或** `n > MaxFramePayload` 则拒绝（`invalid frame length`）。因此合法 body 长度是 **1 … 1048576**。

线上总字节 = 4 + body 长度，最大 4 + 1048576。

## 编码规则

跨仓比较的对象是 **`WriteFrame` 整帧**（4 字节长度头 + JSON body），不是裸 `json.Marshal` 结果，也不是重新排过键的 JSON。

| 规则 | 现行行为 |
| --- | --- |
| 整帧比较 | `testdata/wire/v1/*.bin` 含长度前缀。同名 `.json` 等于 `bin[4:]`，无额外换行 |
| `[]byte` | `encoding/json` 编成 **base64 字符串**。`nil` → `null`；非 nil 空切片 → `""`。二者不得混用。`cancel_req` 同时钉住这两种写法 |
| 其它切片（如 `[]string`） | `nil` → `null`；空切片 → `[]`。不得混用。`query_req` 的 `Members` 为 `null` |
| 键名 | 无 `json` tag 的导出字段用 `encoding/json` 默认名（字段名本身）。改名即破坏性 |
| `omitempty` | 只作用于带该 tag 的字段。现行 `Request`：`FromEpoch`、`Slip10ShareIndex`、`Slip10ShareData`、`Ts`、`Nonce`、`Sig`（`json:",omitempty"`）。现行 `Response`：`DescriptionDigest`、`MemberID`、`Unrecoverable`、`Slip10ShareIndex`、`Slip10ShareData`、`WalletPublicMaterial`、`NodeInfo`、`Code`。无 tag 的零值**仍出现**。`Ts`/`Nonce`/`Sig` 的 omitempty **只**是 codec：零值不进 JSON，节点运行时仍强制这三字段（见下节） |
| HTML 转义 | 保持 Go 默认：`json.Marshal` 会把 `&` `<` `>` 转成 `\u0026` `\u003c` `\u003e`。禁止为了「好看」关闭 `SetEscapeHTML`。`error_resp` 钉住这三条转义 |

**Response.Code：** 结构体末尾字段，`json:",omitempty"`，JSON 名是 `Code`。成功响应和非白名单错误留空，所以现有 v1 `.bin` 没有这个键。白名单（冻结 `Error` 字面量上 `Code == Error`，外加 `unknown_action` 与 `wallet_authority_mismatch`）见 [CHANGELOG.md](./CHANGELOG.md) 2026-12-08。

`AttemptKind` 字符串：`"dkg"` / `"sign"` / `"reshare"`。slip10 控制动作的 `Kind` 为 `"slip10_root"`（与 `nodewire.PutSlip10RootShare` / `GetSlip10RootShare` 一致）。字段留在列 A。

**reshare（K-Rot）：** `Kind=reshare`；`Epoch` = **to_epoch（N+1）**；`FromEpoch` = **source epoch N**（`json:",omitempty"`，仅 reshare 非零）。Activate 时节点校验 pending 组公钥 == active@FromEpoch。

破坏性变更：同时升 `/moatsign/attempt/N` 与 freeze codec 标签 `nodewire.Request/json-vN`（envelope 仍嵌控制请求时）。只加旧端可忽略的字段、且契约写明允许时，可以留在同一 attempt id。

**CtrlAuth 例外（2026-12-04）：** 运行时强制 `Ts` / `Nonce` / `Sig`，protocol id **不升**，也**不**保留无签帧双轨。`omitempty` 只让编解码库与无签金向量往返，不是节点豁免。

### 控制帧认证字段（CtrlAuth）

生产节点对 **每一条** `/moatsign/attempt/1` 请求强制下表三字段（含 `prepare` / `start` / `query` / `cancel` / `discard` / `activate`、reshare、slip10、`node_info`、未知 action）。Response **不**回签，也没有这三字段。

| JSON | Go | 类型 | 运行时 |
| --- | --- | --- | --- |
| `Ts` | `Ts` | `int64` | Unix 秒 UTC。`Ts<=0` 或 `abs(now-Ts)>300` 拒绝 |
| `Nonce` | `Nonce` | `[]byte` | 恰好 32 字节。JSON 为标准 base64，与其它 `[]byte` 相同。空切片（nil 或长度 0）因 omitempty 省略 |
| `Sig` | `Sig` | `[]byte` | 恰好 64 字节。Host libp2p Ed25519 对 `DigestForSign` 的签名（摘要含 `Ts` 与 `Nonce`，不含 `Sig`） |

**codec 与运行时分开记。** 三字段都是 `json:",omitempty"`：`Ts==0`，或 `Nonce` / `Sig` 为空切片（nil 或长度 0）时，键不出现。`WriteFrame` / `ReadFrame` 因此仍能往返既有无签 `*_req` 金向量，那些 `.bin` 字节不变。节点 **不**把省略当成合法帧：缺任一字段即拒。没有「先认无签、再认有签」的双轨。

`prepare_req_ctrlauth` 只钉这三字段的整帧形状，业务字段与 `prepare_req` 相同：

- `Ts` = `1700000000`
- `Nonce` = 字节 `1,2,…,32`（base64 `AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=`）
- `Sig` = 64 个 `0x00`（codec 假字节，**不是**密码学签名）

wiretest 只检查长度前缀、JSON body 与 `WriteFrame` 往返。验签在节点；签名只发生在 Host `nodewire.Call`。

### WalletPublicMaterial（形态 A，P6）

Cardano Path-A DKG save-confirm 可携带嵌套对象 **`WalletPublicMaterial`**（`Response` 与 08 `CollectDKG` 聚合结果同形）。子字段 **snake_case** JSON，与 `icarusmpc.WalletDescriptor` 命名对齐：

| JSON 子字段 | 类型 | 说明 |
| --- | --- | --- |
| `public_key` | 小写 hex 字符串 | 32B Ed25519 账户公钥（`account_public_key_hex`） |
| `chain_code` | 小写 hex 字符串 | 32B chain code（`chain_code_hex`） |
| `engine_id` | 字符串 | 如 `cardano_icarus` |
| `share_schema` | 字符串 | 如 `cardano_icarus_account_share_v1` |
| `account_index` | 数字 | CIP-1852 账户标签；**无** `omitempty` |

**兼容：** `Response.WalletPublicMaterial` 为 **指针** + `json:",omitempty"`（`nil` 时旧帧无该键）；嵌套 struct 内 `account_index` **无** `omitempty`，以便 account `0` 仍在 Cardano 帧中出现。ECDSA/FROST 节点保持 `nil`。**WP-1d：** 生产 `cardano_icarus` 节点在 DKG save-confirm `query` 时从 pending/active share 的 persisted description **填充** material（含 32B hex `chain_code`）；08 `CollectDKG` 聚合契约不变（任一方非空则各方须一致；全空保持既有行为）。`DescriptionDigest` 仍从既有 pending 行回传。

## v1 向量清单

权威仍在 **07** 本目录与 `testdata/wire/v1/`。下表是 v1 最小集。`*.bin` 由现行 `protocol.WriteFrame` 生成：对 `nodewire.Request` / `nodewire.Response` 做 `encoding/json.Marshal`（默认 `EscapeHTML` / `omitempty`），再加 4 字节大端长度。同名 `*.json` 是 body，供人读字段，测试要求它与 `bin[4:]` 逐字节相同。

值是固定夹具（`demo` / `wallet-1` / `node-a`…，digest 为重复字节，slip10 share 为 ASCII `slip10-share-fixture`），不是线上密钥。

| 文件 | 类型 | 内容 |
| --- | --- | --- |
| `prepare_req.bin` | Request | `prepare` / `dkg`；`DescriptionDigest` 为 `null`（该字段无 omitempty）。无签 codec 夹具：省略 `Ts`/`Nonce`/`Sig` |
| `prepare_req_ctrlauth.bin` | Request | 与 `prepare_req` 同业务字段，另钉 `Ts=1700000000`、`Nonce`=`1..32`、`Sig`=64×`0x00`。`Sig` 是 codec 假字节；wiretest 不验签 |
| `prepare_resp.bin` | Response | `State=prepared`，`MemberID=node-a`；无 `DescriptionDigest` |
| `start_req.bin` | Request | `start` / `sign`；`Path=0/0`（EVM 充值路径正例，已是 canonical） |
| `start_resp.bin` | Response | `State=started` |
| `query_req.bin` | Request | `query` / `sign`；`Path=0/0`；`Members` 与 `Routes` 为 `null` |
| `query_resp.bin` | Response | sign 成功：`State=succeeded`，`Signature` 为字符串 |
| `query_dkg_resp.bin` | Response | DKG save-confirm：`PublicKey` + `DescriptionDigest` + `MemberID` |
| `query_dkg_cardano_resp.bin` | Response | 同上 + `WalletPublicMaterial`（hex pub/chain、`engine_id`、`share_schema`、`account_index:0`） |
| `cancel_req.bin` | Request | `cancel`；`ChainCode=null`，`Digest=""`（nil 与空 `[]byte`） |
| `cancel_resp.bin` | Response | `State=cancelled` |
| `discard_req.bin` | Request | `discard` / `dkg`，带 `DescriptionDigest` |
| `discard_resp.bin` | Response | `State=discarded`，带回 digest 与 `MemberID` |
| `activate_req.bin` | Request | `activate` / `dkg`，`DescriptionDigest` + `ExpectedPublicKey` |
| `activate_resp.bin` | Response | `State=succeeded`，`PublicKey` + digest + `MemberID` |
| `prepare_reshare_req.bin` | Request | `prepare` / `reshare`；`FromEpoch=1`，`Epoch=2`（to）；`DescriptionDigest` 为 `null` |
| `activate_reshare_req.bin` | Request | `activate` / `reshare`；`FromEpoch=1`，`Epoch=2`；digest + `ExpectedPublicKey` |
| `query_reshare_resp.bin` | Response | reshare save-confirm：同 DKG 形（`PublicKey` + digest + `MemberID`） |
| `put_slip10_root_req.bin` | Request | `put_slip10_root` / `slip10_root`；`Slip10ShareIndex=1` 与 share 字节 |
| `put_slip10_root_resp.bin` | Response | 成功回执带 index，不回 share 明文 |
| `get_slip10_root_req.bin` | Request | `get_slip10_root`；index/data 为零，omitempty 不出现 |
| `get_slip10_root_resp.bin` | Response | 带回 `Slip10ShareIndex` 与 `Slip10ShareData` |
| `error_resp.bin` | Response | `Error` 含 `&` `<` `>`，body 里是 `\u0026` `\u003c` `\u003e` |
| `unrecoverable_resp.bin` | Response | `Unrecoverable=true`（omitempty 只在 true 时出现） |
| `evm_deposit_path.json` | sidecar，不是帧 | `NormalizeEVMDepositPath` 正例 3 条（`0/0`、`0/1`、`0/2147483647`，canonical 与输入相同）、负例 14 条（空、非 `0/<index>`、前导零、越界、hardened、`m/`、空白） |

明确不进 v1 向量：RoundEnvelope、freeze 落盘样例、smoke Frame。

## 三列边界

与方案 §3.1 一致。**禁止**把 native、Round、freeze 写成跨仓双拷。

| 列 | 内容 | 跨仓？ |
| --- | --- | --- |
| **A · 跨仓契约** | 长度前缀帧（本页）；生产控制 `Request` / `Response` 的字段语义与上表编码；`/moatsign/attempt/1`；`AttemptKind` `"dkg"` / `"sign"` / `"reshare"`（+ `FromEpoch`）；EVM 充值路径规范化（今日 `protocol.NormalizeEVMDepositPath`）；保留的 slip10 控制字段 | **是** — 双实现 + 黄金向量。07 服务端编解码以后落在新建包（方案 §3.4，**不是本 D1**）；08 保持 Host 侧客户端 |
| **B · 07 独有** | `protocol/native`（进程内 Prepare/Start/…，无 json tag）；`nodeproc.RoundEnvelope` + `/moatsign/round/1`；`moatsign.attempt_freeze.v1` 落盘信封（codec 标签 `nodewire.Request/json-v1`）；成员间 `Exchange` | **否** — 不进 08，不加跨仓向量 |
| **C · 08 独有** | `nodewire.Coordinate` / `Collect` / Host 编排（含 Host 侧 activate 编排）；smoke `protocol.*Frame` + `/moatsign/mpc/1.0.0`；Host 侧 `PrepareBinding` 摘要（节点只把 `BindingDigest` 当不透明字节） | **否** — 不进 07 |

列 A 的控制动作名（Prepare / Start / Query / Cancel / Discard / Activate、slip10 put/get，以及只读 `node_info`）在 v1 做成**整帧**向量（`node_info` 本波未钉新金向量，靠 `omitempty` 兼容）。这与列 C 的 Host 编排函数不是同一件事：向量编码的是线上 `Request`/`Response`，不是把 `Coordinate` 源码双拷进 07。

`node_info` / `GET /v1/node-info`：**只读运维清单**，按构造不含密钥碎片；不等于可签证明。

## 变更流程

1. 先改 **07** 本目录契约与 `testdata/wire/vN`，并升版本目录。
2. 07 实现对该版本绿。
3. 08 按该 **07 git rev** 跑 `scripts/sync_wire_vectors.sh`，副本必须 byte-identical，并记下 rev。
4. 08 实现绿。

改 schema 的 PR **先合 07**。08 对应 PR 必须携带同一 `wire/vN` 与 07 rev。
