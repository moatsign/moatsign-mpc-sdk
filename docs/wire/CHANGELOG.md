# wire 契约变更

权威树在 07：`docs/wire/` 与 `testdata/wire/vN/`。08 只有脚本同步的副本，并在自己的 `docs/wire/SOURCE_REV` 记录 07 git rev。

## v1

- 2026-12-08：**Response.Code（可选）** — `ctrlwire.Response` 末尾增加字段 `Code`，tag 为 `json:",omitempty"`，JSON 名是 `Code`。空字符串省略，所以既有 v1 `.bin` **不重钉**。只给白名单填 `Code`：冻结的 `ctrlauth: bad sig` / `skew` / `replay` / `in progress` / `nonce store` 与 `internal error` 满足 `Code == Error`；未知 action 的 `Error` 仍是 `unknown action %q`，`Code` 为 `unknown_action`；钱包权限哨兵 `Code` 为 `wallet_authority_mismatch`（`Error` 可以仍是含该串的长句）。其余 sqlite / 引擎透传只填 `Error`。生产 protocol id **未升**，仍是 `/moatsign/attempt/1`。
- 2026-12-04：**CtrlAuth（运行时破坏性）** — 生产节点对每条 `/moatsign/attempt/1` 控制请求强制 `Ts`、`Nonce`、`Sig`。protocol id **未升**，仍是 `/moatsign/attempt/1`。**无**无签旧帧双轨：节点不接受省略这三字段的帧。codec 仍是 `json:",omitempty"`（`Ts==0`，或 `Nonce`/`Sig` 为空切片时不出现），因此既有无签 `*_req` 金向量字节不变——它们只是编解码夹具，不是生产合法帧。新增 `prepare_req_ctrlauth`：`Ts=1700000000`，`Nonce` 为字节 `1..32`，`Sig` 为 64 个 `0x00`（codec 假字节；wiretest 只做整帧往返，不验签）。
- 2026-12-03：**K-Rot-3 reshare** — `AttemptKind` 增加 `"reshare"`；`Request.FromEpoch`（`omitempty`，source epoch N；`Epoch`=to_epoch N+1）。旧 dkg/sign 向量字节不变（`FromEpoch=0` 省略）。新增金向量 `prepare_reshare_req` / `activate_reshare_req` / `query_reshare_resp`。生产 protocol id **未升**，仍是 `/moatsign/attempt/1`。
- 2026-12-03：**node_info（只读运维）** — `Request.Action=node_info`；`Response.NodeInfo` 为 `*SafeNodeInfo`（`omitempty`/`nil` 保持旧向量字节不变）。字段白名单：name/env/build/engines/resources/load/protocols；**不含**份额、Slip10、钱包列表、公钥。另：HTTP `GET /v1/node-info` 与 healthz 同口、同一 builder。生产 protocol id **未升**。
- 2026-12-02：**WalletPublicMaterial（形态 A）** — `Response.WalletPublicMaterial` 为指向嵌套对象的**指针**（`omitempty`/`nil` 保持旧向量字节不变）；子字段 snake_case：`public_key`、`chain_code`（**小写 hex**，与顶层 `PublicKey` 及 `icarusmpc.WalletDescriptor` 的 `account_public_key_hex` / `chain_code_hex` 对齐）、`engine_id`、`share_schema`、`account_index`（`uint32`，**无** `omitempty`，以便 account `0` 仍可钉住）。整块与顶层 `WalletPublicMaterial` 字段带 `omitempty`；全零/空时整对象不出现，**ECDSA/FROST 旧向量字节不变**。新增金向量 `query_dkg_cardano_resp`。生产 protocol id **未升**，仍是 `/moatsign/attempt/1`。
- 2026-12-01：写入 `testdata/wire/v1/` 整帧黄金向量。生产 protocol id **未升**，仍是 `/moatsign/attempt/1`。
- 每个 `*.bin` 由现行 `protocol.WriteFrame` 生成：4 字节 uint32 大端长度 + `encoding/json.Marshal` 默认输出（`EscapeHTML` 保持开启；`omitempty` 只作用于带该 tag 的字段）。
- 同名 `*.json` 是该帧 JSON body，与 `bin[4:]` 逐字节相同。
- `evm_deposit_path.json` 不是帧，是 `protocol.NormalizeEVMDepositPath` 的正/负例。
- 不包含 RoundEnvelope、freeze 落盘样例、smoke Frame。
- `SOURCE_REV` 为 `REV=` 与 `DIRTY=`。向量进入提交之后必须再跑同步，使 `DIRTY=0`。

| 文件 | 内容 |
| --- | --- |
| `prepare_req.bin` / `prepare_resp.bin` | Prepare（无签 codec 夹具；省略 `Ts`/`Nonce`/`Sig`） |
| `prepare_req_ctrlauth.bin` | Prepare + 确定性 `Ts`/`Nonce`/`Sig`（codec 形状；`Sig` 非真签） |
| `start_req.bin` / `start_resp.bin` | Start（sign，`Path=0/0`） |
| `query_req.bin` / `query_resp.bin` | Query（sign） |
| `query_dkg_resp.bin` | DKG save-confirm Response（无 WalletPublicMaterial） |
| `query_dkg_cardano_resp.bin` | DKG save-confirm + WalletPublicMaterial（Cardano 形态 A 夹具） |
| `cancel_req.bin` / `cancel_resp.bin` | Cancel（`cancel_req` 钉住 `[]byte` 的 null 与 `""`） |
| `discard_req.bin` / `discard_resp.bin` | Discard |
| `activate_req.bin` / `activate_resp.bin` | Activate |
| `prepare_reshare_req.bin` | Prepare（reshare；`FromEpoch`） |
| `activate_reshare_req.bin` | Activate（reshare） |
| `query_reshare_resp.bin` | reshare save-confirm Response |
| `put_slip10_root_req.bin` / `put_slip10_root_resp.bin` | `put_slip10_root` |
| `get_slip10_root_req.bin` / `get_slip10_root_resp.bin` | `get_slip10_root` |
| `error_resp.bin` | 默认 EscapeHTML（`\u0026` `\u003c` `\u003e`） |
| `unrecoverable_resp.bin` | `Unrecoverable=true` |
| `evm_deposit_path.json` | 路径正/负例 sidecar |

字段说明见 [README.md](./README.md) 的「v1 向量清单」。

## v1-draft（D0 骨架）

- 2026-12-01：建立 `docs/wire/README.md` 与 `testdata/wire/v1/` 占位。
- 当时尚无黄金向量字节。字节由上一节的 v1 清单取代。
- 未升生产 protocol id。
