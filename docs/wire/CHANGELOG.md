# wire 契约变更

权威树在 07：`docs/wire/` 与 `testdata/wire/vN/`。08 只有脚本同步的副本，并在自己的 `docs/wire/SOURCE_REV` 记录 07 git rev。

## v1

- 2026-12-01：写入 `testdata/wire/v1/` 整帧黄金向量。生产 protocol id **未升**，仍是 `/moatsign/attempt/1`。
- 每个 `*.bin` 由现行 `protocol.WriteFrame` 生成：4 字节 uint32 大端长度 + `encoding/json.Marshal` 默认输出（`EscapeHTML` 保持开启；`omitempty` 只作用于带该 tag 的字段）。
- 同名 `*.json` 是该帧 JSON body，与 `bin[4:]` 逐字节相同。
- `evm_deposit_path.json` 不是帧，是 `protocol.NormalizeEVMDepositPath` 的正/负例。
- 不包含 RoundEnvelope、freeze 落盘样例、smoke Frame。
- `SOURCE_REV` 为 `REV=` 与 `DIRTY=`。向量进入提交之后必须再跑同步，使 `DIRTY=0`。

| 文件 | 内容 |
| --- | --- |
| `prepare_req.bin` / `prepare_resp.bin` | Prepare |
| `start_req.bin` / `start_resp.bin` | Start（sign，`Path=0/0`） |
| `query_req.bin` / `query_resp.bin` | Query（sign） |
| `query_dkg_resp.bin` | DKG save-confirm Response |
| `cancel_req.bin` / `cancel_resp.bin` | Cancel（`cancel_req` 钉住 `[]byte` 的 null 与 `""`） |
| `discard_req.bin` / `discard_resp.bin` | Discard |
| `activate_req.bin` / `activate_resp.bin` | Activate |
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
