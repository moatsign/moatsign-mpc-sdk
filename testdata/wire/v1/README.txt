testdata/wire/v1 — v1 整帧黄金向量（权威在 07）

每个 *.bin 是 protocol.WriteFrame 整帧：4 字节 uint32 大端长度 + JSON body。
同名 *.json 是该帧的 JSON body，与 bin[4:] 逐字节相同（无额外换行）。
evm_deposit_path.json 不是帧，是 NormalizeEVMDepositPath 的正/负例。

不包含 RoundEnvelope、freeze 落盘样例、/moatsign/mpc/1.0.0 smoke Frame。

prepare_req_ctrlauth 是带确定性 Ts/Nonce/Sig 的 Prepare 请求（codec 夹具；Sig 为 64 个 0x00，不是真签）。
其余 *_req 仍省略这三字段：codec omitempty 往返用，节点运行时不接受无签帧。

清单与字段说明见 docs/wire/README.md。
