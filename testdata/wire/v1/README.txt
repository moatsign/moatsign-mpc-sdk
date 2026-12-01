testdata/wire/v1 — v1 整帧黄金向量（权威在 07）

每个 *.bin 是 protocol.WriteFrame 整帧：4 字节 uint32 大端长度 + JSON body。
同名 *.json 是该帧的 JSON body，与 bin[4:] 逐字节相同（无额外换行）。
evm_deposit_path.json 不是帧，是 NormalizeEVMDepositPath 的正/负例。

不包含 RoundEnvelope、freeze 落盘样例、/moatsign/mpc/1.0.0 smoke Frame。
清单与字段说明见 docs/wire/README.md。
