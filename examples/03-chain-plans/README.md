# 03-chain-plans

Offline frozen-plan cookbook: **Prepare → local sign → Assemble → VerifySigned**.

Plans are built **in Go** (typed structs + `json.Marshal`) — no sidecar JSON files.

| Directory | File | Covers |
| --- | --- | --- |
| `evm/` | `assemble_verify.go` | native + erc20-transfer |
| `tron/` | `assemble_verify.go` | transfer + trc20 |
| `solana/` | `assemble_verify.go` | native SOL |
| `ton/` | `assemble_verify.go` | native |
| `near/` | `assemble_verify.go` | native KAT |
| `utxo/` | `assemble_verify.go` | BTC regtest |
| `cardano/` | `assemble_verify.go` | cardano_tx_v1 Path B |

```bash
cd examples/03-chain-plans
go run ./evm
go run ./tron
# …
```

Local single-key signatures only exercise the kernel path — **not** threshold MPC evidence.
