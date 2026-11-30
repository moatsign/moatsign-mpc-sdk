# derivecheck

Offline `DerivePublic` demos (catalog slot **02**).

| File | Model |
| --- | --- |
| `bip32_derive.go` | BIP32 non-hardened (BTC / EVM) |
| `slip10_derive.go` | SLIP-0010 Solana |
| `cardano_icarus_derive.go` | Cardano Icarus soft-derive |
| `shared_memo_not_derivable.go` | TON / Stellar / Algorand → `ErrNotDerivable` |
| `main.go` | entrypoint |

```bash
cd examples/derivecheck
go run .
```
