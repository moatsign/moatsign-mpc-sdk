# mincaller

Minimal external Host + CLI for MoatSign MPC SDK (catalog slot **06**).

- Persists wallets/ops under `-work-dir` (`host-state.json`)
- Orchestrates DKG/sign via public `nodewire.Coordinate` only
- `-mode full` then `-mode resume` proves restart retrieval by operation id
- [`plan_shapes/`](plan_shapes/) — EVM / TRON / Solana plan structs in Go: `go run ./plan_shapes` (TSS Accept remains EVM-only)

See [`docs/en/external-caller-integration.md`](../../docs/en/external-caller-integration.md)
(Chinese: [`docs/zh-CN/外部调用方接入.md`](../../docs/zh-CN/外部调用方接入.md)).

## Black box (deployed nodes)

mincaller is a Host client. It talks to **already deployed** `mpc-node` binaries over the network (`routes.json` multiaddrs). It does not link the node repository. This note does not start a three-node EVM cluster.

- Build and run with `GOWORK=off`.
- Do not `go work use` the 07 tree.
- Do not `require` or `replace` `github.com/moatsign/moatsign-mpc` (the node module).
- This example's `go.mod` may `replace github.com/moatsign/moatsign-mpc-sdk => ../..` (this SDK only). A copy-out caller drops that replace and pins the SDK.
- `nodewire` / `p2p` / `protocol` in this module are the Host client. The authoritative control-frame contract is 07 `docs/wire` (synced copy: `docs/wire/` in the SDK repo). The node implementation lives in 07.
- In-process lifecycle DTOs (`protocol/native`) have been removed from the SDK. They live in the node repository.
