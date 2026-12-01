# External Caller Integration (M3)

Module: `github.com/moatsign/moatsign-mpc-sdk`  
Minimal runnable example: `examples/mincaller`  
One-shot re-run (node repo): `deploy/local/m3-external-caller.sh`

Chinese edition: [`../zh-CN/外部调用方接入.md`](../zh-CN/外部调用方接入.md).

## Responsibilities

| Responsibility | Owner |
| --- | --- |
| Tenant/environment auth scope, job persistence, claim/lease, business policy | **Caller Host** (this repo does not ship a production Host) |
| Parameter validation, offline HD derive (secp256k1 + chain address encoding), chain transfer plans, independent verify helpers | **SDK** |
| Threshold DKG/Sign multi-node orchestration | **Host client** `nodewire.Coordinate` (do not import the node module or copy node internals) |
| Share custody and round protocol | **Deployed mpc-node** binary (implementation in 07; not linked into this module) |

Implement `mpcsdk.Host`: `CreateWallet` / `GetPublic` / `Accept` / `QueryOperation` / `Scope`. Client:

```go
client, err := mpcsdk.Open(mpcsdk.Config{
    Host: host, TenantID: "demo", Environment: "local",
})
```

## Prerequisites

- Go **1.26.10**
- Deployed, routable independent `mpc-node` instances (member multiaddr list)
- Pinned SDK package (`deploy/local/modproxy` or equivalent file:// / module proxy)
- **GOWORK=off**; `go.mod` **must not** `replace` `github.com/moatsign/moatsign-mpc` (the node module) and **must not** `go work use` the 07 tree
- An in-tree example may `replace github.com/moatsign/moatsign-mpc-sdk => ../..` (this SDK only). A copy-out caller pins the SDK and does not `replace` it onto a local tree
- Authoritative control-frame contract: 07 `docs/wire`. `nodewire` / `p2p` / `protocol` here are the Host client. In-process lifecycle DTOs have been removed from the SDK and live in the node repository

## Black box

`examples/mincaller` talks only to **already deployed** node binaries (multiaddrs in `routes.json`). This document does not start a three-node cluster. Build with `GOWORK=off`. Do not `replace` or `require` `github.com/moatsign/moatsign-mpc`. See [`examples/mincaller/README.md`](../../examples/mincaller/README.md).

## Manual minimal steps

```bash
# 1) Pinned SDK, workspace off, no node-module replace
export GOWORK=off GOSUMDB=off
export GOPROXY="file:///path/to/modproxy,https://goproxy.cn,direct"
export GONOSUMDB=github.com/moatsign/moatsign-mpc-sdk

# 2) Fresh module directory
mkdir -p /tmp/my-caller && cd /tmp/my-caller
cp -R /path/to/08_moatsign-mpc-sdk/examples/mincaller/. .
# go.mod requires the pinned SDK only.
# Drop the in-tree `replace github.com/moatsign/moatsign-mpc-sdk => ../..`.
# Do not add a replace for github.com/moatsign/moatsign-mpc.

go mod tidy
go build -o mincaller .

# 3) routes.json points at deployed nodes: {"mpc-a":"/ip4/127.0.0.1/tcp/…/p2p/…", …}
./mincaller -work-dir ./work -routes ./routes.json -mode full
./mincaller -work-dir ./work -routes ./routes.json -mode resume
```

## Host boundary

Production / external integrations implement their own Host and depend only on the public SDK and `nodewire.Coordinate`. The node implementation stays in 07 and is reached over the network.
