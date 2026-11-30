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
| Threshold DKG/Sign multi-node orchestration | **Public** `nodewire.Coordinate` (do not copy private signer-sim orchestration) |
| Share custody and round protocol | **Deployed mpc-node** |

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
- **GOWORK=off**; `go.mod` **must not** `replace … => ../08_moatsign-mpc-sdk`

## One command (node repo)

```bash
cd /path/to/07_moatsign-mpc
export ASDF_GOLANG_VERSION=1.26.10 GOPROXY=https://goproxy.cn,direct GOSUMDB=off
EVIDENCE_ROOT=$PWD/docs/执行记录/<run-id> \
  ./deploy/local/m3-external-caller.sh
```

The script: validates/pins the SDK package → starts three independent nodes → builds `mincaller` from a clean out-of-repo directory against the pinned package → create wallet, read public key, async sign, independent verify → restart caller and retrieve by the same operation id.

## Manual minimal steps

```bash
# 1) Obtain pinned SDK (version pin in signer-sim/go.mod)
export GOWORK=off GOSUMDB=off
export GOPROXY="file:///path/to/modproxy,https://goproxy.cn,direct"
export GONOSUMDB=github.com/moatsign/moatsign-mpc-sdk

# 2) Fresh module directory
mkdir -p /tmp/my-caller && cd /tmp/my-caller
cp -R /path/to/08_moatsign-mpc-sdk/examples/mincaller/. .
# go.mod must only require the pinned version — no replace

go mod tidy
go build -o mincaller .

# 3) routes.json: {"mpc-a":"/ip4/127.0.0.1/tcp/…/p2p/…", …}
./mincaller -work-dir ./work -routes ./routes.json -mode full
./mincaller -work-dir ./work -routes ./routes.json -mode resume
```

## Versus signer-sim

`signer-sim` is a test-bench host, not an external integration template. Production / external integrations should implement their own Host and depend only on the public SDK and `nodewire.Coordinate`.
