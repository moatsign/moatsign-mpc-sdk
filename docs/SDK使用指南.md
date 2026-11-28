# MoatSign MPC SDK 使用指南（初稿）

模块路径：`github.com/moatsign/moatsign-mpc-sdk`

本指南随 M3 起交付。当前仓库已提供协议帧、公开 HD 派生、`p2p` 网络辅助，以及可编译的公开客户端桩（真实节点编排仍返回 `ErrNotImplemented`）。

## 安装

Go 工具链：`1.26.10`（见仓库 `.tool-versions`）。

```bash
go get github.com/moatsign/moatsign-mpc-sdk@latest
```

本地联调（节点仓库 `go.work`）：

```bash
# 在 07_moatsign-mpc 根目录
go work init . ./signer-sim ../08_moatsign-mpc-sdk   # 或 go work use ...
```

独立构建验收时关闭工作区：

```bash
cd /path/to/08_moatsign-mpc-sdk
GOWORK=off go test ./...
GOWORK=off go list -deps ./... | rg -i tss-lib || echo no_tss_ok
```

## 快速打开客户端

```go
import (
    mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
)

client, err := mpcsdk.Open(mpcsdk.Config{
    TenantID:    "demo",   // 必填
    Environment: "local",  // 默认 local
})
if err != nil {
    return err
}
defer client.Close()
```

`TenantID` 为空或含首尾空白时 `Open` 失败（`ErrTenantRequired`）。

## 公开 API（当前状态）

| 方法 | 状态 | 说明 |
| --- | --- | --- |
| `Open` | 可用 | 绑定租户，返回 `*Client` |
| `DerivePublic` | 可用（离线） | secp256k1 非硬化 CKD（`internal/hd`）+ `chainplan` 按 profile/network 编码地址 |
| `CreateWallet` | 桩 | 校验参数后返回 `ErrNotImplemented` |
| `GetPublic` | 桩 | 返回 `ErrNotImplemented` |
| `SubmitSign` / `Wait` / `SignPlan` | 桩 | 返回 `ErrNotImplemented` |

离线派生示例：

```go
out, err := client.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
    ParentKeyRef: "wallet/hd-root",
    ParentPub:    parentPub,  // 33 或 65 字节 SEC1
    ChainCode:    chainCode,  // 32 字节
    Path:         "0/0",
    Profile:      "btc",
    Network:      "regtest",
})
// out.Address 为 bcrt1…（非 0x）；EVM profile 仍为 0x…
```

### DerivePublic 九族能力（离线公开 CKD）

| 族 | Profile 别名 | 离线 DerivePublic | Network 作用 |
| --- | --- | --- | --- |
| EVM | `evm`, `ethereum` | 支持 | 链 ID 标签（地址编码与 mainnet 相同） |
| BTC | `btc`, `bitcoin` | 支持 | `mainnet` / `testnet` / `regtest` → bc1 / tb1 / bcrt1 |
| LTC | `ltc` | 支持 | UTXO 网络标签（含 `regtest` → rltc1） |
| TRON | `tron` | 支持 | Base58 `T…` 地址 |
| XRP | `xrp` | 支持 | classic `r…` 地址 |
| Cosmos | `cosmos` | 支持 | `cosmos…` bech32 账户 |
| Solana | `solana` | **不支持** | `ErrNotDerivable`（FROST/Ed25519，无 BIP32 公开派生） |
| TON | `ton` | **不支持** | `ErrNotDerivable` |
| Sui | `sui` | **不支持** | `ErrNotDerivable` |

未知 profile → `ErrInvalidRequest`；不支持的网络标签 → `ErrInvalidRequest`。

外部空目录复跑（固定 modproxy、无 `replace`）：

```bash
export ASDF_GOLANG_VERSION=1.26.10 GOWORK=off GOSUMDB=off
export GOPROXY="file:///path/to/07_moatsign-mpc/deploy/local/modproxy,https://goproxy.cn,direct"
export GONOSUMDB=github.com/moatsign/moatsign-mpc-sdk
rm -rf /tmp/derivecheck && mkdir -p /tmp/derivecheck
cp -R /path/to/08_moatsign-mpc-sdk/examples/derivecheck/. /tmp/derivecheck/
cd /tmp/derivecheck && go mod tidy && go test -count=1 -v .
```

## 子包（节点与 SDK 共用）

节点根模块应导入 SDK 的传输子包，**不要**依赖 SDK 根客户端实现细节：

- `github.com/moatsign/moatsign-mpc-sdk/protocol` — 长度前缀 JSON 控制帧、绑定摘要、路径规范、身份类型
- `github.com/moatsign/moatsign-mpc-sdk/p2p` — Ed25519 身份文件、Host 监听、认证拨号、流上 `SendFrame`/`RecvFrame`

协议 ID：`/moatsign/mpc/1.0.0`

```go
import (
    "github.com/moatsign/moatsign-mpc-sdk/p2p"
    "github.com/moatsign/moatsign-mpc-sdk/protocol"
)

priv, peerID, err := p2p.LoadOrCreateIdentity("/data/identity.key")
h, err := p2p.NewHost(ctx, priv, "/ip4/0.0.0.0/tcp/4001")
p2p.SetHandler(h, func(s network.Stream) {
    var frame protocol.PrepareFrame
    _ = p2p.RecvFrame(s, &frame)
})
```

## M4 命令占位（signer-sim）

以下 CLI 将由节点仓库内的 `signer-sim` 交付，此处仅占位说明预期入口：

```text
signer-sim wallet create   # CreateWallet → DKG
signer-sim wallet public   # GetPublic / DerivePublic
signer-sim policy set      # SetSigningPolicy（后续里程碑）
signer-sim sign submit     # SubmitSign
signer-sim sign wait       # Wait / 轮询
signer-sim worker run      # 宿主执行器领取并推进 MPC 尝试
```

配置示例字段（完整 YAML 见总设计 §4.1）：

```yaml
environment: local
tenant_id: demo
network:
  firstUse: trusted-local
  mdns: false
  relays: []
nodes:
  - name: mpc-a
    discoveryURL: "http://mpc-a:8080"
```

## 错误约定

- `ErrTenantRequired` — 缺少合法 `tenant_id`
- `ErrInvalidRequest` — 参数校验失败（门限、路径、缺字段等）
- `ErrNotImplemented` — 编排/节点接线尚未实现
- `ErrNotDerivable` — 请求 profile 不支持离线 BIP32 公开派生（Solana/TON/Sui）

稳定错误类别字符串见 `protocol` 包（如 `wallet_authority_mismatch`、`not_derivable`），供后续节点回执映射。

## 版本与依赖边界

- SDK **不得**依赖 `tss-lib` 或节点私有包。
- `p2p` / `protocol` 仅携带传输与报文依赖，供节点与 SDK 配套升级。
- 模块版本标签：`vX.Y.Z`。

## 外部接入（M3）

完整契约与最小调用方见 [外部调用方接入.md](外部调用方接入.md)。`CreateWallet` / `SubmitSign` 等由调用方实现的 `Host` 驱动；门限编排使用公开 `nodewire.Coordinate`。
