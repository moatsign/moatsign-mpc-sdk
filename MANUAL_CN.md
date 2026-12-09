# MoatSign MPC SDK 使用手册

模块：`github.com/moatsign/moatsign-mpc-sdk`

本手册说明如何调用 SDK：打开客户端、实现 Host、派生地址、冻结计划，并取回门限签名。项目介绍见 [README_CN.md](README_CN.md)。

English: [MANUAL.md](MANUAL.md)

## 1. 安装

工具链：Go **1.26.10**。

```bash
go get github.com/moatsign/moatsign-mpc-sdk@vX.Y.Z
```

请固定到已发布的版本。本模块可以单独使用。

- 对着本地检出构建时设置 `GOWORK=off`。
- 不要 `replace` 或 `require` 节点模块 `github.com/moatsign/moatsign-mpc`。
- 不要 `go work use` 节点仓库。
- 本仓库里的示例使用 `replace github.com/moatsign/moatsign-mpc-sdk => ../..`，以便对着当前检出编译。拷出去的示例要删掉这一行，再 pin 已发布的 SDK 版本。`make check-replaces` 检查仓库内只允许这一条例外。

在本仓库中：

```bash
GOWORK=off go test ./...
```

## 2. 打开客户端

```go
client, err := mpcsdk.Open(mpcsdk.Config{
    TenantID:    "demo",  // 必填
    Environment: "local", // 留空则为 "local"
    Host:        host,    // 可以为 nil；此时钱包和签名调用会失败
})
if err != nil {
    return err
}
defer client.Close()
```

`TenantID` 必填。空串或纯空白返回 `ErrTenantRequired`。

设置了 `Host` 时，`Host.Scope()` 必须返回同一个租户和环境，否则 `Open` 返回 `ErrInvalidRequest`。`Close` 不关闭 Host，Host 的进程由应用自己管理。

`Config` 上的 `IdentityPath` 和 `ListenAddrs` 是给负责拨号的 Host 用的提示。监听地址为空时，客户端自己不会启动 libp2p host。

## 3. 实现 Host

```text
你的应用 → mpcsdk.Client → Host → nodewire.Coordinate → mpc-node
```

`mpcsdk.Host`：

| 方法 | 约定 |
| --- | --- |
| `Scope` | 该 Host 服务的租户与环境 |
| `CreateWallet` | 执行或重放 DKG，返回钱包的公开材料 |
| `GetPublic` | 读取已登记的 key reference |
| `Accept` | 持久化一份冻结的签名计划并开始签名 |
| `QueryOperation` | 按 operation id 读取已保存的结果。不再向引擎提交新工作 |

同一个 Host 值还可以实现：

- `HostInspector`：`InspectWallet`、`InspectRefs`
- `HostPolicy`：`SetSigningPolicy`、`GetSigningPolicy`

编排应调用公开的 `nodewire.Coordinate`。不要 import 节点模块，也不要把节点内部实现拷进 Host。

最小可运行 Host 是 [`examples/mincaller`](examples/mincaller)。它把钱包和操作写在 `-work-dir` 下，并拨号 `routes.json` 里的节点。先 `-mode full` 再 `-mode resume`，用来说明进程重启后仍能按 operation id 读回结果。它不是生产用的持久化或凭证模型。

拷出步骤：

```bash
export GOWORK=off
mkdir -p /tmp/my-caller && cd /tmp/my-caller
cp -R /path/to/moatsign-mpc-sdk/examples/mincaller/. .
# 删掉仓库内的 replace 行，然后：
go get github.com/moatsign/moatsign-mpc-sdk@vX.Y.Z
go mod tidy
go build -o mincaller .
./mincaller -work-dir ./work -routes ./routes.json -mode full
```

`routes.json` 把成员名映射到已经在运行的 `mpc-node` 的 libp2p multiaddr。本手册不负责拉起集群。节点安装和 YAML 随节点发行包提供。

## 4. 离线地址（`DerivePublic`）

请求里已经带了父材料时，`DerivePublic` 不需要 Host。只给 `ParentKeyRef`、指望 SDK 从 Host 存储里加载父公钥，会返回 `ErrNotImplemented`。

```go
out, err := client.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
    ParentKeyRef: "wallet/hd-root",
    ParentPub:    parentPub, // 33 或 65 字节 SEC1
    ChainCode:    chainCode, // 32 字节
    Path:         "0/0",
    Profile:      "btc",
    Network:      "regtest",
})
```

| 模型 | Profile | 传入 | 结果 |
| --- | --- | --- | --- |
| BIP32，非硬化 secp256k1 | EVM、BTC、LTC、TRON、XRP、Cosmos 系，以及其他 secp profile | 父公钥、chain code、形如 `0/0` 的路径 | 子公钥与链上地址 |
| SLIP-0010，硬化 | `solana`、`sui`、`aptos`、`movement`、`near` | `Slip10RootShares`、门限、硬化路径 | 实验室派生。调用方会重建根种子来计算子密钥。这不是「种子只留在节点上」的生产路径 |
| Cardano Icarus | `cardano` | 32 字节账户公钥加 32 字节 chain code（账户 xpub），CIP-1852 路径 `…/{role}/{index}`，role 为 0 或 1 | Enterprise 地址。若设置了 `CardanoAccount`，必须与路径中的账户索引一致 |
| 共享 memo | `ton`、`stellar`、`algorand` | 路径 HD | `ErrNotDerivable`。这些链使用一个收款地址加上 memo 或 tag |

未知 profile 返回 `ErrInvalidRequest`。已知 profile 上不支持的网络标签也会校验失败。`ErrNotDerivable` 表示该 profile 不支持所请求的这种离线公开派生。

示例：[`examples/derivecheck`](examples/derivecheck)（在该目录执行 `go run .`）。

## 5. 钱包与签名

`CreateWallet`、`GetPublic`、`SubmitSign`、`Wait`、`GetOperation`、`SignPlan` 都需要 Host。没有 Host 时返回 `ErrInvalidRequest`。

```go
wallet, err := client.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
    OperationID: "dkg-1",
    WalletID:    "wallet-1",
    Kind:        mpcsdk.WalletKindHDRoot, // 或 WalletKindSingleKey
    Profile:     "evm",
    Members:     []string{"mpc-a", "mpc-b", "mpc-c"},
    Threshold:   2,
})
```

`WalletInfo` 带有公钥；HD 根还带有 chain code。里面没有份额。

签名使用**冻结计划**：该链计划类型对应的 JSON 字节，而不是另一份业务意图。

```go
handle, err := client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
    OperationID: "op-1",
    KeyRef:      wallet.KeyRef,
    Profile:     "evm",
    Network:     "sepolia",
    Plan:        planJSON,
})
// 稍后，或在同一进程里：
result, err := client.Wait(ctx, mpcsdk.WaitRequest{OperationID: handle.OperationID})
```

`SignPlan` 等于先 `SubmitSign` 再 `Wait`。`GetOperation` 只读取已保存的结果，不调度新的引擎工作。`Wait` 轮询到状态为 `succeeded`、`failed` 或 `cancelled`，或直到 context 结束。`queued`、`running`、`reconciling` 会继续轮询。

操作成功时，`SignResult.SignedTx` 是组装好的交易字节。广播这些字节不在 SDK 的职责里。

## 6. 巡检与签名策略

Host 实现了 `HostInspector` 时：

- `InspectWallet` 返回成员、门限、epoch 和 HD 模型。不返回份额或种子。
- `InspectRefs` 的 `historical` 模式读取已登记的成员关系。
- `fresh` 模式探测路由是否可达，不开启签名会话。没有路由，或 Host 未实现 `HostInspector` 时，调用返回 `ErrInspectUnavailable`（`inspect_unavailable`）。

Host 实现了 `HostPolicy` 时，`SetSigningPolicy` / `GetSigningPolicy` 保存带版本的策略：允许的 profile 和网络、原子金额上限、是否要求 memo 或 tag，以及必须参与的节点 id。`ExpectedVersion == 0` 会创建版本 1。其他值必须等于当前版本。

提交时，金额和 memo 检查走 `transferfacts`。被拒绝的提交返回 `ErrPolicyDenied`（`policy_denied`）。计划所属族能识别、但事实与字节对不上时，按无效计划处理，策略路径上表现为 `policy_denied`。

示例：[`examples/07-inspect-policy`](examples/07-inspect-policy)。

## 7. 链上计划

链适配器负责冻结计划、准备 sighash，并在签名后组装和校验。常见顺序是 Prepare，然后门限签名，然后 Assemble / VerifySigned。

默认 `chainplan` profile：

`evm`、`btc`、`ltc`、`dash`、`bch`、`doge`、`kaspa`、`ckb`、`tron`、`xrp`、`cosmos`、`osmosis`、`axelar`、`babylon`、`filecoin`、`conflux_core`、`celestia`、`solana`、`stellar`、`ton`、`algorand`、`hedera`、`sui`、`aptos`、`movement`、`near`、`cardano`。

常见计划种类：

| 族 | 原生 | 另外 |
| --- | --- | --- |
| EVM | EIP-1559 与 legacy | `erc20_transfer` |
| TRON | `transfer` | `trc20_transfer`、`energy_delegation`、Stake 2.0 的 freeze / undelegate / unfreeze / withdraw |
| Solana | SOL 转账 | `spl_transfer`（关联代币账户必须已经存在）、`spl_withdrawal`、`ata_create`、`ata_close` |
| TON | 原生 | Jetton `ton_jetton_transfer_v1` |
| Near | 原生 | NEP-141 `ft_transfer`、storage deposit |
| UTXO 及其他 | BTC P2WPKH、LTC、DASH、BCH、DOGE、Kaspa、CKB、Filecoin、Conflux Core、Celestia 等 | 见该 profile 的适配器 |
| Cardano | `cardano_tx_v1` | Icarus witness。占用按 outpoint |

离线 Prepare → Assemble → VerifySigned 示例：[`examples/03-chain-plans`](examples/03-chain-plans)。

占用键（计划锁住哪个账户或 outpoint）：[`examples/05-occupancy`](examples/05-occupancy)。

## 8. 转账事实

`transferfacts.Parse(planJSON)` 把冻结计划读成给策略用的 `TransferFacts`：族、操作、金额、代币、memo 或 tag。事实不授权签名，不证明余额，也不查询链上状态。

解析器覆盖 EVM、Solana SPL（含提现和 ATA 租金）、TRON 转账和 Stake 2.0 操作、XRP destination tag，以及 Aptos 与 Sui 的币转账、Stellar 支付、BTC 与 LTC 的 `utxo_transfer`、Jetton、NEP-141。BCH、DASH、Kaspa、CKB 在事实层仍不支持。

示例：[`examples/04-transferfacts`](examples/04-transferfacts)。

## 9. 示例

[`examples/README.md`](examples/README.md) 里的编号 01–08 只给该索引排序，不是产品标识。

在仓库根目录可以离线运行：

```bash
(cd examples/derivecheck && go run .)
(cd examples/03-chain-plans && go run ./evm && go run ./tron && go run ./solana && go run ./ton && go run ./near && go run ./utxo && go run ./cardano)
(cd examples/04-transferfacts && go run .)
(cd examples/05-occupancy && go run .)
(cd examples/07-inspect-policy && go run .)
(cd examples/08-transport && go run .)
(cd examples/mincaller && go run ./plan_shapes)
```

`examples/08-transport` 给编写 Host 的人看密封身份文件和长度前缀帧。已经有 Host 的应用调用方可以跳过它。

## 10. 控制帧

Host 与节点之间的请求和响应写在 [`docs/wire/README.md`](docs/wire/README.md)。字段变更历史在 [`docs/wire/CHANGELOG.md`](docs/wire/CHANGELOG.md)。整帧向量在 [`testdata/wire/v1/`](testdata/wire/v1/)：4 字节大端长度加上 JSON 正文。同名 `.json` 就是这段正文。

`/moatsign/attempt/1` 上的每条生产请求都带 `Ts`、`Nonce` 和 `Sig`。这套认证的摘要夹具在 [`testdata/ctrlauth/v1/`](testdata/ctrlauth/v1/)。验签在节点上。SDK 的黄金向量测试核对的是帧字节。

`docs/wire/SOURCE_REV` 记录这份副本同步自节点树的哪一次修订。维护者用 `scripts/sync_wire_vectors.sh` 更新副本。调用方把 `docs/wire` 当作这一版 SDK 的契约。

## 11. 错误

| 哨兵 | 何时出现 |
| --- | --- |
| `ErrTenantRequired` | `Open` 时没有租户 id |
| `ErrInvalidRequest` | 输入不合法，或需要 Host 的调用没有配置 Host |
| `ErrNotImplemented` | 少数尚未接通的路径，例如 `DerivePublic` 只给了 key reference |
| `ErrNotDerivable` | 该 profile 不支持所请求的离线公开派生 |
| `ErrPolicyDenied` | 签名策略拒绝了这次提交（`policy_denied`） |
| `ErrInspectUnavailable` | 巡检未接通，或 fresh 探测无法进行（`inspect_unavailable`） |
| `ErrEngineMismatch` | 钱包引擎与请求的 profile 不一致（`engine_mismatch`） |

`mpcsdk.ErrorCode` 会为它认识的哨兵返回稳定字符串。

## 12. 秘密

不要记录密钥份额、`Slip10RootShares`、SLIP-0010 子种子、storage key，或 libp2p 身份私钥。storage key 为 32 字节，用来密封磁盘上的身份；文件权限保持 `0600`。`slip10mpc.ChildSeed` 用完后要清掉。

详见 [SECURITY.md](SECURITY.md)。

## 13. 边界

- 本地、开发网或模拟器上的成功，说明这条代码路径跑通了。它不表示可以接入主网资金。
- Cardano 路径 A（无经销商 DKG）不保证与同一组助记词的 BIP39 / Yoroi 钱包同址。路径 B 可以导入已有的 Icarus 账户，并与 CIP-0003 向量对齐。
- Solana 的 `spl_transfer` 花费的是已经存在的关联代币账户。交易必须先建账户再转账时，使用 `spl_withdrawal`。
- 用 `Slip10RootShares` 重建 SLIP-0010 根，会把种子放在调用方。不要把这个实验室辅助说成「生产 Host 从不持有种子」。
