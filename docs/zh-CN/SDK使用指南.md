# MoatSign MPC SDK 使用指南

模块路径：`github.com/moatsign/moatsign-mpc-sdk`

本指南描述**当前真实行为**：`Open` 绑定租户；在配置了 `Host` 时，`CreateWallet` / `GetPublic` / `SubmitSign` / `Wait` / `GetOperation` / `SignPlan` 委托 Host 与公开 `nodewire` 编排路径完成门限 DKG/签名；`DerivePublic` 提供离线 secp256k1 非硬化公开派生与九族地址编码。无 Host 时上述编排入口返回 `ErrInvalidRequest`（需配置认证 Host），**不是**「编排仍为桩 / 一律 `ErrNotImplemented`」。

英文版：[`../en/sdk-usage-guide.md`](../en/sdk-usage-guide.md)。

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
    Host:        host,     // 实现 mpcsdk.Host；生产/外部调用方自备
})
if err != nil {
    return err
}
defer client.Close()
```

`TenantID` 为空或含首尾空白时 `Open` 失败（`ErrTenantRequired`）。未配置 `Host` 时，需要节点侧的方法会失败并提示 configure an authenticated host。

## 公开 API（当前状态）

| 方法 | 状态 | 说明 |
| --- | --- | --- |
| `Open` | 可用 | 绑定租户，返回 `*Client`；可选注入 `Host` |
| `DerivePublic` | 可用（离线） | secp256k1 非硬化 CKD；P3-E2 五链 SLIP-0010；**Cardano Icarus** 账户 XPub 软派生 → Enterprise（P5 已关） |
| `CreateWallet` | 可用（需 Host） | 校验后委托 `Host.CreateWallet`（DKG / 钱包发布由 Host + nodewire 完成） |
| `GetPublic` | 可用（需 Host） | 委托 `Host.GetPublic` |
| `SubmitSign` / `Wait` / `GetOperation` / `SignPlan` | 可用（需 Host） | Accept → 查询/等待耐久结果；`SignPlan` = Submit + Wait |
| `InspectWallet` / `InspectRefs` | **R-X-2 / R-X-2.1**（需 Host 实现 `HostInspector`） | historical=登记成员；**fresh**=对 Routes 做 ProbeDial（不启签）；无 Routes / 无 HostInspector → `inspect_unavailable`；**无份额/明文密钥**；custody 仍 false |
| `SetSigningPolicy` / `GetSigningPolicy` | **R-X-2**（需 Host 实现 `HostPolicy`） | 版本化策略；Accept 前校验；拒绝码 `policy_denied` |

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
| TRON | `tron` | 支持 | Base58 `T…`；`transfer` + `trc20_transfer` + Stake 2.0（`energy_delegation` / `freeze_balance_v2` / `undelegate_resource` / `unfreeze_balance_v2` / `withdraw_expire_unfreeze`；ENERGY） |
| XRP | `xrp` | 支持 | classic `r…` 地址 |
| Cosmos | `cosmos` | 支持 | `cosmos…` bech32 账户（Celestia 须另配 HRP，见能力表） |
| Solana / Sui / Aptos / Movement / Near | 同名 | **支持（P3-E2）** | SLIP-0010 硬化 path + `Slip10RootShares`；Solana **SPL**：`spl_transfer`（ATA 须已存在）+ `spl_withdrawal` / `ata_create` / `ata_close`（P4-SPL-advanced）；Near 另含 **NEP-141** `near_ft_transfer_v1` |
| Cardano | `cardano` / `cardano_icarus` | **支持（P5 关账）** | 账户 XPub 软派生 CIP-1852 `…/{0\|1}/{i}` → Enterprise；默认 `preprod`；矩阵三轴 pass（`engine=cardano_icarus`） |
| TON / Stellar / Algorand | 同名 | **不支持** | `ErrNotDerivable`（shared_memo，非路径 HD）；TON 另含 **JETTON** `ton_jetton_transfer_v1` |

未知 profile → `ErrInvalidRequest`；不支持的网络标签 → `ErrInvalidRequest`。

### Cardano 主路径（P5 收口）

| 步骤 | 入口 | 说明 |
| --- | --- | --- |
| CreateWallet · 路径 A | Host + `cardano/icarusmpc.RunPathADKG` | dealerless DKG；账户标量份额 + XOR chain code；**≠** BIP39/Yoroi 同址 |
| CreateWallet · 路径 B | `icarusmpc.ImportPathBFromIcarusRoot` | trusted-dealer 导入；可与 signer CIP-0003 同熵同址；导入后销毁明文 XPrv |
| DerivePublic | `Client.DerivePublic(Profile=cardano)` | 账户 XPub → `…/{role}/{index}`，role∈{0,1} → Enterprise；禁拼长期 XPrv |
| Sign | `cardano_tx_v1` + `icarusmpc.SignDerived` | Conway body BLAKE2b-256；路径 `[role,index]` **一次** AdditiveShift；`ed25519.Verify`；**禁止** Host `ReconstructSecretKey` 本地签 |
| Occupancy | `cardano.outpoint={tx_hash}:{output_index}` | 同址不同 outpoint 可并行；重叠拒绝 |
| 网络 / magic | Hub TESTNET → **preprod** | `network_id=0`，`protocol_magic=1`；禁旧 magic `1097911063`；`BindNetwork` 校验 |
| 广播证据层级 | `sign_evidence_tier=local_sim`（关账默认） | 进程内 `LocalSimSubmitter`；**≠** preprod 链上确认；**≠** 主网资金准入 |

诚实边界：`engine=cardano_icarus`（≠ go-mpc frost / ≠ P3-E2 SLIP-0010）；不得用 `local_verify_only` 冒充签名轴关闭。

冒烟：`GOWORK=off go test ./cardano/... ./chainplan/ -run 'Cardano|DerivePublicCardano|P5_4'`。

### TRON TRC20（P4-B）

| 步骤 | 入口 | 说明 |
| --- | --- | --- |
| 计划 | `tron.TransferPlan` + `planKind=trc20_transfer` | 对齐 signer `PlanTxTypeTRC20Transfer`；**≠** 原生 `TransferContract` |
| 字段 | `contractAddress` / `toAddress` / `amountSun`(uint256) / `feeLimitSun` / 可选 `data` | `data` 空则打包 `transfer(address,uint256)`；非空须一致 |
| Prepare | `tron.Prepare` | 拒 recipient/amount/calldata 篡改；拒原生计划夹带 `contractAddress` |
| Occupancy | `tron.account` | 与原生同 owner（+可选 Network）；不比原生更松 |
| 证据层级 | local / `nile` 标签 | **≠** 主网资金准入 |

冒烟：`GOWORK=off go test ./tron/ ./chainplan/ -run 'P4B|TronTRC20'`。

### TRON energy_delegation（P4-TRON-ops P0a）

对齐 signer `PlanTxTypeEnergyDelegation` / `DelegateResourceContract`。与 `transfer` / `trc20_transfer` **严格分型**。

| 项 | 说明 |
| --- | --- |
| 计划 | `tron.TransferPlan` + `planKind=energy_delegation` |
| 语义 | ENERGY 委托；`lock=false`（省略）；`amountSun` ≤ `EnergyDelegationBudgetCapSun`（65_000_000_000） |
| Occupancy | `tron.account` · identity=`owner#energy_delegation:receiver`（≠ 原生/TRC20 的纯 owner） |
| Facts | **P4-FACTS-1 §1b** · operation=`energy_delegation` · amountSun |

冒烟：`GOWORK=off go test ./tron/ ./chainplan/ -run 'P4TronOpsP0a'`。

### TRON Stake 2.0 其余计划（P4-TRON-ops P0b）

| planKind | 契约 | Occupancy | 要点 |
| --- | --- | --- | --- |
| `freeze_balance_v2` | FreezeBalanceV2 (54) | `owner#freeze_balance_v2` | to 必须空；amount>0；ENERGY |
| `undelegate_resource` | UnDelegateResource (58) | `owner#undelegate_resource:receiver` | 有 receiver；无 lock 上链 |
| `unfreeze_balance_v2` | UnfreezeBalanceV2 (55) | `owner#unfreeze_balance_v2` | to 空；amount>0；ENERGY |
| `withdraw_expire_unfreeze` | WithdrawExpireUnfreeze (56) | `owner#withdraw_expire_unfreeze` | amount 必须 `"0"`；仅 owner |

`Recognize` 按 PlanKind 接受无 to / withdraw amount=`0`。Facts 已由 **FACTS-1 §1b** 覆盖。  
冒烟：`GOWORK=off go test ./tron/ -run 'P4TronOpsP0b|P4TronOpsP0a|P4B'`。

### P4-C 扩展协议（SPL / JETTON / NEP-141）

| 协议 | 入口 | 最低前提 | 延期 |
| --- | --- | --- | --- |
| SPL transfer | `solana.SPLTransferPlan` + `planKind=spl_transfer` | **ATA 已存在**；Prepare 校验 source/dest ATA 与 owner/mint 绑定 | —（create/close/withdrawal 见下） |
| JETTON | `ton.JettonTransferPlan` + `schema=ton_jetton_transfer_v1` | TEP-74 opcode `0x0f8a7ea5`；占用 `from#jetton#seqno` | — |
| NEP-141 | `near.FTTransferPlan` + `schema=near_ft_transfer_v1` | `ft_transfer` + 1 yocto deposit；tx receiver=FT 合约 | — |
| NEP-145 storage_deposit | `near.StorageDepositPlan` + `schema=near_storage_deposit_v1` / `planKind=storage_deposit` | FunctionCall `storage_deposit`；**正额** `attached_deposit` yocto（≠ ft 强制 `"1"`）；tx receiver=FT 合约 | — |

冒烟：`GOWORK=off go test ./solana/ ./ton/ ./near/ -run 'P4C|NearStorageDeposit'`。

### P4-SPL-advanced（Solana ATA + SPL withdrawal）

与 `spl_transfer` **严格分型**（PlanKind / schema 不得混淆）。STATUS对照 02：`solana_spl_withdrawal_v1` / `solana_ata_create_v1` / `solana_ata_close_v1`。

| 计划 | 入口 | 指令语义 | 边界 |
| --- | --- | --- | --- |
| SPL withdrawal | `solana.SPLWithdrawalPlan` + `planKind=spl_withdrawal` | **CreateIdempotent + TransferChecked**（对方 ATA 可不预先存在；仍须派生正确） | ≠ `spl_transfer`（后者 ATA 必须已存在、仅 Transfer） |
| ATA create | `solana.ATACreatePlan` + `planKind=ata_create` | CreateIdempotent；Owner 为派生种子、不签名 | FeePayer 付租 |
| ATA close | `solana.ATAClosePlan` + `planKind=ata_close` | Token CloseAccount；`fee_payer == owner` | Destination 收回收租金 |

Occupancy：`solana.account`（不得比原生 / `spl_transfer` 更松）。诚实：localnet / local_verify ≠ 主网资金。

冒烟：`GOWORK=off go test ./solana/ ./chainplan/ -run 'P4SPLAdvanced|P4C'`。

### Accept 前事实（P4-FACTS-0 + **P4-FACTS-1 Wave A/B** · `transferfacts`）

在 Host `Accept` / `checkSigningPolicy` 之前（或与之紧耦合），把冻结计划解析成稳定 **`TransferFacts`**，供策略与审计使用（**无份额**）。

| 入口 | 说明 |
| --- | --- |
| `transferfacts.Parse(planJSON)` | FACTS-0 + Wave A + **Wave B** 如下 |
| Wave A | Solana `ata_create`/`ata_close`（租金估计 / `"0"`）；TRON ops |
| Wave B · Move | `aptos_coin_transfer`（family=`aptos`）；`sui_transfer`（family=`sui`） |
| Wave B · Stellar | `stellar_payment`（family=`stellar` ≠ `xrp`）；MemoID → `has_memo_or_tag`；空/非法 memo → `ErrInvalidPlan` |
| Wave B · UTXO | `utxo_transfer` **仅 btc+ltc**（地址前缀定 family）；bch/dash/kaspa/ckb 仍 unsupported |
| Wave B · 代币 | `jetton_transfer`（`token`=`jettonMaster`）；`nep141_ft_transfer`（`token`=`ft_contract`） |
| NEAR-storage-deposit-v1 | `near_storage_deposit`（`token`=`ft_contract`；`amount_atomic`=`attached_deposit`；空 `account_id`→signer） |
| 仍延期 | 更广 UTXO（bch/dash/…）；ENT-* |

有 SigningPolicy 时金额/memo **必须**走 facts（已知族篡改 → `ErrInvalidPlan` → `policy_denied`；**禁止** JSON 软扫）；无 policy → 与 R-X-2 一致允许。  
**不是** 02 全量镜像 / platform 策略替代 / UTXO treasury 完备。详见节点仓 `docs/capability/rx/P4-FACTS-1.md`。

冒烟：`GOWORK=off go test ./transferfacts/ ./aptos/ ./sui/ ./stellar/ ./ton/ ./near/ ./btc/ ./ltc/ -count=1 -timeout 180s`；Host：`go test ./signer-sim/internal/runtimehost/ -run 'P4Facts'`。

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

## signer-sim / 外部 Host

测试台：`07_moatsign-mpc/signer-sim` 提供 `runtimehost` 实现，经公开 SDK 客户端驱动 DKG/Sign。  
外部接入应**自备** `mpcsdk.Host`，并使用公开 `nodewire.Coordinate`（勿复制 signer-sim 私有编排）。完整契约见 [外部调用方接入.md](外部调用方接入.md)（英文：[external-caller-integration.md](../en/external-caller-integration.md)）。

```text
signer-sim wallet create   # CreateWallet → DKG
signer-sim wallet public   # GetPublic / DerivePublic
signer-sim policy set      # SetSigningPolicy（后续 / R-X）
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
- `ErrInvalidRequest` — 参数校验失败，或未配置 Host
- `ErrNotImplemented` — 仍用于**未接线的局部能力**（例如 DerivePublic 仅靠 keyRef、无 parent 材料时的存储查找）
- `ErrNotDerivable` — 请求 profile 不支持离线 BIP32 公开派生（Solana/TON/Sui 等）

稳定错误类别字符串见 `protocol` 包（如 `wallet_authority_mismatch`、`not_derivable`），供节点回执映射。

## 版本与依赖边界

- SDK **不得**依赖 `tss-lib` 或节点私有包。
- `p2p` / `protocol` 仅携带传输与报文依赖，供节点与 SDK 配套升级。
- 模块版本标签：内容摘要伪版本 `v0.0.0-dev.r…`（见节点仓 `deploy/local/modproxy`）。

## 八十八链能力表

覆盖推进与矩阵登记见节点仓 `docs/capability/` 与 [MPC八十八链覆盖推进计划.md](../../07_moatsign-mpc/docs/MPC八十八链覆盖推进计划.md)（相对 monorepo）。**矩阵绿 ≠ 可接真钱。**

**P6 交接（`run-20261130-191944`）：** 地址/HD 88；默认签名 **87**（`immutable` 策略 A 例外）；`immutable:ERC20=unsupported`（非 pass）。禁止「88/88 签名全绿」。集成方阅读节点仓 `docs/handoff/P6-88-handoff.md`。

### R-X-2 / R-X-2.1 Inspect / SigningPolicy

- 并列接口：`HostInspector`、`HostPolicy`（未实现时 Client 返回 `inspect_unavailable`）。
- 错误码冻结字符串：`policy_denied` / `inspect_unavailable` / `engine_mismatch`（见 `ErrorCode`）。
- InspectRefs **historical**（登记成员）+ **fresh**（对 Routes ProbeDial；不启签/DKG）。无 Routes → `inspect_unavailable`。
- Accept **不得**改写策略；策略拒绝不得静默成功。
- 证据：节点 `run-20261130-194001`（R-X-2）+ `run-20261130-211856`（R-X-2.1）；**`custody_admission` 仍 false**（r3 未关）。
