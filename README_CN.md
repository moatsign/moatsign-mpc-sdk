# MoatSign MPC SDK

Go 模块：`github.com/moatsign/moatsign-mpc-sdk`

本仓库是 MoatSign 门限 MPC 的**客户端 SDK 与链上计划层**。应用打开一个绑定租户的客户端，在地址模型允许时离线派生充值地址，冻结多链转账计划，并通过应用自己提供的 **Host** 驱动 DKG 与签名。Host 经网络访问已部署的 `mpc-node`。

本 SDK 与节点模块（`github.com/moatsign/moatsign-mpc`）互不 import。两边只通过长度前缀 JSON 控制帧对接。本仓库中的契约副本在 [`docs/wire/`](docs/wire/)，整帧黄金向量在 [`testdata/wire/v1/`](testdata/wire/v1/)。

English: [README.md](README.md) · 使用手册：[MANUAL_CN.md](MANUAL_CN.md) · [MANUAL.md](MANUAL.md)

## 仓库里有什么

| 部分 | 职责 |
| --- | --- |
| **客户端（`mpcsdk`）** | `Open`、离线 `DerivePublic`，以及经由 Host 的钱包、签名、巡检和策略调用 |
| **链适配器** | 地址编码、冻结计划、Prepare / Assemble / VerifySigned、占用键 |
| **`chainplan`** | 把钱包 profile 绑定到适配器的注册表 |
| **`transferfacts`** | Accept 时的转账事实（金额、代币、memo 或 tag），供签名策略使用。不含密钥份额 |
| **`protocol` / `p2p` / `nodewire`** | Host 侧控制帧与编排。节点进程不 import 这些包 |

份额保管、成员间 round，以及 `mpc-node` / `mpc-relay` 进程都在节点模块里。本 SDK 不负责启动它们。

## 不在本模块内

- HTTP 签名接口、HMAC 管理台，以及生产级 Host 数据库。`mpcsdk.Host` 由调用方实现。[`examples/mincaller`](examples/mincaller) 是最小 Host，不是生产服务。
- 广播。默认路径是组装已签名交易并校验。是否发送由调用方决定。
- 「实验室跑绿就可以接主网资金」这类结论。边界见 [MANUAL_CN.md](MANUAL_CN.md)。

## 环境

- Go **1.26.10**（`go.mod`、`.tool-versions`）
- 创建钱包或签名时，需要已部署的 `mpc-node` 集群
- 在本仓库构建和测试时使用 `GOWORK=off`，避免本地 `go.work` 把节点模块拉进来

## 目录

```text
doc.go  types.go  wallet.go  sign.go  inspect_policy.go   客户端
chainplan/          profile 注册表与占用键
transferfacts/      Accept 时的转账事实
protocol/  p2p/  nodewire/   Host 侧控制帧客户端
evm/  btc/  tron/  solana/ … 各链适配器
slip10/  slip10mpc/          SLIP-0010 辅助
cardano/                    Icarus 账户派生与仪式
examples/                   可运行示例（见 examples/README.md）
docs/wire/                  控制帧契约
testdata/wire/v1/           控制帧黄金向量
testdata/ctrlauth/v1/       控制帧摘要夹具
```

生产控制面是 `/moatsign/attempt/1`。冒烟协议 `/moatsign/mpc/1.0.0` 不是这条控制面。成员间 round（`/moatsign/round/1`）留在节点进程内。

## 接着读

| 文档 | 内容 |
| --- | --- |
| [MANUAL_CN.md](MANUAL_CN.md) | 安装、Host、派生、签名、计划与示例 |
| [MANUAL.md](MANUAL.md) | Usage manual in English |
| [examples/README.md](examples/README.md) | 示例索引 |
| [docs/wire/README.md](docs/wire/README.md) | 控制帧字段说明 |
| [SECURITY.md](SECURITY.md) | 禁止写入日志的秘密 |
| [CHANGELOG.md](CHANGELOG.md) | 模块变更记录 |

## 许可证

本仓库尚未提供许可证文件。在贵司另行给出条款之前，再分发按专有软件对待。
