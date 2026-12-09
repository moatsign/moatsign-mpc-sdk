# MoatSign MPC SDK

Go module: `github.com/moatsign/moatsign-mpc-sdk`

This repository is the **client SDK and chain-plan layer** for MoatSign threshold MPC. An application opens a tenant-bound client, derives deposit addresses offline where the address model allows, freezes multi-chain transfer plans, and drives DKG and signing through an application-supplied **Host**. The Host talks to deployed `mpc-node` processes over the network.

The SDK and the node module (`github.com/moatsign/moatsign-mpc`) do not import each other. They meet on a length-prefixed JSON control frame. The contract copy in this tree is [`docs/wire/`](docs/wire/). Golden frames are [`testdata/wire/v1/`](testdata/wire/v1/).

中文介绍：[README_CN.md](README_CN.md) · 使用手册：[MANUAL.md](MANUAL.md) · [MANUAL_CN.md](MANUAL_CN.md)

## What you get

| Piece | Role |
| --- | --- |
| **Client (`mpcsdk`)** | `Open`, offline `DerivePublic`, and Host-backed wallet, sign, inspect, and policy calls |
| **Chain adapters** | Address encoding, frozen plans, Prepare / Assemble / VerifySigned, occupancy keys |
| **`chainplan`** | Profile registry that binds a wallet profile to an adapter |
| **`transferfacts`** | Accept-time facts (amount, token, memo or tag) for signing policy. No key shares |
| **`protocol` / `p2p` / `nodewire`** | Host-side control frames and coordination. Nodes do not import these packages |

Share custody, the round protocol, and the `mpc-node` / `mpc-relay` processes live in the node module. This SDK does not start them.

## Outside this module

- HTTP signing APIs, HMAC admin consoles, and a production Host database. You implement `mpcsdk.Host`. [`examples/mincaller`](examples/mincaller) is a minimal Host, not a production service.
- Broadcasting. The default path assembles a signed transaction and verifies it. Sending it is the caller's choice.
- A claim that a green lab run admits mainnet funds. See [MANUAL.md](MANUAL.md).

## Requirements

- Go **1.26.10** (`go.mod`, `.tool-versions`)
- A deployed `mpc-node` cluster when you create wallets or sign
- `GOWORK=off` for builds and tests in this checkout, so a local `go.work` cannot pull the node module in

## Repository map

```text
doc.go  types.go  wallet.go  sign.go  inspect_policy.go   client
chainplan/          profile registry and occupancy helpers
transferfacts/      accept-time facts
protocol/  p2p/  nodewire/   Host client for control frames
evm/  btc/  tron/  solana/ … per-chain adapters
slip10/  slip10mpc/          SLIP-0010 helpers
cardano/                    Icarus account derive and ceremony
examples/                   runnable demos (see examples/README.md)
docs/wire/                  control-frame contract
testdata/wire/v1/           golden control frames
testdata/ctrlauth/v1/       control-frame digest fixtures
```

Production control uses `/moatsign/attempt/1`. The smoke id `/moatsign/mpc/1.0.0` is not that plane. Member-to-member rounds (`/moatsign/round/1`) stay in the node process.

## Where to go next

| Doc | What it is |
| --- | --- |
| [MANUAL.md](MANUAL.md) | Install, Host, derive, sign, plans, examples |
| [MANUAL_CN.md](MANUAL_CN.md) | 使用手册中文版 |
| [examples/README.md](examples/README.md) | Example index |
| [docs/wire/README.md](docs/wire/README.md) | Control-frame fields (Chinese) |
| [SECURITY.md](SECURITY.md) | What must not be logged |
| [CHANGELOG.md](CHANGELOG.md) | Module changelog |

## License

No license file is published in this tree yet. Treat redistribution as proprietary unless your organization provides other terms.
