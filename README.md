# MoatSign MPC SDK

Go module: `github.com/moatsign/moatsign-mpc-sdk`

Client SDK and shared chain adapters for **MoatSign threshold MPC**: open a tenant-bound client, drive wallet DKG and signing through an application-supplied **Host**, derive deposit addresses offline where the address model allows, and freeze/verify multi-chain transfer plans for threshold signature.

This repository is the **signing kernel and plan layer**. It is not a drop-in HTTP replacement for `signer-basic`, and it does not open mainnet custody by itself.

---

## What this SDK does

| Role | Responsibility |
| --- | --- |
| **Client (`mpcsdk`)** | `Open` → `CreateWallet` / `GetPublic` / `SubmitSign` / `Wait` / `SignPlan` / optional Inspect & SigningPolicy |
| **Chain adapters** | Per-family address encoding, frozen plans, Prepare / Assemble / VerifySigned, occupancy keys |
| **`chainplan`** | Profile registry binding wallets to adapters (EVM, UTXO, TRON, Cosmos-family, FROST chains, Cardano, …) |
| **`transferfacts`** | Accept-time transfer facts for policy (amount, memo/tag, token, …) — no shares |
| **`protocol` / `p2p` / `nodewire`** | **Host client** for control frames and coordination. Authoritative contract: 07 `docs/wire`. Node implementation: 07 |

**What it does *not* do (by design):**

- Platform HTTP (`/sign`, HMAC, admin console) — separate product / future enterprise façade
- Production Host persistence and credential model — **you** implement `mpcsdk.Host` (see `examples/mincaller`). The node process lives in the sibling repo and is reached over the network
- Broadcasting as a product guarantee — default path is **assemble / verify**; any broadcast evidence is opt-in and labeled (e.g. Cardano local-sim)
- Claiming “mainnet custody ready” from matrix green alone

---

## Requirements

- **Go `1.26.10`** (see `.tool-versions`)
- An authenticated **`mpcsdk.Host`** for DKG / sign orchestration (without Host, those APIs return `ErrInvalidRequest`)

---

## Install

```bash
go get github.com/moatsign/moatsign-mpc-sdk@latest
```

This module stands alone. Do not `go work use` the node repository (`07_moatsign-mpc`) and do not `replace` `github.com/moatsign/moatsign-mpc`.

`nodewire`, `p2p`, and `protocol` are the **Host client**. The authoritative control-frame contract is 07 `docs/wire` (byte-identical copy in this repo: `docs/wire/`). The node implementation lives in 07. In-process lifecycle DTOs (`protocol/native`) have been removed from this SDK; they live in the node repository.

Standalone checks:

```bash
cd /path/to/08_moatsign-mpc-sdk
GOWORK=off go test ./...
```

---

## Quick start

```go
package main

import (
	"context"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
)

func main() {
	client, err := mpcsdk.Open(mpcsdk.Config{
		TenantID:    "demo",  // required
		Environment: "local", // default local
		Host:        host,    // your mpcsdk.Host implementation
	})
	if err != nil {
		panic(err)
	}
	defer client.Close()

	ctx := context.Background()

	// Offline deposit address (secp HD example — BTC regtest)
	derived, err := client.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentKeyRef: "wallet/hd-root",
		ParentPub:    parentPub, // 33- or 65-byte SEC1
		ChainCode:    chainCode, // 32 bytes
		Path:         "0/0",
		Profile:      "btc",
		Network:      "regtest",
	})
	_ = derived

	// Threshold wallet + sign (requires Host + node cluster)
	wallet, err := client.CreateWallet(ctx, mpcsdk.CreateWalletRequest{ /* ... */ })
	_ = wallet

	handle, err := client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
		OperationID: "op-1",
		KeyRef:      wallet.KeyRef,
		Plan:        planJSON, // frozen plan bytes for the target chain
	})
	_ = handle
}
```

Examples catalog (capability → demo): [`examples/README.md`](examples/README.md).  
Present demos: [`derivecheck`](examples/derivecheck) (DerivePublic), [`03-chain-plans`](examples/03-chain-plans), [`04-transferfacts`](examples/04-transferfacts), [`05-occupancy`](examples/05-occupancy), [`mincaller`](examples/mincaller) (Host + TSS), [`07-inspect-policy`](examples/07-inspect-policy), [`08-transport`](examples/08-transport).

---

## Features

### Client API

| API | Needs Host | Notes |
| --- | --- | --- |
| `Open` / `Close` | — | Tenant binding |
| `DerivePublic` | No (when parent material supplied) | Secp non-hardened CKD; SLIP-0010 for five Ed25519 chains; Cardano Icarus soft derive |
| `CreateWallet` / `GetPublic` | Yes | DKG / published keys via Host + nodewire |
| `SubmitSign` / `Wait` / `GetOperation` / `SignPlan` | Yes | Accept → durable result; query must not re-enter the engine |
| `InspectWallet` / `InspectRefs` | Optional `HostInspector` | Historical inspect; `fresh` may be `inspect_unavailable` until wired |
| `SetSigningPolicy` / `GetSigningPolicy` | Optional `HostPolicy` | Versioned allow-lists / amount / memo; `policy_denied` |

### Address models (offline `DerivePublic`)

| Model | Chains (profiles) | Behavior |
| --- | --- | --- |
| **BIP32 non-hardened (secp)** | EVM, BTC, LTC, TRON, XRP, Cosmos, … | Path CKD from parent pub + chain code |
| **SLIP-0010 hardened** | Solana, Sui, Aptos, Movement, Near | Path deposit addresses + FROST signing family |
| **Cardano Icarus** | Cardano | Account XPub → CIP-1852 role 0/1 Enterprise; MPC sign via AdditiveShift |
| **shared_memo** | TON, Stellar, Algorand (and secp memo chains at product layer) | `ErrNotDerivable` for path HD — shared receive + memo/tag |

### Chain plans (selection)

Frozen plans support Prepare → threshold sign → Assemble / VerifySigned. Highlights:

| Family | Native / common | Extensions |
| --- | --- | --- |
| **EVM** | EIP-1559 / legacy | `erc20_transfer` (and Hub-named ERC-20 variants via adapters) |
| **TRON** | `transfer` | `trc20_transfer`; `energy_delegation` (Stake 2.0 ENERGY delegate) |
| **Solana** | SOL transfer | `spl_transfer`; `spl_withdrawal` / `ata_create` / `ata_close` |
| **TON** | native | `JETTON` (`ton_jetton_transfer_v1`) |
| **Near** | native | `NEP-141` `ft_transfer` |
| **UTXO / other** | BTC P2WPKH, LTC, DASH, BCH, DOGE, Kaspa, CKB, Filecoin, Conflux Core, Celestia, … | See `chainplan` registry |
| **Cardano** | `cardano_tx_v1` | Icarus MPC witness; occupancy by outpoint |

`chainplan` default registry families include:  
`evm`, `btc`, `ltc`, `dash`, `bch`, `doge`, `kaspa`, `ckb`, `tron`, `xrp`, `cosmos`, `filecoin`, `conflux_core`, `celestia`, `solana`, `stellar`, `ton`, `algorand`, `sui`, `aptos`, `movement`, `near`, `cardano`.

### Policy facts

Package [`transferfacts`](transferfacts): parse frozen plan JSON into stable `TransferFacts` (amount, token, memo/tag, …) for Accept-time `SigningPolicy`. Minimal closed set covers EVM, Solana SPL (+ withdrawal), TRON transfers, XRPL tags; further families are expanded incrementally.

---

## Repository layout

```text
.
├── doc.go / types.go / wallet.go / sign.go / inspect_policy.go   # root client
├── chainplan/          # adapter registry + occupancy helpers
├── transferfacts/      # Accept-time facts
├── protocol/ p2p/ nodewire/   # Host client (nodes do not import these)
├── evm/ btc/ tron/ solana/ …  # per-chain adapters
├── slip10/ slip10mpc/         # SLIP-0010 helpers
├── cardano/ icarus / icarusmpc/
├── examples/                  # capability catalog — see examples/README.md
│   ├── derivecheck/           # 02 DerivePublic (secp / SLIP-0010 / Cardano / shared_memo)
│   ├── 03-chain-plans/        # offline Prepare → Assemble → VerifySigned
│   ├── 04-transferfacts/      # Parse + offline policy-deny mock
│   ├── 05-occupancy/          # OccupancyKeys smoke
│   ├── mincaller/             # 06 minimal Host + CLI (+ plan_shapes)
│   ├── 07-inspect-policy/     # InspectRefs + HostPolicy
│   └── 08-transport/          # protocol / p2p frame helpers
└── docs/
    ├── en/                    # English usage + integrator guides
    └── zh-CN/                 # Chinese editions
```

`protocol`, `p2p`, and `nodewire` are the Host client. Nodes do not import them. Authoritative contract: 07 `docs/wire`. Node implementation and in-process lifecycle DTOs: 07. Smoke protocol id `/moatsign/mpc/1.0.0` is not the production control plane (`/moatsign/attempt/1`).

---

## Host model

```text
Your app  →  mpcsdk.Client  →  Host.Accept / QueryOperation / CreateWallet
                                    ↓
                              nodewire.Coordinate  →  MPC nodes
```

- Implement `mpcsdk.Host` (and optionally `HostInspector`, `HostPolicy`).
- Prefer public `nodewire.Coordinate`. Do not import the node module or copy node internals into the Host.
- Integrator notes: [`docs/en/external-caller-integration.md`](docs/en/external-caller-integration.md).

---

## Honesty

- Lab / localnet / Anvil-equivalent / local-sim evidence **≠** mainnet funds admission.
- Matrix pass in the sibling capability repo is a **conditional** close (address / HD / sign axes with documented exceptions such as `immutable`).
- Solana `spl_transfer` assumes ATAs already exist; use `spl_withdrawal` when CreateIdempotent + transfer is required.
- Cardano DKG Path A does **not** promise BIP39/Yoroi same-address; Path B import can.

---

## Documentation

| Doc | Language | Content |
| --- | --- | --- |
| [`examples/README.md`](examples/README.md) | English | Developer examples catalog by SDK capability |
| [`docs/en/sdk-usage-guide.md`](docs/en/sdk-usage-guide.md) | English | Authoritative API behavior, plan kinds, smokes |
| [`docs/en/external-caller-integration.md`](docs/en/external-caller-integration.md) | English | External Host integration |
| [`docs/zh-CN/SDK使用指南.md`](docs/zh-CN/SDK使用指南.md) | Chinese | Same as usage guide |
| [`docs/zh-CN/外部调用方接入.md`](docs/zh-CN/外部调用方接入.md) | Chinese | Same as external caller guide |
| Sibling `07_moatsign-mpc/docs/` | Chinese | Capability matrix, R-X / custody boundary, architecture |

---

## Related repositories

| Repo | Role |
| --- | --- |
| `07_moatsign-mpc` | MPC node implementation, relay, capability matrix. Does not share Go types with this SDK |
| `02_moatsign-signer-basic` | Single-key signer (read-only reference for plan semantics) |
| `00_moatsign-hub` | Chain catalog (Hub) |

---

## License

No license file is published in this tree yet; treat redistribution terms as **proprietary / TBD** unless your organization provides otherwise.
