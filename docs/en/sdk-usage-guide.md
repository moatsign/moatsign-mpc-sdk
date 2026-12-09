# MoatSign MPC SDK Usage Guide

Module path: `github.com/moatsign/moatsign-mpc-sdk`

This guide describes **current real behavior**: `Open` binds a tenant; with a configured `Host`, `CreateWallet` / `GetPublic` / `SubmitSign` / `Wait` / `GetOperation` / `SignPlan` delegate to the Host and the public `nodewire` orchestration path for threshold DKG/signing; `DerivePublic` provides offline secp256k1 non-hardened public derivation and nine-family address encoding. Without a Host, those orchestration entry points return `ErrInvalidRequest` (an authenticated Host is required). That is **not** “orchestration is still stubbed / always `ErrNotImplemented`”.

Chinese edition: [`../zh-CN/SDK使用指南.md`](../zh-CN/SDK使用指南.md).

## Install

Go toolchain: `1.26.10` (see repo `.tool-versions`).

```bash
go get github.com/moatsign/moatsign-mpc-sdk@latest
```

This module stands alone. Do not `go work use` the node repository and do not `replace` `github.com/moatsign/moatsign-mpc`. `nodewire`, `p2p`, and `protocol` are the Host client. The authoritative contract is 07 `docs/wire` (copy in this repo: `docs/wire/`). The node implementation lives in 07. In-process lifecycle DTOs (`protocol/native`) have been removed from this SDK; they live in the node repository.

Standalone build / acceptance with workspace off:

```bash
cd /path/to/08_moatsign-mpc-sdk
GOWORK=off go test ./...
GOWORK=off go list -deps ./... | rg -i tss-lib || echo no_tss_ok
```

## Open a client

```go
import (
    mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
)

client, err := mpcsdk.Open(mpcsdk.Config{
    TenantID:    "demo",   // required
    Environment: "local",  // default local
    Host:        host,     // implement mpcsdk.Host; production / external callers supply their own
})
if err != nil {
    return err
}
defer client.Close()
```

Empty or whitespace-padded `TenantID` fails `Open` (`ErrTenantRequired`). Without a `Host`, node-side methods fail with a message to configure an authenticated host.

## Public API (current status)

| Method | Status | Notes |
| --- | --- | --- |
| `Open` | Available | Bind tenant, return `*Client`; optional `Host` |
| `DerivePublic` | Available (offline) | secp256k1 non-hardened CKD; P3-E2 five-chain SLIP-0010; **Cardano Icarus** account XPub soft derive → Enterprise (P5 closed) |
| `CreateWallet` | Available (needs Host) | Validate then `Host.CreateWallet` (DKG / wallet publish via Host + nodewire) |
| `GetPublic` | Available (needs Host) | `Host.GetPublic` |
| `SubmitSign` / `Wait` / `GetOperation` / `SignPlan` | Available (needs Host) | Accept → query/wait durable result; `SignPlan` = Submit + Wait |
| `InspectWallet` / `InspectRefs` | **R-X-2 / R-X-2.1** (Host must implement `HostInspector`) | historical = registered membership; **fresh** = ProbeDial on Routes (no sign session); empty Routes / missing HostInspector → `inspect_unavailable`; **no shares / plaintext keys**; custody still false |
| `SetSigningPolicy` / `GetSigningPolicy` | **R-X-2** (Host must implement `HostPolicy`) | Versioned policy; checked before Accept; reject code `policy_denied` |

Offline derive example:

```go
out, err := client.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
    ParentKeyRef: "wallet/hd-root",
    ParentPub:    parentPub,  // 33- or 65-byte SEC1
    ChainCode:    chainCode,  // 32 bytes
    Path:         "0/0",
    Profile:      "btc",
    Network:      "regtest",
})
// out.Address is bcrt1… (not 0x); EVM profiles remain 0x…
```

### DerivePublic families (offline public CKD)

| Family | Profile aliases | Offline DerivePublic | Network role |
| --- | --- | --- | --- |
| EVM | `evm`, `ethereum` | Supported | Chain-ID label (address encoding same as mainnet) |
| BTC | `btc`, `bitcoin` | Supported | `mainnet` / `testnet` / `regtest` → bc1 / tb1 / bcrt1 |
| LTC | `ltc` | Supported | UTXO network labels (incl. `regtest` → rltc1) |
| TRON | `tron` | Supported | Base58 `T…`; native `transfer` + **TRC20** `trc20_transfer` + **energy_delegation** (P0a) + Stake 2.0 four planKinds (P0b); facts via **FACTS-1 Wave A** |
| XRP | `xrp` | Supported | classic `r…` |
| Cosmos | `cosmos` | Supported | `cosmos…` bech32 (Celestia needs a separate HRP; see capability docs) |
| Solana / Sui / Aptos / Movement / Near | same names | **Supported (P3-E2)** | SLIP-0010 hardened path + `Slip10RootShares`; Solana **SPL**: `spl_transfer` (ATAs must already exist) + `spl_withdrawal` / `ata_create` / `ata_close` (solana-spl-ata); Near also **NEP-141** `near_ft_transfer_v1` |
| Cardano | `cardano` / `cardano_icarus` | **Supported (P5 closed)** | Account XPub soft-derive CIP-1852 `…/{0\|1}/{i}` → Enterprise; default `preprod`; matrix three-axis pass (`engine=cardano_icarus`) |
| TON / Stellar / Algorand | same names | **Not supported** | `ErrNotDerivable` (shared_memo, not path HD); TON also **JETTON** `ton_jetton_transfer_v1` |

Unknown profile → `ErrInvalidRequest`; unsupported network label → `ErrInvalidRequest`.

### Cardano main path (P5 closed)

| Step | Entry | Notes |
| --- | --- | --- |
| CreateWallet · Path A | Host + `cardano/icarusmpc.RunPathADKG` | Dealerless DKG; account scalar shares + XOR chain code; **≠** BIP39/Yoroi same-address |
| CreateWallet · Path B | `icarusmpc.ImportPathBFromIcarusRoot` | Trusted-dealer import; can match signer CIP-0003 same-entropy same-address; destroy plaintext XPrv after import |
| DerivePublic | `Client.DerivePublic(Profile=cardano)` | Account XPub → `…/{role}/{index}`, role∈{0,1} → Enterprise; do not assemble long-lived XPrv |
| Sign | `cardano_tx_v1` + `icarusmpc.SignDerived` | Conway body BLAKE2b-256; path `[role,index]` **one** AdditiveShift; `ed25519.Verify`; **forbid** Host `ReconstructSecretKey` local sign |
| Occupancy | `cardano.outpoint={tx_hash}:{output_index}` | Same address, different outpoints may run in parallel; overlap rejected |
| Network / magic | Hub TESTNET → **preprod** | `network_id=0`, `protocol_magic=1`; forbid legacy magic `1097911063`; `BindNetwork` checks |
| Broadcast evidence tier | `sign_evidence_tier=local_sim` (default close) | In-process `LocalSimSubmitter`; **≠** preprod on-chain confirmation; **≠** mainnet funds admission |

Honesty: `engine=cardano_icarus` (≠ go-mpc frost / ≠ P3-E2 SLIP-0010); do not use `local_verify_only` to fake a closed sign axis.

Smoke: `GOWORK=off go test ./cardano/... ./chainplan/ -run 'Cardano|DerivePublicCardano|CardanoPlan'`.

### TRON TRC20 (P4-B)

| Step | Entry | Notes |
| --- | --- | --- |
| Plan | `tron.TransferPlan` + `planKind=trc20_transfer` | Aligns signer `PlanTxTypeTRC20Transfer`; **≠** native `TransferContract` |
| Fields | `contractAddress` / `toAddress` / `amountSun`(uint256) / `feeLimitSun` / optional `data` | Empty `data` packs `transfer(address,uint256)`; non-empty must match |
| Prepare | `tron.Prepare` | Reject recipient/amount/calldata tamper; reject native plans that carry `contractAddress` |
| Occupancy | `tron.account` | Same owner as native (+ optional Network); not looser than native |
| Evidence tier | local / `nile` label | **≠** mainnet funds admission |

Smoke: `GOWORK=off go test ./tron/ ./chainplan/ -run 'TronTRC20'`.

### TRON energy_delegation (P4-TRON-ops P0a)

Aligns signer `PlanTxTypeEnergyDelegation` / `DelegateResourceContract`. Strictly typed apart from `transfer` / `trc20_transfer`.

| Item | Notes |
| --- | --- |
| Plan | `tron.TransferPlan` + `planKind=energy_delegation` |
| Semantics | ENERGY delegation; `lock=false` (omit); `amountSun` ≤ `EnergyDelegationBudgetCapSun` (65_000_000_000) |
| Occupancy | `tron.account` · identity=`owner#energy_delegation:receiver` (≠ native/TRC20 plain owner) |
| Facts | **P4-FACTS-1 §1b** · operation=`energy_delegation` · amountSun |

Smoke: `GOWORK=off go test ./tron/ ./chainplan/ -run 'TronEnergyDelegation'`.

### TRON Stake 2.0 (P4-TRON-ops P0b)

| planKind | Contract | Occupancy | Facts notes |
| --- | --- | --- | --- |
| `freeze_balance_v2` | FreezeBalanceV2 | `owner#freeze_balance_v2` | to empty; amountSun > 0; ENERGY |
| `undelegate_resource` | UnDelegateResource | `owner#undelegate_resource:receiver` | receiver required |
| `unfreeze_balance_v2` | UnfreezeBalanceV2 | `owner#unfreeze_balance_v2` | to empty; amountSun > 0 |
| `withdraw_expire_unfreeze` | WithdrawExpireUnfreeze | `owner#withdraw_expire_unfreeze` | amountSun **must** be `"0"` (chain decides payout) |

Smoke: `GOWORK=off go test ./tron/ -run 'TronStakeV2|TronEnergyDelegation|TronTRC20'`.

### P4-C protocol extensions (SPL / JETTON / NEP-141)

| Protocol | Entry | Minimum prerequisite | Deferred |
| --- | --- | --- | --- |
| SPL transfer | `solana.SPLTransferPlan` + `planKind=spl_transfer` | **ATAs already exist**; Prepare checks source/dest ATA ↔ owner/mint | — (create/close/withdrawal below) |
| JETTON | `ton.JettonTransferPlan` + `schema=ton_jetton_transfer_v1` | TEP-74 opcode `0x0f8a7ea5`; occupancy `from#jetton#seqno` | — |
| NEP-141 | `near.FTTransferPlan` + `schema=near_ft_transfer_v1` | `ft_transfer` + 1 yocto deposit; tx receiver = FT contract | — |
| NEP-145 storage_deposit | `near.StorageDepositPlan` + `schema=near_storage_deposit_v1` / `planKind=storage_deposit` | FunctionCall `storage_deposit`; **positive** `attached_deposit` yocto (≠ ft forced `"1"`); tx receiver = FT contract | — |

Smoke: `GOWORK=off go test ./solana/ ./ton/ ./near/ -run 'SPLTransfer|JettonTransfer|NEP141Transfer|NearStorageDeposit'`.

### P4-SPL-advanced (Solana ATA + SPL withdrawal)

Strictly typed apart from `spl_transfer` (PlanKind / schema must not be confused). Aligns signer-basic schemas: `solana_spl_withdrawal_v1` / `solana_ata_create_v1` / `solana_ata_close_v1`.

| Plan | Entry | Instruction semantics | Boundary |
| --- | --- | --- | --- |
| SPL withdrawal | `solana.SPLWithdrawalPlan` + `planKind=spl_withdrawal` | **CreateIdempotent + TransferChecked** (peer ATA need not pre-exist; still must derive correctly) | ≠ `spl_transfer` (ATAs must already exist; Transfer only) |
| ATA create | `solana.ATACreatePlan` + `planKind=ata_create` | CreateIdempotent; Owner is derive seed, does not sign | FeePayer pays rent |
| ATA close | `solana.ATAClosePlan` + `planKind=ata_close` | Token CloseAccount; `fee_payer == owner` | Destination receives reclaimed rent |

Occupancy: `solana.account` (not looser than native / `spl_transfer`). Honesty: localnet / local_verify ≠ mainnet funds.

Smoke: `GOWORK=off go test ./solana/ ./chainplan/ -run 'SPLATA|SPLTransfer'`.

### Accept-time facts (P4-FACTS-0 + **P4-FACTS-1 Wave A/B** · `transferfacts`)

Before Host `Accept` / `checkSigningPolicy` (or tightly coupled with it), parse the frozen plan into stable **`TransferFacts`** for policy and audit (**no shares**).

| Entry | Notes |
| --- | --- |
| `transferfacts.Parse(planJSON)` | FACTS-0 + Wave A + **Wave B** below |
| Wave A | Solana `ata_create`/`ata_close` (rent estimate / `"0"`); TRON ops (`energy_delegation` + P0b) |
| Wave B · Move | `aptos_coin_transfer` (family=`aptos`); `sui_transfer` (family=`sui`) |
| Wave B · Stellar | `stellar_payment` (family=`stellar` ≠ `xrp`); MemoID → `has_memo_or_tag`; empty/illegal memo → `ErrInvalidPlan` |
| Wave B · UTXO | `utxo_transfer` for **btc + ltc** only (address-prefix family); bch/dash/kaspa/ckb still unsupported |
| Wave B · tokens | `jetton_transfer` (`token`=`jettonMaster`); `nep141_ft_transfer` (`token`=`ft_contract`) |
| NEAR-storage-deposit-v1 | `near_storage_deposit` (`token`=`ft_contract`; `amount_atomic`=`attached_deposit`; empty `account_id` → signer) |
| Still deferred | broader UTXO (bch/dash/…); ENT-* |

With a SigningPolicy, amount/memo **must** go through facts (known-family tamper → `ErrInvalidPlan` → `policy_denied`; **no** JSON soft-scan); without policy → same allow as R-X-2.  
**Not** a full mirror of signer-basic / platform policy / UTXO treasury. See node repo `docs/capability/rx/P4-FACTS-1.md`.

Smoke: `GOWORK=off go test ./transferfacts/ ./aptos/ ./sui/ ./stellar/ ./ton/ ./near/ ./btc/ ./ltc/ -count=1 -timeout 180s`.

External empty-directory re-run (pinned SDK, never the node repo):

```bash
export ASDF_GOLANG_VERSION=1.26.10 GOWORK=off
rm -rf /tmp/derivecheck && mkdir -p /tmp/derivecheck
cp -R /path/to/08_moatsign-mpc-sdk/examples/derivecheck/. /tmp/derivecheck/
cd /tmp/derivecheck
# Released: drop in-tree replace, then go get github.com/moatsign/moatsign-mpc-sdk@vX.Y.Z
# Unpublished local: replace onto this SDK checkout (absolute path); never onto 07 or the old modproxy
go mod tidy && go test -count=1 -v .
```

## Host-client transport (`protocol` / `p2p` / `nodewire`)

These packages are the **Host client**. Nodes do not import them. The authoritative control-frame contract is 07 `docs/wire`. The node implementation lives in 07. In-process lifecycle DTOs have been removed from this SDK and live in the node repository.

- `github.com/moatsign/moatsign-mpc-sdk/protocol` — Host-client length-prefixed JSON frames, binding digests, path rules, identity types
- `github.com/moatsign/moatsign-mpc-sdk/p2p` — Host-client Ed25519 identity file, listen, authenticated dial, stream `SendFrame`/`RecvFrame`
- `github.com/moatsign/moatsign-mpc-sdk/nodewire` — Host-client control calls (`Coordinate` and related) on `/moatsign/attempt/1`

Smoke protocol id `/moatsign/mpc/1.0.0` is not the production control plane.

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

## External Host

Supply your own `mpcsdk.Host` and use public `nodewire.Coordinate`. Do not import the node module or copy node internals. Full contract: [external-caller-integration.md](external-caller-integration.md). Minimal Host: [`examples/mincaller`](../../examples/mincaller).

Talk to **already deployed** node binaries. Build with `GOWORK=off`. Do not `replace` `github.com/moatsign/moatsign-mpc`. An in-tree example may `replace` this SDK module onto itself (`=> ../..`); that replace does not pull in the node repository.

## Error conventions

- `ErrTenantRequired` — missing valid `tenant_id`
- `ErrInvalidRequest` — parameter validation failure, or Host not configured
- `ErrNotImplemented` — still used for **unwired local capabilities** (e.g. DerivePublic by keyRef only, without parent material / storage lookup)
- `ErrNotDerivable` — requested profile does not support offline BIP32 public derivation (Solana/TON/Sui, etc.)

Stable error-class strings live in the Host-client `protocol` package (e.g. `wallet_authority_mismatch`, `not_derivable`). The node implementation in 07 returns the same wire tokens.

## Version and dependency boundary

- The SDK **must not** depend on `tss-lib`, `github.com/moatsign/moatsign-mpc`, or private node packages.
- `p2p` / `protocol` / `nodewire` are Host-client packages aligned with 07 `docs/wire`. They are not a shared library for the node.
- Module versions: tag / pin this repo (e.g. `vX.Y.Z` or a content-digest pseudo-version). **Do not** rely on the removed 07 `deploy/local/modproxy`.

## Eighty-eight-chain capability table

Coverage progress and matrix registration live in the node repo `docs/capability/` and `MPC八十八链覆盖推进计划.md` (relative monorepo). **Matrix green ≠ mainnet funds ready.**

**P6 handoff (`run-20261130-191944`):** address/HD 88; default sign **87** (`immutable` policy A exception); `immutable:ERC20=unsupported` (not pass). Do not claim “88/88 sign all green”. Integrators: node repo `docs/handoff/P6-88-handoff.md`.

### R-X-2 / R-X-2.1 Inspect / SigningPolicy

- Parallel interfaces: `HostInspector`, `HostPolicy` (if unimplemented, Client returns `inspect_unavailable`).
- Frozen error-code strings: `policy_denied` / `inspect_unavailable` / `engine_mismatch` (see `ErrorCode`).
- InspectRefs **historical** (registered membership) + **fresh** (ProbeDial on Routes; no sign/DKG). Empty Routes → `inspect_unavailable`.
- Accept **must not** rewrite policy; policy denial must not silently succeed.
- Evidence: node `run-20261130-194001` (R-X-2) + `run-20261130-211856` (R-X-2.1); **`custody_admission` remains false** (r3 still open).
