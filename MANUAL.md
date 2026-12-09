# MoatSign MPC SDK Manual

Module: `github.com/moatsign/moatsign-mpc-sdk`

This manual is how to call the SDK: open a client, implement a Host, derive addresses, freeze a plan, and collect a threshold signature. The project overview is [README.md](README.md).

中文手册：[MANUAL_CN.md](MANUAL_CN.md)

## 1. Install

Toolchain: Go **1.26.10**.

```bash
go get github.com/moatsign/moatsign-mpc-sdk@vX.Y.Z
```

Pin a released version. The module stands alone.

- Set `GOWORK=off` when building against a local checkout.
- Do not `replace` or `require` the node module `github.com/moatsign/moatsign-mpc`.
- Do not `go work use` the node tree.
- Examples inside this repository use `replace github.com/moatsign/moatsign-mpc-sdk => ../..` so they build against the checkout. A copy-out example deletes that line and pins a released SDK version. `make check-replaces` enforces the in-tree rule.

From this repository:

```bash
GOWORK=off go test ./...
```

## 2. Open a client

```go
client, err := mpcsdk.Open(mpcsdk.Config{
    TenantID:    "demo",  // required
    Environment: "local", // empty means "local"
    Host:        host,    // nil is legal; wallet and sign calls then fail
})
if err != nil {
    return err
}
defer client.Close()
```

`TenantID` is required. An empty or whitespace id returns `ErrTenantRequired`.

When `Host` is set, `Host.Scope()` must return the same tenant and environment. A mismatch returns `ErrInvalidRequest`. `Close` does not shut down the Host; the application owns that process.

`IdentityPath` and `ListenAddrs` on `Config` are hints for a Host that dials nodes. With an empty listen list, the client itself does not start a libp2p host.

## 3. Implement a Host

```text
your app → mpcsdk.Client → Host → nodewire.Coordinate → mpc-node
```

`mpcsdk.Host`:

| Method | Contract |
| --- | --- |
| `Scope` | Tenant and environment this Host serves |
| `CreateWallet` | Run or replay DKG and return public wallet material |
| `GetPublic` | Read a registered key reference |
| `Accept` | Persist a frozen sign plan and start signing |
| `QueryOperation` | Read the stored result for an operation id. No new engine work |

Optional interfaces on the same Host value:

- `HostInspector` — `InspectWallet`, `InspectRefs`
- `HostPolicy` — `SetSigningPolicy`, `GetSigningPolicy`

Orchestration should call the public `nodewire.Coordinate` helper. Do not import the node module and do not copy node internals into the Host.

The smallest runnable Host is [`examples/mincaller`](examples/mincaller). It stores wallets and operations under `-work-dir` and dials nodes listed in `routes.json`. `-mode full` then `-mode resume` shows that an operation id can be read again after restart. That example is not a production persistence or credential model.

Copy-out sketch:

```bash
export GOWORK=off
mkdir -p /tmp/my-caller && cd /tmp/my-caller
cp -R /path/to/moatsign-mpc-sdk/examples/mincaller/. .
# Delete the in-tree replace line, then:
go get github.com/moatsign/moatsign-mpc-sdk@vX.Y.Z
go mod tidy
go build -o mincaller .
./mincaller -work-dir ./work -routes ./routes.json -mode full
```

`routes.json` maps a member name to a libp2p multiaddr of an already running `mpc-node`. This manual does not start the cluster. Node install and YAML live with the node distribution.

## 4. Offline addresses (`DerivePublic`)

`DerivePublic` does not need a Host when the parent material is in the request. Supplying only `ParentKeyRef` and expecting the SDK to load a parent from Host storage returns `ErrNotImplemented`.

```go
out, err := client.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
    ParentKeyRef: "wallet/hd-root",
    ParentPub:    parentPub, // 33- or 65-byte SEC1
    ChainCode:    chainCode, // 32 bytes
    Path:         "0/0",
    Profile:      "btc",
    Network:      "regtest",
})
```

| Model | Profiles | What you pass | Result |
| --- | --- | --- | --- |
| BIP32, non-hardened secp256k1 | EVM, BTC, LTC, TRON, XRP, Cosmos-family, and other secp profiles | Parent public key, chain code, path such as `0/0` | Child public key and chain address |
| SLIP-0010, hardened | `solana`, `sui`, `aptos`, `movement`, `near` | `Slip10RootShares`, threshold, hardened path | Laboratory derive. The caller reconstructs the root seed to compute the child. This is not a production flow that leaves the seed only on the nodes |
| Cardano Icarus | `cardano` | 32-byte account public key plus 32-byte chain code (account xpub), CIP-1852 path `…/{role}/{index}` with role 0 or 1 | Enterprise address. `CardanoAccount`, when set, must match the account index in the path |
| Shared memo | `ton`, `stellar`, `algorand` | Path HD | `ErrNotDerivable`. Those chains use one receive address plus a memo or tag |

Unknown profile returns `ErrInvalidRequest`. An unsupported network label for a known profile also fails validation. `ErrNotDerivable` means this profile has no offline public CKD of the kind requested.

Demo: [`examples/derivecheck`](examples/derivecheck) (`go run .` from that directory).

## 5. Wallets and signing

`CreateWallet`, `GetPublic`, `SubmitSign`, `Wait`, `GetOperation`, and `SignPlan` require a Host. Without one they return `ErrInvalidRequest`.

```go
wallet, err := client.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
    OperationID: "dkg-1",
    WalletID:    "wallet-1",
    Kind:        mpcsdk.WalletKindHDRoot, // or WalletKindSingleKey
    Profile:     "evm",
    Members:     []string{"mpc-a", "mpc-b", "mpc-c"},
    Threshold:   2,
})
```

`WalletInfo` carries the public key, and for an HD root the chain code. It does not carry shares.

Signing takes a **frozen plan**: the JSON bytes produced for that chain's plan type, not a second copy of business intent.

```go
handle, err := client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
    OperationID: "op-1",
    KeyRef:      wallet.KeyRef,
    Profile:     "evm",
    Network:     "sepolia",
    Plan:        planJSON,
})
// Later, or in the same process:
result, err := client.Wait(ctx, mpcsdk.WaitRequest{OperationID: handle.OperationID})
```

`SignPlan` is `SubmitSign` followed by `Wait`. `GetOperation` reads the stored result and does not schedule new engine work. `Wait` polls until status is `succeeded`, `failed`, or `cancelled`, or until the context ends. Status values `queued`, `running`, and `reconciling` keep the poll going.

`SignResult.SignedTx` is the assembled transaction bytes when the operation succeeded. Broadcasting those bytes is outside the SDK.

## 6. Inspect and signing policy

If the Host implements `HostInspector`:

- `InspectWallet` returns membership, threshold, epoch, and HD model. It does not return shares or seeds.
- `InspectRefs` with mode `historical` reads registered membership.
- Mode `fresh` probes route reachability and does not start a signing session. With no routes, or when the Host does not implement `HostInspector`, the call returns `ErrInspectUnavailable` (`inspect_unavailable`).

If the Host implements `HostPolicy`, `SetSigningPolicy` / `GetSigningPolicy` store a versioned policy: allowed profiles and networks, a max atomic amount, whether a memo or tag is required, and required node ids. `ExpectedVersion == 0` creates version 1. Any other value must match the current version.

On submit, amount and memo checks go through `transferfacts`. A rejected submit returns `ErrPolicyDenied` (`policy_denied`). A plan whose family is recognized but whose facts do not match the bytes returns an invalid-plan error, which the policy path surfaces as `policy_denied`.

Demo: [`examples/07-inspect-policy`](examples/07-inspect-policy).

## 7. Chain plans

A chain adapter freezes a plan, prepares sighashes, and later assembles and verifies a signature. The usual call order is Prepare, then threshold sign, then Assemble / VerifySigned.

Default `chainplan` profiles:

`evm`, `btc`, `ltc`, `dash`, `bch`, `doge`, `kaspa`, `ckb`, `tron`, `xrp`, `cosmos`, `osmosis`, `axelar`, `babylon`, `filecoin`, `conflux_core`, `celestia`, `solana`, `stellar`, `ton`, `algorand`, `hedera`, `sui`, `aptos`, `movement`, `near`, `cardano`.

Common plan kinds:

| Family | Native | Also |
| --- | --- | --- |
| EVM | EIP-1559 and legacy | `erc20_transfer` |
| TRON | `transfer` | `trc20_transfer`, `energy_delegation`, Stake 2.0 freeze / undelegate / unfreeze / withdraw |
| Solana | SOL transfer | `spl_transfer` (associated token accounts must already exist), `spl_withdrawal`, `ata_create`, `ata_close` |
| TON | native | Jetton `ton_jetton_transfer_v1` |
| Near | native | NEP-141 `ft_transfer`, storage deposit |
| UTXO and others | BTC P2WPKH, LTC, DASH, BCH, DOGE, Kaspa, CKB, Filecoin, Conflux Core, Celestia, … | See the adapter for that profile |
| Cardano | `cardano_tx_v1` | Icarus witness. Occupancy is by outpoint |

Offline Prepare → Assemble → VerifySigned demos: [`examples/03-chain-plans`](examples/03-chain-plans).

Occupancy keys (which account or outpoint a plan locks): [`examples/05-occupancy`](examples/05-occupancy).

## 8. Transfer facts

`transferfacts.Parse(planJSON)` reads a frozen plan into `TransferFacts` for policy: family, operation, amount, token, memo or tag. Facts do not authorize a signature, prove a balance, or query a chain.

The parser covers EVM, Solana SPL (including withdrawal and ATA rent), TRON transfers and Stake 2.0 operations, XRP destination tags, and a further set: Aptos and Sui coin transfers, Stellar payments, BTC and LTC `utxo_transfer`, Jetton, and NEP-141. Other UTXO families (BCH, DASH, Kaspa, CKB) stay unsupported at the facts layer.

Demo: [`examples/04-transferfacts`](examples/04-transferfacts).

## 9. Examples

Example numbers 01–08 in [`examples/README.md`](examples/README.md) only order that index. They are not product identifiers.

Offline, from the repository root:

```bash
(cd examples/derivecheck && go run .)
(cd examples/03-chain-plans && go run ./evm && go run ./tron && go run ./solana && go run ./ton && go run ./near && go run ./utxo && go run ./cardano)
(cd examples/04-transferfacts && go run .)
(cd examples/05-occupancy && go run .)
(cd examples/07-inspect-policy && go run .)
(cd examples/08-transport && go run .)
(cd examples/mincaller && go run ./plan_shapes)
```

`examples/08-transport` shows sealed identity files and length-prefixed frames for Host authors. Application callers that already have a Host can skip it.

## 10. Control frames

Host ↔ node requests and responses are documented in [`docs/wire/README.md`](docs/wire/README.md). Field history is [`docs/wire/CHANGELOG.md`](docs/wire/CHANGELOG.md). Whole-frame vectors are [`testdata/wire/v1/`](testdata/wire/v1/): a 4-byte big-endian length plus a JSON body. The matching `.json` file is that body.

Every production request on `/moatsign/attempt/1` carries `Ts`, `Nonce`, and `Sig`. Digest fixtures for that authentication live in [`testdata/ctrlauth/v1/`](testdata/ctrlauth/v1/). The node checks the signature. The SDK's golden-vector tests check frame bytes.

`docs/wire/SOURCE_REV` records which node-tree revision this copy was synced from. Maintainers refresh the copy with `scripts/sync_wire_vectors.sh`. Callers treat `docs/wire` as the contract for this SDK revision.

## 11. Errors

| Sentinel | When |
| --- | --- |
| `ErrTenantRequired` | `Open` without a tenant id |
| `ErrInvalidRequest` | Malformed input, or a Host-backed call with no Host |
| `ErrNotImplemented` | Narrow gaps, such as `DerivePublic` with only a key reference |
| `ErrNotDerivable` | The profile has no offline public derivation for that request |
| `ErrPolicyDenied` | Signing policy rejected the submit (`policy_denied`) |
| `ErrInspectUnavailable` | Inspect is unwired or fresh probe cannot run (`inspect_unavailable`) |
| `ErrEngineMismatch` | Wallet engine and requested profile disagree (`engine_mismatch`) |

`mpcsdk.ErrorCode` returns the stable string for the sentinels it knows.

## 12. Secrets

Do not log key shares, `Slip10RootShares`, SLIP-0010 child seeds, storage keys, or libp2p identity private keys. A storage key is 32 bytes and seals the on-disk identity; keep that file mode `0600`. Wipe a `slip10mpc.ChildSeed` after use.

Details: [SECURITY.md](SECURITY.md).

## 13. Boundaries

- A local, devnet, or simulator success is evidence about the code path. It does not admit mainnet funds.
- Cardano Path A (dealerless DKG) does not promise the same address as a BIP39 / Yoroi wallet from the same words. Path B can import an existing Icarus account and match the CIP-0003 vectors.
- Solana `spl_transfer` spends an associated token account that already exists. Use `spl_withdrawal` when the transaction must create the account and transfer.
- Reconstructing a SLIP-0010 root from `Slip10RootShares` puts the seed in the caller. Do not describe that laboratory helper as a production Host that never holds the seed.
