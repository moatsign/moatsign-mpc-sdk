# MoatSign MPC SDK — Examples Catalog

Developer-facing inventory of **what the SDK can do** and **which example (planned or present) demonstrates it**.

This file is the index. It is organized by **SDK capability**, not by Hub chain count. Lab / local fixtures here are **not** mainnet custody evidence — see the sibling node repo capability matrix for that.

Examples are a **thin cookbook** over already-shipped library APIs (typed plans built in Go + short `go run` demos). They are **not** a second copy of package tests — prefer linking package smokes in the usage guide when coverage already exists in-tree. No sidecar JSON fixtures.

Related docs:

- [Usage guide (EN)](../docs/en/sdk-usage-guide.md)
- [External caller integration (EN)](../docs/en/external-caller-integration.md)
- [Usage guide (zh-CN)](../docs/zh-CN/SDK使用指南.md)

---

## Status legend

| Tag | Meaning |
| --- | --- |
| **present** | Runnable under `examples/` today |
| **planned** | Catalogued; not shipped yet (or only covered by package tests) |
| **offline** | No MPC nodes / Host required |
| **needs-host** | Requires an `mpcsdk.Host` implementation |
| **needs-nodes** | Requires a deployed mpc-node cluster + routes |

**Directory naming:** The `#` column (01–08) only orders examples in this file. Those numbers are not product or repository identifiers. Folders such as `07-inspect-policy/` and `08-transport/` are example 7 and example 8. On disk, some demos keep short names (`derivecheck/`, `mincaller/`); numbered prefixes (`03-chain-plans/`, …) mark other examples. The example number is the index; the folder name is a convenience.

**Local modules:** example `go.mod` files use `replace => ../..` against this checkout. Published copy-out: drop `replace` and pin a released SDK version. Root `go.work` (if present) wires all example modules for local `go run`.

---

## Quick map (capability → example)

| # | Capability area | Directory | Status | Runtime | Audience |
| ---: | --- | --- | --- | --- | --- |
| 01 | Client open / config / errors | *(see mincaller + usage guide)* | partial | offline / needs-host | callers |
| 02 | Offline `DerivePublic` (address models) | [`derivecheck/`](derivecheck/) | **present** | offline | callers |
| 03 | Frozen chain plans (Prepare → Assemble / VerifySigned) | [`03-chain-plans/`](03-chain-plans/) | **present** | offline | callers |
| 04 | Accept-time `transferfacts` (+ offline policy mock) | [`04-transferfacts/`](04-transferfacts/) | **present** | offline | callers |
| 05 | Occupancy keys (concurrency / typing) | [`05-occupancy/`](05-occupancy/) | **present** (first EVM account case) | offline | callers |
| 06 | Host + DKG / Sign orchestration | [`mincaller/`](mincaller/) | **present** (+ `plan_shapes/`) | needs-nodes | callers |
| 07 | InspectRefs / SigningPolicy (real Host) | [`07-inspect-policy/`](07-inspect-policy/) | **present** | needs-host (mock) | callers |
| 08 | Transport (`protocol` / `p2p` frames) | [`08-transport/`](08-transport/) | **present** | offline (local) | **node / Host authors** |

### Run all offline examples

Examples are **`go run` programs** (descriptive file names), not in-package `*_test.go` tests.

```bash
cd /path/to/08_moatsign-mpc-sdk
(cd examples/derivecheck && go run .)
(cd examples/03-chain-plans && go run ./evm && go run ./tron && go run ./solana && go run ./ton && go run ./near && go run ./utxo && go run ./cardano)
(cd examples/04-transferfacts && go run .)
(cd examples/05-occupancy && go run .)
(cd examples/07-inspect-policy && go run .)
(cd examples/08-transport && go run .)
(cd examples/mincaller && go run ./plan_shapes)
```

`mincaller` CLI still needs a live node cluster for `-mode full`; `go run ./plan_shapes` is the offline multi-family plan-shape demo.

---

## 01 — Client surface

**SDK:** `mpcsdk.Open`, `Close`, `Config{TenantID,Environment,Host}`, error conventions (`ErrTenantRequired`, `ErrInvalidRequest`, …).

| Demo | Status | Notes |
| --- | --- | --- |
| Open with Host | **present** via [`mincaller`](mincaller/) / [`07-inspect-policy`](07-inspect-policy/) | Production callers supply their own Host |
| Open without Host | usage guide only | Orchestration APIs fail until Host is set — not “stubbed as `ErrNotImplemented`” |

No dedicated `01-*/` directory unless a tiny offline error-path smoke becomes useful later.

---

## 02 — Offline public derivation (`DerivePublic`)

**SDK:** `Client.DerivePublic` + `chainplan` address encoders.

On disk: [`derivecheck/`](derivecheck/).

| Address model | Profiles (examples) | Example coverage | Status |
| --- | --- | --- | --- |
| BIP32 non-hardened (secp) | EVM, BTC, … | `derive_test.go` | **present** |
| SLIP-0010 hardened | Solana (golden) | `slip10_test.go` | **present** |
| Cardano Icarus | `cardano` soft-derive | `cardano_test.go` | **present** |
| shared_memo (not path-HD) | TON, Stellar, Algorand | `shared_memo_test.go` → `ErrNotDerivable` | **present** |

**Honesty:** offline derive ≠ funded deposit readiness; Cardano Path A DKG ≠ BIP39/Yoroi same-address.

---

## 03 — Chain plans (signing kernel, offline)

**SDK:** per-family adapters — Prepare / Assemble / VerifySigned (and related validators).

**Shape rule:** frozen plan JSON + short Assemble / VerifySigned smoke. Local single-key signatures stand in for threshold MPC — **not** MPC evidence.

```text
03-chain-plans/
├── evm/           # native + erc20-transfer (plans built in Go)
├── tron/          # transfer + trc20_transfer
├── solana/        # native SOL
├── ton/           # native
├── near/          # native KAT
├── utxo/          # btc/regtest
└── cardano/       # cardano_tx_v1 Path B
```

| Family | Plan kinds | Status |
| --- | --- | --- |
| EVM | native / `erc20-transfer` | **present** |
| TRON | `transfer`, `trc20_transfer` | **present** |
| Solana | native SOL | **present** |
| TON / Near | native | **present** |
| UTXO | BTC regtest | **present** |
| Cardano | `cardano_tx_v1` | **present** |

**Default path:** assemble / verify. Broadcast evidence is opt-in and labeled elsewhere (e.g. Cardano `local_sim`).

---

## 04 — Transfer facts (Accept-time policy input)

**SDK:** `transferfacts.Parse` → `TransferFacts` for Host `SigningPolicy` (amount / memo-or-tag). No shares.

**Policy split with §07:**

| Demo | Where | Host? |
| --- | --- | --- |
| `parse-smoke` (print facts JSON) | [`04-transferfacts`](04-transferfacts/) | no |
| `policy-deny` mock (local max-amount / require-memo over facts) | [`04-transferfacts`](04-transferfacts/) | **no** — pure offline mock |
| Real Accept-path `HostPolicy` → `policy_denied` | [`07-inspect-policy`](07-inspect-policy/) | yes |

| Wave / set | Status |
| --- | --- |
| FACTS-0 (EVM / Solana SPL / TRON / XRPL tag) | **present** in `parse_smoke_test.go` |
| Offline policy-deny mock | **present** in `policy_deny_test.go` |
| FACTS-1 Wave A/B | library-ready; add example cases when a caller recipe needs them |

---

## 05 — Occupancy keys

**SDK:** `chainplan` `OccupancyKeys` — prevents unsafe concurrent claims.

| Pattern | Example identity shape | Status |
| --- | --- | --- |
| Account (plain) | EVM `evm.account` | **present** |
| Tagged account | `owner#energy_delegation:receiver`, … | package tests |
| Outpoint | BTC/LTC/`cardano.outpoint=…` | package tests / §03 cardano |
| shared_memo | `account#destination_tag:n` | package tests |

---

## 06 — Host + threshold DKG / Sign

**SDK:** `CreateWallet`, `GetPublic`, `SubmitSign`, `Wait`, `GetOperation`, `SignPlan` via application `Host` + public `nodewire.Coordinate`.

| Example | Status | Notes |
| --- | --- | --- |
| [`mincaller`](mincaller/) | **present** | File-backed Host; `full` / `resume`; EVM-oriented TSS path |
| Plan shapes (EVM / TRON / Solana) | **present** under [`mincaller/plan_shapes/`](mincaller/plan_shapes/) | Inline Go structs; Host Accept still EVM-only for TSS |
| Production Host template | **out of scope** | See [external-caller-integration](../docs/en/external-caller-integration.md) and [`mincaller`](mincaller/); do not import the node module |

---

## 07 — Inspect & SigningPolicy

**SDK:** optional `HostInspector` / `HostPolicy` — `InspectWallet` / `InspectRefs`, `SetSigningPolicy` / `GetSigningPolicy`.

For offline facts + mock deny, see **§04**. This example is the **Host** path ([`07-inspect-policy`](07-inspect-policy/) in-memory Host).

| Demo | Status | Notes |
| --- | --- | --- |
| Historical InspectRefs | **present** | No shares / plaintext keys |
| `fresh` probe | **present** (returns `inspect_unavailable`) | Live probe after R-X-2.1; mock documents the expected code |
| Policy deny on Accept (facts + `HostPolicy`) | **present** | Codes: `policy_denied`, … |

---

## 08 — Transport helpers

**SDK:** `protocol`, `p2p` — Host-client helpers. Nodes do not import them. Authoritative contract: 07 `docs/wire`. Node implementation: 07. Smoke protocol id: `/moatsign/mpc/1.0.0` (not the production control plane).

**Audience:** Host authors inspecting frame helpers. External app callers using `mincaller`-style Host usually skip this example.

| Demo | Status |
| --- | --- |
| Identity load + length-prefixed frame round-trip | **present** |

---

## Present examples (detail)

### `derivecheck/` — offline derive smoke

- **Runtime:** offline  
- **Example:** 02  
- **How:** `go run .` in-tree (or copy-out + pin).  
- **Shows:** secp BIP32, SLIP-0010 Solana golden, Cardano Icarus soft-derive, shared_memo `ErrNotDerivable`.

### `03-chain-plans/` — plan cookbook

- **Runtime:** offline  
- **How:** `go run ./evm` (and tron/solana/…)  
- **Shows:** Prepare → local sign → Assemble → VerifySigned across EVM / TRON / Solana / TON / Near / BTC / Cardano.

### `04-transferfacts/` — facts + offline policy mock

- **Runtime:** offline  
- **How:** `go run .`  
- **Shows:** FACTS-0 parse smoke; max-amount / require-memo deny without a Host.

### `05-occupancy/` — EVM account occupancy

- **Runtime:** offline  
- **How:** `go run .`  
- **Shows:** `OccupancyKeys` + `EncodeOccupancyKeys` for plain EVM account.

### `mincaller/` — minimal external Host

- **Runtime:** needs-nodes (CLI); plan shapes offline via `go run ./plan_shapes`  
- **How:** [external-caller-integration](../docs/en/external-caller-integration.md); black-box notes in [`mincaller/README.md`](mincaller/README.md). Talk to deployed nodes with `GOWORK=off`; do not `replace` the node module.  
- **Shows:** durable Host state, CreateWallet → public → SubmitSign → Wait, resume by operation id; multi-family plan shapes in Go.

### `07-inspect-policy/` — Inspect + HostPolicy

- **Runtime:** needs-host (in-memory mock; no nodes)  
- **How:** `go run .`  
- **Shows:** historical InspectRefs, fresh → `inspect_unavailable`, Accept `policy_denied`.

### `08-transport/` — frames + identity

- **Runtime:** offline  
- **How:** `go run .`  
- **Shows:** `p2p.LoadOrCreateIdentity` + `protocol.WriteFrame` / `ReadFrame`.

---

## What examples will not include

- One directory per Hub `chain_code` (88-way fan-out)
- A second exhaustive copy of package `p4_*` / occupancy / facts matrices
- Mainnet funding / custody admission scripts
- Platform / signer-enterprise HTTP, HMAC, admin façades
- Importing `github.com/moatsign/moatsign-mpc` or copying node internals into apps

---

## Contributing a new example

1. Pick a **capability row** above.  
2. Keep the demo **thin**: typed plans in Go + short `go run` smoke; do not duplicate package test breadth; no sidecar JSON.  
3. Keep it **dependency-light**: prefer module pin for copy-out; in-tree may use `replace => ../..`.  
4. Ship a short local README: purpose, runtime tag, audience (external caller), exact commands, honesty line.  
5. Link it from this catalog and from the root [README](../README.md) Documentation / Examples section when present.

---

## Honesty

Examples prove **API shape and local verify paths**. They do **not** by themselves justify “matrix green”, mainnet funds, or replacing `signer-basic`.
