# MoatSign MPC SDK — Examples Catalog

Developer-facing inventory of **what the SDK can do** and **which example (planned or present) demonstrates it**.

This file is the index. It is organized by **SDK capability**, not by Hub chain count. Lab / local fixtures here are **not** mainnet custody evidence — see the sibling node repo capability matrix for that.

Examples are a **thin cookbook** over already-shipped library APIs (frozen fixtures + short smokes). They are **not** a second copy of package tests — prefer linking package smokes in the usage guide when coverage already exists in-tree.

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

**Directory naming:** catalog slots use `#` (01–08). On disk, present demos keep short names (`derivecheck/`, `mincaller/`); new offline demos may use numbered prefixes (`03-chain-plans/`, …). The slot number is the source of truth; the folder name is a convenience.

---

## Quick map (capability → example)

| # | Capability area | Directory | Status | Runtime | Audience |
| ---: | --- | --- | --- | --- | --- |
| 01 | Client open / config / errors | *(see mincaller + usage guide)* | partial | offline / needs-host | callers |
| 02 | Offline `DerivePublic` (address models) | [`derivecheck/`](derivecheck/) | **present** (narrow); expand planned | offline | callers |
| 03 | Frozen chain plans (Prepare → Assemble / VerifySigned) | `03-chain-plans/` | **planned** (wave 1 thin) | offline | callers |
| 04 | Accept-time `transferfacts` (+ offline policy mock) | `04-transferfacts/` | **planned** | offline | callers |
| 05 | Occupancy keys (concurrency / typing) | `05-occupancy/` | **planned** (one pattern first) | offline | callers |
| 06 | Host + DKG / Sign orchestration | [`mincaller/`](mincaller/) | **present** (EVM-focused) | needs-nodes | callers |
| 07 | InspectRefs / SigningPolicy (real Host) | `07-inspect-policy/` | **planned** | needs-host | callers |
| 08 | Transport (`protocol` / `p2p` frames) | `08-transport/` | **planned** (optional) | offline (local) | **node / Host authors** |

### Shipment order (tightened)

1. **03 wave 1** — EVM native + `erc20_transfer` fixtures; Assemble / VerifySigned smoke only.  
2. **04** — `parse-smoke` + **offline** `policy-deny` mock (no real Host).  
3. **02 expand** — SLIP-0010 smoke + shared_memo **negative** (`ErrNotDerivable`); Cardano Icarus optional next.  
4. **05 wave 1** — one occupancy pattern (plain account **or** tagged); do not ship all four at once.  
5. **06 widen** — TRON / Solana plan fixtures for the same Host (no Host fork).  
6. **07** — historical InspectRefs anytime; `fresh` **after R-X-2.1**; real `HostPolicy` deny (pairs with §04 mock).  
7. **08** — last / optional; not on the main caller learning path.  
8. **03 later waves** — TRON / Solana / UTXO / Cardano / FROST-family plans only when a caller recipe is needed beyond package tests.

---

## 01 — Client surface

**SDK:** `mpcsdk.Open`, `Close`, `Config{TenantID,Environment,Host}`, error conventions (`ErrTenantRequired`, `ErrInvalidRequest`, …).

| Demo | Status | Notes |
| --- | --- | --- |
| Open with Host | **present** via [`mincaller`](mincaller/) | Production callers supply their own Host |
| Open without Host | usage guide only | Orchestration APIs fail until Host is set — not “stubbed as `ErrNotImplemented`” |

No dedicated `01-*/` directory unless a tiny offline error-path smoke becomes useful later.

---

## 02 — Offline public derivation (`DerivePublic`)

**SDK:** `Client.DerivePublic` + `chainplan` address encoders.

On disk today: [`derivecheck/`](derivecheck/). Planned expansions may live as sibling folders or subpackages under a future `02-derive-public/` — either is fine as long as this catalog links them.

| Address model | Profiles (examples) | Example coverage | Status |
| --- | --- | --- | --- |
| BIP32 non-hardened (secp) | EVM, BTC, LTC, TRON, XRP, Cosmos, … | [`derivecheck`](derivecheck/) smoke | **present** (subset) |
| SLIP-0010 hardened | Solana, Sui, Aptos, Movement, Near | — | **planned** (high value; library ready) |
| Cardano Icarus | `cardano` / `cardano_icarus` | — | **planned** (optional after SLIP-0010) |
| shared_memo (not path-HD) | TON, Stellar, Algorand | negative → `ErrNotDerivable` | **planned** (high value honesty demo) |

**Honesty:** offline derive ≠ funded deposit readiness; Cardano Path A DKG ≠ BIP39/Yoroi same-address.

---

## 03 — Chain plans (signing kernel, offline)

**SDK:** per-family adapters — Prepare / Assemble / VerifySigned (and related validators).

**Shape rule:** frozen plan JSON + short Assemble / VerifySigned smoke. Do **not** re-home the full `p4_*` package matrix here.

### Wave 1 (ship first)

```text
03-chain-plans/
├── evm/           # native + erc20_transfer only
└── fixtures/      # shared frozen plan JSON (wave 1: EVM)
```

| Family | Plan kinds | Wave | Status |
| --- | --- | --- | --- |
| EVM | native / `erc20_transfer` | 1 | **planned** (mincaller signs EVM today, not a plan cookbook) |

### Later waves (on demand)

Product-facing directories (by chain / product surface — **not** one crypto-family dump):

```text
03-chain-plans/
├── tron/          # transfer, trc20_transfer; Stake 2.0 kinds as needed
├── solana/        # SOL, spl_transfer, spl_withdrawal, ata_create, ata_close
├── ton/           # JETTON
├── near/          # NEP-141
├── utxo/          # btc, ltc (+ optional others)
├── cardano/       # cardano_tx_v1 local verify
└── fixtures/
```

| Family | Plan kinds to demonstrate | Wave | Status |
| --- | --- | --- | --- |
| TRON | `transfer`, `trc20_transfer`; Stake kinds when a caller recipe is needed | later | **planned** |
| Solana | SOL; `spl_transfer`; `spl_withdrawal` / `ata_create` / `ata_close` | later | **planned** |
| TON / Near | JETTON / NEP-141 | later | **planned** |
| UTXO | BTC / LTC minimal | later | **planned** |
| Cardano | `cardano_tx_v1` | later | **planned** |

**Default path:** assemble / verify. Broadcast evidence is opt-in and labeled elsewhere (e.g. Cardano `local_sim`).

---

## 04 — Transfer facts (Accept-time policy input)

**SDK:** `transferfacts.Parse` → `TransferFacts` for Host `SigningPolicy` (amount / memo-or-tag). No shares.

**Policy split with §07:**

| Demo | Where | Host? |
| --- | --- | --- |
| `parse-smoke` (print facts JSON) | **§04** | no |
| `policy-deny` mock (local max-amount / require-memo over facts) | **§04** | **no** — pure offline mock |
| Real Accept-path `HostPolicy` → `policy_denied` | **§07** | yes |

| Wave / set | Operations (illustrative) | Status |
| --- | --- | --- |
| FACTS-0 | EVM native+erc20; Solana SPL±withdrawal; TRON transfer+trc20; XRPL tag | **planned** example; **implemented** in library — ship this set first |
| FACTS-1 Wave A | `ata_create` / `ata_close`; TRON ops (`energy_delegation` + Stake kinds) | **planned** example (after FACTS-0 demo) |
| FACTS-1 Wave B | Aptos / Sui / Stellar / minimal UTXO / Jetton / NEP-141 | **planned** example |
| NEAR-storage-deposit-v1 | NEP-145 `storage_deposit` sign + facts | **planned** example (SDK path closed) |
| Deferred | broader UTXO, ENT-*, etc. | not in examples until packaged |

---

## 05 — Occupancy keys

**SDK:** `chainplan` `OccupancyKeys` — prevents unsafe concurrent claims.

Ship **one** pattern in wave 1; add others only when a caller recipe needs them. Package occupancy tests remain the exhaustive suite.

| Pattern | Example identity shape | Wave | Status |
| --- | --- | --- | --- |
| Account (plain) | TRON/EVM owner-style | 1 (pick this **or** tagged) | **planned** |
| Tagged account | `owner#energy_delegation:receiver`, stake tags | 1 alt / later | **planned** |
| Outpoint | BTC/LTC/`cardano.outpoint=…` | later | **planned** |
| shared_memo | `account#destination_tag:n` / Stellar memo id | later | **planned** |

---

## 06 — Host + threshold DKG / Sign

**SDK:** `CreateWallet`, `GetPublic`, `SubmitSign`, `Wait`, `GetOperation`, `SignPlan` via application `Host` + public `nodewire.Coordinate`.

| Example | Status | Notes |
| --- | --- | --- |
| [`mincaller`](mincaller/) | **present** | File-backed Host; `full` / `resume`; EVM-oriented plan |
| Additional plan fixtures (TRON / Solana) for same Host | **planned** | Prefer fixtures over forking Host code |
| Production Host template | **out of scope** | See [external-caller-integration](../docs/en/external-caller-integration.md); `signer-sim` is a test bench, not a template |

---

## 07 — Inspect & SigningPolicy

**SDK:** optional `HostInspector` / `HostPolicy` — `InspectWallet` / `InspectRefs`, `SetSigningPolicy` / `GetSigningPolicy`.

For offline facts + mock deny, see **§04**. This slot is the **real Host** path.

| Demo | Status | Notes |
| --- | --- | --- |
| Historical InspectRefs | **planned** | No shares / plaintext keys |
| `fresh` probe | **planned** after R-X-2.1 | Until then expect `inspect_unavailable` |
| Policy deny on Accept (facts + `HostPolicy`) | **planned** (pairs with §04 mock) | Codes: `policy_denied`, … |

---

## 08 — Transport helpers

**SDK:** `protocol`, `p2p` (nodes should import these, not private Host internals). Protocol ID: `/moatsign/mpc/1.0.0`.

**Audience:** node and Host authors. External app callers using `mincaller`-style Host usually skip this slot.

| Demo | Status |
| --- | --- |
| Identity load + length-prefixed frame round-trip | **planned** (optional / last) |

---

## Present examples (detail)

### `derivecheck/` — offline derive smoke

- **Runtime:** offline  
- **Catalog slot:** 02  
- **How:** copy to a clean directory, pin the SDK module, `go test` (see usage guide).  
- **Shows:** `DerivePublic` with parent pub + chain code for a small profile set.  
- **Does not show:** SLIP-0010 / Cardano / shared_memo negative / full nine-family matrix.

### `mincaller/` — minimal external Host

- **Runtime:** needs-nodes  
- **Catalog slot:** 06  
- **How:** [external-caller-integration](../docs/en/external-caller-integration.md); node repo `deploy/local/m3-external-caller.sh`.  
- **Shows:** durable Host state, CreateWallet → public → SubmitSign → Wait, resume by operation id, independent verify.  
- **Does not show:** multi-family plan cookbook, InspectFresh, enterprise HTTP.

---

## What examples will not include

- One directory per Hub `chain_code` (88-way fan-out)
- A second exhaustive copy of package `p4_*` / occupancy / facts matrices
- Mainnet funding / custody admission scripts
- Platform / signer-enterprise HTTP, HMAC, admin façades
- Copying private `signer-sim/runtimehost` orchestration into apps

---

## Contributing a new example

1. Pick a **capability row** above (prefer the next item in **Shipment order**).  
2. Keep the demo **thin**: frozen fixtures + short smoke; do not duplicate package test breadth.  
3. Keep it **dependency-light**: prefer `GOWORK=off` + module pin; no `replace` to a sibling checkout in the published recipe.  
4. Ship a short local README: purpose, runtime tag, audience (caller vs node author), exact commands, honesty line.  
5. Link it from this catalog and from the root [README](../README.md) Documentation / Examples section when present.

---

## Honesty

Examples prove **API shape and local verify paths**. They do **not** by themselves justify “matrix green”, mainnet funds, or replacing `signer-basic`.
