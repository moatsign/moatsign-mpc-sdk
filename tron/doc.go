// Package tron is the MoatSign reference chain adapter for TRON native TRX and TRC-20 transfers.
//
// Prepare freezes a TransferPlan into one secp256k1 digest (SHA-256 of protobuf
// raw_data). Assemble attaches a matched 65-byte r||s||v signature (MPC /
// go-ethereum crypto.Sign format) and returns FullNode-compatible signed JSON.
// VerifySigned recovers the owner address from that signature and checks the
// frozen fields.
//
// Plan kinds:
//   - Native TRX: PlanKind empty or "transfer" → TransferContract (unchanged P1-A).
//   - TRC-20: PlanKind "trc20_transfer" → TriggerSmartContract + transfer(address,uint256)
//     calldata (selector a9059cbb), aligned with signer PlanTxTypeTRC20Transfer.
//   - Energy delegation: PlanKind "energy_delegation" → DelegateResourceContract
//     (ENERGY, lock=false, amount ≤ EnergyDelegationBudgetCapSun); P4-TRON-ops P0a.
//   - Stake 2.0 P0b: freeze_balance_v2 / undelegate_resource / unfreeze_balance_v2 /
//     withdraw_expire_unfreeze (contracts 54/58/55/56; ENERGY only).
//
// Occupancy: native/TRC20 use tron.account on owner; stake/ops use tagged identities
// (e.g. owner#freeze_balance_v2) so they are not confused with payments.
// Encoding matches java-tron protobuf layout (raw_data_hex / txID).
package tron
