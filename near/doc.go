// Package near implements MoatSign MPC frozen-plan adapters for NEAR Protocol
// implicit accounts (near_implicit) and native Transfer (near_transfer).
//
// Address: lowercase hex of the 32-byte Ed25519 public key (no 0x).
// Signing: Ed25519 over SHA-256(unsigned Transaction Borsh) — not NEP-413.
// Network labels are bind-scope only: near-mainnet / near-testnet / near-local.
//
// Path-deposit HD (m/44'/397'/…) is available via SLIP-0010 DerivePublic.
package near
