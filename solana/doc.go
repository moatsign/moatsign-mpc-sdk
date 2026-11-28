// Package solana is the MoatSign reference chain adapter for native SOL transfers.
//
// Call Prepare on a frozen TransferPlan to obtain the legacy message bytes the
// fee-payer must Ed25519-sign, Assemble to attach a matched 64-byte signature,
// and VerifySigned to check crypto/ed25519 against the plan's public key and
// that the serialized transaction matches the frozen accounts / lamports.
//
// HD / SLIP-0010 hardened derivation is out of scope for this package; plans
// use an independent threshold Ed25519 account pubkey from DKG.
package solana
