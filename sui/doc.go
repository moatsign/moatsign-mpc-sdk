// Package sui is the MoatSign reference chain adapter for native SUI transfers
// that spend a single frozen gas coin object.
//
// Call Prepare on a TransferPlan to obtain the BLAKE2b-256 intent digest the
// sender must Ed25519-sign, Assemble to attach a matched 64-byte signature and
// emit the JSON wire envelope for sui_executeTransactionBlock, and VerifySigned
// to check crypto/ed25519 against the plan's public key and that the BCS bytes
// match the frozen gas object ID / version / digest and amount.
//
// Shared objects, sponsored transactions, and non-SUI coin types are out of
// scope. Plans use an independent threshold Ed25519 account pubkey from DKG.
package sui
