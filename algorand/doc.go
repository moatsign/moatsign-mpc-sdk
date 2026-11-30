// Package algorand is the MoatSign reference adapter for native ALGO payments.
//
// Prepare returns the exact bytes Algorand signs: "TX" ‖ canonical payment
// MessagePack (PayloadKind message). Assemble verifies Ed25519 over those bytes,
// wraps the txn in signed MessagePack, and returns JSON with signed_txn_b64 and
// tx_id (SHA512/256 of toSign, Base32). Notes are required plain-text shared_memo
// routing fields on the plan (encoded to note bytes internally).
package algorand