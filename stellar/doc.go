// Package stellar is the MoatSign reference adapter for native XLM payments.
//
// Prepare freezes a TransferPlan into one Ed25519 signing payload: the
// 32-byte network-domain transaction hash (PayloadKind digest). Assemble attaches
// a DecoratedSignature (hint = last 4 bytes of pubkey) and returns JSON wire
// with xdr_base64 and tx_hash. Memo type must be id (shared_memo routing).
package stellar