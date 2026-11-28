// Package ltc is the MoatSign reference chain adapter for Litecoin P2WPKH spends.
//
// It mirrors the btc adapter: Prepare on a frozen TransferPlan yields one BIP-143
// sighash per input, Assemble attaches matched secp256k1 signatures (65-byte
// r||s||v from the MPC engine, converted to DER+SIGHASH_ALL witnesses), and
// VerifySigned checks each witness recovers the expected compressed pubkey /
// P2WPKH address.
//
// Multi-input plans with distinct source addresses (different HD paths) and an
// optional change output are supported. Network "regtest" uses rltc1 addresses.
package ltc
