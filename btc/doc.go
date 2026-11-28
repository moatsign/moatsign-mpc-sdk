// Package btc is the MoatSign reference chain adapter for Bitcoin P2WPKH spends.
//
// Call Prepare on a frozen TransferPlan to obtain one BIP-143 sighash per input,
// Assemble to attach matched secp256k1 signatures (65-byte r||s||v from the MPC
// engine, converted to DER+SIGHASH_ALL witnesses), and VerifySigned to check
// each witness recovers the expected compressed pubkey / P2WPKH address.
//
// Multi-input plans with distinct source addresses (different HD paths) and an
// optional change output are supported. Network "regtest" uses bcrt1 addresses.
package btc
