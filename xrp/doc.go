// Package xrp is the MoatSign reference chain adapter for XRPL native Payments.
//
// Call Prepare on a frozen PaymentPlan to obtain the single-sign digest
// (SHA-512Half of STX\0 || unsigned STObject), Assemble to attach a matched
// secp256k1 signature (65-byte r||s||v from the MPC engine, converted to DER
// TxnSignature), and VerifySigned to check the signature recovers the plan's
// SigningPubKey against that digest.
//
// Classic Account IDs are RIPEMD160(SHA256(compressed secp256k1 pubkey)) encoded
// with the XRPL Base58Check alphabet. DestinationTag is supported.
package xrp
