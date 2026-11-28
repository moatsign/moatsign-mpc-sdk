// Package cosmos is the MoatSign reference chain adapter for Cosmos Hub native
// bank MsgSend using SIGN_MODE_DIRECT.
//
// Call Prepare on a frozen TransferPlan to obtain the SHA-256 digest of the
// protobuf SignDoc, Assemble to attach a matched secp256k1 signature (65-byte
// r||s||v from the MPC engine, stored as 64-byte r||s in TxRaw), and
// VerifySigned to check the signature recovers the expected compressed pubkey
// / cosmos bech32 account address.
//
// Wire encoding matches the Hub protobuf contract without importing cosmos-sdk.
package cosmos
