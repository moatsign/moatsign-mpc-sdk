// Package tron is the MoatSign reference chain adapter for TRON native TRX transfers.
//
// Prepare freezes a TransferPlan into one secp256k1 digest (SHA-256 of protobuf
// raw_data). Assemble attaches a matched 65-byte r||s||v signature (MPC /
// go-ethereum crypto.Sign format) and returns FullNode-compatible signed JSON.
// VerifySigned recovers the owner address from that signature and checks the
// frozen recipient / amount / reference-block fields.
//
// Encoding matches java-tron TransferContract protobuf layout used by the
// platform tron plan codec (raw_data_hex / txID).
package tron
