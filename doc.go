// Package mpcsdk is the client SDK for MoatSign MPC nodes.
//
// Open a tenant-bound Client with Open. CreateWallet, GetPublic, SubmitSign,
// and Wait are stubs until node orchestration is wired (they return
// ErrNotImplemented). DerivePublic performs real offline non-hardened secp256k1
// HD when parent public key and chain code are supplied, then encodes addresses
// per chainplan profile/network (FROST profiles return ErrNotDerivable).
//
// Nodes should import the sibling transport packages rather than this root:
//
//	github.com/moatsign/moatsign-mpc-sdk/protocol
//	github.com/moatsign/moatsign-mpc-sdk/p2p
package mpcsdk
