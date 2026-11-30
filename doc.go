// Package mpcsdk is the client SDK for MoatSign MPC nodes.
//
// Open a tenant-bound Client with Open. When Config.Host is set, CreateWallet,
// GetPublic, SubmitSign, Wait, GetOperation and SignPlan delegate to that Host
// (and the caller's nodewire path). Without a Host those methods fail with
// ErrInvalidRequest. DerivePublic performs real offline non-hardened secp256k1
// HD when parent public key and chain code are supplied, then encodes addresses
// per chainplan profile/network (FROST profiles return ErrNotDerivable).
// ErrNotImplemented remains for narrowly unwired paths such as DerivePublic
// parent lookup by keyRef alone.
//
// Nodes should import the sibling transport packages rather than this root:
//
//	github.com/moatsign/moatsign-mpc-sdk/protocol
//	github.com/moatsign/moatsign-mpc-sdk/p2p
package mpcsdk
