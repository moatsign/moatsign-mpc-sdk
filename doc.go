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
// protocol, p2p, and nodewire are Host-client packages in this module. Nodes
// do not import them. The authoritative control-frame contract is 07 docs/wire.
// The node implementation, including in-process lifecycle DTOs, lives in the
// 07 node repository.
package mpcsdk
