package movement

import "github.com/moatsign/moatsign-mpc-sdk/aptos"

const (
	SchemeEd25519     = aptos.SchemeEd25519
	PayloadSigningMsg = aptos.PayloadSigningMsg
	NativeInputID     = aptos.NativeInputID
	PlanScheme        = aptos.PlanScheme

	NetworkMainnet = "movement-mainnet"
	NetworkTestnet = "movement-testnet"
	NetworkLocal   = "movement-local"

	ChainIDMainnet = 126
	ChainIDTestnet = 250
)

// TransferPlan is the Movement-scoped coin transfer plan (same JSON shape as aptos).
type TransferPlan = aptos.TransferPlan

// Signature / Prepared / SignedTxWire aliases.
type (
	Signature    = aptos.Signature
	Prepared     = aptos.Prepared
	SignedTxWire = aptos.SignedTxWire
	SigningInput = aptos.SigningInput
)
