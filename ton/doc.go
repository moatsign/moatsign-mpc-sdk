// Package ton is the MoatSign reference chain adapter for native TON transfers
// via Wallet V5R1 (ConfigV5R1Final).
//
// Prepare freezes a TransferPlan into one Ed25519 signing payload: the 32-byte
// hash of the external-sign body cell (opcode 0x7369676e). Assemble attaches a
// matched 64-byte Ed25519 signature and returns the external-message BOC for
// sendBoc. VerifySigned checks crypto/ed25519 against the plan pubkey and that
// the BOC body hash matches Prepare.
//
// Address derivation matches platform ton_v5r1 (workchain 0, subwallet 0,
// network global ID -239 mainnet / -3 testnet|local). HD / SLIP-0010 is out of
// scope; plans use an independent threshold Ed25519 pubkey from DKG.
package ton
