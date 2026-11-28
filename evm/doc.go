// Package evm is the MoatSign reference chain adapter for EVM transfers.
//
// Call Prepare on a frozen TransferPlan to obtain the ordered sighash inputs
// and extracted recipient / amount / token contract, Assemble to attach matched
// secp256k1 signatures, and VerifySigned to recover and check the sender.
// Prepare binds optional KeyRef / Path / ExpectedPubKey onto the sole
// SigningInput (path mismatch against keyRef is rejected).
//
// PlanKindNative (default) covers native ETH. PlanKindERC20Transfer covers
// ERC-20 transfer(address,uint256) calldata packed with go-ethereum abi.
package evm
