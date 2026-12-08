// Package axelar implements Axelar bank MsgSend for MoatSign MPC.
//
// Family stays cosmos, but the chainplan profile is axelar.
// Addresses must be axelar1… (HRP=axelar); cosmos1, celestia1, osmo1 and bbn1 are rejected.
// Denom is uaxl. HD model is shared_memo (memo required at product layer).
package axelar
