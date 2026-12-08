// Package osmosis implements Osmosis bank MsgSend for MoatSign MPC.
//
// Family stays cosmos, but the chainplan profile is osmosis.
// Addresses must be osmo1… (HRP=osmo); cosmos1 and celestia1 are rejected.
// Denom is uosmo. HD model is shared_memo (memo required at product layer).
package osmosis
