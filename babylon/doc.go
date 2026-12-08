// Package babylon implements Babylon bank MsgSend for MoatSign MPC.
//
// Family stays cosmos, but the chainplan profile is babylon.
// Addresses must be bbn1… (HRP=bbn); cosmos1, celestia1, osmo1 and axelar1 are rejected.
// Denom is ubbn. Test chain-id is bbn-test-6. bbn-test-5 is not a chain-id key.
// HD model is shared_memo (memo required at product layer).
package babylon
