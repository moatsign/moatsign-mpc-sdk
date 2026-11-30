// Package celestia implements Celestia bank MsgSend for MoatSign MPC.
//
// Hub code=celestia uses family=cosmos but signer FamilyCode=celestia.
// Addresses must be celestia1… (HRP=celestia); cosmos1 is rejected.
// Denom is utia. HD model is shared_memo (memo required at product layer).
package celestia
