package movement

import "github.com/moatsign/moatsign-mpc-sdk/aptos"

// AddressFromPubKey is identical to aptos_hex (sha3-256(pk‖0x00)).
func AddressFromPubKey(pub []byte) (string, error) {
	return aptos.AddressFromPubKey(pub)
}

func NormalizeAddress(addr string) string { return aptos.NormalizeAddress(addr) }
func ValidateAddress(addr string) error   { return aptos.ValidateAddress(addr) }

func Prepare(plan TransferPlan) (Prepared, error) {
	return aptos.PrepareMovement(plan)
}

func Assemble(plan TransferPlan, signatures []Signature) ([]byte, error) {
	return aptos.AssembleMovement(plan, signatures)
}

func VerifySigned(raw []byte, plan TransferPlan) error {
	return aptos.VerifySignedMovement(raw, plan)
}
