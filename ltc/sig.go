package ltc

import "github.com/moatsign/moatsign-mpc-sdk/utxosig"

func checkLowS(s []byte) error {
	return utxosig.CheckLowS("ltc", s)
}

// ethSigToWitness converts a 65-byte r||s||v signature into a Litecoin witness
// stack item: DER(r,s) || SIGHASH_ALL (0x01).
func ethSigToWitness(sig65 []byte) ([]byte, error) {
	return utxosig.EthSigToDER("ltc", sig65, utxosig.SighashAll)
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	return utxosig.VerifyDigest("ltc", pubCompressed, digest, sig65)
}
