package btc

import "github.com/moatsign/moatsign-mpc-sdk/utxosig"

func checkLowS(s []byte) error {
	return utxosig.CheckLowS("btc", s)
}

// ethSigToWitness converts a 65-byte r||s||v signature into a Bitcoin witness
// stack item: DER(r,s) || SIGHASH_ALL (0x01).
func ethSigToWitness(sig65 []byte) ([]byte, error) {
	return utxosig.EthSigToDER("btc", sig65, utxosig.SighashAll)
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	return utxosig.VerifyDigest("btc", pubCompressed, digest, sig65)
}
