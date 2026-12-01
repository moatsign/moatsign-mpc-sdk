package doge

import "github.com/moatsign/moatsign-mpc-sdk/utxosig"

func checkLowS(s []byte) error {
	return utxosig.CheckLowS("doge", s)
}

func ethSigToScriptSig(sig65 []byte, sighashType byte) ([]byte, error) {
	return utxosig.EthSigToDER("doge", sig65, sighashType)
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	return utxosig.VerifyDigest("doge", pubCompressed, digest, sig65)
}
