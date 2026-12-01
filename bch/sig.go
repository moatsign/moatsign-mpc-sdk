package bch

import "github.com/moatsign/moatsign-mpc-sdk/utxosig"

func checkLowS(s []byte) error {
	return utxosig.CheckLowS("bch", s)
}

func ethSigToScriptSig(sig65 []byte, sighashType byte) ([]byte, error) {
	return utxosig.EthSigToDER("bch", sig65, sighashType)
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	return utxosig.VerifyDigest("bch", pubCompressed, digest, sig65)
}
