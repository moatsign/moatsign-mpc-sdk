package doge

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

func checkLowS(s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return errors.New("doge: empty S")
	}
	if si.Cmp(halfOrder) > 0 {
		return errors.New("doge: high-S signature rejected")
	}
	return nil
}

func ethSigToScriptSig(sig65 []byte, sighashType byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("doge: signature must be 65 bytes, got %d", len(sig65))
	}
	r := sig65[:32]
	s := sig65[32:64]
	if sig65[64] > 1 {
		return nil, fmt.Errorf("doge: recovery id %d", sig65[64])
	}
	if err := checkLowS(s); err != nil {
		return nil, err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(r); overflow {
		return nil, errors.New("doge: R overflows curve order")
	}
	if overflow := sMod.SetByteSlice(s); overflow {
		return nil, errors.New("doge: S overflows curve order")
	}
	der := ecdsa.NewSignature(&rMod, &sMod).Serialize()
	out := make([]byte, len(der)+1)
	copy(out, der)
	out[len(der)] = sighashType
	return out, nil
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	if len(digest) != 32 {
		return errors.New("doge: digest must be 32 bytes")
	}
	pub, err := btcec.ParsePubKey(pubCompressed)
	if err != nil {
		return err
	}
	if len(sig65) != 65 {
		return fmt.Errorf("doge: signature must be 65 bytes, got %d", len(sig65))
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(pad32(sig65[:32])); overflow {
		return errors.New("doge: R overflows")
	}
	if overflow := sMod.SetByteSlice(pad32(sig65[32:64])); overflow {
		return errors.New("doge: S overflows")
	}
	sig := ecdsa.NewSignature(&rMod, &sMod)
	if !sig.Verify(digest, pub) {
		return errors.New("doge: signature does not verify")
	}
	return nil
}

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	if len(b) > 32 {
		copy(out, b[len(b)-32:])
		return out
	}
	copy(out[32-len(b):], b)
	return out
}
