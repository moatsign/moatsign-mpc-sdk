// Package utxosig holds shared secp256k1 signature helpers for UTXO-family
// adapters (btc/ltc witness and bch/dash/doge scriptSig).
package utxosig

import (
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

// SighashAll is Bitcoin-family SIGHASH_ALL.
const SighashAll byte = 0x01

var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

// CheckLowS rejects empty or high-S scalars (BIP-62 / Bitcoin policy).
func CheckLowS(family string, s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return fmt.Errorf("%s: empty S", family)
	}
	if si.Cmp(halfOrder) > 0 {
		return fmt.Errorf("%s: high-S signature rejected", family)
	}
	return nil
}

// EthSigToDER converts a 65-byte r||s||v signature into DER(r,s)||sighashType.
func EthSigToDER(family string, sig65 []byte, sighashType byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("%s: signature must be 65 bytes, got %d", family, len(sig65))
	}
	r := sig65[:32]
	s := sig65[32:64]
	if sig65[64] > 1 {
		return nil, fmt.Errorf("%s: recovery id %d", family, sig65[64])
	}
	if err := CheckLowS(family, s); err != nil {
		return nil, err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(r); overflow {
		return nil, fmt.Errorf("%s: R overflows curve order", family)
	}
	if overflow := sMod.SetByteSlice(s); overflow {
		return nil, fmt.Errorf("%s: S overflows curve order", family)
	}
	der := ecdsa.NewSignature(&rMod, &sMod).Serialize()
	out := make([]byte, len(der)+1)
	copy(out, der)
	out[len(der)] = sighashType
	return out, nil
}

// VerifyDigest checks a 65-byte eth-style signature over a 32-byte digest.
func VerifyDigest(family string, pubCompressed, digest, sig65 []byte) error {
	if len(digest) != 32 {
		return fmt.Errorf("%s: digest must be 32 bytes", family)
	}
	pub, err := btcec.ParsePubKey(pubCompressed)
	if err != nil {
		return err
	}
	if len(sig65) != 65 {
		return fmt.Errorf("%s: signature must be 65 bytes, got %d", family, len(sig65))
	}
	if err := CheckLowS(family, sig65[32:64]); err != nil {
		return err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(Pad32(sig65[:32])); overflow {
		return fmt.Errorf("%s: R overflows", family)
	}
	if overflow := sMod.SetByteSlice(Pad32(sig65[32:64])); overflow {
		return fmt.Errorf("%s: S overflows", family)
	}
	sig := ecdsa.NewSignature(&rMod, &sMod)
	if !sig.Verify(digest, pub) {
		return fmt.Errorf("%s: signature does not verify", family)
	}
	return nil
}

// Pad32 left-pads or truncates to 32 bytes.
func Pad32(b []byte) []byte {
	out := make([]byte, 32)
	if len(b) > 32 {
		copy(out, b[len(b)-32:])
		return out
	}
	copy(out[32-len(b):], b)
	return out
}
