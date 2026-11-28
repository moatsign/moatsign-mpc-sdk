package cosmos

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
)

// halfOrder is secp256k1 n/2; Cosmos ante requires low-S signatures.
var halfOrder *big.Int

func init() {
	halfOrder, _ = new(big.Int).SetString("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0", 16)
}

func checkLowS(s []byte) error {
	si := new(big.Int).SetBytes(s)
	if si.Sign() <= 0 {
		return errors.New("cosmos: empty S")
	}
	if si.Cmp(halfOrder) > 0 {
		return errors.New("cosmos: high-S signature rejected")
	}
	return nil
}

// ethSigToCompact converts a 65-byte r||s||v signature into 64-byte r||s for
// SIGN_MODE_DIRECT secp256k1 TxRaw.
func ethSigToCompact(sig65 []byte) ([]byte, error) {
	if len(sig65) != 65 {
		return nil, fmt.Errorf("cosmos: signature must be 65 bytes, got %d", len(sig65))
	}
	if sig65[64] > 1 {
		return nil, fmt.Errorf("cosmos: recovery id %d", sig65[64])
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	copy(out, sig65[:64])
	return out, nil
}

func verifyDigest(pubCompressed, digest, sig65 []byte) error {
	if len(digest) != 32 {
		return errors.New("cosmos: digest must be 32 bytes")
	}
	pub, err := btcec.ParsePubKey(pubCompressed)
	if err != nil {
		return err
	}
	if len(sig65) != 65 {
		return fmt.Errorf("cosmos: signature must be 65 bytes, got %d", len(sig65))
	}
	if err := checkLowS(sig65[32:64]); err != nil {
		return err
	}
	var rMod, sMod btcec.ModNScalar
	if overflow := rMod.SetByteSlice(sig65[:32]); overflow {
		return errors.New("cosmos: R overflows")
	}
	if overflow := sMod.SetByteSlice(sig65[32:64]); overflow {
		return errors.New("cosmos: S overflows")
	}
	sig := ecdsa.NewSignature(&rMod, &sMod)
	if !sig.Verify(digest, pub) {
		return errors.New("cosmos: signature does not verify")
	}
	return nil
}
