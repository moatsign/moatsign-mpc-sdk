// Package hd provides account-level non-hardened public CKD for the SDK.
//
// Derivation uses btcd hdkeychain only (no tss-lib). Paths follow the EVM
// deposit suffix rules in package protocol (0/<index>).
package hd

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"golang.org/x/crypto/sha3"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// mainnetHDPublicKeyID is BIP-32 mainnet public version bytes (xpub).
var mainnetHDPublicKeyID = [4]byte{0x04, 0x88, 0xb2, 0x1e}

// Child is a non-hardened descendant of an account-level public key.
type Child struct {
	Path         string
	Uncompressed []byte // 65-byte SEC1 uncompressed (0x04 || X || Y)
	Address      string // 0x-prefixed lowercase hex
}

// DerivePublic derives path from an account public key and 32-byte chain code.
// parent may be 33-byte compressed or 65-byte uncompressed SEC1.
func DerivePublic(parent, chainCode []byte, path string) (*Child, error) {
	change, index, err := protocol.ParseEVMDepositPath(path)
	if err != nil {
		return nil, err
	}
	if len(chainCode) != 32 {
		return nil, errors.New("chain code must be 32 bytes")
	}
	comp, err := compressPub(parent)
	if err != nil {
		return nil, err
	}
	ext := hdkeychain.NewExtendedKey(
		mainnetHDPublicKeyID[:],
		comp,
		append([]byte(nil), chainCode...),
		[]byte{0, 0, 0, 0},
		0,
		0,
		false,
	)
	ext, err = ext.Derive(change)
	if err != nil {
		return nil, err
	}
	ext, err = ext.Derive(index)
	if err != nil {
		return nil, err
	}
	ec, err := ext.ECPubKey()
	if err != nil {
		return nil, err
	}
	raw := ec.SerializeUncompressed()
	norm, err := protocol.NormalizeEVMDepositPath(path)
	if err != nil {
		return nil, err
	}
	return &Child{
		Path:         norm,
		Uncompressed: raw,
		Address:      addressOfUncompressed(raw),
	}, nil
}

func compressPub(b []byte) ([]byte, error) {
	switch len(b) {
	case 33:
		if b[0] != 2 && b[0] != 3 {
			return nil, errors.New("invalid compressed pubkey prefix")
		}
		return append([]byte(nil), b...), nil
	case 65:
		if b[0] != 4 {
			return nil, errors.New("uncompressed pubkey missing prefix")
		}
		out := make([]byte, 33)
		if b[64]&1 == 1 {
			out[0] = 3
		} else {
			out[0] = 2
		}
		copy(out[1:], b[1:33])
		return out, nil
	default:
		return nil, errors.New("pubkey must be 33 or 65 bytes")
	}
}

func addressOfUncompressed(pub []byte) string {
	if len(pub) != 65 || pub[0] != 4 {
		panic("hd: bad uncompressed pubkey")
	}
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(pub[1:])
	sum := h.Sum(nil)
	return fmt.Sprintf("0x%x", sum[12:])
}

// XY returns the affine coordinates of an uncompressed SEC1 public key.
func XY(uncompressed []byte) (x, y *big.Int, err error) {
	if len(uncompressed) != 65 || uncompressed[0] != 4 {
		return nil, nil, errors.New("uncompressed pubkey required")
	}
	x = new(big.Int).SetBytes(uncompressed[1:33])
	y = new(big.Int).SetBytes(uncompressed[33:])
	return x, y, nil
}
