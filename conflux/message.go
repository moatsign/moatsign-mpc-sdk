package conflux

import (
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/rlp"
	"golang.org/x/crypto/sha3"
)

// UnsignedTx contains native Core Space transaction fields.
// RLP order is nonce, gas price, gas, recipient, value, storage limit, epoch height, chain ID, and data.
type UnsignedTx struct {
	Nonce        uint64
	GasPrice     *big.Int
	Gas          uint64
	To           [20]byte
	Value        *big.Int
	StorageLimit uint64
	EpochHeight  uint64
	ChainID      uint64
	Data         []byte
}

// EncodeRLP serializes unsigned transaction fields without signature components.
func (tx UnsignedTx) EncodeRLP() ([]byte, error) {
	if tx.GasPrice == nil || tx.Value == nil {
		return nil, fmt.Errorf("conflux tx: gasPrice and value required")
	}
	data := tx.Data
	if data == nil {
		data = []byte{}
	}
	to := tx.To[:]
	return rlp.EncodeToBytes([]interface{}{
		tx.Nonce,
		tx.GasPrice,
		tx.Gas,
		to,
		tx.Value,
		tx.StorageLimit,
		tx.EpochHeight,
		tx.ChainID,
		data,
	})
}

// Digest returns the Keccak-256 hash of the unsigned RLP for signing.
func (tx UnsignedTx) Digest() ([32]byte, error) {
	var out [32]byte
	raw, err := tx.EncodeRLP()
	if err != nil {
		return out, err
	}
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(raw)
	copy(out[:], h.Sum(nil))
	return out, nil
}

// EncodeSignedRLP nests the unsigned field list with v, r, and s.
// The recovery ID is 0 or 1; EIP-155 signature values are not used.
func EncodeSignedRLP(tx UnsignedTx, v byte, r, s *big.Int) ([]byte, error) {
	if r == nil || s == nil {
		return nil, fmt.Errorf("conflux tx: r and s required")
	}
	if v > 1 {
		return nil, fmt.Errorf("conflux tx: v must be 0 or 1, got %d", v)
	}
	data := tx.Data
	if data == nil {
		data = []byte{}
	}
	unsignedFields := []interface{}{
		tx.Nonce,
		tx.GasPrice,
		tx.Gas,
		tx.To[:],
		tx.Value,
		tx.StorageLimit,
		tx.EpochHeight,
		tx.ChainID,
		data,
	}
	return rlp.EncodeToBytes([]interface{}{
		unsignedFields,
		uint64(v),
		r,
		s,
	})
}
