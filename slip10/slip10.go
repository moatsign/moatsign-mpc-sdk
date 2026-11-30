// Package slip10 implements SLIP-0010 Ed25519 hardened CKD aligned with
// 02_moatsign-signer-basic/internal/core/slip10.go (read-only reference).
package slip10

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

const HardenBit uint32 = 0x80000000

// MasterFromSeed derives the 64-byte SLIP-0010 root (key‖chainCode) from seed.
func MasterFromSeed(seed []byte) (root []byte, err error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("slip10: empty seed")
	}
	mac := hmac.New(sha512.New, []byte("ed25519 seed"))
	_, _ = mac.Write(seed)
	sum := mac.Sum(nil)
	return append([]byte(nil), sum...), nil
}

// DeriveHardened performs one hardened CKD step.
func DeriveHardened(key, chainCode []byte, index uint32) (childKey, childChain []byte, err error) {
	if len(key) != 32 || len(chainCode) != 32 {
		return nil, nil, fmt.Errorf("slip10: key/chain must be 32 bytes")
	}
	if index < HardenBit {
		return nil, nil, fmt.Errorf("slip10: ed25519 path must be hardened")
	}
	data := make([]byte, 0, 37)
	data = append(data, 0)
	data = append(data, key...)
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], index)
	data = append(data, idx[:]...)
	mac := hmac.New(sha512.New, chainCode)
	_, _ = mac.Write(data)
	sum := mac.Sum(nil)
	return append([]byte(nil), sum[:32]...), append([]byte(nil), sum[32:]...), nil
}

// ParsePath parses m/44'/501'/… into hardened indices.
func ParsePath(path string) ([]uint32, error) {
	path = strings.TrimSpace(path)
	if path == "" || !strings.HasPrefix(path, "m/") {
		return nil, fmt.Errorf("slip10: rejected path %q", path)
	}
	rest := strings.TrimPrefix(path, "m/")
	if rest == "" {
		return nil, fmt.Errorf("slip10: empty path")
	}
	parts := strings.Split(rest, "/")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("slip10: empty segment")
		}
		if !strings.HasSuffix(p, "'") {
			return nil, fmt.Errorf("slip10: non-hardened segment %q", p)
		}
		p = strings.TrimSuffix(p, "'")
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("slip10: segment %q", p)
		}
		idx := uint32(n)
		if idx >= HardenBit {
			return nil, fmt.Errorf("slip10: index overflow %q", p)
		}
		out = append(out, idx|HardenBit)
	}
	return out, nil
}

// DeriveEd25519 derives child seed + pubkey from 64-byte root along a hardened path.
// Child seed is suitable for ed25519.NewKeyFromSeed.
func DeriveEd25519(root []byte, path string) (seed []byte, pub ed25519.PublicKey, err error) {
	if len(root) != 64 {
		return nil, nil, fmt.Errorf("slip10: root must be 64 bytes")
	}
	key := append([]byte(nil), root[:32]...)
	chain := append([]byte(nil), root[32:]...)
	indices, err := ParsePath(path)
	if err != nil {
		return nil, nil, err
	}
	for _, idx := range indices {
		key, chain, err = DeriveHardened(key, chain, idx)
		if err != nil {
			return nil, nil, err
		}
	}
	priv := ed25519.NewKeyFromSeed(key)
	pub = priv.Public().(ed25519.PublicKey)
	return key, pub, nil
}
