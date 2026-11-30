package slip10mpc

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
)

// GF(2^8) Shamir secret sharing for arbitrary-length blobs (byte-wise).
// Threshold t of n: any t shares reconstruct; fewer cannot.

type Share struct {
	Index int    // 1-based x-coordinate
	Data  []byte // same length as secret
}

func gfMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1b
		}
		b >>= 1
	}
	return p
}

func gfPow(a byte, e int) byte {
	var r byte = 1
	for e > 0 {
		if e&1 != 0 {
			r = gfMul(r, a)
		}
		a = gfMul(a, a)
		e >>= 1
	}
	return r
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("slip10mpc: gf inv of 0")
	}
	return gfPow(a, 254)
}

// Split secret into n shares with threshold t (2 ≤ t ≤ n ≤ 255).
func Split(secret []byte, n, t int) ([]Share, error) {
	if t < 2 || n < t || n > 255 {
		return nil, fmt.Errorf("slip10mpc: invalid n=%d t=%d", n, t)
	}
	if len(secret) == 0 {
		return nil, fmt.Errorf("slip10mpc: empty secret")
	}
	shares := make([]Share, n)
	for i := 0; i < n; i++ {
		shares[i] = Share{Index: i + 1, Data: make([]byte, len(secret))}
	}
	for bi, sb := range secret {
		coeffs := make([]byte, t)
		coeffs[0] = sb
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, err
		}
		for i := 0; i < n; i++ {
			x := byte(i + 1)
			var y byte
			pow := byte(1)
			for _, c := range coeffs {
				y ^= gfMul(c, pow)
				pow = gfMul(pow, x)
			}
			shares[i].Data[bi] = y
		}
	}
	return shares, nil
}

// Combine reconstructs secret from at least t distinct shares.
func Combine(shares []Share) ([]byte, error) {
	if len(shares) < 2 {
		return nil, fmt.Errorf("slip10mpc: need ≥2 shares")
	}
	length := len(shares[0].Data)
	if length == 0 {
		return nil, fmt.Errorf("slip10mpc: empty share")
	}
	seen := map[int]struct{}{}
	for _, s := range shares {
		if s.Index <= 0 || s.Index > 255 {
			return nil, fmt.Errorf("slip10mpc: bad share index %d", s.Index)
		}
		if len(s.Data) != length {
			return nil, fmt.Errorf("slip10mpc: share length mismatch")
		}
		if _, ok := seen[s.Index]; ok {
			return nil, fmt.Errorf("slip10mpc: duplicate share index")
		}
		seen[s.Index] = struct{}{}
	}
	out := make([]byte, length)
	for bi := 0; bi < length; bi++ {
		var secret byte
		for i, si := range shares {
			xi := byte(si.Index)
			num, den := byte(1), byte(1)
			for j, sj := range shares {
				if i == j {
					continue
				}
				xj := byte(sj.Index)
				num = gfMul(num, xj)
				den = gfMul(den, xi^xj)
			}
			li := gfMul(num, gfInv(den))
			secret ^= gfMul(si.Data[bi], li)
		}
		out[bi] = secret
	}
	return out, nil
}

// ZeroBytes overwrites b.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
	subtle.ConstantTimeCompare(b, b) // keep b live for race detectors
}
