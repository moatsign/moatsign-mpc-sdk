package icarus

import "fmt"

// Shelley Enterprise addresses use BIP-173 Bech32 checksums (signer-aligned).

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	ret := make([]byte, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		ret[i] = hrp[i] >> 5
		ret[i+len(hrp)+1] = hrp[i] & 31
	}
	return ret
}

func bech32Encode(hrp string, data []byte) (string, error) {
	if hrp == "" {
		return "", fmt.Errorf("icarus: empty bech32 hrp")
	}
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(values) ^ 1
	ret := make([]byte, len(data)+6)
	copy(ret, data)
	for i := 0; i < 6; i++ {
		ret[len(data)+i] = byte((mod >> uint(5*(5-i))) & 31)
	}
	out := make([]byte, 0, len(hrp)+1+len(ret))
	out = append(out, hrp...)
	out = append(out, '1')
	for _, v := range ret {
		if int(v) >= len(bech32Charset) {
			return "", fmt.Errorf("icarus: invalid bech32 value")
		}
		out = append(out, bech32Charset[v])
	}
	return string(out), nil
}

func convertBits(data []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := 0
	bits := uint(0)
	maxv := (1 << toBits) - 1
	var ret []byte
	for _, b := range data {
		acc = (acc << fromBits) | int(b)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			ret = append(ret, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			ret = append(ret, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, fmt.Errorf("icarus: bech32 convertBits padding")
	}
	return ret, nil
}
