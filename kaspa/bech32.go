package kaspa

import (
	"fmt"
	"strings"
)

// Kaspa uses colon-separated addresses with eight checksum characters.
// Its checksum polynomial matches CashAddr; a six-character BIP-173 checksum is incompatible.

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
const checksumLength = 8

var generator = []int{0x98f2bc8e61, 0x79b76d99e2, 0xf33e5fb3c4, 0xae2eabe2a8, 0x1e4f43e470}

type conversionType struct {
	fromBits uint8
	toBits   uint8
	pad      bool
}

var (
	fiveToEightBits = conversionType{fromBits: 5, toBits: 8, pad: false}
	eightToFiveBits = conversionType{fromBits: 8, toBits: 5, pad: true}
)

// encodeBech32 prepends the version, converts to five-bit groups, and encodes prefix:data.
func encodeBech32(prefix string, payload []byte, version byte) string {
	data := make([]byte, len(payload)+1)
	data[0] = version
	copy(data[1:], payload)
	converted := convertBits(data, eightToFiveBits)
	return encode(prefix, converted)
}

// decodeBech32 returns the prefix, payload without its version, and version byte.
func decodeBech32(encoded string) (string, []byte, byte, error) {
	prefix, decoded, err := decode(encoded)
	if err != nil {
		return "", nil, 0, err
	}
	converted := convertBits(decoded, fiveToEightBits)
	if len(converted) < 1 {
		return "", nil, 0, fmt.Errorf("kaspa: empty bech32 payload")
	}
	return prefix, converted[1:], converted[0], nil
}

func decode(encoded string) (string, []byte, error) {
	if len(encoded) < checksumLength+2 {
		return "", nil, fmt.Errorf("kaspa: bech32 too short")
	}
	for i := 0; i < len(encoded); i++ {
		if encoded[i] < 33 || encoded[i] > 126 {
			return "", nil, fmt.Errorf("kaspa: invalid bech32 character")
		}
	}
	lower := strings.ToLower(encoded)
	upper := strings.ToUpper(encoded)
	if encoded != lower && encoded != upper {
		return "", nil, fmt.Errorf("kaspa: mixed case bech32")
	}
	encoded = lower
	colonIndex := strings.LastIndexByte(encoded, ':')
	if colonIndex < 1 || colonIndex+checksumLength+1 > len(encoded) {
		return "", nil, fmt.Errorf("kaspa: invalid bech32 separator")
	}
	prefix := encoded[:colonIndex]
	data := encoded[colonIndex+1:]
	decoded, err := decodeFromBase32(data)
	if err != nil {
		return "", nil, err
	}
	if !verifyChecksum(prefix, decoded) {
		return "", nil, fmt.Errorf("kaspa: bech32 checksum mismatch")
	}
	return prefix, decoded[:len(decoded)-checksumLength], nil
}

func encode(prefix string, data []byte) string {
	checksum := calculateChecksum(prefix, data)
	combined := append(append([]byte{}, data...), checksum...)
	return fmt.Sprintf("%s:%s", prefix, encodeToBase32(combined))
}

func decodeFromBase32(base32String string) ([]byte, error) {
	decoded := make([]byte, 0, len(base32String))
	for i := 0; i < len(base32String); i++ {
		index := strings.IndexByte(charset, base32String[i])
		if index < 0 {
			return nil, fmt.Errorf("kaspa: invalid bech32 charset character")
		}
		decoded = append(decoded, byte(index))
	}
	return decoded, nil
}

func encodeToBase32(data []byte) string {
	result := make([]byte, 0, len(data))
	for _, b := range data {
		if int(b) >= len(charset) {
			return ""
		}
		result = append(result, charset[b])
	}
	return string(result)
}

func convertBits(data []byte, conv conversionType) []byte {
	var regrouped []byte
	nextByte := byte(0)
	filledBits := uint8(0)
	for _, b := range data {
		b = b << (8 - conv.fromBits)
		remainingFromBits := conv.fromBits
		for remainingFromBits > 0 {
			remainingToBits := conv.toBits - filledBits
			toExtract := remainingFromBits
			if remainingToBits < toExtract {
				toExtract = remainingToBits
			}
			nextByte = (nextByte << toExtract) | (b >> (8 - toExtract))
			b = b << toExtract
			remainingFromBits -= toExtract
			filledBits += toExtract
			if filledBits == conv.toBits {
				regrouped = append(regrouped, nextByte)
				filledBits = 0
				nextByte = 0
			}
		}
	}
	if conv.pad && filledBits > 0 {
		nextByte = nextByte << (conv.toBits - filledBits)
		regrouped = append(regrouped, nextByte)
	}
	return regrouped
}

func calculateChecksum(prefix string, payload []byte) []byte {
	prefixLower5Bits := prefixToUint5Array(prefix)
	payloadInts := ints(payload)
	templateZeroes := []int{0, 0, 0, 0, 0, 0, 0, 0}
	concat := append(prefixLower5Bits, 0)
	concat = append(concat, payloadInts...)
	concat = append(concat, templateZeroes...)
	polyModResult := polyMod(concat)
	res := make([]byte, 0, checksumLength)
	for i := 0; i < checksumLength; i++ {
		res = append(res, byte((polyModResult>>uint(5*(checksumLength-1-i)))&31))
	}
	return res
}

func verifyChecksum(prefix string, payload []byte) bool {
	prefixLower5Bits := prefixToUint5Array(prefix)
	payloadInts := ints(payload)
	dataToVerify := append(prefixLower5Bits, 0)
	dataToVerify = append(dataToVerify, payloadInts...)
	return polyMod(dataToVerify) == 0
}

func prefixToUint5Array(prefix string) []int {
	out := make([]int, len(prefix))
	for i := 0; i < len(prefix); i++ {
		out[i] = int(prefix[i] & 31)
	}
	return out
}

func ints(payload []byte) []int {
	out := make([]int, len(payload))
	for i, b := range payload {
		out[i] = int(b)
	}
	return out
}

func polyMod(values []int) int {
	checksum := 1
	for _, value := range values {
		topBits := checksum >> 35
		checksum = ((checksum & 0x07ffffffff) << 5) ^ value
		for i := 0; i < len(generator); i++ {
			if ((topBits >> uint(i)) & 1) == 1 {
				checksum ^= generator[i]
			}
		}
	}
	return checksum ^ 1
}
