package kaspa

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/blake2b"
)

const zeroHashHex = "0000000000000000000000000000000000000000000000000000000000000000"

var zeroHash [32]byte

func init() {
	b, err := hex.DecodeString(zeroHashHex)
	if err != nil || len(b) != 32 {
		panic("kaspa: zero hash")
	}
	copy(zeroHash[:], b)
}

type keyedBlake2b struct {
	key    []byte
	buffer []byte
}

func newKeyedBlake2b(domain string) *keyedBlake2b {
	return &keyedBlake2b{key: []byte(domain)}
}

func (k *keyedBlake2b) write(p []byte) { k.buffer = append(k.buffer, p...) }

func (k *keyedBlake2b) clone() *keyedBlake2b {
	dup := make([]byte, len(k.buffer))
	copy(dup, k.buffer)
	return &keyedBlake2b{key: append([]byte(nil), k.key...), buffer: dup}
}

func (k *keyedBlake2b) sum32() [32]byte {
	h, err := blake2b.New(32, k.key)
	if err != nil {
		panic(err)
	}
	if _, err := h.Write(k.buffer); err != nil {
		panic(err)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func newTransactionSigningHash() *keyedBlake2b { return newKeyedBlake2b("TransactionSigningHash") }
func newTransactionHash() *keyedBlake2b        { return newKeyedBlake2b("TransactionHash") }
func newTransactionIDHasher() *keyedBlake2b    { return newKeyedBlake2b("TransactionID") }

var (
	ecdsaPrefixOnce sync.Once
	ecdsaPrefix     [32]byte
)

func ecdsaPrefixHash() [32]byte {
	ecdsaPrefixOnce.Do(func() {
		ecdsaPrefix = sha256.Sum256([]byte("TransactionSigningHashECDSA"))
	})
	return ecdsaPrefix
}

type ecdsaDomainHasher struct {
	buf []byte
}

func newECDSADomainHasher() *ecdsaDomainHasher { return &ecdsaDomainHasher{} }

func (e *ecdsaDomainHasher) write(p []byte) { e.buf = append(e.buf, p...) }

func (e *ecdsaDomainHasher) clone() *ecdsaDomainHasher {
	dup := make([]byte, len(e.buf))
	copy(dup, e.buf)
	return &ecdsaDomainHasher{buf: dup}
}

func (e *ecdsaDomainHasher) sum32() [32]byte {
	h := sha256.New()
	prefix := ecdsaPrefixHash()
	_, _ = h.Write(prefix[:])
	_, _ = h.Write(e.buf)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func transactionSigningHashECDSA(schnorrHash [32]byte) [32]byte {
	h := newECDSADomainHasher()
	h.write(schnorrHash[:])
	return h.sum32()
}

func hashToLowerHex(h [32]byte) string { return hex.EncodeToString(h[:]) }

func parseHash32(hexStr string) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimSpace(hexStr)
	if strings.ToLower(s) != s || len(s) != 64 {
		return out, fmt.Errorf("kaspa: invalid hash hex")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	if len(b) != 32 {
		return out, fmt.Errorf("kaspa: hash length %d", len(b))
	}
	copy(out[:], b)
	return out, nil
}
