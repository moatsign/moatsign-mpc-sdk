package p2p

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Sealed Host/node identity on-disk layout (v1) — byte-compatible with
// 07_moatsign-mpc/internal/wireframe (MSID). Duplicated here intentionally:
// 08 must not import 07 (same policy as nodewire digest dual-copy).
//
//	[4] magic "MSID"
//	[1] version = 1
//	[..] AES-256-GCM ciphertext: nonce || sealed(privkey protobuf)
//
// AAD = "moatsign-identity-v1\x00" || filepath.Base(path)
const (
	identitySealedMagic   = "MSID"
	identitySealedVersion = byte(1)
	identityAADLabel      = "moatsign-identity-v1"
)

// RejectPlaintextIdentity fails closed when path exists and is not MSID-sealed.
// Missing file is OK (will be created sealed on first LoadOrCreateSealedIdentity).
func RejectPlaintextIdentity(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("p2p: read identity: %w", err)
	}
	if len(data) < 4 || !bytes.Equal(data[:4], []byte(identitySealedMagic)) {
		return fmt.Errorf("p2p: identity %q is not sealed (expected MSID); delete plaintext lab identity and recreate", path)
	}
	return nil
}

// LoadOrCreateSealedIdentity loads a storage-key-sealed libp2p private key from path.
// If the file is missing, it generates Ed25519, seals with storageKey, writes mode 0600.
// storageKey must be 32 bytes. Plaintext (non-MSID) files are rejected (fail-closed).
func LoadOrCreateSealedIdentity(path string, storageKey []byte) (crypto.PrivKey, peer.ID, error) {
	if path == "" {
		return nil, "", errors.New("p2p: identity path required")
	}
	if len(storageKey) != 32 {
		return nil, "", fmt.Errorf("p2p: storage key must be 32 bytes, got %d", len(storageKey))
	}
	data, err := os.ReadFile(path)
	if err == nil {
		return sealedIdentityFromFile(path, storageKey, data)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("p2p: read identity: %w", err)
	}
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("p2p: generate identity: %w", err)
	}
	encoded, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("p2p: marshal identity: %w", err)
	}
	sealed, err := sealIdentityBlob(path, storageKey, encoded)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", fmt.Errorf("p2p: create identity dir: %w", err)
	}
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		return nil, "", fmt.Errorf("p2p: write identity: %w", err)
	}
	return identityFromBytes(encoded)
}

func sealedIdentityFromFile(path string, storageKey []byte, data []byte) (crypto.PrivKey, peer.ID, error) {
	plain, err := openSealedIdentityBlob(path, storageKey, data)
	if err != nil {
		return nil, "", err
	}
	return identityFromBytes(plain)
}

func identityAAD(path string) []byte {
	base := filepath.Base(path)
	out := make([]byte, 0, len(identityAADLabel)+1+len(base))
	out = append(out, identityAADLabel...)
	out = append(out, 0)
	out = append(out, base...)
	return out
}

func sealIdentityBlob(path string, storageKey, privProtobuf []byte) ([]byte, error) {
	ct, err := encryptIdentity(storageKey, privProtobuf, identityAAD(path))
	if err != nil {
		return nil, fmt.Errorf("p2p: seal identity: %w", err)
	}
	out := make([]byte, 0, 5+len(ct))
	out = append(out, identitySealedMagic...)
	out = append(out, identitySealedVersion)
	out = append(out, ct...)
	return out, nil
}

func openSealedIdentityBlob(path string, storageKey, data []byte) ([]byte, error) {
	if len(data) < 5 {
		return nil, errors.New("p2p: identity file too short")
	}
	if !bytes.Equal(data[:4], []byte(identitySealedMagic)) {
		return nil, errors.New("p2p: identity file is not sealed (expected MSID header); delete plaintext and recreate")
	}
	if data[4] != identitySealedVersion {
		return nil, fmt.Errorf("p2p: unsupported sealed identity version %d", data[4])
	}
	plain, err := decryptIdentity(storageKey, data[5:], identityAAD(path))
	if err != nil {
		if errors.Is(err, errWrongIdentityKey) {
			return nil, errors.New("p2p: wrong storage key for identity")
		}
		return nil, fmt.Errorf("p2p: open sealed identity: %w", err)
	}
	return plain, nil
}

var errWrongIdentityKey = errors.New("wrong storage key")

// encryptIdentity seals plaintext with AES-256-GCM. Ciphertext layout: nonce || sealed.
func encryptIdentity(key, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, len(nonce)+len(sealed))
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

func decryptIdentity(key, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns {
		return nil, errors.New("ciphertext too short")
	}
	nonce, sealed := ciphertext[:ns], ciphertext[ns:]
	plain, err := gcm.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, errWrongIdentityKey
	}
	return plain, nil
}
