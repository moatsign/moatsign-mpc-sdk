package p2p

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// LoadOrCreateIdentity loads a protobuf-encoded libp2p private key from path.
// If the file is missing, it generates an Ed25519 identity, writes it with mode
// 0600, and returns the new key and peer ID.
//
// Lab/compat only: production Host must use LoadOrCreateSealedIdentity (MSID +
// AES-256-GCM). Plaintext identity is not the production Host default path.
func LoadOrCreateIdentity(path string) (crypto.PrivKey, peer.ID, error) {
	if path == "" {
		return nil, "", errors.New("p2p: identity path required")
	}
	data, err := os.ReadFile(path)
	if err == nil {
		return identityFromBytes(data)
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
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, "", fmt.Errorf("p2p: create identity dir: %w", err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		return nil, "", fmt.Errorf("p2p: write identity: %w", err)
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("p2p: peer id: %w", err)
	}
	return priv, id, nil
}

// LoadIdentity loads an existing protobuf-encoded libp2p private key from path.
// Lab/compat only; production Host uses sealed identity files (see LoadOrCreateSealedIdentity).
func LoadIdentity(path string) (crypto.PrivKey, peer.ID, error) {
	if path == "" {
		return nil, "", errors.New("p2p: identity path required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("p2p: read identity: %w", err)
	}
	return identityFromBytes(data)
}

func identityFromBytes(data []byte) (crypto.PrivKey, peer.ID, error) {
	priv, err := crypto.UnmarshalPrivateKey(data)
	if err != nil {
		return nil, "", fmt.Errorf("p2p: unmarshal identity: %w", err)
	}
	if priv.Type() != crypto.Ed25519 {
		return nil, "", fmt.Errorf("p2p: identity must be Ed25519, got %s", priv.Type())
	}
	id, err := peer.IDFromPrivateKey(priv)
	if err != nil {
		return nil, "", fmt.Errorf("p2p: peer id: %w", err)
	}
	return priv, id, nil
}
