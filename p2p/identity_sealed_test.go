package p2p_test

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"

	"github.com/moatsign/moatsign-mpc-sdk/p2p"
)

func TestSealedIdentityRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coord.id")
	key := bytes.Repeat([]byte{0x11}, 32)

	priv1, id1, err := p2p.LoadOrCreateSealedIdentity(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if priv1 == nil || id1 == "" {
		t.Fatal("expected key and peer id")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 4 || string(raw[:4]) != "MSID" {
		t.Fatalf("on-disk magic = %q, want MSID", raw[:min(4, len(raw))])
	}
	if _, err := crypto.UnmarshalPrivateKey(raw); err == nil {
		t.Fatal("sealed file must not unmarshal as plaintext protobuf")
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode = %o, want 0600", fi.Mode().Perm())
	}

	priv2, id2, err := p2p.LoadOrCreateSealedIdentity(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if id2 != id1 {
		t.Fatalf("reload peer id %s != %s", id2, id1)
	}
	if !priv1.Equals(priv2) {
		t.Fatal("reloaded private key mismatch")
	}
}

func TestSealedIdentityWrongKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coord.id")
	key := bytes.Repeat([]byte{0x22}, 32)
	if _, _, err := p2p.LoadOrCreateSealedIdentity(path, key); err != nil {
		t.Fatal(err)
	}
	wrong := bytes.Repeat([]byte{0x33}, 32)
	_, _, err := p2p.LoadOrCreateSealedIdentity(path, wrong)
	if err == nil {
		t.Fatal("wrong storage key must fail")
	}
}

func TestSealedIdentityRejectsPlaintext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coord.id")
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p2p.RejectPlaintextIdentity(path); err == nil {
		t.Fatal("RejectPlaintextIdentity must fail on plaintext")
	}
	key := bytes.Repeat([]byte{0x44}, 32)
	_, _, err = p2p.LoadOrCreateSealedIdentity(path, key)
	if err == nil {
		t.Fatal("plaintext identity must be rejected")
	}
	missing := filepath.Join(dir, "missing.id")
	if err := p2p.RejectPlaintextIdentity(missing); err != nil {
		t.Fatalf("missing file must be OK: %v", err)
	}
}

func TestSealedIdentityKeyLength(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coord.id")
	_, _, err := p2p.LoadOrCreateSealedIdentity(path, []byte("short"))
	if err == nil {
		t.Fatal("non-32-byte key must fail")
	}
}
