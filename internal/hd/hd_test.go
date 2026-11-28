package hd_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"

	"github.com/moatsign/moatsign-mpc-sdk/internal/hd"
)

const (
	vectorSeed    = "000102030405060708090a0b0c0d0e0f"
	vectorAddress = "0x022b971dff0c43305e691ded7a14367af19d6407"
	vectorPub     = "04844a5d329470697de9926c9c98839ea33b6dd9507a896194ae2b91d71faa16d64b9c486b7a6395543027bc6e8c99e1967fb41718e1ab1ef66585c5c55470ca1d"
)

func TestVectorAccountSuffix(t *testing.T) {
	parent, chain := accountNode(t, vectorSeed, []uint32{44, 60, 0})
	child, err := hd.DerivePublic(parent, chain, "0/0")
	if err != nil {
		t.Fatal(err)
	}
	wantPub := mustHex(t, vectorPub)
	if !bytes.Equal(child.Uncompressed, wantPub) {
		t.Fatalf("pubkey\n got %x\nwant %x", child.Uncompressed, wantPub)
	}
	if child.Address != vectorAddress {
		t.Fatalf("address %s", child.Address)
	}
	viaLib := deriveHD(t, parent, chain, 0, 1)
	got, err := hd.DerivePublic(parent, chain, "0/1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Uncompressed, viaLib) {
		t.Fatalf("0/1 drifted from hdkeychain")
	}
	if bytes.Equal(got.Uncompressed, child.Uncompressed) {
		t.Fatal("0/0 and 0/1 are the same key")
	}
}

func accountNode(t *testing.T, seedHex string, hardened []uint32) (pub, chain []byte) {
	t.Helper()
	seed := mustHex(t, seedHex)
	node, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range hardened {
		node, err = node.Derive(i + hdkeychain.HardenedKeyStart)
		if err != nil {
			t.Fatal(err)
		}
	}
	pubNode, err := node.Neuter()
	if err != nil {
		t.Fatal(err)
	}
	return splitXpub(t, pubNode.String())
}

func deriveHD(t *testing.T, parentUncompressed, chain []byte, change, index uint32) []byte {
	t.Helper()
	comp := compress(parentUncompressed)
	ext := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:],
		comp,
		chain,
		[]byte{0, 0, 0, 0},
		0,
		0,
		false,
	)
	var err error
	ext, err = ext.Derive(change)
	if err != nil {
		t.Fatal(err)
	}
	ext, err = ext.Derive(index)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ext.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	return ec.SerializeUncompressed()
}

func compress(uncompressed []byte) []byte {
	out := make([]byte, 33)
	if uncompressed[64]&1 == 1 {
		out[0] = 3
	} else {
		out[0] = 2
	}
	copy(out[1:], uncompressed[1:33])
	return out
}

func splitXpub(t *testing.T, xpub string) (pub, chain []byte) {
	t.Helper()
	raw := base58.Decode(xpub)
	if len(raw) < 78 {
		t.Fatalf("xpub len %d", len(raw))
	}
	chain = append([]byte(nil), raw[13:45]...)
	comp := append([]byte(nil), raw[45:78]...)
	ext := hdkeychain.NewExtendedKey(
		chaincfg.MainNetParams.HDPublicKeyID[:],
		comp,
		chain,
		[]byte{0, 0, 0, 0},
		0,
		0,
		false,
	)
	ec, err := ext.ECPubKey()
	if err != nil {
		t.Fatal(err)
	}
	return ec.SerializeUncompressed(), chain
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
