package algorand_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"testing"

	sdka "github.com/moatsign/moatsign-mpc-sdk/algorand"
)

func testPlan(t *testing.T) (ed25519.PrivateKey, sdka.TransferPlan) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 5)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	snd, err := sdka.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	rcvSeed := make([]byte, ed25519.SeedSize)
	for i := range rcvSeed {
		rcvSeed[i] = byte(i + 11)
	}
	rcv, err := sdka.AddressFromPubKey(ed25519.NewKeyFromSeed(rcvSeed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	plan := sdka.TransferPlan{
		Network:          sdka.NetworkTestnet,
		GenesisID:        sdka.GenesisIDTestNet,
		GenesisHashB64:   sdka.GenesisHashTestNetB64,
		Sender:           snd,
		Receiver:         rcv,
		AmountMicro:      "1000000",
		FeeMicro:         "1000",
		FirstValid:       "100",
		LastValid:        "200",
		Note:             "shared-memo-route",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	return priv, plan
}

func TestPrepareAssembleVerifySingleKey(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := sdka.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if len(prepared.Inputs) != 1 || len(prepared.Inputs[0].Payload) == 0 {
		t.Fatalf("payload: %+v", prepared.Inputs)
	}
	if prepared.Inputs[0].PayloadKind != sdka.PayloadMessage {
		t.Fatalf("kind=%s", prepared.Inputs[0].PayloadKind)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := sdka.Assemble(plan, []sdka.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := sdka.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
}

func TestPrepareAllowsEmptyNote(t *testing.T) {
	priv, plan := testPlan(t)
	plan.Note = ""
	prepared, err := sdka.Prepare(plan)
	if err != nil {
		t.Fatalf("empty note should be allowed for withdrawal: %v", err)
	}
	// Canonical encoding must omit empty note (algod rejects bin(0) note).
	if bytes.Contains(prepared.TxnMsgpack, []byte("note")) {
		t.Fatalf("empty note must be omitted from txn msgpack: %x", prepared.TxnMsgpack)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := sdka.Assemble(plan, []sdka.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble empty note: %v", err)
	}
	if err := sdka.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned empty note: %v", err)
	}
}

func TestPrepareMainnetGenesis(t *testing.T) {
	_, plan := testPlan(t)
	plan.Network = sdka.NetworkMainnet
	plan.GenesisID = sdka.GenesisIDMainNet
	plan.GenesisHashB64 = sdka.GenesisHashMainNetB64
	prepared, err := sdka.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(prepared.TxnMsgpack, []byte(sdka.GenesisIDMainNet)) {
		t.Fatalf("msgpack missing %s: %x", sdka.GenesisIDMainNet, prepared.TxnMsgpack)
	}
	raw, err := base64.StdEncoding.DecodeString(sdka.GenesisHashMainNetB64)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(prepared.TxnMsgpack, raw) {
		t.Fatal("msgpack missing mainnet genesis hash")
	}
}

func TestPrepareRejectsGenesisMismatch(t *testing.T) {
	_, plan := testPlan(t)
	plan.Network = sdka.NetworkMainnet
	if _, err := sdka.Prepare(plan); err == nil {
		t.Fatal("mainnet label with testnet genesis must fail")
	}
	plan.Network = sdka.NetworkTestnet
	plan.GenesisID = sdka.GenesisIDMainNet
	plan.GenesisHashB64 = sdka.GenesisHashMainNetB64
	if _, err := sdka.Prepare(plan); err == nil {
		t.Fatal("testnet label with mainnet genesis must fail")
	}
}
