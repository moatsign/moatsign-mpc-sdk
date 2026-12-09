package hedera_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	sdkh "github.com/moatsign/moatsign-mpc-sdk/hedera"
)

func fixedKey(t *testing.T, seedByte byte) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func testPlan(t *testing.T) (ed25519.PrivateKey, sdkh.TransferPlan) {
	t.Helper()
	priv := fixedKey(t, 1)
	pub := priv.Public().(ed25519.PublicKey)
	payer, err := sdkh.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return priv, sdkh.TransferPlan{
		Network:              sdkh.NetworkTestnet,
		Payer:                payer,
		From:                 payer,
		To:                   "0.0.98",
		AmountTinybars:       "100000",
		MaxFeeTinybars:       "200000",
		NodeAccountID:        "0.0.3",
		ValidStartSeconds:    "1700000000",
		ValidStartNanos:      "0",
		ValidDurationSeconds: "120",
		Memo:                 "dec-e.memo_1",
		SigningPubKeyHex:     hex.EncodeToString(pub),
	}
}

func TestAddressVectorRFC8032(t *testing.T) {
	pub, err := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	if err != nil {
		t.Fatal(err)
	}
	got, err := sdkh.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	const want = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	if got != want {
		t.Fatalf("alias %s", got)
	}
	if err := sdkh.ValidateAlias(got); err != nil {
		t.Fatal(err)
	}
	if sdkh.NormalizeAlias("0x"+want) != want {
		t.Fatal("normalize 0x prefix")
	}
	if err := sdkh.ValidateAlias("0.0.98"); err == nil {
		t.Fatal("numeric account id must not pass as alias")
	}
	if err := sdkh.ValidateAccountID("0.0.98"); err != nil {
		t.Fatal(err)
	}
	if err := sdkh.ValidateAccountID("0.0.098"); err == nil {
		t.Fatal("leading zero account id")
	}
	if _, err := sdkh.AddressFromPubKey(pub[:31]); err == nil {
		t.Fatal("short key")
	}
}

func TestMemoCharset(t *testing.T) {
	ok, err := sdkh.NormalizeMemoText("  dec-e.memo_1:route/a  ")
	if err != nil || ok != "dec-e.memo_1:route/a" {
		t.Fatalf("normalize: %q %v", ok, err)
	}
	if _, err := sdkh.NormalizeMemoText("   "); err == nil {
		t.Fatal("empty memo")
	}
	if _, err := sdkh.NormalizeMemoText("has space"); err == nil {
		t.Fatal("space")
	}
	if _, err := sdkh.NormalizeMemoText("bad#tag"); err == nil {
		t.Fatal("hash")
	}
	long := make([]byte, sdkh.MemoTextMaxLen+1)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := sdkh.NormalizeMemoText(string(long)); err == nil {
		t.Fatal("too long")
	}
	exact := make([]byte, sdkh.MemoTextMaxLen)
	for i := range exact {
		exact[i] = 'b'
	}
	if _, err := sdkh.NormalizeMemoText(string(exact)); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareDigestStable(t *testing.T) {
	_, plan := testPlan(t)
	a, err := sdkh.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sdkh.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.ToSign, b.ToSign) {
		t.Fatal("digest unstable")
	}
	if len(a.Inputs) != 1 || !bytes.Equal(a.Inputs[0].Payload, a.ToSign) {
		t.Fatal("payload")
	}
	if a.Inputs[0].PayloadKind != sdkh.PayloadMessage || a.Inputs[0].Scheme != sdkh.SchemeEd25519 {
		t.Fatalf("input %+v", a.Inputs[0])
	}
	sum := hex.EncodeToString(a.ToSign)
	const wantPrefix = "0a" // TransactionBody.transactionID
	if len(a.ToSign) < 2 || sum[:2] != wantPrefix {
		t.Fatalf("body prefix %x", a.ToSign[:min(8, len(a.ToSign))])
	}
	// Pinned SHA-256 of bodyBytes for the fixed plan in testPlan.
	const wantSHA = "98e351a78e6240564dd3c5e5105250c07ea40ee0a04b3f1abb177aee04fd54bf"
	got := sha256Hex(a.ToSign)
	if got != wantSHA {
		t.Fatalf("body sha256 %s", got)
	}
	other := plan
	other.Memo = "dec-e.memo_2"
	c, err := sdkh.Prepare(other)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a.ToSign, c.ToSign) {
		t.Fatal("memo must change bodyBytes")
	}
}

func TestPrepareRejects(t *testing.T) {
	_, plan := testPlan(t)
	cases := []struct {
		name string
		mut  func(*sdkh.TransferPlan)
	}{
		{"unknown network", func(p *sdkh.TransferPlan) { p.Network = "hedera-previewnet" }},
		{"empty memo", func(p *sdkh.TransferPlan) { p.Memo = "" }},
		{"unnormalized memo", func(p *sdkh.TransferPlan) { p.Memo = "  dec-e.memo_1" }},
		{"payer account id", func(p *sdkh.TransferPlan) { p.Payer = "0.0.1001"; p.From = "0.0.1001" }},
		{"from differs", func(p *sdkh.TransferPlan) {
			p.From = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
		}},
		{"bad node", func(p *sdkh.TransferPlan) { p.NodeAccountID = "0.0" }},
		{"duration", func(p *sdkh.TransferPlan) { p.ValidDurationSeconds = "181" }},
		{"zero amount", func(p *sdkh.TransferPlan) { p.AmountTinybars = "0" }},
		{"self alias", func(p *sdkh.TransferPlan) { p.To = p.Payer }},
	}
	for _, tc := range cases {
		p := plan
		tc.mut(&p)
		if _, err := sdkh.Prepare(p); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func TestPrepareMainnetBodyMatchesTestnet(t *testing.T) {
	_, plan := testPlan(t)
	testnet, err := sdkh.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.Network = sdkh.NetworkMainnet
	mainnet, err := sdkh.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(testnet.ToSign, mainnet.ToSign) {
		t.Fatal("TransactionBody must not embed a ledger id")
	}
}

func TestAssembleVerifySingleKey(t *testing.T) {
	priv, plan := testPlan(t)
	prepared, err := sdkh.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, prepared.ToSign)
	raw, err := sdkh.Assemble(plan, []sdkh.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := sdkh.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	bad := plan
	bad.Memo = "tampered"
	if err := sdkh.VerifySigned(raw, bad); err == nil {
		t.Fatal("expected memo mismatch")
	}
	if _, err := sdkh.Assemble(plan, []sdkh.Signature{{InputID: "0", Sig: bytes.Repeat([]byte{1}, 64)}}); err == nil {
		t.Fatal("expected bad signature")
	}
}

func TestAssembleAliasCounterparty(t *testing.T) {
	priv, plan := testPlan(t)
	rcv := fixedKey(t, 9).Public().(ed25519.PublicKey)
	to, err := sdkh.AddressFromPubKey(rcv)
	if err != nil {
		t.Fatal(err)
	}
	plan.To = to
	prepared, err := sdkh.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, prepared.ToSign)
	raw, err := sdkh.Assemble(plan, []sdkh.Signature{{InputID: "0", Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	if err := sdkh.VerifySigned(raw, plan); err != nil {
		t.Fatal(err)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
