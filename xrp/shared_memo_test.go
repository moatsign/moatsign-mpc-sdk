package xrp_test

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/xrp"
)

func TestPrepareRejectsMissingDestinationTag(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	account, err := xrp.ClassicAddressFromCompressedPubkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	destPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dest, err := xrp.ClassicAddressFromCompressedPubkey(destPriv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	plan := xrp.PaymentPlan{
		Network:            xrp.NetworkStandalone,
		Account:            account,
		Destination:        dest,
		AmountDrops:        1_000_000,
		FeeDrops:           12,
		Sequence:           1,
		LastLedgerSequence: 100,
		DestinationTag:     nil,
		SigningPubKeyHex:   hex.EncodeToString(pub),
	}
	if _, err := xrp.Prepare(plan); err == nil || !strings.Contains(err.Error(), "destinationTag required") {
		t.Fatalf("want destinationTag required, got %v", err)
	}
	a, err := chainplan.Lookup("xrpl")
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Prepare(body); err == nil {
		t.Fatal("chainplan Prepare must reject missing destinationTag")
	}
	if _, err := a.OccupancyKeys(body); err == nil {
		t.Fatal("OccupancyKeys must reject missing destinationTag")
	}
}

func TestOccupancyKeysDistinguishDestinationTags(t *testing.T) {
	tag1, tag2 := uint32(1001), uint32(1002)
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	acct, err := xrp.ClassicAddressFromCompressedPubkey(priv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	plan1 := xrp.PaymentPlan{
		Network: xrp.NetworkStandalone, Account: acct, DestinationTag: &tag1,
	}
	plan2 := plan1
	plan2.DestinationTag = &tag2
	a, err := chainplan.Lookup("xrp")
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := json.Marshal(plan1)
	b2, _ := json.Marshal(plan2)
	o1, err := a.OccupancyKeys(b1)
	if err != nil {
		t.Fatal(err)
	}
	o2, err := a.OccupancyKeys(b2)
	if err != nil {
		t.Fatal(err)
	}
	if o1[0].Identity == o2[0].Identity {
		t.Fatalf("different tags must yield different occupancy: %s", o1[0].Identity)
	}
	if !strings.Contains(o1[0].Identity, "destination_tag:1001") {
		t.Fatalf("identity=%s", o1[0].Identity)
	}
	k1, err := chainplan.EncodeOccupancyKeys(o1)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := chainplan.EncodeOccupancyKeys(o2)
	if err != nil {
		t.Fatal(err)
	}
	if string(k1[0]) == string(k2[0]) {
		t.Fatal("encoded keys must differ across tags")
	}
}

func TestAssembleVerifyPreservesDestinationTag(t *testing.T) {
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PubKey().SerializeCompressed()
	account, err := xrp.ClassicAddressFromCompressedPubkey(pub)
	if err != nil {
		t.Fatal(err)
	}
	destPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	dest, err := xrp.ClassicAddressFromCompressedPubkey(destPriv.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	tag := uint32(777)
	plan := xrp.PaymentPlan{
		Network:            xrp.NetworkStandalone,
		Account:            account,
		Destination:        dest,
		AmountDrops:        1_000_000,
		FeeDrops:           12,
		Sequence:           1,
		LastLedgerSequence: 100,
		DestinationTag:     &tag,
		SigningPubKeyHex:   hex.EncodeToString(pub),
	}
	prepared, err := xrp.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.DestinationTag == nil || *prepared.DestinationTag != tag {
		t.Fatalf("prepared tag=%v", prepared.DestinationTag)
	}
	sig := ecdsa.Sign(priv, prepared.Inputs[0].Payload)
	r, s := sig.R(), sig.S()
	var rBytes, sBytes [32]byte
	r.PutBytesUnchecked(rBytes[:])
	s.PutBytesUnchecked(sBytes[:])
	sig65 := make([]byte, 65)
	copy(sig65[:32], rBytes[:])
	copy(sig65[32:64], sBytes[:])
	blob, err := xrp.Assemble(plan, []xrp.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig65}})
	if err != nil {
		t.Fatal(err)
	}
	if err := xrp.VerifySigned(blob, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	bad := plan
	other := uint32(778)
	bad.DestinationTag = &other
	if err := xrp.VerifySigned(blob, bad); err == nil {
		t.Fatal("expected VerifySigned fail on tag rewrite")
	}
}
