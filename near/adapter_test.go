package near_test

import (
	"crypto/ed25519"
	"encoding/json"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/near"
)

func katPlan() near.TransferPlan {
	return near.TransferPlan{
		Network:       near.NetworkLocal,
		Schema:        near.PlanSchemaName,
		SchemaVersion: near.PlanSchemaVersion,
		SignerID:      "8a875fff1eb38451577acd5afee405456568dd7c89e090863a0557bc7af49f17",
		ReceiverID:    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
		PublicKey:     "ed25519:AKkzLhjhyFtM9j7WAhbaqYpFe49cXeJBg2kzLRC2PnNa",
		Nonce:         "1",
		BlockHash:     "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi",
		AmountYocto:   "1000000000000000000000000",
		Gas:           "0",
	}
}

func TestPrepareAssembleVerifyMatchesSignerDispatch(t *testing.T) {
	plan := katPlan()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x06
	}
	priv := ed25519.NewKeyFromSeed(seed)

	prepared, err := near.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	if len(prepared.Inputs) != 1 || prepared.Inputs[0].PayloadKind != near.PayloadDigest {
		t.Fatalf("prepared=%+v", prepared)
	}
	sig := ed25519.Sign(priv, prepared.Inputs[0].Payload)
	raw, err := near.Assemble(plan, []near.Signature{{InputID: near.NativeInputID, Sig: sig}})
	if err != nil {
		t.Fatal(err)
	}
	var wire near.SignedTxWire
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	const wantHash = "6UUJ2T24QHTebSAncKZA8Zzp5en3GRFH7iu69U2K4CDt"
	if wire.TxHash != wantHash {
		t.Fatalf("tx_hash %s want %s", wire.TxHash, wantHash)
	}
	if err := near.VerifySigned(raw, plan); err != nil {
		t.Fatal(err)
	}
}

func TestValidatePlanRejectsWrongNetwork(t *testing.T) {
	plan := katPlan()
	plan.Network = "aptos-local"
	if _, err := near.Prepare(plan); err == nil {
		t.Fatal("expected network rejection")
	}
}

func TestValidatePlanRejectsEmpty(t *testing.T) {
	if _, err := near.Prepare(near.TransferPlan{}); err == nil {
		t.Fatal("expected empty plan rejection")
	}
}
