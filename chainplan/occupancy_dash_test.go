package chainplan_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/dash"
)

func TestDashOccupancyKeysConflictOnSameOutpoint(t *testing.T) {
	priv, _ := btcec.NewPrivateKey()
	pub := priv.PubKey().SerializeCompressed()
	addr, err := dash.P2PKHAddressFromCompressedPubkey(pub, true)
	if err != nil {
		t.Fatal(err)
	}
	changePriv, _ := btcec.NewPrivateKey()
	change, _ := dash.P2PKHAddressFromCompressedPubkey(changePriv.PubKey().SerializeCompressed(), true)
	recipPriv, _ := btcec.NewPrivateKey()
	recip, _ := dash.P2PKHAddressFromCompressedPubkey(recipPriv.PubKey().SerializeCompressed(), true)
	txid := sha256.Sum256([]byte("dash-occ"))
	plan := dash.TransferPlan{
		Network: dash.NetworkTestnet,
		Inputs: []dash.Input{
			{TxID: hex.EncodeToString(txid[:]), Vout: 0, ValueSats: 100_000, SourceAddress: addr, PubKeyCompressedHex: hex.EncodeToString(pub)},
		},
		RecipientAddress: recip, TargetSats: 50_000, ChangeAddress: change, ChangeSats: 40_000, FeeSats: 10_000,
	}
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	a, err := chainplan.Lookup("dash")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 {
		t.Fatalf("occs=%v err=%v", occs, err)
	}
	if occs[0].Kind != chainplan.OccupancyDashOutpoint {
		t.Fatalf("kind=%s", occs[0].Kind)
	}
	// Same outpoint different plan amounts still same occupancy identity.
	plan.TargetSats = 40_000
	plan.ChangeSats = 50_000
	body2, _ := json.Marshal(plan)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs2[0].Identity != occs[0].Identity {
		t.Fatalf("identity drift %q vs %q", occs[0].Identity, occs2[0].Identity)
	}
}
