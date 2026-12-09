package chainplan_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/gagliardetto/solana-go"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	sdksol "github.com/moatsign/moatsign-mpc-sdk/solana"
	sdksui "github.com/moatsign/moatsign-mpc-sdk/sui"
)

func TestSolanaOccupancyKeysConflictOnSameFeePayer(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fee, err := sdksol.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	recipA := solana.NewWallet().PublicKey().String()
	recipB := solana.NewWallet().PublicKey().String()
	var bh solana.Hash
	for i := range bh {
		bh[i] = 3
	}
	plan := sdksol.TransferPlan{
		Network: sdksol.NetworkLocalnet, RecentBlockhash: bh.String(),
		FeePayerPubKey: fee, RecipientPubKey: recipA, Lamports: 1_000_000,
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("solana")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) < 1 || occs[0].Kind != chainplan.OccupancySolanaAccount {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	if occs[0].Network != sdksol.NetworkLocalnet {
		t.Fatalf("network=%q", occs[0].Network)
	}
	plan2 := plan
	plan2.RecipientPubKey = recipB
	plan2.Lamports = 2_000_000
	body2, _ := json.Marshal(plan2)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs[0].Identity != occs2[0].Identity || occs[0].Network != occs2[0].Network {
		t.Fatalf("same fee payer must collide: %+v vs %+v", occs[0], occs2[0])
	}
}

func TestSuiOccupancyKeysConflictOnSameGasObject(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := sdksui.AddressFromPubKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	gasID := "0x1111111111111111111111111111111111111111111111111111111111111111"
	plan := sdksui.TransferPlan{
		Network: sdksui.NetworkLocalnet, Sender: sender,
		Recipient: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1000", GasBudget: "2000000", GasPrice: "1000",
		GasObjectID: gasID, GasVersion: "7",
		GasDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("sui")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancySuiObject {
		t.Fatalf("occs=%+v err=%v", occs, err)
	}
	plan2 := plan
	plan2.Amount = "2000"
	plan2.GasVersion = "99"
	body2, _ := json.Marshal(plan2)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs[0].Identity != occs2[0].Identity {
		t.Fatalf("same gas object must collide across amount/version: %s vs %s", occs[0].Identity, occs2[0].Identity)
	}
}

func TestSolanaBindNetworkRejectsWrongNetwork(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	fee, _ := sdksol.AddressFromPubKey(pub)
	var bh solana.Hash
	for i := range bh {
		bh[i] = 5
	}
	plan := sdksol.TransferPlan{
		Network: sdksol.NetworkLocalnet, RecentBlockhash: bh.String(),
		FeePayerPubKey: fee, RecipientPubKey: solana.NewWallet().PublicKey().String(), Lamports: 1,
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("solana")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("solana-local", "", body); err != nil {
		t.Fatalf("alias solana-local→localnet should pass: %v", err)
	}
	if err := a.BindNetwork("mainnet", "", body); err == nil {
		t.Fatal("expected BindNetwork reject localnet vs mainnet")
	}
}

func TestSuiBindNetworkRejectsWrongNetwork(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sender, _ := sdksui.AddressFromPubKey(pub)
	plan := sdksui.TransferPlan{
		Network: sdksui.NetworkLocalnet, Sender: sender,
		Recipient: "0x00000000000000000000000000000000000000000000000000000000000000aa",
		Amount: "1000", GasBudget: "2000000", GasPrice: "1000",
		GasObjectID: "0x1111111111111111111111111111111111111111111111111111111111111111",
		GasVersion: "1", GasDigest: "2222222222222222222222222222222222222222222222222222222222222222",
		SigningPubKeyHex: hex.EncodeToString(pub),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("sui")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.BindNetwork("localnet", "", body); err != nil {
		t.Fatalf("match should pass: %v", err)
	}
	if err := a.BindNetwork("mainnet", "", body); err == nil {
		t.Fatal("expected BindNetwork reject localnet vs mainnet")
	}
}
