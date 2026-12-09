package chainplan_test

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/algorand"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/stellar"
	sdkton "github.com/moatsign/moatsign-mpc-sdk/ton"
)

func TestSharedMemoOccupancyAndBindNetwork(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	tonFrom, _ := sdkton.AddressFromPubKey(pub, sdkton.NetworkGlobalIDTestnet)
	tonPlan := sdkton.TransferPlan{
		NetworkGlobalID: sdkton.NetworkGlobalIDTestnet, FromAddress: tonFrom,
		ToAddress:     "0:1111111111111111111111111111111111111111111111111111111111111111",
		AmountNanoTON: 1, Seqno: 1, ValidUntil: 2_000_000_000, SendMode: sdkton.DefaultSendMode,
		Comment: "m1", SigningPubKeyHex: hex.EncodeToString(pub),
	}
	tonA, _ := chainplan.Lookup("ton")
	tonBody, _ := json.Marshal(tonPlan)
	if err := tonA.BindNetwork("", "", tonBody); err != nil {
		t.Fatal(err)
	}
	o1, _ := tonA.OccupancyKeys(tonBody)
	tonPlan.Comment = "m2"
	o2, _ := tonA.OccupancyKeys(mustJSON(t, tonPlan))
	if o1[0].Identity == o2[0].Identity {
		t.Fatal("ton memos must distinguish")
	}

	dstPub := ed25519.NewKeyFromSeed([]byte{
		1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
	}).Public().(ed25519.PublicKey)
	stellarDst, _ := stellar.AddressFromPubKey(dstPub)
	stellarSrc, _ := stellar.AddressFromPubKey(pub)
	stellarPlan := stellar.TransferPlan{
		Network: stellar.NetworkTestnet, SourceAccount: stellarSrc,
		Destination:   stellarDst,
		AmountStroops: "1", FeeStroops: "100", Sequence: "1", MaxTime: "2000000000",
		MemoType: stellar.MemoTypeID, MemoID: "1", SigningPubKeyHex: hex.EncodeToString(pub),
	}
	stellarA, _ := chainplan.Lookup("stellar")
	stellarBody, _ := json.Marshal(stellarPlan)
	if err := stellarA.BindNetwork("stellar-testnet", "", stellarBody); err != nil {
		t.Fatal(err)
	}
	if err := stellarA.BindNetwork("algorand-testnet", "", stellarBody); err == nil {
		t.Fatal("stellar must reject algorand host network")
	}
	so1, _ := stellarA.OccupancyKeys(stellarBody)
	stellarPlan.MemoID = "2"
	so2, _ := stellarA.OccupancyKeys(mustJSON(t, stellarPlan))
	if so1[0].Identity == so2[0].Identity {
		t.Fatal("stellar memo ids must distinguish")
	}

	algoRcvPub := ed25519.NewKeyFromSeed([]byte{
		2, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
		17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
	}).Public().(ed25519.PublicKey)
	algoSender, _ := algorand.AddressFromPubKey(pub)
	algoReceiver, _ := algorand.AddressFromPubKey(algoRcvPub)
	algoPlan := algorand.TransferPlan{
		Network: algorand.NetworkLocal, GenesisID: algorand.GenesisIDTestNet,
		GenesisHashB64: algorand.GenesisHashTestNetB64, Sender: algoSender,
		Receiver:    algoReceiver,
		AmountMicro: "1", FeeMicro: "1000", FirstValid: "1", LastValid: "100",
		Note: "n1", SigningPubKeyHex: hex.EncodeToString(pub),
	}
	algoA, _ := chainplan.Lookup("algorand")
	algoBody, _ := json.Marshal(algoPlan)
	if err := algoA.BindNetwork("algorand-local", "", algoBody); err != nil {
		t.Fatal(err)
	}
	if !algoA.Recognize(algoBody) {
		t.Fatal("local plan must be recognized")
	}
	if err := algoA.BindNetwork("stellar-testnet", "", algoBody); err == nil {
		t.Fatal("algorand must reject stellar host network")
	}
	mainnetPlan := algoPlan
	mainnetPlan.Network = algorand.NetworkMainnet
	mainnetPlan.GenesisID = algorand.GenesisIDMainNet
	mainnetPlan.GenesisHashB64 = algorand.GenesisHashMainNetB64
	mainnetBody := mustJSON(t, mainnetPlan)
	if !algoA.Recognize(mainnetBody) {
		t.Fatal("mainnet plan must be recognized")
	}
	if err := algoA.BindNetwork("algorand-mainnet", "", mainnetBody); err != nil {
		t.Fatal(err)
	}
	if err := algoA.BindNetwork("algorand_mainnet", "", mainnetBody); err != nil {
		t.Fatal(err)
	}
	if err := algoA.BindNetwork("algorand", "", algoBody); err != nil {
		t.Fatal(err)
	}
	if err := algoA.BindNetwork("algorand-testnet", "", mainnetBody); err == nil {
		t.Fatal("mainnet plan must not bind a testnet host")
	}
	if err := algoA.BindNetwork("algorand-local", "", mainnetBody); err == nil {
		t.Fatal("mainnet plan must not bind a local host")
	}
	if err := algoA.BindNetwork("algorand-mainnet", "", algoBody); err == nil {
		t.Fatal("local plan must not bind a mainnet host")
	}
	ao1, _ := algoA.OccupancyKeys(algoBody)
	algoPlan.Note = "n2"
	ao2, _ := algoA.OccupancyKeys(mustJSON(t, algoPlan))
	if ao1[0].Identity == ao2[0].Identity {
		t.Fatal("algorand notes must distinguish")
	}
	if !strings.Contains(ao1[0].Identity, "#note:n1") {
		t.Fatalf("identity=%s", ao1[0].Identity)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
