package chainplan_test

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/moatsign/moatsign-mpc-sdk/celestia"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/conflux"
	"github.com/moatsign/moatsign-mpc-sdk/filecoin"
)

func TestFilecoinOccupancyKeysConflictOnSameNonce(t *testing.T) {
	privBytes, _ := hex.DecodeString("e1808079c6734eff9a187c917455dc1b2c70385e13f1cd6cecc94978e57f7f76")
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()
	from, err := filecoin.F1AddressFromUncompressedPubkey(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	alt, _ := hex.DecodeString("0000000000000000000000000000000000000000000000000000000000000001")
	to, _ := filecoin.F1AddressFromUncompressedPubkey(secp256k1.PrivKeyFromBytes(alt).PubKey().SerializeUncompressed(), false)
	plan := filecoin.TypedPlanV1{
		Schema: filecoin.PlanSchemaName, SchemaVersion: filecoin.PlanSchemaVersion,
		FromAddress: from, ToAddress: to, Nonce: "7",
		ValueAttoFIL: "1", GasLimit: "1000000", GasFeeCapAttoFIL: "1", GasPremiumAttoFIL: "1",
		SigningPubKey: strings.ToUpper(hex.EncodeToString(pub)),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("filecoin")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyFilecoinAccount {
		t.Fatalf("occs=%v err=%v", occs, err)
	}
	plan2 := plan
	plan2.ValueAttoFIL = "2"
	body2, _ := json.Marshal(plan2)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs[0].Identity != occs2[0].Identity {
		t.Fatal("same from+nonce must collide")
	}
	plan3 := plan
	plan3.Nonce = "8"
	body3, _ := json.Marshal(plan3)
	occs3, _ := a.OccupancyKeys(body3)
	if occs[0].Identity == occs3[0].Identity {
		t.Fatal("different nonce must distinguish")
	}
}

func TestConfluxOccupancyKeysConflictOnSameNonce(t *testing.T) {
	privBytes, _ := hex.DecodeString("15aec8aed073713e8abe0191ef56328872dad9a77261e447c582905ced2ab899")
	key := secp256k1.PrivKeyFromBytes(privBytes)
	pub := key.PubKey().SerializeUncompressed()
	from, _ := conflux.AddressFromUncompressedPubkey(pub, true)
	toHex, _ := hex.DecodeString("1a2f80341409639ea6a35bbcab8299066109aa55")
	var to20 [20]byte
	copy(to20[:], toHex)
	to, _ := conflux.EncodeCIP37(to20, true)
	plan := conflux.TypedPlanV1{
		Schema: conflux.PlanSchemaName, SchemaVersion: conflux.PlanSchemaVersion,
		FromAddress: from, ToAddress: to, Nonce: "3",
		GasPriceDrip: "1", GasLimit: "21000", ValueDrip: "1", StorageLimit: "0",
		EpochHeight: "1", ChainID: "1", SigningPubKey: strings.ToUpper(hex.EncodeToString(pub)),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("conflux_core")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyConfluxAccount {
		t.Fatalf("occs=%v err=%v", occs, err)
	}
	plan2 := plan
	plan2.ValueDrip = "9"
	body2, _ := json.Marshal(plan2)
	occs2, _ := a.OccupancyKeys(body2)
	if occs[0].Identity != occs2[0].Identity {
		t.Fatal("same from+nonce must collide")
	}
}

func TestCelestiaOccupancyKeysDistinguishMemos(t *testing.T) {
	raw, _ := hex.DecodeString("e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35")
	key := secp256k1.PrivKeyFromBytes(raw)
	comp := key.PubKey().SerializeCompressed()
	from, err := celestia.AccAddressFromCompressed(comp)
	if err != nil {
		t.Fatal(err)
	}
	toKey, _ := secp256k1.GeneratePrivateKey()
	to, _ := celestia.AccAddressFromCompressed(toKey.PubKey().SerializeCompressed())
	plan := celestia.TransferPlan{
		ChainID: celestia.DefaultChainID, AccountNumber: "1", Sequence: "0",
		FromAddress: from, ToAddress: to, Amount: "1", Denom: celestia.NativeDenomUTIA,
		FeeAmount: "1", FeeDenom: celestia.NativeDenomUTIA, GasLimit: "200000",
		Memo: "memo-a", SigningPubKeyHex: strings.ToUpper(hex.EncodeToString(comp)),
	}
	body, _ := json.Marshal(plan)
	a, err := chainplan.Lookup("celestia")
	if err != nil {
		t.Fatal(err)
	}
	occs, err := a.OccupancyKeys(body)
	if err != nil || len(occs) != 1 || occs[0].Kind != chainplan.OccupancyCelestiaAccount {
		t.Fatalf("occs=%v err=%v", occs, err)
	}
	if !strings.Contains(occs[0].Identity, "#memo:memo-a") {
		t.Fatalf("identity=%s", occs[0].Identity)
	}
	plan2 := plan
	plan2.Memo = "memo-b"
	body2, _ := json.Marshal(plan2)
	occs2, err := a.OccupancyKeys(body2)
	if err != nil {
		t.Fatal(err)
	}
	if occs[0].Identity == occs2[0].Identity {
		t.Fatal("different memos must distinguish occupancy")
	}
	plan3 := plan
	plan3.Memo = ""
	body3, _ := json.Marshal(plan3)
	if _, err := a.OccupancyKeys(body3); err == nil {
		t.Fatal("missing memo must reject occupancy")
	}
}
