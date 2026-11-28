package tron_test

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
	"github.com/moatsign/moatsign-mpc-sdk/tron"
)

// Frozen vectors cross-checked against platform tron plan codec / gotron-sdk.
const (
	vectorOwner    = "TA4Y62o6YC2Zsck9rZVGTvqW1AQ7X9zTnj"
	vectorTo       = "TCzQCHgrFyhCGrbAFwRKhEoqqBo98pvECx"
	vectorRefBytes = "003a"
	vectorRefNum   = "12345"
	vectorRefHash  = "0001020304050607"
	vectorExpireMS = "1700000000000"
	vectorHex      = "0a02003a18b960220800010203040506074080d095ffbc315a67080112630a2d747970652e676f6f676c65617069732e636f6d2f70726f746f636f6c2e5472616e73666572436f6e747261637412320a15410102030405060708090a0b0c0d0e0f10111213141215412122232425262728292a2b2c2d2e2f30313233341887ad4b"
	vectorTxID     = "6c158b0c65a3325e00eab3e0fe4f2a4181e6f17d03348f822311cf7044033669"
)

func TestEncodeNativeTransferVector(t *testing.T) {
	plan := tron.TransferPlan{
		OwnerAddress:  vectorOwner,
		ToAddress:     vectorTo,
		AmountSun:     "1234567",
		RefBlockBytes: vectorRefBytes,
		RefBlockNum:   vectorRefNum,
		RefBlockHash:  vectorRefHash,
		ExpirationMS:  vectorExpireMS,
		PermissionID:  "0",
	}
	gotHex, err := tron.EncodeRawDataHex(plan)
	if err != nil {
		t.Fatalf("EncodeRawDataHex: %v", err)
	}
	if gotHex != vectorHex {
		t.Fatalf("raw_data_hex mismatch\n got %s\nwant %s", gotHex, vectorHex)
	}
	gotID, err := tron.TransactionID(plan)
	if err != nil {
		t.Fatalf("TransactionID: %v", err)
	}
	if gotID != vectorTxID {
		t.Fatalf("txID mismatch got %s want %s", gotID, vectorTxID)
	}
	prepared, err := tron.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if prepared.TxID != vectorTxID || len(prepared.Inputs) != 1 {
		t.Fatalf("prepared %+v", prepared)
	}
	sum := sha256.Sum256(mustDecode(t, vectorHex))
	if hex.EncodeToString(prepared.Inputs[0].Payload) != hex.EncodeToString(sum[:]) {
		t.Fatal("digest must equal sha256(raw_data)")
	}
}

func TestAssembleVerifyRoundTrip(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := mustAddr(t, key)
	toKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	to := mustAddr(t, toKey)

	plan := tron.TransferPlan{
		OwnerAddress:  owner,
		ToAddress:     to,
		AmountSun:     "1000000",
		RefBlockBytes: "00ab",
		RefBlockNum:   "171",
		RefBlockHash:  "1122334455667788",
		ExpirationMS:  "1800000000000",
		Path:          "0/0",
	}
	prepared, err := tron.Prepare(plan)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	raw, err := tron.Assemble(plan, []tron.Signature{{InputID: prepared.Inputs[0].InputID, Sig: sig}})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := tron.VerifySigned(raw, plan); err != nil {
		t.Fatalf("VerifySigned: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["txID"] != prepared.TxID {
		t.Fatalf("assembled txID %v want %s", payload["txID"], prepared.TxID)
	}

	// Tamper recipient after authorization → Assemble path rejects via VerifySigned.
	bad := plan
	bad.ToAddress = owner
	if err := tron.VerifySigned(raw, bad); err == nil {
		t.Fatal("expected reject on recipient swap")
	}
}

func TestAddressFromUncompressed(t *testing.T) {
	// Known faucet key from tron-docker private_net demo config.
	priv, err := crypto.HexToECDSA("da146374a75310b9666e834ee4ad0866d6f4035967bfc76217c5a495fff9f0d0")
	if err != nil {
		t.Fatal(err)
	}
	pub := crypto.FromECDSAPub(&priv.PublicKey)
	addr, err := tron.AddressFromUncompressed(pub)
	if err != nil {
		t.Fatal(err)
	}
	if addr != "TPL66VK2gCXNCD7EJg9pgJRfqcRazjhUZY" {
		t.Fatalf("got %s", addr)
	}
}

func mustAddr(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	addr, err := tron.AddressFromUncompressed(crypto.FromECDSAPub(&key.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func mustDecode(t *testing.T, h string) []byte {
	t.Helper()
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRejectHighS(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	owner := mustAddr(t, key)
	toKey, _ := crypto.GenerateKey()
	to := mustAddr(t, toKey)
	plan := tron.TransferPlan{
		OwnerAddress: owner, ToAddress: to, AmountSun: "1",
		RefBlockBytes: "0001", RefBlockNum: "1", RefBlockHash: "0102030405060708",
		ExpirationMS: "1700000000000",
	}
	prepared, err := tron.Prepare(plan)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := crypto.Sign(prepared.Inputs[0].Payload, key)
	if err != nil {
		t.Fatal(err)
	}
	// Force high-S by using n - s when possible.
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	s := new(big.Int).SetBytes(sig[32:64])
	s.Sub(n, s)
	copy(sig[32:64], pad32(s.Bytes()))
	if _, err := tron.Assemble(plan, []tron.Signature{{InputID: "0", Sig: sig}}); err == nil {
		t.Fatal("expected high-S reject")
	}
}

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}
