package mpcsdk_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
	"github.com/moatsign/moatsign-mpc-sdk/internal/hd"
)

// vectorSeed is the BIP-32 test vector I seed; account is m/44'/60'/0'.
const vectorSeedHex = "000102030405060708090a0b0c0d0e0f"

func vectorAccount(t *testing.T) (parentPub, chainCode []byte) {
	t.Helper()
	seed, err := hex.DecodeString(vectorSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	return accountNode(t, seed, []uint32{44, 60, 0})
}

func TestDerivePublicBTCRegtestNotEVMAddress(t *testing.T) {
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "btc", Network: "regtest",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(got.Address, "0x") {
		t.Fatalf("btc/regtest must not be EVM hex, got %s", got.Address)
	}
	if !strings.HasPrefix(got.Address, "bcrt1") {
		t.Fatalf("btc/regtest want bcrt1 prefix, got %s", got.Address)
	}
	ad, err := chainplan.Lookup("btc")
	if err != nil {
		t.Fatal(err)
	}
	want, err := ad.Address(got.PublicKey, "regtest")
	if err != nil {
		t.Fatal(err)
	}
	if got.Address != want {
		t.Fatalf("address mismatch sdk=%s adapter=%s", got.Address, want)
	}
}

func TestDerivePublicCrossChainVectors(t *testing.T) {
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	// Independent expected addresses from chainplan adapters (same child pubkey).
	childHD, err := hd.DerivePublic(parent, chain, "0/0")
	if err != nil {
		t.Fatal(err)
	}

	type caseSpec struct {
		profile string
		network string
		prefix  string // optional bech32 / format hint
	}
	pass := []caseSpec{
		{"evm", "anvil", "0x"},
		{"ethereum", "mainnet", "0x"},
		{"btc", "regtest", "bcrt1"},
		{"bitcoin", "mainnet", "bc1"},
		{"btc", "testnet", "tb1"},
		{"ltc", "regtest", "rltc1"},
		{"tron", "mainnet", "T"},
		{"xrp", "mainnet", "r"},
		{"cosmos", "cosmoshub-4", "cosmos"},
	}
	for _, tc := range pass {
		tc := tc
		t.Run(tc.profile+"/"+tc.network, func(t *testing.T) {
			got, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
				ParentPub: parent, ChainCode: chain, Path: "0/0",
				Profile: tc.profile, Network: tc.network,
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got.Address, tc.prefix) {
				t.Fatalf("address %q want prefix %q", got.Address, tc.prefix)
			}
			ad, err := chainplan.Lookup(tc.profile)
			if err != nil {
				t.Fatal(err)
			}
			want, err := ad.Address(childHD.Uncompressed, tc.network)
			if err != nil {
				t.Fatal(err)
			}
			if !ad.AddressesEqual(got.Address, want, tc.network) {
				t.Fatalf("sdk=%s adapter=%s", got.Address, want)
			}
			if got.Profile != ad.Name() {
				t.Fatalf("profile %q want %q", got.Profile, ad.Name())
			}
		})
	}
}

func TestDerivePublicUnsupportedProfile(t *testing.T) {
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "not-a-wallet-profile", Network: "mainnet",
	})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
}

func TestDerivePublicSharedMemoFROSTStillNotDerivable(t *testing.T) {
	// ton/stellar/algorand/hedera remain shared_memo — not path HD.
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, prof := range []string{"ton", "stellar", "algorand", "hedera"} {
		_, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
			ParentPub: parent, ChainCode: chain, Path: "0/0",
			Profile: prof, Network: "testnet",
		})
		if !errors.Is(err, mpcsdk.ErrNotDerivable) {
			t.Fatalf("%s: got %v want ErrNotDerivable", prof, err)
		}
	}
}

func TestDerivePublicInvalidBTCNetwork(t *testing.T) {
	parent, chain := vectorAccount(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentPub: parent, ChainCode: chain, Path: "0/0",
		Profile: "btc", Network: "not-a-bitcoin-network",
	})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("got %v", err)
	}
}
