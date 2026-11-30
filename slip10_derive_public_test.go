package mpcsdk_test

import (
	"context"
	"encoding/hex"
	"testing"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/slip10mpc"
)

// Signer multi-family vector seed (02 derive_vectors_test.go).
const slip10VectorSeedHex = "000102030405060708090a0b0c0d0e0f"

type slip10Vector struct {
	profile string
	network string
	path    string
	path2   string // second distinct path for ≥2 path evidence
	pubHex  string
	address string
}

func slip10Goldens() []slip10Vector {
	return []slip10Vector{
		{
			profile: "solana", network: "localnet",
			path: "m/44'/501'/0'/0'/0'", path2: "m/44'/501'/0'/0'/1'",
			pubHex:  "dbf979ce78618cc093620314ab22f70a73d379e7cc9fc43f2e157340d20a2a40",
			address: "FogvZaciRd1Sev47LVCdu3HPbwq35xDHRxoWLBA6o8vb",
		},
		{
			profile: "sui", network: "localnet",
			path: "m/44'/784'/0'/0'/0'", path2: "m/44'/784'/0'/0'/1'",
			pubHex:  "556ce0bee5072a0cebfe4099ad08177e6744b1db078284c24afbcf76b5a76519",
			address: "0xef4d6980bf2af8bfa9f0f89429f63fab57c84d2a5306008798b84da92388b321",
		},
		{
			profile: "aptos", network: "aptos-local",
			path: "m/44'/637'/0'/0'/0'", path2: "m/44'/637'/0'/0'/1'",
			pubHex:  "03a967e7e970637bc2d62ccf14c5b1d88333d027f336f4e50ed3a633517e06c3",
			address: "0xd582e21b3beb83f194e3b67760bfba8d728ba0f591f322efc33d2c5fda527863",
		},
		{
			profile: "movement", network: "movement-local",
			path: "m/44'/637'/0'/0'/0'", path2: "m/44'/637'/0'/0'/1'",
			pubHex:  "03a967e7e970637bc2d62ccf14c5b1d88333d027f336f4e50ed3a633517e06c3",
			address: "0xd582e21b3beb83f194e3b67760bfba8d728ba0f591f322efc33d2c5fda527863",
		},
		{
			profile: "near", network: "near-local",
			path: "m/44'/397'/0'", path2: "m/44'/397'/1'",
			pubHex:  "e0490dbeace67bbf25c9510eca419398c39e012c3d6b2741f50cf7e4051f7bf7",
			address: "e0490dbeace67bbf25c9510eca419398c39e012c3d6b2741f50cf7e4051f7bf7",
		},
	}
}

func mustSlip10Shares(t *testing.T) []mpcsdk.Slip10RootShare {
	t.Helper()
	seed, err := hex.DecodeString(slip10VectorSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := slip10mpc.SplitRootFromSeed(seed, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]mpcsdk.Slip10RootShare, len(shares))
	for i, s := range shares {
		out[i] = mpcsdk.Slip10RootShare{Index: s.Index, Data: append([]byte(nil), s.Data...)}
	}
	return out
}

func TestDerivePublicSlip10SignerGoldens(t *testing.T) {
	shares := mustSlip10Shares(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "p3-e2"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	for _, tc := range slip10Goldens() {
		tc := tc
		t.Run(tc.profile+"/golden", func(t *testing.T) {
			got, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
				Path:                  tc.path,
				Profile:               tc.profile,
				Network:               tc.network,
				Slip10RootShares:      shares,
				Slip10Threshold:       2,
				Slip10DeriveSessionID: "kat-" + tc.profile,
			})
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got.PublicKey) != tc.pubHex {
				t.Fatalf("pubkey got %x want %s", got.PublicKey, tc.pubHex)
			}
			if got.Address != tc.address {
				t.Fatalf("address got %s want %s", got.Address, tc.address)
			}
		})
		t.Run(tc.profile+"/second-path", func(t *testing.T) {
			got, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
				Path:                  tc.path2,
				Profile:               tc.profile,
				Network:               tc.network,
				Slip10RootShares:      shares,
				Slip10Threshold:       2,
				Slip10DeriveSessionID: "kat2-" + tc.profile,
			})
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got.PublicKey) == tc.pubHex {
				t.Fatalf("second path must differ from golden pubkey")
			}
			if got.Address == "" {
				t.Fatal("empty address")
			}
			if got.Address == tc.address {
				t.Fatal("second path address must differ")
			}
		})
	}
}

func TestDerivePublicSlip10BelowThreshold(t *testing.T) {
	shares := mustSlip10Shares(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "p3-e2"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		Path:             "m/44'/501'/0'/0'/0'",
		Profile:          "solana",
		Network:          "localnet",
		Slip10RootShares: shares[:1],
		Slip10Threshold:  2,
	})
	if err == nil {
		t.Fatal("expected below-threshold failure")
	}
}

func TestDerivePublicSlip10RejectsDeprecatedSolanaPrefixAsNonHardenedTail(t *testing.T) {
	// DeprecatedSolanaDepositPrefix m/44'/501'/0'/0/ uses non-hardened last segment — must reject.
	shares := mustSlip10Shares(t)
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "p3-e2"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		Path:             "m/44'/501'/0'/0/0",
		Profile:          "solana",
		Network:          "localnet",
		Slip10RootShares: shares,
		Slip10Threshold:  2,
	})
	if err == nil {
		t.Fatal("deprecated non-hardened solana path must be rejected")
	}
}
