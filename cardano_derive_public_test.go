package mpcsdk_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarusmpc"
	"github.com/moatsign/moatsign-mpc-sdk/chainplan"
)

const (
	cip0003EntropyHex   = "46e62370a138a182a498b8e2885bc032379ddf38"
	cip0003Payment0Addr = "addr_test1vqv7qlaucathxkwkc503ujw0rv9lfj2rkj96feyst2rs9eqqyas5r"
	cip0003Payment0Pub  = "cc9809944150c00f3913cd2b103e9b42fe6243fc36a76f9eb800692e2bda3f2e"
)

func TestChainplanCardanoProfile(t *testing.T) {
	a, err := chainplan.Lookup("cardano")
	if err != nil {
		t.Fatal(err)
	}
	if a.Name() != "cardano" || a.Algorithm() != chainplan.AlgorithmCardanoIcarus {
		t.Fatalf("%s %s", a.Name(), a.Algorithm())
	}
	if _, err := chainplan.Lookup("cardano_icarus"); err != nil {
		t.Fatal(err)
	}
	if _, err := chainplan.Lookup(icarus.AddressEncoding); err != nil {
		t.Fatal(err)
	}
}

func TestDerivePublicCardanoPathBGoldensRole0And1(t *testing.T) {
	ent, err := hex.DecodeString(cip0003EntropyHex)
	if err != nil {
		t.Fatal(err)
	}
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := icarusmpc.ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	pub, cc, err := icarusmpc.PublicFromShare(mat.Shares[1])
	if err != nil {
		t.Fatal(err)
	}
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "cardano-derive-public"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	acct := uint32(0)
	walletID := "wallet/cardano-path-b-cip0003"

	got0, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		WalletID:       walletID,
		ParentKeyRef:   walletID,
		ParentPub:      pub,
		ChainCode:      cc,
		Path:           "m/1852'/1815'/0'/0/0",
		Profile:        "cardano",
		Network:        "preprod",
		CardanoAccount: &acct,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got0.Address != cip0003Payment0Addr || hex.EncodeToString(got0.PublicKey) != cip0003Payment0Pub {
		t.Fatalf("0/0 addr=%s pub=%x", got0.Address, got0.PublicKey)
	}

	got1, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		WalletID:       walletID,
		ParentPub:      pub,
		ChainCode:      cc,
		Path:           "m/1852'/1815'/0'/1/0",
		Profile:        "cardano",
		Network:        "testnet", // Hub TESTNET alias → preprod
		CardanoAccount: &acct,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got1.Address == "" || got1.Address == got0.Address {
		t.Fatal("role1 address missing or equals role0")
	}
	if err := icarus.ValidateEnterpriseAddress(got1.Address, true); err != nil {
		t.Fatal(err)
	}

	// second external index
	got01, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: pub, ChainCode: cc,
		Path: "m/1852'/1815'/0'/0/1", Profile: "cardano", Network: "preprod",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got01.Address == got0.Address {
		t.Fatal("0/1 must differ from 0/0")
	}
}

func TestDerivePublicCardanoPathAConsistent(t *testing.T) {
	mat, err := icarusmpc.RunPathADKG(2, 3, 0, icarusmpc.NewLabSecurity)
	if err != nil {
		t.Fatal(err)
	}
	pub, cc, err := icarusmpc.PublicFromShare(mat.Shares[1])
	if err != nil {
		t.Fatal(err)
	}
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "cardano-derive-public-a"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	req := mpcsdk.DerivePublicRequest{
		WalletID:  "wallet/cardano-path-a",
		ParentPub: pub, ChainCode: cc,
		Path: "m/1852'/1815'/0'/0/0", Profile: "cardano", Network: "preprod",
	}
	a, err := c.DerivePublic(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	// Same XPub from another party share → same address
	pub2, cc2, err := icarusmpc.PublicFromShare(mat.Shares[2])
	if err != nil {
		t.Fatal(err)
	}
	req.ParentPub, req.ChainCode = pub2, cc2
	b, err := c.DerivePublic(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Address != b.Address || hex.EncodeToString(a.PublicKey) != hex.EncodeToString(b.PublicKey) {
		t.Fatal("path A multi-node xpub derive mismatch")
	}
	change, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: pub, ChainCode: cc,
		Path: "m/1852'/1815'/0'/1/0", Profile: "cardano", Network: "preprod",
	})
	if err != nil {
		t.Fatal(err)
	}
	if change.Address == a.Address {
		t.Fatal("path A change must differ")
	}
}

func TestDerivePublicCardanoRejectsHardenedAndBadRole(t *testing.T) {
	ent, _ := hex.DecodeString(cip0003EntropyHex)
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	xpub, err := icarus.AccountXPub(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	raw := xpub.Bytes()
	pub, cc := raw[:32], raw[32:]
	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "cardano-derive-public-neg"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	_, err = c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: pub, ChainCode: cc,
		Path: "m/1852'/1815'/0'/0'/0", Profile: "cardano", Network: "preprod",
	})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("hardened role: %v", err)
	}

	_, err = c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: pub, ChainCode: cc,
		Path: "m/1852'/1815'/0'/2/0", Profile: "cardano", Network: "preprod",
	})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("role=2: %v", err)
	}

	wrong := uint32(7)
	_, err = c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: pub, ChainCode: cc,
		Path: "m/1852'/1815'/0'/0/0", Profile: "cardano", Network: "preprod",
		CardanoAccount: &wrong,
	})
	if !errors.Is(err, mpcsdk.ErrInvalidRequest) {
		t.Fatalf("account bind: %v", err)
	}
}

func TestDerivePublicCardanoDoesNotSilentNotDerivable(t *testing.T) {
	// With valid account xpub material, cardano must succeed — never ErrNotDerivable.
	ent, _ := hex.DecodeString(cip0003EntropyHex)
	root, _ := icarus.MasterFromEntropy(ent, nil)
	xpub, _ := icarus.AccountXPub(root, 0)
	raw := xpub.Bytes()
	c, _ := mpcsdk.Open(mpcsdk.Config{TenantID: "cardano-derive-public-fork"})
	defer c.Close()
	got, err := c.DerivePublic(context.Background(), mpcsdk.DerivePublicRequest{
		ParentPub: raw[:32], ChainCode: raw[32:],
		Path: "m/1852'/1815'/0'/0/0", Profile: "cardano", Network: "preprod",
	})
	if err != nil {
		t.Fatal(err)
	}
	if errors.Is(err, mpcsdk.ErrNotDerivable) || got.Address == "" {
		t.Fatal("cardano must not use ErrNotDerivable success path")
	}
}

func TestWriteCardanoDerivePublicEvidence(t *testing.T) {
	ent, _ := hex.DecodeString(cip0003EntropyHex)
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	matB, err := icarusmpc.ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	pubB, ccB, _ := icarusmpc.PublicFromShare(matB.Shares[1])

	matA, err := icarusmpc.RunPathADKG(2, 3, 0, icarusmpc.NewLabSecurity)
	if err != nil {
		t.Fatal(err)
	}
	pubA, ccA, _ := icarusmpc.PublicFromShare(matA.Shares[1])

	c, err := mpcsdk.Open(mpcsdk.Config{TenantID: "cardano-derive-public-ev"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	derive := func(wallet, pathKind string, pub, cc []byte, path string) map[string]any {
		t.Helper()
		out, err := c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
			WalletID: wallet, ParentPub: pub, ChainCode: cc,
			Path: path, Profile: "cardano", Network: "preprod",
		})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{
			"wallet_id":          wallet,
			"path_kind":          pathKind,
			"path":               out.Path,
			"payment_pub_hex":    hex.EncodeToString(out.PublicKey),
			"enterprise_address": out.Address,
			"network":            "preprod",
			"profile":            out.Profile,
		}
	}

	b00 := derive("wallet/path-b", icarusmpc.PathKindB, pubB, ccB, "m/1852'/1815'/0'/0/0")
	b10 := derive("wallet/path-b", icarusmpc.PathKindB, pubB, ccB, "m/1852'/1815'/0'/1/0")
	a00 := derive("wallet/path-a", icarusmpc.PathKindA, pubA, ccA, "m/1852'/1815'/0'/0/0")
	a10 := derive("wallet/path-a", icarusmpc.PathKindA, pubA, ccA, "m/1852'/1815'/0'/1/0")

	negErr := ""
	_, err = c.DerivePublic(ctx, mpcsdk.DerivePublicRequest{
		ParentPub: pubB, ChainCode: ccB,
		Path: "m/1852'/1815'/0'/0'/0", Profile: "cardano", Network: "preprod",
	})
	if err != nil {
		negErr = err.Error()
	} else {
		t.Fatal("expected negative hardened failure")
	}

	summary := map[string]any{
		"schema":      "moatsign.cardano_derive_public.v1",
		"package":     "cardano-derive-public",
		"engine_id":   icarusmpc.EngineID,
		"api":         "Client.DerivePublic",
		"matrix_axes": "pending_lab",
		"honesty":     "DerivePublic process-state only; NOT matrix pass; NOT threshold sign/broadcast; Path A NOT Yoroi same-addr",
		"path_b": map[string]any{
			"wallet_id":         "wallet/path-b",
			"path_kind":         icarusmpc.PathKindB,
			"cip0003_0_0_match": b00["enterprise_address"] == cip0003Payment0Addr && b00["payment_pub_hex"] == cip0003Payment0Pub,
			"addresses":         []any{b00, b10},
			"golden_ref":        "cardano-icarus-golden CIP-0003 / cardano-ceremony path B",
		},
		"path_a": map[string]any{
			"wallet_id": "wallet/path-a",
			"path_kind": icarusmpc.PathKindA,
			"addresses": []any{a00, a10},
			"note":      "multi-node same xpub soft-derive; NOT mnemonic golden",
		},
		"negative": map[string]any{
			"case":     "hardened role in payment path",
			"path":     "m/1852'/1815'/0'/0'/0",
			"rejected": true,
			"error":    negErr,
		},
	}
	if summary["path_b"].(map[string]any)["cip0003_0_0_match"] != true {
		t.Fatal("path B golden miss")
	}

	dir := filepath.Join("testdata", "cardano-derive-public")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "derive-public-summary.json"), append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
