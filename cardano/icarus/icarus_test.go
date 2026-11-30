package icarus

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/islishude/bip32/v2/bip32ed25519"
)

// CIP-0003 Icarus master vector (empty passphrase) — Path B trusted-dealer gold standard.
// Published test vector; NOT a claim that Path-A DKG reproduces BIP39/Yoroi.
const (
	cip0003EntropyHex   = "46e62370a138a182a498b8e2885bc032379ddf38"
	cip0003MasterNoPass = "c065afd2832cd8b087c4d9ab7011f481ee1e0721e78ea5dd609f3ab3f156d245d176bd8fd4ec60b4731c3918a2a72a0226c0cd119ec35b47e4d55884667f552a23f7fdcd4a10c6cd2c7393ac61d877873e248f417634aa3d812af327ffe9d620"
	cip0003Payment0Addr = "addr_test1vqv7qlaucathxkwkc503ujw0rv9lfj2rkj96feyst2rs9eqqyas5r"
	cip0003Payment0Pub  = "cc9809944150c00f3913cd2b103e9b42fe6243fc36a76f9eb800692e2bda3f2e"
)

type goldenFile struct {
	Schema           string         `json:"schema"`
	Package          string         `json:"package"`
	PathKind         string         `json:"path_kind"`
	Honesty          string         `json:"honesty"`
	Source           string         `json:"source"`
	Bip32Module      string         `json:"bip32_module"`
	AddressEncoding  string         `json:"address_encoding"`
	Network          string         `json:"network"`
	NetworkID        int            `json:"network_id"`
	ProtocolMagic    uint64         `json:"protocol_magic"`
	EntropyHex       string         `json:"entropy_hex"`
	MasterXPrvHex    string         `json:"master_xprv_hex"`
	AccountPath      string         `json:"account_path"`
	AccountXPubHex   string         `json:"account_xpub_hex"`
	Vectors          []goldenVector `json:"vectors"`
}

type goldenVector struct {
	Group   string `json:"group"` // root | account_xpub
	Path    string `json:"path"`
	Role    uint32 `json:"role"`
	Index   uint32 `json:"index"`
	PubHex  string `json:"pub_hex"`
	Address string `json:"address"`
	Network string `json:"network"`
}

func cip0003Root(t *testing.T) *bip32ed25519.XPrv {
	t.Helper()
	ent, err := hex.DecodeString(cip0003EntropyHex)
	if err != nil {
		t.Fatal(err)
	}
	root, err := MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := HexEncode(root.Bytes()); got != cip0003MasterNoPass {
		t.Fatalf("master=%s", got)
	}
	return root
}

func TestCIP0003MasterAndPayment0(t *testing.T) {
	root := cip0003Root(t)
	child, err := DerivePaymentFromRoot(root, 0, RoleExternal, 0)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := PaymentPubFromXPrv(child)
	if err != nil {
		t.Fatal(err)
	}
	if HexEncode(pub) != cip0003Payment0Pub {
		t.Fatalf("pub=%s want %s", HexEncode(pub), cip0003Payment0Pub)
	}
	addr, err := EnterpriseAddress(pub, Preprod)
	if err != nil {
		t.Fatal(err)
	}
	if addr != cip0003Payment0Addr {
		t.Fatalf("addr=%s want %s", addr, cip0003Payment0Addr)
	}
	if err := ValidateEnterpriseAddress(addr, true); err != nil {
		t.Fatal(err)
	}
}

func TestDualGoldenRootEqualsAccountXPub(t *testing.T) {
	root := cip0003Root(t)
	accountXPub, err := AccountXPub(root, DefaultAccount)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		role, index uint32
	}{
		{0, 0},
		{0, 1},
		{1, 0},
	}
	for _, c := range cases {
		fromRoot, err := DerivePaymentFromRoot(root, DefaultAccount, c.role, c.index)
		if err != nil {
			t.Fatalf("root %d/%d: %v", c.role, c.index, err)
		}
		pubRoot, err := PaymentPubFromXPrv(fromRoot)
		if err != nil {
			t.Fatal(err)
		}
		fromXPub, err := SoftDerivePaymentFromAccountXPub(accountXPub, c.role, c.index)
		if err != nil {
			t.Fatalf("xpub %d/%d: %v", c.role, c.index, err)
		}
		pubX, err := PaymentPubFromXPub(fromXPub)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pubRoot, pubX) {
			t.Fatalf("role=%d index=%d pub mismatch root=%s xpub=%s", c.role, c.index, HexEncode(pubRoot), HexEncode(pubX))
		}
		addrR, err := EnterpriseAddress(pubRoot, Preprod)
		if err != nil {
			t.Fatal(err)
		}
		addrX, err := EnterpriseAddress(pubX, Preprod)
		if err != nil {
			t.Fatal(err)
		}
		if addrR != addrX {
			t.Fatalf("address mismatch %s vs %s", addrR, addrX)
		}
	}
}

func TestHardenedSoftPathRejected(t *testing.T) {
	root := cip0003Root(t)
	xpub, err := AccountXPub(root, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SoftDerivePaymentFromAccountXPub(xpub, RoleExternal|bip32ed25519.HardenedOffset, 0); err == nil {
		t.Fatal("expected hardened role reject")
	}
	if _, err := SoftDerivePaymentFromAccountXPub(xpub, RoleExternal, bip32ed25519.HardenedOffset); err == nil {
		t.Fatal("expected hardened index reject")
	}
	if _, err := SoftDerivePaymentFromAccountXPub(xpub, 2, 0); err == nil {
		t.Fatal("expected role=2 reject")
	}
	if _, err := xpub.Derive(bip32ed25519.HardenedOffset); err == nil {
		t.Fatal("XPub hardened must fail (no skip)")
	}
}

func TestForbiddenOldTestnetMagic(t *testing.T) {
	root := cip0003Root(t)
	child, err := DerivePaymentFromRoot(root, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := PaymentPubFromXPrv(child)
	if err != nil {
		t.Fatal(err)
	}
	bad := Network{Name: "old-testnet", NetworkID: 0, ProtocolMagic: ForbiddenProtocolMagicOldTestnet, Testnet: true}
	if _, err := EnterpriseAddress(pub, bad); err == nil {
		t.Fatal("expected old magic reject")
	}
}

func TestWriteAndLoadGoldenVectors(t *testing.T) {
	root := cip0003Root(t)
	accountXPub, err := AccountXPub(root, DefaultAccount)
	if err != nil {
		t.Fatal(err)
	}
	gf := goldenFile{
		Schema:          "moatsign.p5_1_icarus_golden.v1",
		Package:         "P5-1",
		PathKind:        "B_trusted_dealer_plaintext_root",
		Honesty:         "Path B CIP-0003 / trusted-dealer gold only; NOT Path-A DKG; NOT Yoroi claim for DKG; NOT matrix pass; NOT P3-E2 SLIP-0010",
		Source:          "CIP-0003 empty passphrase + signer TestIcarusCIP0003MasterAndEnterpriseDerive",
		Bip32Module:     "github.com/islishude/bip32/v2@v2.0.0",
		AddressEncoding: AddressEncoding,
		Network:         Preprod.Name,
		NetworkID:       int(Preprod.NetworkID),
		ProtocolMagic:   Preprod.ProtocolMagic,
		EntropyHex:      cip0003EntropyHex,
		MasterXPrvHex:   cip0003MasterNoPass,
		AccountPath:     AccountPath(DefaultAccount),
		AccountXPubHex:  HexEncode(accountXPub.Bytes()),
	}
	cases := []struct{ role, index uint32 }{{0, 0}, {0, 1}, {1, 0}}
	for _, c := range cases {
		path := PaymentPath(DefaultAccount, c.role, c.index)
		fromRoot, err := DerivePaymentFromRoot(root, DefaultAccount, c.role, c.index)
		if err != nil {
			t.Fatal(err)
		}
		pubR, err := PaymentPubFromXPrv(fromRoot)
		if err != nil {
			t.Fatal(err)
		}
		addrR, err := EnterpriseAddress(pubR, Preprod)
		if err != nil {
			t.Fatal(err)
		}
		fromX, err := SoftDerivePaymentFromAccountXPub(accountXPub, c.role, c.index)
		if err != nil {
			t.Fatal(err)
		}
		pubX, err := PaymentPubFromXPub(fromX)
		if err != nil {
			t.Fatal(err)
		}
		addrX, err := EnterpriseAddress(pubX, Preprod)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(pubR, pubX) || addrR != addrX {
			t.Fatalf("dual mismatch on %s", path)
		}
		gf.Vectors = append(gf.Vectors,
			goldenVector{Group: "root", Path: path, Role: c.role, Index: c.index, PubHex: HexEncode(pubR), Address: addrR, Network: Preprod.Name},
			goldenVector{Group: "account_xpub", Path: path, Role: c.role, Index: c.index, PubHex: HexEncode(pubX), Address: addrX, Network: Preprod.Name},
		)
	}

	dir := filepath.Join("testdata")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "golden-vectors.json")
	raw, err := json.MarshalIndent(gf, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Reload and assert group① ≡ group② + CIP-0003 anchor.
	loaded, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var got goldenFile
	if err := json.Unmarshal(loaded, &got); err != nil {
		t.Fatal(err)
	}
	if got.PathKind != "B_trusted_dealer_plaintext_root" {
		t.Fatalf("path_kind=%s", got.PathKind)
	}
	byKey := map[string]goldenVector{}
	for _, v := range got.Vectors {
		byKey[v.Group+"|"+v.Path] = v
	}
	for _, c := range cases {
		path := PaymentPath(DefaultAccount, c.role, c.index)
		r := byKey["root|"+path]
		x := byKey["account_xpub|"+path]
		if r.PubHex == "" || r.PubHex != x.PubHex || r.Address != x.Address {
			t.Fatalf("loaded dual mismatch %s", path)
		}
		if r.Network != "preprod" {
			t.Fatalf("network=%s", r.Network)
		}
	}
	if byKey["root|"+PaymentPath(0, 0, 0)].Address != cip0003Payment0Addr {
		t.Fatalf("CIP-0003 addr drift")
	}
	if byKey["root|"+PaymentPath(0, 0, 0)].PubHex != cip0003Payment0Pub {
		t.Fatalf("CIP-0003 pub drift")
	}
}

func TestParseAbsolutePaymentPath(t *testing.T) {
	a, r, i, err := ParseAbsolutePaymentPath("m/1852'/1815'/0'/1/0")
	if err != nil || a != 0 || r != 1 || i != 0 {
		t.Fatalf("got %d %d %d err=%v", a, r, i, err)
	}
	if _, _, _, err := ParseAbsolutePaymentPath("m/1852'/1815'/0'/0'/0"); err == nil {
		t.Fatal("hardened role in payment path must fail")
	}
}
