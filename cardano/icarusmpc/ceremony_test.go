package icarusmpc

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
)

const (
	cip0003EntropyHex   = "46e62370a138a182a498b8e2885bc032379ddf38"
	cip0003Payment0Addr = "addr_test1vqv7qlaucathxkwkc503ujw0rv9lfj2rkj96feyst2rs9eqqyas5r"
	cip0003Payment0Pub  = "cc9809944150c00f3913cd2b103e9b42fe6243fc36a76f9eb800692e2bda3f2e"
)

func TestPathADKGAgreePersistSoftDerive(t *testing.T) {
	mat, err := RunPathADKG(2, 3, 0, NewLabSecurity)
	if err != nil {
		t.Fatal(err)
	}
	if mat.Descriptor.EngineID != EngineID || mat.Descriptor.PathKind != PathKindA {
		t.Fatalf("descriptor=%+v", mat.Descriptor)
	}
	if mat.Descriptor.AccountPublicKeyHex == "" || mat.Descriptor.ChainCodeHex == "" {
		t.Fatal("missing pub/chaincode")
	}
	dir := t.TempDir()
	if err := PersistMaterial(dir, mat); err != nil {
		t.Fatal(err)
	}
	// No 96-byte XPrv files.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		info, _ := e.Info()
		if info != nil && info.Size() == 96 && filepath.Ext(e.Name()) == ".bin" {
			t.Fatalf("suspected full XPrv persisted: %s", e.Name())
		}
	}
	loaded, err := LoadMaterial(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Descriptor.AccountXPubHex != mat.Descriptor.AccountXPubHex {
		t.Fatal("persist round-trip xpub mismatch")
	}
	a00, err := SoftDeriveFromDescriptor(loaded.Descriptor, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	a10, err := SoftDeriveFromDescriptor(loaded.Descriptor, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if a00.Address == a10.Address {
		t.Fatal("external and change addresses must differ")
	}
	if err := icarus.ValidateEnterpriseAddress(a00.Address, true); err != nil {
		t.Fatal(err)
	}
	ok, detail, err := PathABelowThresholdSample(mat)
	if err != nil || !ok {
		t.Fatalf("below-threshold: ok=%v detail=%s err=%v", ok, detail, err)
	}
}

func TestPathBImportHitsCIP0003Golden(t *testing.T) {
	ent, err := hex.DecodeString(cip0003EntropyHex)
	if err != nil {
		t.Fatal(err)
	}
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	mat, err := ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if mat.Descriptor.PathKind != PathKindB {
		t.Fatal(mat.Descriptor.PathKind)
	}
	d00, err := SoftDeriveFromDescriptor(mat.Descriptor, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d00.Address != cip0003Payment0Addr || d00.PubHex != cip0003Payment0Pub {
		t.Fatalf("path B 0/0 got addr=%s pub=%s", d00.Address, d00.PubHex)
	}
	d10, err := SoftDeriveFromDescriptor(mat.Descriptor, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d10.Address == "" || d10.Address == d00.Address {
		t.Fatal("change soft derive failed")
	}
	dir := t.TempDir()
	if err := PersistMaterial(dir, mat); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadMaterial(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := SoftDeriveFromDescriptor(loaded.Descriptor, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if again.Address != cip0003Payment0Addr {
		t.Fatal("persisted path B drifted from golden")
	}
}

func TestWriteEvidenceSummaries(t *testing.T) {
	// Path A
	matA, err := RunPathADKG(2, 3, 0, NewLabSecurity)
	if err != nil {
		t.Fatal(err)
	}
	softA0, _ := SoftDeriveFromDescriptor(matA.Descriptor, 0, 0)
	softA1, _ := SoftDeriveFromDescriptor(matA.Descriptor, 1, 0)
	ok, belowDetail, err := PathABelowThresholdSample(matA)
	if err != nil || !ok {
		t.Fatal(err, belowDetail)
	}
	pathASummary := map[string]any{
		"schema":              "moatsign.cardano_ceremony.path_a.v1",
		"package":             "cardano-ceremony",
		"engine_id":           EngineID,
		"share_schema":        ShareSchema,
		"tss_module":          TSSModule,
		"tss_commit":          TSSCommit,
		"path_kind":           PathKindA,
		"threshold":           matA.Threshold,
		"n":                   len(matA.Parties),
		"parties_agree_xpub":  true,
		"account_xpub_hex":    matA.Descriptor.AccountXPubHex,
		"chain_code_hex":      matA.Descriptor.ChainCodeHex,
		"keygen_session_id":   matA.Descriptor.KeygenSessionIDHex,
		"keygen_transcript":   matA.Descriptor.KeygenTranscriptHex,
		"soft_derive_smoke":   []SoftDerivedAddress{softA0, softA1},
		"honesty":             pathAHonesty,
		"matrix_axes":         "pending_lab",
		"not_yoroi_same_addr": true,
	}

	// Path B
	ent, _ := hex.DecodeString(cip0003EntropyHex)
	root, err := icarus.MasterFromEntropy(ent, nil)
	if err != nil {
		t.Fatal(err)
	}
	matB, err := ImportPathBFromIcarusRoot(root, 0, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	softB0, _ := SoftDeriveFromDescriptor(matB.Descriptor, 0, 0)
	softB1, _ := SoftDeriveFromDescriptor(matB.Descriptor, 0, 1)
	pathBSummary := map[string]any{
		"schema":             "moatsign.cardano_ceremony.path_b.v1",
		"package":            "cardano-ceremony",
		"engine_id":          EngineID,
		"share_schema":       ShareSchema,
		"tss_commit":         TSSCommit,
		"path_kind":          PathKindB,
		"threshold":          matB.Threshold,
		"n":                  len(matB.Parties),
		"parties_agree_xpub": true,
		"account_xpub_hex":   matB.Descriptor.AccountXPubHex,
		"chain_code_hex":     matB.Descriptor.ChainCodeHex,
		"plan_hash_hex":      matB.Descriptor.PlanHashHex,
		"cip0003_0_0_addr":   softB0.Address,
		"cip0003_0_0_match":  softB0.Address == cip0003Payment0Addr && softB0.PubHex == cip0003Payment0Pub,
		"soft_derive_smoke":  []SoftDerivedAddress{softB0, softB1},
		"golden_ref":         "cardano-icarus-golden CIP-0003 path B",
		"honesty":            pathBHonesty,
		"matrix_axes":        "pending_lab",
	}
	if pathBSummary["cip0003_0_0_match"] != true {
		t.Fatal("path B did not hit CIP-0003 golden")
	}

	below := map[string]any{
		"schema":           "moatsign.cardano_ceremony.below_threshold.v1",
		"package":          "cardano-ceremony",
		"engine_id":        EngineID,
		"sample":           "ReconstructSecretKey with 1-of-2 threshold material",
		"rejected":         true,
		"detail":           belowDetail,
		"path_kind_source": PathKindA,
	}

	outDir := filepath.Join("testdata", "ceremony")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeJSON := func(name string, v any) {
		t.Helper()
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(outDir, name), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON("path-a-dkg-summary.json", pathASummary)
	writeJSON("path-b-import-summary.json", pathBSummary)
	writeJSON("below-threshold-sample.json", below)
	// Share blobs stay in TempDir tests only — never ship secret shares in SDK testdata zip.
}
