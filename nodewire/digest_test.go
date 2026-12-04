package nodewire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"
)

var ctrlAuthCases = []string{
	"minimal_prepare",
	"routes_unordered",
	"bytes_nonnil",
}

func TestSignRequestFieldLayout(t *testing.T) {
	rt := reflect.TypeOf(Request{})
	st := reflect.TypeOf(signRequest{})
	if rt.NumField() != st.NumField()+1 {
		t.Fatalf("Request fields %d, signRequest fields %d", rt.NumField(), st.NumField())
	}
	si := 0
	for i := 0; i < rt.NumField(); i++ {
		rf := rt.Field(i)
		if rf.Name == "Sig" {
			if i != rt.NumField()-1 {
				t.Fatalf("Sig at index %d, want last", i)
			}
			if rf.Type != reflect.TypeOf([]byte(nil)) || rf.Tag.Get("json") != ",omitempty" {
				t.Fatalf("Sig type/tag %s %q", rf.Type, rf.Tag.Get("json"))
			}
			continue
		}
		sf := st.Field(si)
		si++
		if sf.Name != rf.Name || sf.Type != rf.Type || sf.Tag.Get("json") != rf.Tag.Get("json") {
			t.Fatalf("field %d: sign %s %s %q request %s %s %q",
				i, sf.Name, sf.Type, sf.Tag.Get("json"), rf.Name, rf.Type, rf.Tag.Get("json"))
		}
	}
	if si != st.NumField() {
		t.Fatalf("consumed %d sign fields", si)
	}
	for _, name := range []string{"Ts", "Nonce"} {
		f, ok := rt.FieldByName(name)
		if !ok || f.Tag.Get("json") != ",omitempty" {
			t.Fatalf("%s missing omitempty", name)
		}
	}
}

func TestSignDTOCopiesAllFieldsExceptSig(t *testing.T) {
	req := populatedRequest()
	dto := signDTOFrom(req)
	rv := reflect.ValueOf(req)
	dv := reflect.ValueOf(dto)
	if _, ok := dv.Type().FieldByName("Sig"); ok {
		t.Fatal("sign DTO must not contain Sig")
	}
	for i := 0; i < rv.NumField(); i++ {
		name := rv.Type().Field(i).Name
		if name == "Sig" {
			if len(req.Sig) == 0 {
				t.Fatal("populated request must set Sig")
			}
			continue
		}
		sf := dv.FieldByName(name)
		if !sf.IsValid() {
			t.Fatalf("sign DTO missing %s", name)
		}
		if !reflect.DeepEqual(sf.Interface(), rv.Field(i).Interface()) {
			t.Fatalf("field %s not copied", name)
		}
	}
}

func TestSignPayloadCanonicalEncoding(t *testing.T) {
	raw, err := marshalSignPayload(signDTOFrom(populatedRequest()))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"Sig"`)) {
		t.Fatalf("payload includes Sig: %s", raw)
	}
	if len(raw) == 0 || raw[len(raw)-1] == '\n' {
		t.Fatalf("trailing newline: %q", raw)
	}
	if !bytes.Contains(raw, []byte(`"Algorithm":"ecdsa&<secp>"`)) {
		t.Fatalf("HTML escaped or missing algorithm: %s", raw)
	}
	if bytes.Contains(raw, []byte(`\u0026`)) || bytes.Contains(raw, []byte(`\u003c`)) || bytes.Contains(raw, []byte(`\u003e`)) {
		t.Fatalf("HTML escapes present: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"Routes":{"node-a":"a","node-b":"b"}`)) {
		t.Fatalf("routes not sorted: %s", raw)
	}
	keys := []string{
		"Action", "Tenant", "Environment", "Wallet", "Operation", "Attempt", "Kind", "Path",
		"Epoch", "FromEpoch", "Threshold", "Members", "Signers", "ChainCode", "Digest",
		"DescriptionDigest", "Routes", "Algorithm", "ExpectedPublicKey",
		"Slip10ShareIndex", "Slip10ShareData", "Ts", "Nonce",
	}
	pos := -1
	for _, k := range keys {
		i := bytes.Index(raw, []byte(`"`+k+`"`))
		if i < 0 || i <= pos {
			t.Fatalf("key %s at %d, previous %d, payload %s", k, i, pos, raw)
		}
		pos = i
	}
}

func TestDigestForSignMatchesDomainConstruction(t *testing.T) {
	req := loadCtrlAuthRequest(t, "minimal_prepare")
	payload, err := marshalSignPayload(signDTOFrom(req))
	if err != nil {
		t.Fatal(err)
	}
	mac := append([]byte("moatsign-ctrlauth-v1"), 0)
	mac = append(mac, payload...)
	sum := sha256.Sum256(mac)
	got, err := DigestForSign(req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sum[:]) {
		t.Fatalf("got %x", got)
	}
}

func TestDigestForSignNotHTMLEscaped(t *testing.T) {
	req := loadCtrlAuthRequest(t, "bytes_nonnil")
	got, err := DigestForSign(req)
	if err != nil {
		t.Fatal(err)
	}
	alt, err := json.Marshal(signDTOFrom(req))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(alt, []byte(`\u0026`)) {
		t.Fatalf("json.Marshal did not escape HTML: %s", alt)
	}
	mac := append([]byte("moatsign-ctrlauth-v1"), 0)
	mac = append(mac, alt...)
	sum := sha256.Sum256(mac)
	if bytes.Equal(got, sum[:]) {
		t.Fatal("digest matched EscapeHTML json.Marshal")
	}
}

func TestDigestForSignDoesNotNormalizeNilSlices(t *testing.T) {
	nilReq := Request{Action: "query"}
	emptyReq := nilReq
	emptyReq.Digest = []byte{}
	emptyReq.DescriptionDigest = []byte{}
	emptyReq.Members = []string{}
	emptyReq.Routes = map[string]string{}
	dNil, err := DigestForSign(nilReq)
	if err != nil {
		t.Fatal(err)
	}
	dEmpty, err := DigestForSign(emptyReq)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(dNil, dEmpty) {
		t.Fatal("nil Digest/Members/Routes digested the same as empty")
	}
}

func TestDigestForSignGolden(t *testing.T) {
	for _, name := range ctrlAuthCases {
		t.Run(name, func(t *testing.T) {
			req := loadCtrlAuthRequest(t, name)
			got, err := DigestForSign(req)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != sha256.Size {
				t.Fatalf("len %d", len(got))
			}
			want := readDigestHex(t, name)
			if !bytes.Equal(got, want) {
				t.Fatalf("got %x", got)
			}
		})
	}
}

func TestDigestForSignIgnoresSig(t *testing.T) {
	req := loadCtrlAuthRequest(t, "bytes_nonnil")
	if len(req.Sig) == 0 {
		t.Fatal("fixture must include Sig")
	}
	base, err := DigestForSign(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Sig = bytes.Repeat([]byte{0x01}, 64)
	got, err := DigestForSign(req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(base, got) {
		t.Fatal("changing Sig changed digest")
	}
	req.Sig = nil
	got, err = DigestForSign(req)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(base, got) {
		t.Fatal("clearing Sig changed digest")
	}
}

func TestDigestForSignChangesWithTsAndNonce(t *testing.T) {
	for _, name := range ctrlAuthCases {
		t.Run(name, func(t *testing.T) {
			req := loadCtrlAuthRequest(t, name)
			base, err := DigestForSign(req)
			if err != nil {
				t.Fatal(err)
			}
			shifted := req
			shifted.Ts++
			got, err := DigestForSign(shifted)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(base, got) {
				t.Fatal("changing Ts did not change digest")
			}
			flipped := req
			if len(req.Nonce) == 0 {
				t.Fatal("fixture nonce empty")
			}
			flipped.Nonce = append([]byte(nil), req.Nonce...)
			flipped.Nonce[0] ^= 0xff
			got, err = DigestForSign(flipped)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(base, got) {
				t.Fatal("changing Nonce did not change digest")
			}
		})
	}
}

func TestDigestForSignRoutesKeyOrderStable(t *testing.T) {
	dir := ctrlAuthV1(t)
	raw, err := os.ReadFile(filepath.Join(dir, "routes_unordered.json"))
	if err != nil {
		t.Fatal(err)
	}
	routesAt := bytes.Index(raw, []byte(`"Routes"`))
	if routesAt < 0 {
		t.Fatal("fixture missing Routes")
	}
	body := raw[routesAt:]
	c := bytes.Index(body, []byte(`"node-c"`))
	a := bytes.Index(body, []byte(`"node-a"`))
	if c < 0 || a < 0 || c > a {
		t.Fatal("fixture Routes must list node-c before node-a")
	}
	req := loadCtrlAuthRequest(t, "routes_unordered")
	if len(req.Routes) < 3 {
		t.Fatalf("routes %d", len(req.Routes))
	}
	base, err := DigestForSign(req)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(req.Routes))
	for k := range req.Routes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rev := append([]string(nil), keys...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	for _, order := range [][]string{keys, rev} {
		alt := req
		alt.Routes = make(map[string]string, len(req.Routes))
		for _, k := range order {
			alt.Routes[k] = req.Routes[k]
		}
		got, err := DigestForSign(alt)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(base, got) {
			t.Fatalf("order %v changed digest", order)
		}
	}
}

func TestCtrlAuthFixtureInventory(t *testing.T) {
	dir := ctrlAuthV1(t)
	jsons, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(jsons) != len(ctrlAuthCases) {
		t.Fatalf("json files %d, cases %d", len(jsons), len(ctrlAuthCases))
	}
	for _, name := range ctrlAuthCases {
		if _, err := os.Stat(filepath.Join(dir, name+".json")); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(dir, name+".digest.hex")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCtrlAuthFixtureShape(t *testing.T) {
	min := loadCtrlAuthRequest(t, "minimal_prepare")
	if min.Action != "prepare" || min.Ts != 1700000000 || len(min.Nonce) != 32 || min.Sig != nil {
		t.Fatalf("minimal action %q ts %d nonce %d sig %d", min.Action, min.Ts, len(min.Nonce), len(min.Sig))
	}
	for i, b := range min.Nonce {
		if b != byte(i+1) {
			t.Fatalf("nonce[%d]=%d", i, b)
		}
	}
	if min.Digest != nil || min.DescriptionDigest != nil || min.Routes != nil {
		t.Fatal("minimal should keep nil digest and routes")
	}
	routes := loadCtrlAuthRequest(t, "routes_unordered")
	if routes.Routes["node-a"] == "" || routes.Routes["node-b"] == "" || routes.Routes["node-c"] == "" {
		t.Fatalf("routes %#v", routes.Routes)
	}
	full := loadCtrlAuthRequest(t, "bytes_nonnil")
	if full.Digest == nil || len(full.Digest) == 0 || full.DescriptionDigest == nil || len(full.DescriptionDigest) == 0 {
		t.Fatal("expected non-nil Digest and DescriptionDigest")
	}
	if !strings.Contains(full.Algorithm, "&") || !strings.Contains(full.Algorithm, "<") || !strings.Contains(full.Algorithm, ">") {
		t.Fatalf("algorithm %q", full.Algorithm)
	}
	if len(full.Sig) != 64 || len(full.Nonce) != 32 {
		t.Fatalf("sig %d nonce %d", len(full.Sig), len(full.Nonce))
	}
}

func populatedRequest() Request {
	return Request{
		Action:            "prepare",
		Tenant:            "demo",
		Environment:       "local",
		Wallet:            "wallet-1",
		Operation:         "op",
		Attempt:           "att",
		Kind:              "dkg",
		Path:              "0/0",
		Epoch:             3,
		FromEpoch:         2,
		Threshold:         2,
		Members:           []string{"node-b", "node-a"},
		Signers:           []string{"node-a"},
		ChainCode:         []byte{1, 2},
		Digest:            []byte{3, 4},
		DescriptionDigest: []byte{5},
		Routes:            map[string]string{"node-b": "b", "node-a": "a"},
		Algorithm:         "ecdsa&<secp>",
		ExpectedPublicKey: "02ab",
		Slip10ShareIndex:  1,
		Slip10ShareData:   []byte{9},
		Ts:                1700000000,
		Nonce:             []byte{1, 2, 3, 4},
		Sig:               []byte{9, 9, 9},
	}
}

func loadCtrlAuthRequest(t *testing.T, name string) Request {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(ctrlAuthV1(t), name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		t.Fatal(err)
	}
	return req
}

func readDigestHex(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(ctrlAuthV1(t), name+".digest.hex"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.TrimSpace(string(raw))
	if len(text) != 64 || text != strings.ToLower(text) {
		t.Fatalf("%s digest hex %q", name, text)
	}
	out, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func ctrlAuthV1(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, "testdata", "ctrlauth", "v1")
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
