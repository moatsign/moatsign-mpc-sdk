package protocol_test

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/nodewire"
	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// Vectors are the byte-identical copy of 07 testdata/wire/v1, produced by WriteFrame.

type frameCase struct {
	name   string
	req    bool
	action string
	state  string
}

func vectorCases() []frameCase {
	return []frameCase{
		{name: "prepare_req", req: true, action: "prepare"},
		{name: "prepare_req_ctrlauth", req: true, action: "prepare"},
		{name: "start_req", req: true, action: "start"},
		{name: "query_req", req: true, action: "query"},
		{name: "cancel_req", req: true, action: "cancel"},
		{name: "discard_req", req: true, action: "discard"},
		{name: "activate_req", req: true, action: "activate"},
		{name: "prepare_reshare_req", req: true, action: "prepare"},
		{name: "activate_reshare_req", req: true, action: "activate"},
		{name: "put_slip10_root_req", req: true, action: "put_slip10_root"},
		{name: "get_slip10_root_req", req: true, action: "get_slip10_root"},
		{name: "prepare_resp", state: "prepared"},
		{name: "start_resp", state: "started"},
		{name: "query_resp", state: "succeeded"},
		{name: "query_dkg_resp", state: "succeeded"},
		{name: "query_dkg_cardano_resp", state: "succeeded"},
		{name: "query_reshare_resp", state: "succeeded"},
		{name: "cancel_resp", state: "cancelled"},
		{name: "discard_resp", state: "discarded"},
		{name: "activate_resp", state: "succeeded"},
		{name: "put_slip10_root_resp", state: "succeeded"},
		{name: "get_slip10_root_resp", state: "succeeded"},
		{name: "error_resp"},
		{name: "unrecoverable_resp"},
	}
}

func TestWireVectors_Frames(t *testing.T) {
	dir := wireV1(t)
	cases := vectorCases()
	seen := map[string]bool{}
	for _, tc := range cases {
		seen[tc.name+".bin"] = true
		t.Run(tc.name, func(t *testing.T) {
			frame := readVec(t, filepath.Join(dir, tc.name+".bin"))
			body := readVec(t, filepath.Join(dir, tc.name+".json"))
			if len(frame) < 5 {
				t.Fatalf("frame length %d", len(frame))
			}
			n := binary.BigEndian.Uint32(frame[:4])
			if int(n) != len(frame)-4 {
				t.Fatalf("length prefix %d, body %d", n, len(frame)-4)
			}
			if !bytes.Equal(frame[4:], body) {
				t.Fatal("json sidecar differs from frame body")
			}
			if tc.req {
				var got nodewire.Request
				if err := protocol.ReadFrame(bytes.NewReader(frame), &got); err != nil {
					t.Fatal(err)
				}
				if got.Action != tc.action {
					t.Fatalf("Action=%q", got.Action)
				}
				assertRequestPin(t, tc.name, got, body)
				var buf bytes.Buffer
				if err := protocol.WriteFrame(&buf, got); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(buf.Bytes(), frame) {
					t.Fatalf("round-trip\n got %s\nwant %s", buf.Bytes()[4:], body)
				}
				return
			}
			var got nodewire.Response
			if err := protocol.ReadFrame(bytes.NewReader(frame), &got); err != nil {
				t.Fatal(err)
			}
			if got.State != tc.state {
				t.Fatalf("State=%q", got.State)
			}
			assertResponsePin(t, tc.name, got, body)
			var buf bytes.Buffer
			if err := protocol.WriteFrame(&buf, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf.Bytes(), frame) {
				t.Fatalf("round-trip\n got %s\nwant %s", buf.Bytes()[4:], body)
			}
		})
	}

	bins, err := filepath.Glob(filepath.Join(dir, "*.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if len(bins) != len(seen) {
		t.Fatalf("bin count %d, inventory %d", len(bins), len(seen))
	}
	for _, bin := range bins {
		base := filepath.Base(bin)
		if !seen[base] {
			t.Errorf("unexpected vector %s", base)
		}
		low := strings.ToLower(base)
		for _, bad := range []string{"round", "freeze", "smoke"} {
			if strings.Contains(low, bad) {
				t.Errorf("%s is not a cross-repo v1 vector", base)
			}
		}
	}
}

func TestWireVectors_EVMDepositPath(t *testing.T) {
	raw := readVec(t, filepath.Join(wireV1(t), "evm_deposit_path.json"))
	var doc struct {
		Accept []struct {
			In        string `json:"in"`
			Canonical string `json:"canonical"`
		} `json:"accept"`
		Reject []string `json:"reject"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Accept) != 3 || len(doc.Reject) != 14 {
		t.Fatalf("accept %d reject %d", len(doc.Accept), len(doc.Reject))
	}
	for _, c := range doc.Accept {
		got, err := protocol.NormalizeEVMDepositPath(c.In)
		if err != nil {
			t.Fatalf("accept %q: %v", c.In, err)
		}
		if got != c.Canonical {
			t.Fatalf("Normalize(%q)=%q want %q", c.In, got, c.Canonical)
		}
	}
	for _, p := range doc.Reject {
		if _, err := protocol.NormalizeEVMDepositPath(p); err == nil {
			t.Fatalf("accepted %q", p)
		}
	}
}

func TestWireVectors_SourceRev(t *testing.T) {
	raw := readVec(t, filepath.Join(repoRoot(t), "docs", "wire", "SOURCE_REV"))
	m := regexp.MustCompile(`\AREV=([0-9a-f]{40})\nDIRTY=([01])\n\z`).FindSubmatch(raw)
	if m == nil {
		t.Fatalf("SOURCE_REV %q", raw)
	}
	if string(m[2]) == "1" {
		t.Logf("SOURCE_REV DIRTY=1 at %s; re-run sync after the vector commit so DIRTY=0", m[1])
	}
}

func assertRequestPin(t *testing.T, name string, got nodewire.Request, body []byte) {
	t.Helper()
	switch name {
	case "start_req":
		norm, err := protocol.NormalizeEVMDepositPath(got.Path)
		if err != nil || norm != "0/0" || got.Path != "0/0" {
			t.Fatalf("path %q norm %q err %v", got.Path, norm, err)
		}
	case "query_req":
		if got.Members != nil || got.Routes != nil {
			t.Fatalf("Members=%v Routes=%v", got.Members, got.Routes)
		}
		if !bytes.Contains(body, []byte(`"Members":null`)) || !bytes.Contains(body, []byte(`"Routes":null`)) {
			t.Fatal("nil slice/map pin missing")
		}
	case "cancel_req":
		if got.ChainCode != nil || got.Digest == nil || len(got.Digest) != 0 {
			t.Fatalf("ChainCode nil=%v Digest nil=%v len=%d", got.ChainCode == nil, got.Digest == nil, len(got.Digest))
		}
		if !bytes.Contains(body, []byte(`"ChainCode":null`)) || !bytes.Contains(body, []byte(`"Digest":""`)) {
			t.Fatal("nil vs empty []byte pin missing")
		}
	case "prepare_req":
		if got.DescriptionDigest != nil || !bytes.Contains(body, []byte(`"DescriptionDigest":null`)) {
			t.Fatal("Request.DescriptionDigest is not omitempty")
		}
		if got.Ts != 0 || len(got.Nonce) != 0 || len(got.Sig) != 0 || bytes.Contains(body, []byte(`"Ts"`)) {
			t.Fatal("unsigned prepare_req must omit Ts/Nonce/Sig")
		}
	case "prepare_req_ctrlauth":
		if got.DescriptionDigest != nil || !bytes.Contains(body, []byte(`"DescriptionDigest":null`)) {
			t.Fatal("Request.DescriptionDigest is not omitempty")
		}
		if got.Ts != 1700000000 || len(got.Nonce) != 32 || len(got.Sig) != 64 {
			t.Fatalf("ctrlauth pin ts=%d nonce=%d sig=%d", got.Ts, len(got.Nonce), len(got.Sig))
		}
		for i, b := range got.Nonce {
			if b != byte(i+1) {
				t.Fatalf("nonce[%d]=%d", i, b)
			}
		}
		for i, b := range got.Sig {
			if b != 0 {
				t.Fatalf("sig[%d]=%d", i, b)
			}
		}
		if !bytes.Contains(body, []byte(`"Ts":1700000000`)) || !bytes.Contains(body, []byte(`"Nonce":"AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="`)) {
			t.Fatal("ctrlauth wire pin missing")
		}
	case "prepare_reshare_req", "activate_reshare_req":
		if got.Kind != "reshare" || got.FromEpoch != 1 || got.Epoch != 2 {
			t.Fatalf("reshare pin Kind=%q FromEpoch=%d Epoch=%d", got.Kind, got.FromEpoch, got.Epoch)
		}
		if !bytes.Contains(body, []byte(`"FromEpoch":1`)) || !bytes.Contains(body, []byte(`"Kind":"reshare"`)) {
			t.Fatal("reshare FromEpoch/Kind wire pin missing")
		}
	case "get_slip10_root_req":
		if got.Slip10ShareIndex != 0 || got.Slip10ShareData != nil || bytes.Contains(body, []byte("Slip10Share")) {
			t.Fatal("zero slip10 fields must be omitted")
		}
	case "put_slip10_root_req":
		if got.Slip10ShareIndex != 1 || string(got.Slip10ShareData) != "slip10-share-fixture" {
			t.Fatalf("index %d data %q", got.Slip10ShareIndex, got.Slip10ShareData)
		}
	}
}

func assertResponsePin(t *testing.T, name string, got nodewire.Response, body []byte) {
	t.Helper()
	switch name {
	case "prepare_resp":
		if bytes.Contains(body, []byte("DescriptionDigest")) || got.MemberID != "node-a" {
			t.Fatal("prepare response omitempty pin")
		}
	case "query_resp":
		if got.Signature != "sig-fixture-att-sign-1" {
			t.Fatalf("Signature=%q", got.Signature)
		}
	case "query_dkg_resp", "query_reshare_resp", "activate_resp", "discard_resp":
		if len(got.DescriptionDigest) != 32 || got.MemberID == "" {
			t.Fatalf("digest %d member %q", len(got.DescriptionDigest), got.MemberID)
		}
	case "query_dkg_cardano_resp":
		if len(got.DescriptionDigest) != 32 || got.MemberID != "node-a" {
			t.Fatalf("digest %d member %q", len(got.DescriptionDigest), got.MemberID)
		}
		if got.WalletPublicMaterial == nil {
			t.Fatal("missing WalletPublicMaterial")
		}
		m := *got.WalletPublicMaterial
		if nodewire.WalletMaterialEmpty(m) || m.EngineID != "cardano_icarus" || m.ShareSchema != "cardano_icarus_account_share_v1" {
			t.Fatalf("material %+v", m)
		}
		if len(m.PublicKey) != 64 || len(m.ChainCode) != 64 {
			t.Fatalf("hex lengths pub=%d chain=%d", len(m.PublicKey), len(m.ChainCode))
		}
		if !bytes.Contains(body, []byte(`"WalletPublicMaterial":{`)) {
			t.Fatal("nested object pin missing")
		}
	case "get_slip10_root_resp":
		if got.Slip10ShareIndex != 1 || string(got.Slip10ShareData) != "slip10-share-fixture" {
			t.Fatalf("index %d data %q", got.Slip10ShareIndex, got.Slip10ShareData)
		}
	case "put_slip10_root_resp":
		if got.Slip10ShareIndex != 1 || got.Slip10ShareData != nil {
			t.Fatal("put response must not echo share bytes")
		}
	case "error_resp":
		if got.Error != "policy denied: a&b<c>" {
			t.Fatalf("Error=%q", got.Error)
		}
		if bytes.ContainsAny(body, "&<>") {
			t.Fatalf("raw html in %s", body)
		}
		for _, esc := range []string{`\u0026`, `\u003c`, `\u003e`} {
			if !bytes.Contains(body, []byte(esc)) {
				t.Fatalf("missing %s in %s", esc, body)
			}
		}
	case "unrecoverable_resp":
		if !got.Unrecoverable || !bytes.Contains(body, []byte(`"Unrecoverable":true`)) {
			t.Fatal("Unrecoverable omitempty pin")
		}
	}
}

func wireV1(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "testdata", "wire", "v1")
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
}

func readVec(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
