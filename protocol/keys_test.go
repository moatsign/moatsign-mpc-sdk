package protocol_test

import (
	"strings"
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func TestTenantRejectWhitespace(t *testing.T) {
	cases := []protocol.TenantID{" demo", "demo ", " demo ", "\tdemo", "demo\n"}
	for _, id := range cases {
		err := protocol.ValidateTenantID(id)
		if err == nil {
			t.Fatalf("accepted %q", id)
		}
		if !strings.Contains(err.Error(), "whitespace") {
			t.Fatalf("%q: %v", id, err)
		}
		wk := protocol.WalletKey{TenantID: id, Environment: "local", WalletID: "w1"}
		if err := wk.Validate(); err == nil {
			t.Fatalf("WalletKey accepted %q", id)
		}
		ok := protocol.OperationKey{
			TenantID: id, Environment: "local", CallerScope: "sim",
			OperationKind: protocol.OpKindSign, OperationID: "op1",
		}
		if err := ok.Validate(); err == nil {
			t.Fatalf("OperationKey accepted %q", id)
		}
	}
}

func TestTenantAccept(t *testing.T) {
	if err := protocol.ValidateTenantID("demo"); err != nil {
		t.Fatal(err)
	}
	if err := protocol.ValidateTenantID(""); err == nil {
		t.Fatal("empty tenant accepted")
	}
}
