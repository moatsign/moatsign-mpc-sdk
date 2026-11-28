package protocol_test

import (
	"testing"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

func TestParseEVMDepositPathAccept(t *testing.T) {
	ok := []string{"0/0", "0/1", "0/2147483647"}
	for _, p := range ok {
		norm, err := protocol.NormalizeEVMDepositPath(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if norm != p {
			t.Fatalf("normalize %q -> %q", p, norm)
		}
	}
}

func TestParseEVMDepositPathReject(t *testing.T) {
	bad := []string{
		"", "0", "0/0/1", "1/0", "0/-1", "0/01", "0/2147483648",
		"m/44'/60'/0'/0/0", "/0/0", "0/0'", "0'/0", "0/0h", " 0/0", "0/0 ",
	}
	for _, p := range bad {
		if _, _, err := protocol.ParseEVMDepositPath(p); err == nil {
			t.Fatalf("accepted %q", p)
		}
	}
}
