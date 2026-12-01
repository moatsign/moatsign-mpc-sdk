package native

import "testing"

func TestPrepareRequestFreezeAndBindingNonNil(t *testing.T) {
	req := PrepareRequest{
		FreezeDocument: []byte{0x01},
		BindingDigest:  []byte{0x02},
	}
	if req.FreezeDocument == nil || req.BindingDigest == nil {
		t.Fatal("PrepareRequest FreezeDocument and BindingDigest must stay settable")
	}
}
