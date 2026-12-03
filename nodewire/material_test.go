package nodewire

import (
	"context"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/host"
)

func TestCollectDKGRejectsMismatchedWalletMaterial(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	matA := WalletPublicMaterial{
		PublicKey:    "aa",
		ChainCode:    "bb",
		EngineID:     "cardano_icarus",
		ShareSchema:  "cardano_icarus_account_share_v1",
		AccountIndex: 0,
	}
	matB := matA
	matB.ChainCode = "cc"
	digest := []byte{1, 2, 3}
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if req.Action != "query" {
			return Response{State: "started"}, nil
		}
		mat := matA
		if addr == "b" {
			mat = matB
		}
		return Response{
			State:                "succeeded",
			PublicKey:            "pk",
			DescriptionDigest:    digest,
			WalletPublicMaterial: &mat,
		}, nil
	}
	_, err := CollectDKG(context.Background(), nil, Request{
		Kind: "dkg", Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes: map[string]string{"a": "a", "b": "b"},
	})
	if err == nil || !strings.Contains(err.Error(), "wallet public material") {
		t.Fatalf("want material mismatch, got %v", err)
	}
}

func TestCollectDKGRejectsPartialWalletMaterial(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	mat := WalletPublicMaterial{
		PublicKey: "aa", ChainCode: "bb", EngineID: "cardano_icarus",
		ShareSchema: "cardano_icarus_account_share_v1", AccountIndex: 0,
	}
	digest := []byte{9}
	callFn = func(_ context.Context, _ host.Host, addr string, req Request) (Response, error) {
		if req.Action != "query" {
			return Response{State: "started"}, nil
		}
		out := Response{State: "succeeded", PublicKey: "pk", DescriptionDigest: digest}
		if addr == "a" {
			m := mat
			out.WalletPublicMaterial = &m
		}
		return out, nil
	}
	_, err := CollectDKGParties(context.Background(), nil, Request{
		Kind: "dkg", Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes: map[string]string{"a": "a", "b": "b"},
	})
	if err == nil || !strings.Contains(err.Error(), "missing wallet public material") {
		t.Fatalf("want partial material error, got %v", err)
	}
}

func TestCollectDKGPartiesAgreesWalletMaterial(t *testing.T) {
	prev := callFn
	t.Cleanup(func() { callFn = prev })
	mat := WalletPublicMaterial{
		PublicKey:    strings.Repeat("ab", 32),
		ChainCode:    strings.Repeat("cd", 32),
		EngineID:     "cardano_icarus",
		ShareSchema:  "cardano_icarus_account_share_v1",
		AccountIndex: 2,
	}
	digest := []byte{7, 8}
	callFn = func(_ context.Context, _ host.Host, _ string, req Request) (Response, error) {
		if req.Action != "query" {
			return Response{State: "started"}, nil
		}
		m := mat
		return Response{
			State: "succeeded", PublicKey: "pk", DescriptionDigest: digest,
			WalletPublicMaterial: &m,
		}, nil
	}
	set, err := CollectDKGParties(context.Background(), nil, Request{
		Kind: "dkg", Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes: map[string]string{"a": "a", "b": "b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !WalletMaterialEqual(set.WalletPublicMaterial, mat) {
		t.Fatalf("set material %+v", set.WalletPublicMaterial)
	}
	for _, c := range set.Confirms {
		if !WalletMaterialEqual(c.WalletPublicMaterial, mat) {
			t.Fatalf("confirm %s material %+v", c.MemberID, c.WalletPublicMaterial)
		}
	}
	got, err := CollectDKG(context.Background(), nil, Request{
		Kind: "dkg", Members: []string{"a", "b"}, Signers: []string{"a", "b"},
		Routes: map[string]string{"a": "a", "b": "b"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.WalletPublicMaterial == nil || !WalletMaterialEqual(*got.WalletPublicMaterial, mat) {
		t.Fatalf("collect resp material %+v", got.WalletPublicMaterial)
	}
}