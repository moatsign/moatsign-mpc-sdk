package nodewire

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/libp2p/go-libp2p/core/host"
)

// Slip10 root-share control actions (Host ↔ mpc-node). Shares are encrypted at
// rest by the node; Host must not persist Slip10ShareData / Slip10RootShares.
const (
	ActionPutSlip10Root = "put_slip10_root"
	ActionGetSlip10Root = "get_slip10_root"
	// ActionNodeInfo is a read-only ops inventory (no shares / no Sign/DKG).
	ActionNodeInfo = "node_info"
)

// Slip10RootShare is one Shamir share of a 64-byte SLIP-0010 root (k‖c).
// Wire-compatible with mpcsdk.Slip10RootShare / slip10mpc.RootShare.
type Slip10RootShare struct {
	Index int
	Data  []byte
}

// PutSlip10RootShare stores one member's encrypted root share on that node.
// req.Slip10ShareData is the plaintext share; the node seals it under AAD.
func PutSlip10RootShare(ctx context.Context, h host.Host, addr string, req Request) (Response, error) {
	if strings.TrimSpace(addr) == "" {
		return Response{}, fmt.Errorf("nodewire: put_slip10_root requires route")
	}
	if req.Slip10ShareIndex < 1 || len(req.Slip10ShareData) == 0 {
		return Response{}, fmt.Errorf("nodewire: put_slip10_root requires share index and data")
	}
	if len(req.DescriptionDigest) == 0 {
		return Response{}, fmt.Errorf("nodewire: put_slip10_root requires DescriptionDigest")
	}
	req.Action = ActionPutSlip10Root
	req.Kind = "slip10_root"
	return callFn(ctx, h, addr, req)
}

// GetSlip10RootShare fetches one member's decrypted root share for a derive session.
// Caller must wipe Response.Slip10ShareData after use.
func GetSlip10RootShare(ctx context.Context, h host.Host, addr string, req Request) (Response, error) {
	if strings.TrimSpace(addr) == "" {
		return Response{}, fmt.Errorf("nodewire: get_slip10_root requires route")
	}
	if len(req.DescriptionDigest) == 0 {
		return Response{}, fmt.Errorf("nodewire: get_slip10_root requires DescriptionDigest")
	}
	req.Action = ActionGetSlip10Root
	req.Kind = "slip10_root"
	req.Slip10ShareData = nil
	return callFn(ctx, h, addr, req)
}

// DistributeSlip10RootShares puts one share per frozen member (Members[i] ← shares[i]).
// shares must be the same length as Members and already ordered for that roster.
func DistributeSlip10RootShares(ctx context.Context, h host.Host, req Request, shares []Slip10RootShare) error {
	if err := ValidateDKGRoster(req.Members, req.Members); err != nil {
		return err
	}
	if len(shares) != len(req.Members) {
		return fmt.Errorf("nodewire: slip10 share count %d != members %d", len(shares), len(req.Members))
	}
	if len(req.DescriptionDigest) == 0 {
		return fmt.Errorf("nodewire: distribute slip10 requires DescriptionDigest")
	}
	for i, name := range req.Members {
		addr := req.Routes[name]
		one := req
		one.Signers = []string{name}
		one.Slip10ShareIndex = shares[i].Index
		one.Slip10ShareData = append([]byte(nil), shares[i].Data...)
		resp, err := PutSlip10RootShare(ctx, h, addr, one)
		if err != nil {
			return fmt.Errorf("put_slip10_root %s: %w", name, err)
		}
		if resp.State != "succeeded" || resp.Error != "" {
			return fmt.Errorf("put_slip10_root %s: state=%s err=%s", name, resp.State, resp.Error)
		}
		if resp.MemberID != "" && resp.MemberID != name {
			return fmt.Errorf("put_slip10_root member id mismatch: dialed %s echoed %s", name, resp.MemberID)
		}
	}
	return nil
}

// CollectSlip10RootShares dials Signers (or Members) and returns ≥threshold shares.
// Prefer exactly threshold when more are available (stable member order).
// Caller must wipe share Data after DerivePublic / DeriveSession.
func CollectSlip10RootShares(ctx context.Context, h host.Host, req Request) ([]Slip10RootShare, error) {
	participants := req.Signers
	if len(participants) == 0 {
		participants = append([]string(nil), req.Members...)
	}
	if len(participants) == 0 {
		return nil, fmt.Errorf("nodewire: collect slip10 requires participants")
	}
	if req.Threshold < 2 {
		return nil, fmt.Errorf("nodewire: collect slip10 threshold must be ≥2")
	}
	if len(req.DescriptionDigest) == 0 {
		return nil, fmt.Errorf("nodewire: collect slip10 requires DescriptionDigest")
	}
	// Stable order for deterministic threshold subset.
	ordered := append([]string(nil), participants...)
	sort.Strings(ordered)

	out := make([]Slip10RootShare, 0, req.Threshold)
	var errs []string
	for _, name := range ordered {
		if len(out) >= req.Threshold {
			break
		}
		addr := req.Routes[name]
		one := req
		one.Signers = []string{name}
		resp, err := GetSlip10RootShare(ctx, h, addr, one)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s:%v", name, err))
			continue
		}
		if resp.State != "succeeded" || resp.Error != "" || resp.Slip10ShareIndex < 1 || len(resp.Slip10ShareData) == 0 {
			errs = append(errs, fmt.Sprintf("%s:state=%s err=%s", name, resp.State, resp.Error))
			continue
		}
		if resp.MemberID != "" && resp.MemberID != name {
			return nil, fmt.Errorf("get_slip10_root member id mismatch: dialed %s echoed %s", name, resp.MemberID)
		}
		out = append(out, Slip10RootShare{
			Index: resp.Slip10ShareIndex,
			Data:  append([]byte(nil), resp.Slip10ShareData...),
		})
	}
	if len(out) < req.Threshold {
		return nil, fmt.Errorf("%w: slip10 shares have %d want %d (%s)", ErrUnresolved, len(out), req.Threshold, strings.Join(errs, ";"))
	}
	return out, nil
}
