// Package nodewire is the Host client for authenticated node control calls.
// The host persists the request before issuing these calls.
//
// The authoritative control-frame contract is 07 docs/wire. The node
// implementation lives in the 07 node repository. In-process lifecycle DTOs
// have been removed from the SDK; they live in the node repository. Nodes do
// not import this package.
package nodewire

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	libprotocol "github.com/libp2p/go-libp2p/core/protocol"
	"github.com/moatsign/moatsign-mpc-sdk/p2p"
	ma "github.com/multiformats/go-multiaddr"
)

var routeTraceMu sync.Mutex

// RouteTraceEnv is the path env var for JSONL actual-remote evidence.
const RouteTraceEnv = "MOATSIGN_ROUTE_TRACE"

func appendRouteTrace(proto libprotocol.ID, dialAddr, actualRemote string) {
	path := strings.TrimSpace(os.Getenv(RouteTraceEnv))
	if path == "" {
		return
	}
	row, err := json.Marshal(map[string]string{
		"ts":           time.Now().UTC().Format(time.RFC3339Nano),
		"protocol":     string(proto),
		"dialAddr":     dialAddr,
		"actualRemote": actualRemote,
	})
	if err != nil {
		return
	}
	routeTraceMu.Lock()
	defer routeTraceMu.Unlock()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	_, _ = f.Write(append(row, '\n'))
	_ = f.Close()
}

// ErrUnresolved means no signer returned a durable succeeded result yet.
// Cancel, timeout, or a subset of dial failures must not be treated as
// confirmed absence of a signature — the host should reconcile.
var ErrUnresolved = errors.New("nodewire: attempt unresolved")

// ControlProtocol is the production Host↔node prepare/start/query/… id
// (/moatsign/attempt/1). This package is the Host client; the node
// implementation is in 07. Authoritative contract: 07 docs/wire.
// Do not confuse with p2p.ProtocolID (/moatsign/mpc/1.0.0) used by protocol.*Frame smoke.
const ControlProtocol libprotocol.ID = "/moatsign/attempt/1"

// RoundProtocol names the member↔member round protocol id (/moatsign/round/1,
// nodeproc.RoundEnvelope). That path is implemented in the 07 node repository,
// not by this Host client. Do not confuse it with protocol.RoundFrame smoke.
// Authoritative contract: 07 docs/wire.
const RoundProtocol libprotocol.ID = "/moatsign/round/1"

type Request struct {
	Action, Tenant, Environment, Wallet, Operation, Attempt, Kind, Path string
	Epoch                                                               uint64
	// FromEpoch is required for Kind=reshare (source epoch N). Epoch is to_epoch (N+1).
	FromEpoch         uint64 `json:",omitempty"`
	Threshold         int
	Members, Signers  []string
	ChainCode, Digest []byte
	// DescriptionDigest binds the host activate decision to the pending share
	// description digest. Required on DKG activate; echoed on DKG query
	// save-confirm responses. Also binds Slip10 root-share put/get.
	DescriptionDigest            []byte
	Routes                       map[string]string
	Algorithm, ExpectedPublicKey string
	// Slip10ShareIndex / Slip10ShareData carry one Shamir share of a SLIP-0010
	// root for put_slip10_root / get_slip10_root. Host must not persist these.
	Slip10ShareIndex int    `json:",omitempty"`
	Slip10ShareData  []byte `json:",omitempty"`
	// Ts is Unix seconds UTC. Nonce is the 32-byte replay id. Sig is the
	// 64-byte Ed25519 signature over DigestForSign. omitempty omits zeros so
	// unsigned goldens round-trip; the node rejects a frame that omits them.
	// DigestForSign includes Ts and Nonce and excludes Sig. Field layout matches
	// 07 ctrlwire.Request (D-Indep: no import).
	Ts    int64  `json:",omitempty"`
	Nonce []byte `json:",omitempty"`
	Sig   []byte `json:",omitempty"`
}
type Response struct {
	State, PublicKey, Signature, Error string
	// DescriptionDigest is the node's pending-share digest on a DKG save confirm.
	DescriptionDigest []byte `json:",omitempty"`
	// MemberID is the node name echoing this response. The collector matches it
	// to the member it dialed.
	MemberID string `json:",omitempty"`
	// Unrecoverable is an explicit attestation that this DKG attempt cannot
	// recover a share. Timeout and dial failure leave it false.
	Unrecoverable bool `json:",omitempty"`
	// Slip10ShareIndex / Slip10ShareData return one root share on get_slip10_root.
	// Callers must wipe after DerivePublic / DeriveSession.
	Slip10ShareIndex int    `json:",omitempty"`
	Slip10ShareData  []byte `json:",omitempty"`
	// WalletPublicMaterial is Cardano icarus account pub + chain code (shape A).
	WalletPublicMaterial *WalletPublicMaterial `json:",omitempty"`
	// NodeInfo is filled only for action=node_info (read-only ops inventory).
	NodeInfo *NodeInfo `json:",omitempty"`
}

// PartyConfirm is one member's DKG save confirmation.
// MemberID is the frozen member name. PeerID is taken from that member's route
// when the route is a multiaddr that contains a peer id.
type PartyConfirm struct {
	MemberID             string
	PeerID               string
	PublicKey            string
	DescriptionDigest    []byte
	WalletPublicMaterial WalletPublicMaterial
}

// DKGSaveSet is the all-n save-confirm result. Confirms has one entry per frozen member.
type DKGSaveSet struct {
	PublicKey            string
	DescriptionDigest    []byte
	WalletPublicMaterial WalletPublicMaterial
	Confirms             []PartyConfirm
}

// ActivateReceipt is one member's activate acknowledgement.
type ActivateReceipt struct {
	MemberID          string
	PeerID            string
	PublicKey         string
	DescriptionDigest []byte
}

// DiscardReceipt is one member's discard acknowledgement.
// A member with no local share still returns one.
type DiscardReceipt struct {
	MemberID          string
	PeerID            string
	DescriptionDigest []byte
}

// ErrShareUnrecoverable means a member explicitly attested that this DKG
// attempt cannot recover a share. It is not a timeout or a disconnect.
var ErrShareUnrecoverable = errors.New("nodewire: dkg share unrecoverable")

// ErrDKGRoster is a deterministic rejection of the DKG member roster.
// A mismatched or duplicate set must not start or continue the attempt.
var ErrDKGRoster = errors.New("dkg roster")

// callFn is the control Call used by Coordinate. Tests and examples replace it
// via SetControlCall.
var callFn = Call

// SetControlCall replaces the control call used by Collect and Activate.
// The restore function puts the previous call back. Drivers and examples use
// this to replay a decision without a live cluster; production uses Call.
func SetControlCall(fn func(context.Context, host.Host, string, Request) (Response, error)) (restore func()) {
	prev := callFn
	if fn == nil {
		callFn = Call
	} else {
		callFn = fn
	}
	return func() { callFn = prev }
}

func Exchange(ctx context.Context, h host.Host, addr string, proto libprotocol.ID, in, out any) (string, error) {
	m, err := ma.NewMultiaddr(addr)
	if err != nil {
		return "", err
	}
	info, err := peer.AddrInfoFromP2pAddr(m)
	if err != nil {
		return "", err
	}
	relay := strings.Contains(addr, "/p2p-circuit")
	if relay {
		ctx = network.WithAllowLimitedConn(ctx, "MPC relay")
		// Pin circuit dial addrs. Prefer an existing relayed conn for the stream
		// so swarm's "prefer unlimited/direct" ranker cannot bypass the route.
		h.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.TempAddrTTL)
	}
	var last error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(time.Duration(attempt*50) * time.Millisecond):
			}
		}
		if relay && !hasCircuitConn(h, info.ID) {
			// Connect is a no-op when any conn exists; drop non-circuit so the
			// next Connect dials /p2p-circuit. forceRelay peers should
			// circuitize outbound routes so this path stays rare.
			_ = h.Network().ClosePeer(info.ID)
			h.Peerstore().ClearAddrs(info.ID)
			h.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.TempAddrTTL)
		}
		if err = h.Connect(ctx, *info); err != nil {
			last = err
			continue
		}
		stream, err := h.NewStream(ctx, info.ID, proto)
		if err != nil {
			last = err
			continue
		}
		actual := stream.Conn().RemoteMultiaddr().String()
		if relay && !strings.Contains(actual, "/p2p-circuit") {
			stream.Reset()
			last = fmt.Errorf("relay route required")
			continue
		}
		deadline := time.Now().Add(10 * time.Minute)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		stream.SetDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { stream.Reset() })
		err = p2p.SendFrame(stream, in)
		if err == nil {
			err = p2p.RecvFrame(stream, out)
		}
		stop()
		_ = stream.Close()
		if err == nil {
			appendRouteTrace(proto, addr, actual)
			return actual, nil
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("exchange failed")
	}
	return "", last
}

func hasCircuitConn(h host.Host, id peer.ID) bool {
	for _, c := range h.Network().ConnsToPeer(id) {
		if strings.Contains(c.RemoteMultiaddr().String(), "/p2p-circuit") {
			return true
		}
	}
	return false
}

// Call is the only Host signing point. It stamps a fresh Ts and 32-byte Nonce,
// signs DigestForSign with h.Peerstore().PrivKey(h.ID()), then dials.
// batchCall sets Action and then calls Call once per signer, so each hop is
// signed after that Action is final. Exchange may resend this same signed
// frame; Collect must not sign once and fan the signature out.
// A missing private key returns an error and does not send the frame.
func Call(ctx context.Context, h host.Host, addr string, req Request) (Response, error) {
	signed, err := signOutgoing(h, req)
	if err != nil {
		return Response{}, err
	}
	var r Response
	_, err = Exchange(ctx, h, addr, ControlProtocol, signed, &r)
	if err == nil && r.Error != "" {
		err = fmt.Errorf("node: %s", r.Error)
	}
	return r, err
}

// signOutgoing fills Ts, Nonce, and Sig on a copy. The caller's Request is unchanged.
func signOutgoing(h host.Host, req Request) (Request, error) {
	if h == nil {
		return Request{}, fmt.Errorf("ctrlauth: host required")
	}
	ps := h.Peerstore()
	if ps == nil {
		return Request{}, fmt.Errorf("ctrlauth: missing identity private key")
	}
	priv := ps.PrivKey(h.ID())
	if priv == nil {
		return Request{}, fmt.Errorf("ctrlauth: missing identity private key")
	}
	req.Ts = time.Now().Unix()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return Request{}, fmt.Errorf("ctrlauth: nonce: %w", err)
	}
	req.Nonce = nonce
	req.Sig = nil
	digest, err := DigestForSign(req)
	if err != nil {
		return Request{}, err
	}
	sig, err := priv.Sign(digest)
	if err != nil {
		return Request{}, fmt.Errorf("ctrlauth: sign: %w", err)
	}
	if len(sig) != 64 {
		return Request{}, fmt.Errorf("ctrlauth: sign: signature length %d", len(sig))
	}
	req.Sig = sig
	return req, nil
}

// ProbeDial checks whether addr is currently reachable (Connect only). Used by
// hosts that keep Routes configured for stopped peers and select Signers by
// reachability instead of deleting multiaddrs.
func ProbeDial(ctx context.Context, h host.Host, addr string) error {
	m, err := ma.NewMultiaddr(addr)
	if err != nil {
		return err
	}
	info, err := peer.AddrInfoFromP2pAddr(m)
	if err != nil {
		return err
	}
	if strings.Contains(addr, "/p2p-circuit") {
		ctx = network.WithAllowLimitedConn(ctx, "MPC relay probe")
	}
	return h.Connect(ctx, *info)
}

func Coordinate(ctx context.Context, h host.Host, req Request) (Response, error) {
	if len(req.Signers) == 0 {
		return Response{}, fmt.Errorf("no participants")
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "dkg":
		// Convenience path: collect all-n save confirms, then activate all-n.
		// Authority hosts that must persist the activate decision BEFORE notify
		// should call CollectDKG then ActivateDKG separately.
		result, err := CollectDKG(ctx, h, req)
		if err != nil {
			return Response{}, err
		}
		req.ExpectedPublicKey = result.PublicKey
		req.DescriptionDigest = append([]byte(nil), result.DescriptionDigest...)
		if err := ActivateDKG(ctx, h, req); err != nil {
			return Response{}, err
		}
		return result, nil
	case "reshare":
		// Same two-phase shape as DKG; validates FromEpoch/to_epoch + binding digest.
		result, err := CollectReshare(ctx, h, req)
		if err != nil {
			return Response{}, err
		}
		req.ExpectedPublicKey = result.PublicKey
		req.DescriptionDigest = append([]byte(nil), result.DescriptionDigest...)
		if err := ActivateReshare(ctx, h, req); err != nil {
			return Response{}, err
		}
		return result, nil
	default:
		return coordinateSign(ctx, h, req)
	}
}

// ValidateDKGRoster requires participants to be exactly the frozen member set.
// Duplicate names, a missing member, or an extra member are explicit failures
// and must not start the protocol.
func ValidateDKGRoster(frozen, participants []string) error {
	if err := rejectDuplicateMembers("frozen member", frozen); err != nil {
		return err
	}
	if err := rejectDuplicateMembers("participant", participants); err != nil {
		return err
	}
	if len(frozen) == 0 {
		return fmt.Errorf("%w: frozen member set empty", ErrDKGRoster)
	}
	if len(participants) == 0 {
		return fmt.Errorf("%w: participant set empty", ErrDKGRoster)
	}
	missing, extra := rosterDiff(frozen, participants)
	if len(missing) > 0 || len(extra) > 0 {
		return fmt.Errorf("%w: participant set does not match frozen member set missing=%s extra=%s", ErrDKGRoster, strings.Join(missing, ","), strings.Join(extra, ","))
	}
	return nil
}

func rejectDuplicateMembers(kind string, names []string) error {
	seen := map[string]int{}
	var dups []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" {
			return fmt.Errorf("%w: empty %s id", ErrDKGRoster, kind)
		}
		seen[n]++
		if seen[n] == 2 {
			dups = append(dups, n)
		}
	}
	if len(dups) == 0 {
		return nil
	}
	sort.Strings(dups)
	return fmt.Errorf("%w: duplicate %s %s", ErrDKGRoster, kind, strings.Join(dups, ","))
}

func rosterDiff(frozen, participants []string) (missing, extra []string) {
	have := map[string]struct{}{}
	for _, n := range participants {
		have[strings.TrimSpace(n)] = struct{}{}
	}
	want := map[string]struct{}{}
	for _, n := range frozen {
		n = strings.TrimSpace(n)
		want[n] = struct{}{}
		if _, ok := have[n]; !ok {
			missing = append(missing, n)
		}
	}
	for _, n := range participants {
		n = strings.TrimSpace(n)
		if _, ok := want[n]; !ok {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

// peerIDFromRoute returns the peer id embedded in a multiaddr route.
// A non-multiaddr route (in-process name) yields an empty id and no error.
func peerIDFromRoute(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" || !strings.Contains(addr, "/p2p/") {
		return "", nil
	}
	m, err := ma.NewMultiaddr(addr)
	if err != nil {
		return "", fmt.Errorf("%w: route %q: %v", ErrDKGRoster, addr, err)
	}
	info, err := peer.AddrInfoFromP2pAddr(m)
	if err != nil || info.ID == "" {
		return "", fmt.Errorf("%w: route %q has no peer id", ErrDKGRoster, addr)
	}
	return info.ID.String(), nil
}

// CollectDKG runs prepare→start→query until every frozen member returns a
// matching DKG save confirm. It does not activate shares — the host must
// persist the activate decision first. The canonical Response is the shared
// public key and description digest; per-member rows are on CollectDKGParties.
func CollectDKG(ctx context.Context, h host.Host, req Request) (Response, error) {
	req.Kind = "dkg"
	return CollectCeremony(ctx, h, req)
}

// CollectReshare is CollectDKG for Kind=reshare (FromEpoch=N, Epoch=N+1).
// Host must assert returned PublicKey equals the active@FromEpoch group key
// before ActivateReshare.
func CollectReshare(ctx context.Context, h host.Host, req Request) (Response, error) {
	if err := ValidateReshareRequest(req); err != nil {
		return Response{}, err
	}
	req.Kind = "reshare"
	return CollectCeremony(ctx, h, req)
}

// CollectCeremony collects all-n save confirms for Kind dkg or reshare.
func CollectCeremony(ctx context.Context, h host.Host, req Request) (Response, error) {
	set, err := CollectCeremonyParties(ctx, h, req)
	if err != nil {
		return Response{}, err
	}
	var wm *WalletPublicMaterial
	if !WalletMaterialEmpty(set.WalletPublicMaterial) {
		m := set.WalletPublicMaterial
		wm = &m
	}
	return Response{
		State:                "succeeded",
		PublicKey:            set.PublicKey,
		DescriptionDigest:    append([]byte(nil), set.DescriptionDigest...),
		WalletPublicMaterial: wm,
	}, nil
}

// CollectDKGParties is CollectDKG with one save confirm per frozen member.
// MemberID matches the dialed member. PeerID is set when that member's route
// carries a peer id. A participant set that is not the frozen member set is
// rejected before any control call.
func CollectDKGParties(ctx context.Context, h host.Host, req Request) (DKGSaveSet, error) {
	req.Kind = "dkg"
	return CollectCeremonyParties(ctx, h, req)
}

// CollectReshareParties is CollectDKGParties for Kind=reshare.
func CollectReshareParties(ctx context.Context, h host.Host, req Request) (DKGSaveSet, error) {
	if err := ValidateReshareRequest(req); err != nil {
		return DKGSaveSet{}, err
	}
	req.Kind = "reshare"
	return CollectCeremonyParties(ctx, h, req)
}

// CollectCeremonyParties collects one save confirm per frozen member for dkg|reshare.
func CollectCeremonyParties(ctx context.Context, h host.Host, req Request) (DKGSaveSet, error) {
	if err := ValidateDKGRoster(req.Members, req.Signers); err != nil {
		return DKGSaveSet{}, err
	}
	kind := ceremonyKind(req.Kind)
	req.Kind = kind
	label := kind
	results := make([]Response, len(req.Signers))
	var lastBatchErr error
	for _, action := range []string{"prepare", "start", "query"} {
		if err := batchCall(ctx, h, &req, results, action); err != nil {
			lastBatchErr = err
		}
		if members := unrecoverableMembers(req.Signers, results); len(members) > 0 {
			return DKGSaveSet{}, fmt.Errorf("%w: %s", ErrShareUnrecoverable, strings.Join(members, ","))
		}
		set, ready, err := assembleSaveSet(req, results)
		if err != nil {
			return DKGSaveSet{}, err
		}
		if ready {
			return set, nil
		}
	}
	missing := missingSaveMembers(req.Signers, results)
	if lastBatchErr != nil {
		return DKGSaveSet{}, fmt.Errorf("%w: %s save confirm missing for %s: %v", ErrUnresolved, label, strings.Join(missing, ","), lastBatchErr)
	}
	return DKGSaveSet{}, fmt.Errorf("%w: %s save confirm missing for %s", ErrUnresolved, label, strings.Join(missing, ","))
}

// ActivateDKG notifies every signer to activate the pending share bound to
// req.DescriptionDigest. All n must succeed; partial success is unresolved.
func ActivateDKG(ctx context.Context, h host.Host, req Request) error {
	req.Kind = "dkg"
	return ActivateCeremony(ctx, h, req)
}

// ActivateReshare activates pending reshare shares (Kind=reshare) on all members.
func ActivateReshare(ctx context.Context, h host.Host, req Request) error {
	if err := ValidateReshareRequest(req); err != nil {
		return err
	}
	req.Kind = "reshare"
	return ActivateCeremony(ctx, h, req)
}

// ActivateCeremony notifies every signer to activate the pending share bound to
// req.DescriptionDigest for Kind dkg or reshare.
func ActivateCeremony(ctx context.Context, h host.Host, req Request) error {
	_, err := ActivateCeremonyReceipts(ctx, h, req)
	return err
}

// ActivateDKGReceipts returns one receipt per member that actually activated.
// A partial set is returned together with an error so the host can record the
// receipts it has and still refuse to publish. Roster mismatches are rejected
// before any activate call.
func ActivateDKGReceipts(ctx context.Context, h host.Host, req Request) ([]ActivateReceipt, error) {
	req.Kind = "dkg"
	return ActivateCeremonyReceipts(ctx, h, req)
}

// ActivateReshareReceipts is ActivateDKGReceipts for Kind=reshare.
func ActivateReshareReceipts(ctx context.Context, h host.Host, req Request) ([]ActivateReceipt, error) {
	if err := ValidateReshareRequest(req); err != nil {
		return nil, err
	}
	req.Kind = "reshare"
	return ActivateCeremonyReceipts(ctx, h, req)
}

// ActivateCeremonyReceipts returns one receipt per member that actually activated.
func ActivateCeremonyReceipts(ctx context.Context, h host.Host, req Request) ([]ActivateReceipt, error) {
	if err := ValidateDKGRoster(req.Members, req.Signers); err != nil {
		return nil, err
	}
	if len(req.DescriptionDigest) == 0 {
		return nil, fmt.Errorf("activate requires DescriptionDigest")
	}
	if strings.TrimSpace(req.ExpectedPublicKey) == "" {
		return nil, fmt.Errorf("activate requires ExpectedPublicKey")
	}
	req.Kind = ceremonyKind(req.Kind)
	results := make([]Response, len(req.Signers))
	callErr := batchCall(ctx, h, &req, results, "activate")
	receipts := make([]ActivateReceipt, 0, len(req.Signers))
	var missing []string
	seenPeer := map[string]string{}
	for i, name := range req.Signers {
		r := results[i]
		if r.MemberID != "" && r.MemberID != name {
			return receipts, fmt.Errorf("activate member id mismatch: dialed %s echoed %s", name, r.MemberID)
		}
		peerID, err := peerIDFromRoute(req.Routes[name])
		if err != nil {
			return receipts, err
		}
		ok := r.State == "succeeded" && r.Error == ""
		if ok && len(r.DescriptionDigest) > 0 && !bytes.Equal(r.DescriptionDigest, req.DescriptionDigest) {
			ok = false
		}
		if ok && r.PublicKey != "" && r.PublicKey != req.ExpectedPublicKey {
			return receipts, fmt.Errorf("activate public key mismatch from %s", name)
		}
		if !ok {
			missing = append(missing, name)
			continue
		}
		if peerID != "" {
			if prev, exists := seenPeer[peerID]; exists {
				return receipts, fmt.Errorf("%w: duplicate peer id %s for %s and %s", ErrDKGRoster, peerID, prev, name)
			}
			seenPeer[peerID] = name
		}
		receipts = append(receipts, ActivateReceipt{
			MemberID:          name,
			PeerID:            peerID,
			PublicKey:         req.ExpectedPublicKey,
			DescriptionDigest: append([]byte(nil), req.DescriptionDigest...),
		})
	}
	if len(missing) > 0 || callErr != nil {
		return receipts, fmt.Errorf("%w: activate incomplete missing=%s: %v", ErrUnresolved, strings.Join(missing, ","), callErr)
	}
	return receipts, nil
}

func ceremonyKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "reshare":
		return "reshare"
	default:
		return "dkg"
	}
}

func validateReshareEpochs(req Request) error {
	if req.FromEpoch == 0 {
		return fmt.Errorf("reshare requires FromEpoch")
	}
	if req.Epoch == 0 {
		return fmt.Errorf("reshare requires Epoch (to_epoch)")
	}
	if req.Epoch != req.FromEpoch+1 {
		return fmt.Errorf("reshare Epoch %d must be FromEpoch+1 (%d)", req.Epoch, req.FromEpoch+1)
	}
	return nil
}

// DiscardDKGReceipts notifies every frozen member to seal the attempt.
// A member that already discarded returns that original state. Partial
// receipts are returned with an error so the host can store what it has
// and still refuse to open another attempt.
func DiscardDKGReceipts(ctx context.Context, h host.Host, req Request) ([]DiscardReceipt, error) {
	if err := ValidateDKGRoster(req.Members, req.Signers); err != nil {
		return nil, err
	}
	if len(req.DescriptionDigest) == 0 {
		return nil, fmt.Errorf("discard requires DescriptionDigest")
	}
	req.Kind = ceremonyKind(req.Kind)
	results := make([]Response, len(req.Signers))
	callErr := batchCall(ctx, h, &req, results, "discard")
	receipts := make([]DiscardReceipt, 0, len(req.Signers))
	var missing []string
	for i, name := range req.Signers {
		r := results[i]
		if r.MemberID != "" && r.MemberID != name {
			return receipts, fmt.Errorf("discard member id mismatch: dialed %s echoed %s", name, r.MemberID)
		}
		ok := r.State == "discarded" && r.Error == ""
		if ok && len(r.DescriptionDigest) > 0 && !bytes.Equal(r.DescriptionDigest, req.DescriptionDigest) {
			ok = false
		}
		if !ok {
			missing = append(missing, name)
			continue
		}
		peerID, err := peerIDFromRoute(req.Routes[name])
		if err != nil {
			return receipts, err
		}
		receipts = append(receipts, DiscardReceipt{
			MemberID:          name,
			PeerID:            peerID,
			DescriptionDigest: append([]byte(nil), req.DescriptionDigest...),
		})
	}
	if len(missing) > 0 || callErr != nil {
		return receipts, fmt.Errorf("%w: discard incomplete missing=%s: %v", ErrUnresolved, strings.Join(missing, ","), callErr)
	}
	return receipts, nil
}

// CancelAttempt delivers one cancel to every signer. A member that already
// finished returns its original success; the caller must not treat that as a
// new terminal cancel.
func CancelAttempt(ctx context.Context, h host.Host, req Request) ([]Response, error) {
	if err := ValidateDKGRoster(req.Members, req.Signers); err != nil {
		return nil, err
	}
	results := make([]Response, len(req.Signers))
	err := batchCall(ctx, h, &req, results, "cancel")
	return results, err
}

func unrecoverableMembers(signers []string, results []Response) []string {
	var names []string
	for i, name := range signers {
		if i < len(results) && results[i].Unrecoverable {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func coordinateSign(ctx context.Context, h host.Host, req Request) (Response, error) {
	results := make([]Response, len(req.Signers))
	var lastBatchErr error
	for _, action := range []string{"prepare", "start", "query"} {
		if err := batchCall(ctx, h, &req, results, action); err != nil {
			lastBatchErr = err
		}
		result, err := pickSignSucceeded(results)
		if err != nil {
			return Response{}, err
		}
		if result.State == "succeeded" {
			return result, nil
		}
	}
	if lastBatchErr != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrUnresolved, lastBatchErr)
	}
	return Response{}, ErrUnresolved
}

func batchCall(ctx context.Context, h host.Host, req *Request, results []Response, action string) error {
	req.Action = action
	errs := make([]error, len(results))
	var wg sync.WaitGroup
	for i, name := range req.Signers {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			results[i], errs[i] = callFn(ctx, h, req.Routes[name], *req)
		}(i, name)
	}
	wg.Wait()
	var first error
	for _, e := range errs {
		if e != nil && first == nil {
			first = e
		}
	}
	return first
}

// assembleSaveSet builds one confirm per signer. A digest or member-id conflict
// among completed responses is a hard error even if another member is not ready.
// ready is false when every completed confirm agrees but the set is not yet full.
func assembleSaveSet(req Request, results []Response) (DKGSaveSet, bool, error) {
	if len(req.Signers) != len(results) {
		return DKGSaveSet{}, false, fmt.Errorf("dkg confirm roster mismatch")
	}
	confirms := make([]PartyConfirm, 0, len(req.Signers))
	seenPeer := map[string]string{}
	incomplete := false
	var canon PartyConfirm
	var materialCanon WalletPublicMaterial
	materialSeen := false
	for i, name := range req.Signers {
		r := results[i]
		if r.MemberID != "" && r.MemberID != name {
			return DKGSaveSet{}, false, fmt.Errorf("dkg save confirm member id mismatch: dialed %s echoed %s", name, r.MemberID)
		}
		if r.State != "succeeded" || r.PublicKey == "" || len(r.DescriptionDigest) == 0 {
			incomplete = true
			continue
		}
		peerID, err := peerIDFromRoute(req.Routes[name])
		if err != nil {
			return DKGSaveSet{}, false, err
		}
		if peerID != "" {
			if prev, ok := seenPeer[peerID]; ok {
				return DKGSaveSet{}, false, fmt.Errorf("%w: duplicate peer id %s for %s and %s", ErrDKGRoster, peerID, prev, name)
			}
			seenPeer[peerID] = name
		}
		mat := walletMaterialFromResponse(r)
		if !WalletMaterialEmpty(mat) {
			if materialSeen {
				if !WalletMaterialEqual(mat, materialCanon) {
					return DKGSaveSet{}, false, fmt.Errorf("inconsistent wallet public material from %s", name)
				}
			} else {
				materialCanon = mat
				materialSeen = true
			}
		} else if materialSeen {
			return DKGSaveSet{}, false, fmt.Errorf("missing wallet public material from %s", name)
		}
		c := PartyConfirm{
			MemberID:             name,
			PeerID:               peerID,
			PublicKey:            r.PublicKey,
			DescriptionDigest:    append([]byte(nil), r.DescriptionDigest...),
			WalletPublicMaterial: mat,
		}
		if canon.MemberID == "" {
			canon = c
		} else if c.PublicKey != canon.PublicKey {
			return DKGSaveSet{}, false, fmt.Errorf("inconsistent dkg public key from %s", name)
		} else if !bytes.Equal(c.DescriptionDigest, canon.DescriptionDigest) {
			return DKGSaveSet{}, false, fmt.Errorf("inconsistent dkg description digest from %s", name)
		}
		confirms = append(confirms, c)
	}
	if incomplete {
		return DKGSaveSet{}, false, nil
	}
	return DKGSaveSet{
		PublicKey:            canon.PublicKey,
		DescriptionDigest:    append([]byte(nil), canon.DescriptionDigest...),
		WalletPublicMaterial: materialCanon,
		Confirms:             confirms,
	}, true, nil
}

func missingSaveMembers(signers []string, results []Response) []string {
	var missing []string
	for i, name := range signers {
		if i >= len(results) {
			missing = append(missing, name)
			continue
		}
		r := results[i]
		if r.State != "succeeded" || r.PublicKey == "" || len(r.DescriptionDigest) == 0 {
			missing = append(missing, name)
		}
	}
	return missing
}

func pickSignSucceeded(results []Response) (Response, error) {
	var result Response
	for _, r := range results {
		if r.State != "succeeded" || r.Signature == "" {
			continue
		}
		if result.State != "" && r.Signature != result.Signature {
			return Response{}, fmt.Errorf("inconsistent public result")
		}
		result = r
	}
	return result, nil
}
