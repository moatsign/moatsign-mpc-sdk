package icarusmpc

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/islishude/tss"
	frost "github.com/islishude/tss/frost/ed25519"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
)

// SignResult is a child-key threshold signature (standard Ed25519; ≠ XPrv.Sign bytes).
type SignResult struct {
	Role           uint32 `json:"role"`
	Index          uint32 `json:"index"`
	Path           string `json:"path"`
	ChildPubHex    string `json:"child_pub_hex"`
	MessageHex     string `json:"message_hex"`
	SignatureHex   string `json:"signature_hex"`
	Verify         string `json:"verify"` // pass|fail
	SignerParties  []int  `json:"signer_parties"`
	Honesty        string `json:"honesty"`
}

// SignDerived runs FROST signing with SigningContext path = [role, index]
// (one cumulative AdditiveShift). Never ReconstructSecretKey + local Sign.
// factory is required; labs pass NewLabSecurity.
func SignDerived(mat *AccountMaterial, role, index uint32, message []byte, signerPartyIDs []int, factory SecurityFactory) (SignResult, error) {
	if mat == nil || len(mat.Shares) == 0 {
		return SignResult{}, fmt.Errorf("icarusmpc: nil material")
	}
	if factory == nil {
		return SignResult{}, fmt.Errorf("icarusmpc: SecurityFactory required (pass NewLabSecurity for lab)")
	}
	if role != icarus.RoleExternal && role != icarus.RoleChange {
		return SignResult{}, fmt.Errorf("icarusmpc: role must be 0 or 1")
	}
	if len(message) == 0 {
		return SignResult{}, fmt.Errorf("icarusmpc: empty message")
	}
	if len(signerPartyIDs) < mat.Threshold {
		return SignResult{}, fmt.Errorf("icarusmpc: below threshold: need >= %d signers, got %d", mat.Threshold, len(signerPartyIDs))
	}
	sort.Ints(signerPartyIDs)
	signers := make([]*frost.KeyShare, 0, len(signerPartyIDs))
	partySet := make(tss.PartySet, 0, len(signerPartyIDs))
	for _, id := range signerPartyIDs {
		share, ok := mat.Shares[id]
		if !ok || share == nil {
			return SignResult{}, fmt.Errorf("icarusmpc: missing share for party %d", id)
		}
		signers = append(signers, share)
		partySet = append(partySet, tss.PartyID(id))
	}
	partySet = tss.SortParties(partySet)
	security := factory(partySet)
	if security == nil {
		return SignResult{}, fmt.Errorf("icarusmpc: SecurityFactory returned nil")
	}

	soft, err := SoftDeriveFromDescriptor(mat.Descriptor, role, index)
	if err != nil {
		return SignResult{}, err
	}
	childPub, err := hex.DecodeString(soft.PubHex)
	if err != nil || len(childPub) != 32 {
		return SignResult{}, fmt.Errorf("icarusmpc: child pub")
	}

	ctx := tss.SigningContext{
		KeyID:   "cardano-icarus-account",
		ChainID: "cardano",
		Derivation: tss.DerivationRequest{
			Scheme: tss.DerivationSchemeEd25519KhovratovichLaw,
			Path:   tss.DerivationPath{role, index},
		},
		PolicyDomain:  "cardano-icarus-sign",
		MessageDomain: "cardano-tx-body-blake2b256",
	}
	vk, sig, err := runSign(message, signers, partySet, ctx, security)
	if err != nil {
		return SignResult{}, fmt.Errorf("icarusmpc: threshold sign: %w", err)
	}
	if !ed25519.Verify(vk, message, sig) {
		return SignResult{}, fmt.Errorf("icarusmpc: frost output failed ed25519.Verify")
	}
	if hex.EncodeToString(vk) != soft.PubHex {
		return SignResult{}, fmt.Errorf("icarusmpc: verification key %s != soft-derived %s", hex.EncodeToString(vk), soft.PubHex)
	}
	return SignResult{
		Role:          role,
		Index:         index,
		Path:          soft.Path,
		ChildPubHex:   soft.PubHex,
		MessageHex:    hex.EncodeToString(message),
		SignatureHex:  hex.EncodeToString(sig),
		Verify:        "pass",
		SignerParties: append([]int(nil), signerPartyIDs...),
		Honesty:       "threshold FROST + one-shot AdditiveShift; NOT Host ReconstructSecretKey local sign; NOT XPrv.Sign byte-identical",
	}, nil
}

// SignDerivedBelowThreshold attempts signing with fewer than t parties; must fail.
func SignDerivedBelowThreshold(mat *AccountMaterial, role, index uint32, message []byte) (ok bool, detail string, err error) {
	if mat == nil || mat.Threshold < 2 {
		return false, "", fmt.Errorf("icarusmpc: need threshold>=2")
	}
	var one int
	for id := range mat.Shares {
		one = id
		break
	}
	_, signErr := SignDerived(mat, role, index, message, []int{one}, NewLabSecurity)
	if signErr == nil {
		return false, "below-threshold sign unexpectedly succeeded", nil
	}
	return true, signErr.Error(), nil
}

func runSign(message []byte, signers []*frost.KeyShare, partySet tss.PartySet, ctx tss.SigningContext, security *LabSecurity) (vk, sig []byte, err error) {
	if len(signers) == 0 {
		return nil, nil, fmt.Errorf("no signers")
	}
	if security == nil {
		return nil, nil, fmt.Errorf("icarusmpc: LabSecurity required")
	}
	sessionID, err := tss.NewSessionID(nil)
	if err != nil {
		return nil, nil, err
	}
	sharesByParty := make(map[tss.PartyID]*frost.KeyShare, len(signers))
	for _, s := range signers {
		sharesByParty[s.PartyID()] = s
	}
	sessions := make(map[tss.PartyID]*frost.SignSession, len(signers))
	queue := make([]tss.Envelope, 0)
	limits := frost.DefaultLimits()

	// Shared plan digest: build from first share then StartSign per party.
	first := signers[0]
	plan, err := frost.NewSignPlan(frost.SignPlanOption{
		Key: first,
		Intent: tss.SignIntent{
			SessionID: sessionID,
			Signers:   partySet,
			Context:   ctx,
			Message:   message,
		},
		Limits: &limits,
	})
	if err != nil {
		return nil, nil, err
	}
	for _, id := range partySet {
		guard, err := security.guard(id, partySet, sessionID)
		if err != nil {
			return nil, nil, err
		}
		// Each party needs a plan bound to its own key share.
		partyPlan, err := frost.NewSignPlan(frost.SignPlanOption{
			Key: sharesByParty[id],
			Intent: tss.SignIntent{
				SessionID: sessionID,
				Signers:   partySet,
				Context:   ctx,
				Message:   message,
			},
			Limits: &limits,
		})
		if err != nil {
			return nil, nil, err
		}
		_ = plan
		session, out, err := frost.StartSign(sharesByParty[id], partyPlan, frost.SignRuntime{
			Local: tss.LocalConfig{Self: id},
			Guard: guard,
		})
		if err != nil {
			return nil, nil, err
		}
		sessions[id] = session
		queue = append(queue, out...)
	}
	defer func() {
		for _, s := range sessions {
			_ = s.Close(context.Background())
		}
	}()
	if err := security.route(queue, partySet, func(id tss.PartyID, env tss.InboundEnvelope) ([]tss.Envelope, error) {
		return sessions[id].Handle(context.Background(), env)
	}); err != nil {
		return nil, nil, err
	}
	sigOut, ok := sessions[partySet[0]].Signature()
	if !ok {
		return nil, nil, fmt.Errorf("signature not completed")
	}
	return sessions[partySet[0]].VerificationKeyBytes(), sigOut, nil
}
