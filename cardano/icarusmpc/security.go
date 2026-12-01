package icarusmpc

import (
	"context"
	stded25519 "crypto/ed25519"
	"encoding/binary"
	"fmt"

	"github.com/islishude/tss"
	frost "github.com/islishude/tss/frost/ed25519"
)

// LabSecurity provides EnvelopeGuard + broadcast acks for local in-process ceremonies.
//
// LAB ONLY: party channel keys are derived from PartyID via NewKeyFromSeed.
// This is deterministic and forgeable — never use as production peer auth.
// Callers must pass an explicit SecurityFactory; there is no implicit lab default
// on production-facing entry points (SignDerived / RunPathADKG).
type LabSecurity struct {
	private  map[tss.PartyID]stded25519.PrivateKey
	verifier tss.BroadcastAckVerifier
}

// SecurityFactory builds envelope security for a party set.
// Labs pass NewLabSecurity; production Hosts supply their own factory.
type SecurityFactory func(parties tss.PartySet) *LabSecurity

// NewLabSecurity builds deterministic PartyID-seeded keys for in-process labs/tests.
func NewLabSecurity(parties tss.PartySet) *LabSecurity {
	privateKeys := make(map[tss.PartyID]stded25519.PrivateKey, len(parties))
	publicKeys := make(map[tss.PartyID]stded25519.PublicKey, len(parties))
	for _, id := range parties {
		var seed [stded25519.SeedSize]byte
		binary.BigEndian.PutUint32(seed[len(seed)-4:], uint32(id))
		privateKey := stded25519.NewKeyFromSeed(seed[:])
		privateKeys[id] = privateKey
		publicKeys[id] = privateKey.Public().(stded25519.PublicKey)
	}
	verifier := tss.NewInMemoryAckVerifier(func(party tss.PartyID, digest [32]byte, signature []byte) error {
		publicKey, ok := publicKeys[party]
		if !ok {
			return fmt.Errorf("unknown broadcast signer %d", party)
		}
		if !stded25519.Verify(publicKey, digest[:], signature) {
			return fmt.Errorf("invalid broadcast acknowledgment")
		}
		return nil
	})
	return &LabSecurity{private: privateKeys, verifier: verifier}
}

func (s *LabSecurity) guard(self tss.PartyID, parties tss.PartySet, sessionID tss.SessionID) (*tss.EnvelopeGuard, error) {
	return (tss.GuardConfig{
		Self:        self,
		Parties:     parties,
		Protocol:    tss.ProtocolFROSTEd25519,
		SessionID:   sessionID,
		Policies:    frost.FROSTPolicies(),
		Cache:       tss.NewInMemoryReplayCache(),
		AckVerifier: s.verifier,
	}).BuildGuard()
}

func (s *LabSecurity) receive(env tss.Envelope, certificateParties tss.PartySet) (tss.InboundEnvelope, error) {
	policy, err := frost.FROSTPolicies().Match(env.Protocol, env.Round, env.PayloadType)
	if err != nil {
		return tss.InboundEnvelope{}, err
	}
	protection := tss.ChannelPlaintext
	if policy.Confidentiality == tss.ConfidentialityRequired {
		protection = tss.ChannelConfidential
	}
	if policy.BroadcastConsistency != tss.BroadcastConsistencyRequired {
		raw, err := env.MarshalBinary()
		if err != nil {
			return tss.InboundEnvelope{}, err
		}
		return tss.OpenEnvelope(raw, tss.ReceiveInfo{
			Peer:       env.From,
			Protection: protection,
			ChannelID:  "icarusmpc-lab",
			PeerKeyID:  fmt.Sprintf("party-%d", env.From),
		})
	}
	acks := make([]tss.BroadcastAck, 0, len(certificateParties))
	for _, id := range certificateParties {
		privateKey, ok := s.private[id]
		if !ok {
			return tss.InboundEnvelope{}, fmt.Errorf("missing broadcast key for party %d", id)
		}
		signer := tss.NewInMemoryAckSigner(id, func(digest [32]byte) ([]byte, error) {
			return stded25519.Sign(privateKey, digest[:]), nil
		})
		ack, err := tss.SignBroadcastAck(env, id, signer)
		if err != nil {
			return tss.InboundEnvelope{}, err
		}
		acks = append(acks, ack)
	}
	certificate, err := tss.NewBroadcastCertificate(env, certificateParties, acks)
	if err != nil {
		return tss.InboundEnvelope{}, err
	}
	raw, err := env.MarshalBinary()
	if err != nil {
		return tss.InboundEnvelope{}, err
	}
	return tss.OpenEnvelope(raw, tss.ReceiveInfo{
		Peer:       env.From,
		Protection: protection,
		ChannelID:  "icarusmpc-lab",
		PeerKeyID:  fmt.Sprintf("party-%d", env.From),
	}, tss.WithBroadcastCertificate(certificate))
}

func (s *LabSecurity) route(
	queue []tss.Envelope,
	recipients tss.PartySet,
	handle func(tss.PartyID, tss.InboundEnvelope) ([]tss.Envelope, error),
) error {
	for len(queue) > 0 {
		env := queue[0]
		queue = queue[1:]
		received, err := s.receive(env, recipients)
		if err != nil {
			return err
		}
		for _, id := range recipients {
			if id == env.From || (env.To != 0 && env.To != id) {
				continue
			}
			out, err := handle(id, received)
			if err != nil {
				return fmt.Errorf("deliver %s from %d to %d: %w", env.PayloadType, env.From, id, err)
			}
			queue = append(queue, out...)
		}
	}
	return nil
}

func runKeygen(option frost.KeygenPlanOption, security *LabSecurity) (map[tss.PartyID]*frost.KeyShare, error) {
	if security == nil {
		return nil, fmt.Errorf("icarusmpc: LabSecurity required")
	}
	partySet := option.Parties
	if !option.SessionID.Valid() {
		sessionID, err := tss.NewSessionID(nil)
		if err != nil {
			return nil, err
		}
		option.SessionID = sessionID
	}
	sessions := make(map[tss.PartyID]*frost.KeygenSession, len(partySet))
	queue := make([]tss.Envelope, 0)
	plan, err := frost.NewKeygenPlan(option)
	if err != nil {
		return nil, err
	}
	for _, id := range partySet {
		guard, err := security.guard(id, partySet, option.SessionID)
		if err != nil {
			return nil, err
		}
		session, out, err := frost.StartKeygen(plan, tss.LocalConfig{Self: id}, guard)
		if err != nil {
			return nil, err
		}
		sessions[id] = session
		queue = append(queue, out...)
	}
	if err := security.route(queue, partySet, func(id tss.PartyID, env tss.InboundEnvelope) ([]tss.Envelope, error) {
		return sessions[id].Handle(context.Background(), env)
	}); err != nil {
		return nil, err
	}
	shares := make(map[tss.PartyID]*frost.KeyShare, len(partySet))
	for _, id := range partySet {
		share, ok := sessions[id].KeyShare()
		if !ok {
			return nil, fmt.Errorf("keygen not complete for party %d", id)
		}
		shares[id] = share
	}
	return shares, nil
}
