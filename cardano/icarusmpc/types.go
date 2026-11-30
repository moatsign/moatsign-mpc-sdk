package icarusmpc

import (
	"encoding/hex"
	"fmt"

	frost "github.com/islishude/tss/frost/ed25519"
)

const (
	// EngineID is the independent Cardano Icarus engine label (≠ go-mpc frost, ≠ slip10mpc).
	EngineID = "cardano_icarus"

	// ShareSchema labels marshaled frost/ed25519 key shares for this engine.
	ShareSchema = "cardano_icarus_account_share_v1"

	// TSSModule is the pinned dependency module path.
	TSSModule = "github.com/islishude/tss"

	// TSSCommit is the pinned dependency commit id (full 40-char hex).
	TSSCommit = "c48cf75a4334921198cec2306b04fd52a577f16a"

	PathKindA = "A_dealerless_dkg"
	PathKindB = "B_trusted_dealer_import"
)

// WalletDescriptor is the Host/wallet public description (no secrets).
type WalletDescriptor struct {
	EngineID             string `json:"engine_id"`
	ShareSchema          string `json:"share_schema"`
	PathKind             string `json:"path_kind"`
	AccountIndex         uint32 `json:"account_index"` // label only for Path A
	Threshold            int    `json:"threshold"`
	Parties              []int  `json:"parties"`
	AccountPublicKeyHex  string `json:"account_public_key_hex"`
	ChainCodeHex         string `json:"chain_code_hex"`
	AccountXPubHex       string `json:"account_xpub_hex"` // pub‖chain_code
	KeygenSessionIDHex   string `json:"keygen_session_id_hex,omitempty"`
	KeygenTranscriptHex  string `json:"keygen_transcript_hash_hex,omitempty"`
	PlanHashHex          string `json:"plan_hash_hex,omitempty"`
	Honesty              string `json:"honesty"`
}

// AccountMaterial is the in-memory ceremony result (shares still secret).
type AccountMaterial struct {
	PathKind    string
	Account     uint32
	Threshold   int
	Parties     []int
	Shares      map[int]*frost.KeyShare
	Descriptor  WalletDescriptor
}

// PublicFromShare extracts public account key + chain code from one share.
func PublicFromShare(share *frost.KeyShare) (pub, chainCode []byte, err error) {
	meta, ok := share.PublicMetadata()
	if !ok {
		return nil, nil, fmt.Errorf("icarusmpc: missing public metadata")
	}
	pub = meta.PublicKey.Bytes()
	chainCode = append([]byte(nil), meta.ChainCode...)
	if len(pub) != 32 || len(chainCode) != 32 {
		return nil, nil, fmt.Errorf("icarusmpc: bad pub/chaincode lengths")
	}
	return pub, chainCode, nil
}

// DescriptorFromShare builds a WalletDescriptor from one share (all must match).
func DescriptorFromShare(pathKind string, account uint32, share *frost.KeyShare, honesty string) (WalletDescriptor, error) {
	meta, ok := share.PublicMetadata()
	if !ok {
		return WalletDescriptor{}, fmt.Errorf("icarusmpc: missing metadata")
	}
	pub := meta.PublicKey.Bytes()
	cc := meta.ChainCode
	xpub := append(append([]byte(nil), pub...), cc...)
	parties := make([]int, 0, len(meta.Parties))
	for _, p := range meta.Parties {
		parties = append(parties, int(p))
	}
	return WalletDescriptor{
		EngineID:            EngineID,
		ShareSchema:         ShareSchema,
		PathKind:            pathKind,
		AccountIndex:        account,
		Threshold:           meta.Threshold,
		Parties:             parties,
		AccountPublicKeyHex: hex.EncodeToString(pub),
		ChainCodeHex:        hex.EncodeToString(cc),
		AccountXPubHex:      hex.EncodeToString(xpub),
		KeygenSessionIDHex:  hex.EncodeToString(meta.KeygenSessionID[:]),
		KeygenTranscriptHex: hex.EncodeToString(meta.KeygenTranscriptHash),
		PlanHashHex:         hex.EncodeToString(meta.PlanHash),
		Honesty:             honesty,
	}, nil
}

// AssertSharesAgree verifies every share exports the same public key + chain code.
func AssertSharesAgree(shares map[int]*frost.KeyShare) error {
	if len(shares) == 0 {
		return fmt.Errorf("icarusmpc: no shares")
	}
	var refPub, refCC []byte
	first := true
	for id, share := range shares {
		pub, cc, err := PublicFromShare(share)
		if err != nil {
			return fmt.Errorf("party %d: %w", id, err)
		}
		if first {
			refPub, refCC = pub, cc
			first = false
			continue
		}
		if hex.EncodeToString(pub) != hex.EncodeToString(refPub) || hex.EncodeToString(cc) != hex.EncodeToString(refCC) {
			return fmt.Errorf("icarusmpc: party %d public material mismatch", id)
		}
	}
	return nil
}
