// Package slip10mpc provides threshold-shared SLIP-0010 roots and a
// reconstruct-then-local DeriveSession helper.
//
// Status: lab / closed for production Host. MoatSign production frost+hd_root
// CreateWallet / DeriveSlip10Public reject this track; five-chain deposit uses
// Host local_deposit. Do not raise hd_status=pass.
//
// Honesty: DeriveSession gathers ≥t shares in the caller process, reconstructs
// the 64-byte root, runs ordinary local hardened CKD, then erases the root.
// That is NOT networked joint-HMAC CKD (capability candidate A). ChildSeed is
// returned for optional FROST dealer wrap only. Prefer wiping ChildSeed after
// encoding an address (see mpcsdk.DerivePublic).
//
// Session isolation: DeriveSessionID is independent of any FROST SignSessionID.
package slip10mpc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/moatsign/moatsign-mpc-sdk/slip10"
)

const (
	// ShareTag labels child material for FROST wrap (≠ cardano_icarus).
	ShareTag = "slip10_child_share_v1"
	// EngineID is a historical label. The implementation is reconstruct-then-
	// local CKD, not distributed joint HMAC. Kept stable for evidence pins.
	EngineID = "distributed_slip10_ed25519_ckd"
)

// RootShare is one Shamir share of the 64-byte SLIP-0010 root (k‖c).
type RootShare = Share

// DeriveResult is the output of a DeriveSession.
// ChildSeed is the full 32-byte child private seed — treat as secret; wipe after use.
type DeriveResult struct {
	DeriveSessionID string
	EngineID        string
	ShareTag        string
	Path            string
	ChildSeed       []byte // 32-byte SLIP-0010 child seed (dealer-wrap / lab only)
	PublicKey       ed25519.PublicKey
	RootErased      bool
}

// SplitRoot splits a 64-byte SLIP-0010 root into n threshold shares.
func SplitRoot(root []byte, n, t int) ([]RootShare, error) {
	if len(root) != 64 {
		return nil, fmt.Errorf("slip10mpc: root must be 64 bytes")
	}
	return Split(root, n, t)
}

// SplitRootFromSeed derives master from seed then splits; zeros the ephemeral root.
// Seed is not retained. Callers must zero seed themselves when done.
func SplitRootFromSeed(seed []byte, n, t int) ([]RootShare, error) {
	root, err := slip10.MasterFromSeed(seed)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(root)
	return SplitRoot(root, n, t)
}

// DeriveSession reconstructs the root from ≥threshold shares in-process, runs
// local SLIP-0010 hardened CKD for path, then secure-erases the reconstructed
// root. This is not a multi-party CKD round. Fewer than threshold shares → error.
func DeriveSession(sessionID string, shares []RootShare, threshold int, path string) (*DeriveResult, error) {
	if threshold < 2 {
		return nil, fmt.Errorf("slip10mpc: threshold must be ≥2")
	}
	if len(shares) < threshold {
		return nil, fmt.Errorf("slip10mpc: below threshold: %d < %d", len(shares), threshold)
	}
	if sessionID == "" {
		return nil, fmt.Errorf("slip10mpc: DeriveSessionID required")
	}
	// Use exactly threshold shares (deterministic order by index).
	ordered := append([]RootShare(nil), shares...)
	sortShares(ordered)
	use := ordered[:threshold]

	root, err := Combine(use)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(root)

	seed, pub, err := slip10.DeriveEd25519(root, path)
	if err != nil {
		return nil, err
	}
	return &DeriveResult{
		DeriveSessionID: sessionID,
		EngineID:        EngineID,
		ShareTag:        ShareTag,
		Path:            path,
		ChildSeed:       seed,
		PublicKey:       pub,
		RootErased:      true,
	}, nil
}

func sortShares(s []RootShare) {
	for i := 0; i < len(s); i++ {
		for j := i + 1; j < len(s); j++ {
			if s[j].Index < s[i].Index {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

// SessionFingerprint binds derive transcript material (not a FROST nonce).
func SessionFingerprint(sessionID, path string) string {
	h := sha256.Sum256([]byte("moatsign.slip10.derive.v1|" + sessionID + "|" + path))
	return hex.EncodeToString(h[:16])
}
