package icarusmpc

import (
	"fmt"

	"github.com/islishude/bip32/v2/bip32ed25519"
	"github.com/islishude/tss"
	frost "github.com/islishude/tss/frost/ed25519"
	"github.com/moatsign/moatsign-mpc-sdk/cardano/icarus"
)

const pathBHonesty = "Path B trusted-dealer: plaintext Icarus harden to account' then kL mod L split; may align CIP-0003 goldens; destroy plaintext after import; NOT long-term XPrv storage"

// ImportPathBFromAccountXPrv splits an account-level Icarus XPrv into t-of-n shares.
// The caller must Destroy/zero the plaintext XPrv after this returns successfully.
// kR is not imported into the threshold share (FROST nonce ≠ Icarus kR).
func ImportPathBFromAccountXPrv(accountXPrv *bip32ed25519.XPrv, account uint32, threshold, n int) (*AccountMaterial, error) {
	if accountXPrv == nil {
		return nil, fmt.Errorf("icarusmpc: nil account xprv")
	}
	if n < 2 || threshold < 1 || threshold > n {
		return nil, fmt.Errorf("icarusmpc: invalid t-of-n %d-of-%d", threshold, n)
	}
	scalar, err := icarus.AccountScalarModL(accountXPrv)
	if err != nil {
		return nil, err
	}
	defer icarus.ZeroBytes(scalar)
	secretKey, err := frost.ParseSecretScalar(scalar)
	if err != nil {
		return nil, fmt.Errorf("icarusmpc: parse kL mod L: %w", err)
	}
	defer secretKey.Destroy()

	chainCode := accountXPrv.ChainCode()
	defer icarus.ZeroBytes(chainCode) // chain code is public after import; clear local copy buffer after use via clone below
	cc := append([]byte(nil), chainCode...)

	parties := make(tss.PartySet, 0, n)
	partyInts := make([]int, 0, n)
	for i := 1; i <= n; i++ {
		parties = append(parties, tss.PartyID(i))
		partyInts = append(partyInts, i)
	}
	sessionID, err := tss.NewSessionID(nil)
	if err != nil {
		return nil, err
	}
	plan, rawShares, err := frost.GenerateTrustedDealerKeyShares(secretKey, frost.TrustedDealerImportOption{
		SessionID: sessionID,
		Parties:   parties,
		Threshold: threshold,
		ChainCode: cc,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("icarusmpc path B import: %w", err)
	}
	_ = plan // plan binds pubkey, chain code, parties, threshold, transcript

	shares := make(map[int]*frost.KeyShare, len(rawShares))
	for id, share := range rawShares {
		shares[int(id)] = share
	}
	if err := AssertSharesAgree(shares); err != nil {
		return nil, err
	}
	// Public account key must match Icarus account XPub payment point.
	wantPub, err := accountXPrv.PublicKey()
	if err != nil {
		return nil, err
	}
	gotPub, gotCC, err := PublicFromShare(shares[partyInts[0]])
	if err != nil {
		return nil, err
	}
	if hexEq(gotPub, wantPub[:]) == false {
		return nil, fmt.Errorf("icarusmpc path B: group pubkey mismatch Icarus account")
	}
	if hexEq(gotCC, cc) == false {
		return nil, fmt.Errorf("icarusmpc path B: chain code mismatch")
	}
	desc, err := DescriptorFromShare(PathKindB, account, shares[partyInts[0]], pathBHonesty)
	if err != nil {
		return nil, err
	}
	return &AccountMaterial{
		PathKind:   PathKindB,
		Account:    account,
		Threshold:  threshold,
		Parties:    partyInts,
		Shares:     shares,
		Descriptor: desc,
	}, nil
}

// ImportPathBFromIcarusRoot hardens root → m/1852'/1815'/{account}' then imports.
func ImportPathBFromIcarusRoot(root *bip32ed25519.XPrv, account uint32, threshold, n int) (*AccountMaterial, error) {
	acc, err := icarus.DeriveAccountXPrv(root, account)
	if err != nil {
		return nil, err
	}
	mat, err := ImportPathBFromAccountXPrv(acc, account, threshold, n)
	// Best-effort: zero extended private bytes after import.
	if b := acc.Bytes(); b != nil {
		icarus.ZeroBytes(b)
	}
	return mat, err
}

func hexEq(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
