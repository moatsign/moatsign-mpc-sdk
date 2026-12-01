package icarusmpc

import (
	"fmt"

	"github.com/islishude/tss"
	frost "github.com/islishude/tss/frost/ed25519"
)

const pathAHonesty = "Path A dealerless DKG: random account scalar + XOR chain code; NOT BIP39/Yoroi/signer same-entropy address; account_index is a wallet label only"

// RunPathADKG runs dealerless FROST Ed25519 keygen (Commitment→Share→Confirmation).
// Final chain code = XOR of confirmed per-party contributions (islishude AggregateChainCode).
// n parties, threshold t (typical lab: n=3,t=2). All n must participate for DKG completion.
// factory is required; labs pass NewLabSecurity.
func RunPathADKG(threshold, n int, accountLabel uint32, factory SecurityFactory) (*AccountMaterial, error) {
	if n < 2 || threshold < 1 || threshold > n {
		return nil, fmt.Errorf("icarusmpc: invalid t-of-n %d-of-%d", threshold, n)
	}
	if factory == nil {
		return nil, fmt.Errorf("icarusmpc: SecurityFactory required (pass NewLabSecurity for lab)")
	}
	parties := make(tss.PartySet, 0, n)
	partyInts := make([]int, 0, n)
	for i := 1; i <= n; i++ {
		parties = append(parties, tss.PartyID(i))
		partyInts = append(partyInts, i)
	}
	security := factory(parties)
	if security == nil {
		return nil, fmt.Errorf("icarusmpc: SecurityFactory returned nil")
	}
	raw, err := runKeygen(frost.KeygenPlanOption{
		Parties:   parties,
		Threshold: threshold,
	}, security)
	if err != nil {
		return nil, fmt.Errorf("icarusmpc path A DKG: %w", err)
	}
	shares := make(map[int]*frost.KeyShare, len(raw))
	for id, share := range raw {
		shares[int(id)] = share
	}
	if err := AssertSharesAgree(shares); err != nil {
		return nil, err
	}
	desc, err := DescriptorFromShare(PathKindA, accountLabel, shares[partyInts[0]], pathAHonesty)
	if err != nil {
		return nil, err
	}
	return &AccountMaterial{
		PathKind:   PathKindA,
		Account:    accountLabel,
		Threshold:  threshold,
		Parties:    partyInts,
		Shares:     shares,
		Descriptor: desc,
	}, nil
}

// PathABelowThresholdSample documents that fewer than threshold shares cannot
// reconstruct the account scalar (DKG itself still needs all n parties online).
func PathABelowThresholdSample(mat *AccountMaterial) (ok bool, detail string, err error) {
	if mat == nil || mat.PathKind != PathKindA {
		return false, "", fmt.Errorf("icarusmpc: need path A material")
	}
	if mat.Threshold < 2 {
		return false, "", fmt.Errorf("icarusmpc: need threshold>=2 for below-threshold sample")
	}
	var one *frost.KeyShare
	for _, s := range mat.Shares {
		one = s
		break
	}
	_, err = frost.ReconstructSecretKey(one)
	if err == nil {
		return false, "reconstruction unexpectedly succeeded with 1 share", nil
	}
	return true, err.Error(), nil
}
