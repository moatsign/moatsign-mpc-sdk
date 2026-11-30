package icarusmpc

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/islishude/tss"
	frost "github.com/islishude/tss/frost/ed25519"
)

// PersistMaterial writes wallet descriptor (JSON) and per-party share blobs.
// Never writes a 96-byte XPrv. Share files are raw frost KeyShare MarshalBinary.
func PersistMaterial(dir string, mat *AccountMaterial) error {
	if mat == nil {
		return fmt.Errorf("icarusmpc: nil material")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	descPath := filepath.Join(dir, "wallet-descriptor.json")
	raw, err := json.MarshalIndent(mat.Descriptor, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(descPath, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	meta := map[string]any{
		"engine_id":    EngineID,
		"share_schema": ShareSchema,
		"path_kind":    mat.PathKind,
		"threshold":    mat.Threshold,
		"parties":      mat.Parties,
		"tss_commit":   TSSCommit,
		"note":         "share-*.bin are frost/ed25519 KeyShare; NOT 96-byte XPrv",
	}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "share-store-meta.json"), append(mb, '\n'), 0o600)

	for id, share := range mat.Shares {
		blob, err := share.MarshalBinary()
		if err != nil {
			return fmt.Errorf("marshal party %d: %w", id, err)
		}
		path := filepath.Join(dir, fmt.Sprintf("share-party-%d.bin", id))
		if err := os.WriteFile(path, blob, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// LoadMaterial reloads descriptor + shares from PersistMaterial output.
func LoadMaterial(dir string) (*AccountMaterial, error) {
	descRaw, err := os.ReadFile(filepath.Join(dir, "wallet-descriptor.json"))
	if err != nil {
		return nil, err
	}
	var desc WalletDescriptor
	if err := json.Unmarshal(descRaw, &desc); err != nil {
		return nil, err
	}
	if desc.EngineID != EngineID || desc.ShareSchema != ShareSchema {
		return nil, fmt.Errorf("icarusmpc: unexpected engine/schema %s/%s", desc.EngineID, desc.ShareSchema)
	}
	shares := make(map[int]*frost.KeyShare, len(desc.Parties))
	for _, id := range desc.Parties {
		blob, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("share-party-%d.bin", id)))
		if err != nil {
			return nil, err
		}
		loaded, err := tss.DecodeBinary[frost.KeyShare](blob)
		if err != nil {
			return nil, fmt.Errorf("decode party %d: %w", id, err)
		}
		shares[id] = loaded
	}
	if err := AssertSharesAgree(shares); err != nil {
		return nil, err
	}
	return &AccountMaterial{
		PathKind:   desc.PathKind,
		Account:    desc.AccountIndex,
		Threshold:  desc.Threshold,
		Parties:    append([]int(nil), desc.Parties...),
		Shares:     shares,
		Descriptor: desc,
	}, nil
}
