package icarus

import (
	"fmt"

	"filippo.io/edwards25519"
	"github.com/islishude/bip32/v2/bip32ed25519"
)

// AccountScalarModL returns the canonical little-endian Ed25519 group scalar
// (kL mod L) from an account-level Icarus XPrv. kR is discarded (not in threshold).
// Caller must zero the returned buffer when finished; never log it.
func AccountScalarModL(account *bip32ed25519.XPrv) ([]byte, error) {
	if account == nil {
		return nil, fmt.Errorf("icarus: nil account xprv")
	}
	raw := account.Bytes()
	defer ZeroBytes(raw)
	var kL [32]byte
	copy(kL[:], raw[0:32])
	var wide [64]byte
	copy(wide[0:32], kL[:])
	s, err := new(edwards25519.Scalar).SetUniformBytes(wide[:])
	if err != nil {
		return nil, fmt.Errorf("icarus: kL mod L: %w", err)
	}
	out := s.Bytes()
	return append([]byte(nil), out...), nil
}
