package chainplan

import (
	"fmt"
	"strings"
)

// EncodeOccupancyKey builds the durable BLOB identity: kind|network|identity.
func EncodeOccupancyKey(o Occupancy) []byte {
	return []byte(strings.TrimSpace(o.Kind) + "\x1f" + strings.TrimSpace(o.Network) + "\x1f" + strings.TrimSpace(o.Identity))
}

// EncodeOccupancyKeys normalizes and deduplicates occupancy entries.
func EncodeOccupancyKeys(occs []Occupancy) ([][]byte, error) {
	if len(occs) == 0 {
		return nil, fmt.Errorf("chainplan: empty occupancy set")
	}
	seen := make(map[string]struct{}, len(occs))
	out := make([][]byte, 0, len(occs))
	for _, o := range occs {
		o.Kind = strings.TrimSpace(o.Kind)
		o.Network = strings.TrimSpace(o.Network)
		o.Identity = strings.TrimSpace(o.Identity)
		if o.Kind == "" || o.Identity == "" {
			return nil, fmt.Errorf("chainplan: occupancy kind and identity required")
		}
		key := EncodeOccupancyKey(o)
		sk := string(key)
		if _, ok := seen[sk]; ok {
			continue
		}
		seen[sk] = struct{}{}
		out = append(out, key)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("chainplan: empty occupancy set after normalize")
	}
	return out, nil
}

func outpointIdentity(txid string, vout uint32) string {
	return strings.ToLower(strings.TrimSpace(txid)) + ":" + fmt.Sprintf("%d", vout)
}
