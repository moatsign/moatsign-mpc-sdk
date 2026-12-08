package chainplan

import (
	"fmt"
	"strings"
	"sync"
)

// Registry maps wallet profiles to adapters.
type Registry struct {
	mu        sync.RWMutex
	byName    map[string]Adapter
	byProfile map[string]Adapter
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{
		byName:    make(map[string]Adapter),
		byProfile: make(map[string]Adapter),
	}
}

// Register adds an adapter under its Name and Profiles.
func (r *Registry) Register(a Adapter) {
	if a == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.byName[strings.ToLower(a.Name())] = a
	for _, p := range a.Profiles() {
		r.byProfile[strings.ToLower(strings.TrimSpace(p))] = a
	}
}

// ByProfile selects the adapter for a CreateWallet profile.
func (r *Registry) ByProfile(profile string) (Adapter, error) {
	key := strings.ToLower(strings.TrimSpace(profile))
	if key == "" {
		key = "evm"
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if a, ok := r.byProfile[key]; ok {
		return a, nil
	}
	if a, ok := r.byName[key]; ok {
		return a, nil
	}
	return nil, fmt.Errorf("chainplan: unsupported wallet profile %q", profile)
}

// ByName looks up a canonical family adapter.
func (r *Registry) ByName(name string) (Adapter, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.byName[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("chainplan: unknown adapter %q", name)
	}
	return a, nil
}

// All returns registered adapters in stable name order for tests.
func (r *Registry) All() []Adapter {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Adapter, 0, len(r.byName))
	for _, name := range []string{"evm", "btc", "ltc", "dash", "bch", "doge", "kaspa", "ckb", "tron", "xrp", "cosmos", "filecoin", "conflux_core", "celestia", "osmosis", "axelar", "babylon", "solana", "stellar", "ton", "algorand", "hedera", "sui", "aptos", "movement", "near", "cardano"} {
		if a, ok := r.byName[name]; ok {
			out = append(out, a)
		}
	}
	return out
}

var (
	defaultOnce sync.Once
	defaultReg  *Registry
)

// Default returns the process-wide registry with all shipped family adapters.
func Default() *Registry {
	defaultOnce.Do(func() {
		defaultReg = NewRegistry()
		for _, a := range []Adapter{
			evmAdapter{},
			newBTCAdapter(),
			newLTCAdapter(),
			newDashAdapter(),
			newBCHAdapter(),
			newDogeAdapter(),
			kaspaAdapter{},
			ckbAdapter{},
			tronAdapter{},
			xrpAdapter{},
			cosmosAdapter{},
			filecoinAdapter{},
			confluxAdapter{},
			celestiaAdapter{},
			osmosisAdapter{},
			axelarAdapter{},
			babylonAdapter{},
			solanaAdapter{},
			stellarAdapter{},
			tonAdapter{},
			algorandAdapter{},
			hederaAdapter{},
			suiAdapter{},
			aptosAdapter{},
			movementAdapter{},
			nearAdapter{},
			cardanoAdapter{},
		} {
			defaultReg.Register(a)
		}
	})
	return defaultReg
}

// Lookup is Default().ByProfile.
func Lookup(profile string) (Adapter, error) {
	return Default().ByProfile(profile)
}
