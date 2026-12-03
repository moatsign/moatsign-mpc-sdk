package chainplan

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/moatsign/moatsign-mpc-sdk/bch"
	"github.com/moatsign/moatsign-mpc-sdk/btc"
	"github.com/moatsign/moatsign-mpc-sdk/dash"
	"github.com/moatsign/moatsign-mpc-sdk/doge"
	"github.com/moatsign/moatsign-mpc-sdk/evm"
	"github.com/moatsign/moatsign-mpc-sdk/ltc"
)

func mapEVMInputs(in []evm.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{
			InputID:        s.InputID,
			Payload:        s.Payload,
			ExpectedSender: s.ExpectedSender,
			KeyRef:         s.KeyRef,
			Path:           s.Path,
			ExpectedPubKey: append([]byte(nil), s.ExpectedPubKey...),
			Scheme:         s.Scheme,
			PayloadKind:    s.PayloadKind,
		}
	}
	return out
}
func toEVMSigs(sigs []Signature) []evm.Signature {
	out := make([]evm.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = evm.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}
func mapBTCInputs(in []btc.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}
func toBTCSigs(sigs []Signature) []btc.Signature {
	out := make([]btc.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = btc.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}

func mapLTCInputs(in []ltc.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}

func toLTCSigs(sigs []Signature) []ltc.Signature {
	out := make([]ltc.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = ltc.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}

func mapDashInputs(in []dash.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}

func toDashSigs(sigs []Signature) []dash.Signature {
	out := make([]dash.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = dash.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}

func mapDogeInputs(in []doge.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}

func toDogeSigs(sigs []Signature) []doge.Signature {
	out := make([]doge.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = doge.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}

func mapBCHInputs(in []bch.SigningInput) []Input {
	out := make([]Input, len(in))
	for i, s := range in {
		out[i] = Input{InputID: s.InputID, Payload: s.Payload, ExpectedSender: s.ExpectedSender, Path: s.Path, Scheme: s.Scheme, PayloadKind: s.PayloadKind}
	}
	return out
}

func toBCHSigs(sigs []Signature) []bch.Signature {
	out := make([]bch.Signature, len(sigs))
	for i, s := range sigs {
		out[i] = bch.Signature{InputID: s.InputID, Sig: s.Sig}
	}
	return out
}

// HexPubKey is a small helper for tests / hosts that store uncompressed keys as hex.
func HexPubKey(pub []byte) string {
	return hex.EncodeToString(pub)
}

func matchAptosFamilyNetwork(family, hostNetwork, planNetwork string) error {
	hostNetwork = strings.ToLower(strings.TrimSpace(hostNetwork))
	planNetwork = strings.ToLower(strings.TrimSpace(planNetwork))
	if hostNetwork == "" {
		return fmt.Errorf("%s: host network required", family)
	}
	if planNetwork == "" {
		return fmt.Errorf("%s: plan network required", family)
	}
	if !strings.HasPrefix(planNetwork, family+"-") {
		return fmt.Errorf("%s: plan network %q is not a %s-* label", family, planNetwork, family)
	}
	if strings.HasPrefix(hostNetwork, "aptos-") && family == "movement" {
		return fmt.Errorf("movement: aptos host network %q rejected", hostNetwork)
	}
	if strings.HasPrefix(hostNetwork, "movement-") && family == "aptos" {
		return fmt.Errorf("aptos: movement host network %q rejected", hostNetwork)
	}
	if hostNetwork == planNetwork {
		return nil
	}
	// Exact / alias only — no substring Contains.
	aliases := map[string]string{
		"aptos": "aptos-mainnet", "aptos_mainnet": "aptos-mainnet", "aptos-mainnet": "aptos-mainnet",
		"aptos_testnet": "aptos-testnet", "aptos-testnet": "aptos-testnet",
		"aptos_devnet": "aptos-devnet", "aptos-devnet": "aptos-devnet",
		"aptos_local": "aptos-local", "aptos-local": "aptos-local", "local": "aptos-local",
		"movement": "movement-mainnet", "movement_mainnet": "movement-mainnet", "movement-mainnet": "movement-mainnet",
		"movement_testnet": "movement-testnet", "movement-testnet": "movement-testnet",
		"movement_local": "movement-local", "movement-local": "movement-local",
	}
	hn := aliases[hostNetwork]
	pn := aliases[planNetwork]
	if hn == "" {
		hn = hostNetwork
	}
	if pn == "" {
		pn = planNetwork
	}
	if hn == pn {
		return nil
	}
	return fmt.Errorf("%s: network mismatch plan %q host %q", family, planNetwork, hostNetwork)
}
