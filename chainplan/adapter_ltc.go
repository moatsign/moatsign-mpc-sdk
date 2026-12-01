package chainplan

import (
	"encoding/json"

	"github.com/moatsign/moatsign-mpc-sdk/ltc"
)

func newLTCAdapter() Adapter {
	return p2wpkhUTXOAdapter{
		name:          "ltc",
		profiles:      []string{"ltc", "litecoin"},
		bindFamily:    "ltc",
		occupancyKind: OccupancyLTCOutpoint,
		recognizeOK: func(body []byte) bool {
			var plan ltc.TransferPlan
			if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
				return false
			}
			return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
		},
		prepare: func(body []byte) ([]Input, error) {
			var plan ltc.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			prepared, err := ltc.Prepare(plan)
			if err != nil {
				return nil, err
			}
			return mapLTCInputs(prepared.Inputs), nil
		},
		assemble: func(body []byte, sigs []Signature) ([]byte, error) {
			var plan ltc.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			return ltc.Assemble(plan, toLTCSigs(sigs))
		},
		verify: func(raw, body []byte) error {
			var plan ltc.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return err
			}
			return ltc.VerifySigned(raw, plan)
		},
		address: ltc.P2WPKHAddressFromUncompressed,
		planNetwork: func(body []byte) (string, error) {
			var plan ltc.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return "", err
			}
			return plan.Network, nil
		},
		outpoints: func(body []byte) (string, []utxoOutpoint, error) {
			var plan ltc.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return "", nil, err
			}
			ops := make([]utxoOutpoint, len(plan.Inputs))
			for i, in := range plan.Inputs {
				ops[i] = utxoOutpoint{TxID: in.TxID, Vout: in.Vout}
			}
			return plan.Network, ops, nil
		},
	}
}
