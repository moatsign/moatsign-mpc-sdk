package chainplan

import (
	"encoding/json"

	"github.com/moatsign/moatsign-mpc-sdk/bch"
)

func newBCHAdapter() Adapter {
	return utxoSpendAdapter{
		name: "bch", profiles: []string{"bch", "bitcoincash"}, bindFamily: "bch",
		occupancyKind: OccupancyBCHOutpoint, foldAddresses: true,
		recognizeOK: func(body []byte) bool {
			var plan bch.TransferPlan
			if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &plan) != nil {
				return false
			}
			return plan.Network != "" && len(plan.Inputs) > 0 && plan.RecipientAddress != "" && plan.TargetSats > 0
		},
		prepare: func(body []byte) ([]Input, error) {
			var plan bch.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			prepared, err := bch.Prepare(plan)
			if err != nil {
				return nil, err
			}
			return mapBCHInputs(prepared.Inputs), nil
		},
		assemble: func(body []byte, sigs []Signature) ([]byte, error) {
			var plan bch.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return nil, err
			}
			return bch.Assemble(plan, toBCHSigs(sigs))
		},
		verify: func(raw, body []byte) error {
			var plan bch.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return err
			}
			return bch.VerifySigned(raw, plan)
		},
		address: bch.P2PKHAddressFromUncompressed,
		planNetwork: func(body []byte) (string, error) {
			var plan bch.TransferPlan
			if err := json.Unmarshal(body, &plan); err != nil {
				return "", err
			}
			return plan.Network, nil
		},
		outpoints: func(body []byte) (string, []utxoOutpoint, error) {
			var plan bch.TransferPlan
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
