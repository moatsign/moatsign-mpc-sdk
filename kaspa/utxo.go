package kaspa

import (
	"fmt"
	"strings"
)

// UTXOCandidate describes an input-selection candidate valued in sompi.
type UTXOCandidate struct {
	ID         string
	ValueSompi int64
	Address    string
	Status     string
}

// TransferPlan contains selected inputs, payment, change, and the supplied fee budget.
type TransferPlan struct {
	Inputs           []UTXOCandidate
	RecipientAddress string
	ChangeAddress    string
	TargetSompi      int64
	ChangeSompi      int64
	FeeSompi         int64
	MassBudget       int64
}

// FeeFromMass treats the supplied value as a sompi fee budget and clamps negatives to zero.
// Despite its historical name, it does not estimate transaction mass or query node fee requirements.
func FeeFromMass(mass int64) int64 {
	if mass < 0 {
		return 0
	}
	return mass
}

// SelectUTXOs selects available inputs in input order until target and fee are covered.
func SelectUTXOs(available []UTXOCandidate, targetSompi, feeSompi int64) (selected []UTXOCandidate, change int64, err error) {
	need := targetSompi + feeSompi
	if need <= 0 {
		return nil, 0, fmt.Errorf("kaspa: invalid target")
	}
	var sum int64
	for _, u := range available {
		if u.Status != "available" {
			continue
		}
		selected = append(selected, u)
		sum += u.ValueSompi
		if sum >= need {
			return selected, sum - need, nil
		}
	}
	return nil, 0, fmt.Errorf("kaspa: insufficient utxo")
}

// BuildTransferPlan selects inputs and creates payment and change from the supplied sompi budget.
func BuildTransferPlan(available []UTXOCandidate, targetSompi, massBudget int64, recipientAddress, changeAddress string) (TransferPlan, error) {
	if err := ValidateAddress(recipientAddress); err != nil {
		return TransferPlan{}, err
	}
	if err := ValidateAddress(changeAddress); err != nil {
		return TransferPlan{}, err
	}
	if strings.TrimSpace(recipientAddress) == strings.TrimSpace(changeAddress) {
		return TransferPlan{}, fmt.Errorf("kaspa: recipient and change address must differ")
	}
	fee := FeeFromMass(massBudget)
	selected, change, err := SelectUTXOs(available, targetSompi, fee)
	if err != nil {
		return TransferPlan{}, err
	}
	return TransferPlan{
		Inputs: selected, RecipientAddress: strings.TrimSpace(recipientAddress),
		ChangeAddress: strings.TrimSpace(changeAddress), TargetSompi: targetSompi,
		ChangeSompi: change, FeeSompi: fee, MassBudget: massBudget,
	}, nil
}
