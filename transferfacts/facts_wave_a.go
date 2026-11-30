package transferfacts

import (
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
)

// parseSolanaATA extracts Accept-time facts for ata_create / ata_close (P4-FACTS-1 §1a).
// ata_create amount_atomic is RentLamports (plan estimate; NOT on-chain rent proof).
// ata_close amount_atomic is "0" (no transfer amount; rent recovery is not a payment).
func parseSolanaATA(plan []byte, kind string) (TransferFacts, error) {
	var p struct {
		Network        string `json:"network"`
		PlanKind       string `json:"planKind"`
		FeePayerPubKey string `json:"feePayerPubKey"`
		Owner          string `json:"owner"`
		Mint           string `json:"mint"`
		ATA            string `json:"ata"`
		Destination    string `json:"destination"`
		RentLamports   string `json:"rentLamports"`
		MaxFeeLamports string `json:"maxFeeLamports"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: solana ata decode: %v", ErrInvalidPlan, err)
	}
	pk := strings.TrimSpace(p.PlanKind)
	if pk == "" {
		pk = kind
	}
	fee := strings.TrimSpace(p.FeePayerPubKey)
	owner := strings.TrimSpace(p.Owner)
	mint := strings.TrimSpace(p.Mint)
	ata := strings.TrimSpace(p.ATA)
	if fee == "" || owner == "" || mint == "" || ata == "" {
		return TransferFacts{}, fmt.Errorf("%w: solana ata missing feePayer/owner/mint/ata", ErrInvalidPlan)
	}
	switch pk {
	case "ata_create":
		rent := strings.TrimSpace(p.RentLamports)
		if rent == "" {
			return TransferFacts{}, fmt.Errorf("%w: ata_create requires rentLamports for facts", ErrInvalidPlan)
		}
		n := new(big.Int)
		if _, ok := n.SetString(rent, 10); !ok || n.Sign() <= 0 {
			return TransferFacts{}, fmt.Errorf("%w: ata_create rentLamports must be positive decimal", ErrInvalidPlan)
		}
		return TransferFacts{
			Family: FamilySolana, Operation: OpATACreate, Network: strings.TrimSpace(p.Network),
			From: fee, To: owner, Token: mint, Mint: mint, DestinationATA: ata,
			AmountAtomic: rent, FeeLimitAtomic: strings.TrimSpace(p.MaxFeeLamports),
			ParseSource: "transferfacts.solana_ata_create",
		}, nil
	case "ata_close":
		dest := strings.TrimSpace(p.Destination)
		if dest == "" {
			return TransferFacts{}, fmt.Errorf("%w: ata_close missing destination", ErrInvalidPlan)
		}
		if fee != owner {
			return TransferFacts{}, fmt.Errorf("%w: ata_close fee_payer must equal owner", ErrInvalidPlan)
		}
		return TransferFacts{
			Family: FamilySolana, Operation: OpATAClose, Network: strings.TrimSpace(p.Network),
			From: owner, To: dest, Token: mint, Mint: mint, DestinationATA: ata,
			AmountAtomic: "0", FeeLimitAtomic: strings.TrimSpace(p.MaxFeeLamports),
			ParseSource: "transferfacts.solana_ata_close",
		}, nil
	default:
		return TransferFacts{}, fmt.Errorf("%w: unexpected ata planKind %q", ErrInvalidPlan, pk)
	}
}

// parseTRONOps extracts facts for energy_delegation + Stake 2.0 P0b (P4-FACTS-1 §1b).
func parseTRONOps(plan []byte, kind string) (TransferFacts, error) {
	var p struct {
		Network         string `json:"network"`
		PlanKind        string `json:"planKind"`
		OwnerAddress    string `json:"ownerAddress"`
		ToAddress       string `json:"toAddress"`
		ContractAddress string `json:"contractAddress"`
		AmountSun       string `json:"amountSun"`
		FeeLimitSun     string `json:"feeLimitSun"`
		Resource        string `json:"resource"`
		Data            string `json:"data"`
	}
	if err := json.Unmarshal(plan, &p); err != nil {
		return TransferFacts{}, fmt.Errorf("%w: tron ops decode: %v", ErrInvalidPlan, err)
	}
	pk := strings.TrimSpace(p.PlanKind)
	if pk == "" {
		pk = kind
	}
	owner := strings.TrimSpace(p.OwnerAddress)
	if owner == "" {
		return TransferFacts{}, fmt.Errorf("%w: tron ops missing ownerAddress", ErrInvalidPlan)
	}
	if strings.TrimSpace(p.ContractAddress) != "" {
		return TransferFacts{}, fmt.Errorf("%w: tron ops must not set contractAddress", ErrInvalidPlan)
	}
	if strings.TrimSpace(p.Data) != "" {
		return TransferFacts{}, fmt.Errorf("%w: tron ops must not set data", ErrInvalidPlan)
	}
	fee := strings.TrimSpace(p.FeeLimitSun)
	if fee != "" && fee != "0" {
		return TransferFacts{}, fmt.Errorf("%w: tron ops feeLimitSun must be empty or \"0\"", ErrInvalidPlan)
	}
	res := strings.TrimSpace(p.Resource)
	amt := strings.TrimSpace(p.AmountSun)
	to := strings.TrimSpace(p.ToAddress)
	net := strings.TrimSpace(p.Network)

	switch pk {
	case "energy_delegation":
		if to == "" {
			return TransferFacts{}, fmt.Errorf("%w: energy_delegation missing toAddress", ErrInvalidPlan)
		}
		if err := requirePositiveSun(amt); err != nil {
			return TransferFacts{}, err
		}
		if err := requireEnergyOrEmpty(res); err != nil {
			return TransferFacts{}, err
		}
		return TransferFacts{
			Family: FamilyTRON, Operation: OpEnergyDelegation, Network: net,
			From: owner, To: to, AmountAtomic: amt, ParseSource: "transferfacts.tron_energy_delegation",
		}, nil
	case "freeze_balance_v2":
		if to != "" {
			return TransferFacts{}, fmt.Errorf("%w: freeze_balance_v2 must not set toAddress", ErrInvalidPlan)
		}
		if err := requirePositiveSun(amt); err != nil {
			return TransferFacts{}, err
		}
		if err := requireEnergyOrEmpty(res); err != nil {
			return TransferFacts{}, err
		}
		return TransferFacts{
			Family: FamilyTRON, Operation: OpFreezeBalanceV2, Network: net,
			From: owner, To: "", AmountAtomic: amt, ParseSource: "transferfacts.tron_freeze_v2",
		}, nil
	case "undelegate_resource":
		if to == "" {
			return TransferFacts{}, fmt.Errorf("%w: undelegate_resource missing toAddress", ErrInvalidPlan)
		}
		if err := requirePositiveSun(amt); err != nil {
			return TransferFacts{}, err
		}
		if err := requireEnergyOrEmpty(res); err != nil {
			return TransferFacts{}, err
		}
		return TransferFacts{
			Family: FamilyTRON, Operation: OpUndelegateResource, Network: net,
			From: owner, To: to, AmountAtomic: amt, ParseSource: "transferfacts.tron_undelegate",
		}, nil
	case "unfreeze_balance_v2":
		if to != "" {
			return TransferFacts{}, fmt.Errorf("%w: unfreeze_balance_v2 must not set toAddress", ErrInvalidPlan)
		}
		if err := requirePositiveSun(amt); err != nil {
			return TransferFacts{}, err
		}
		if err := requireEnergyOrEmpty(res); err != nil {
			return TransferFacts{}, err
		}
		return TransferFacts{
			Family: FamilyTRON, Operation: OpUnfreezeBalanceV2, Network: net,
			From: owner, To: "", AmountAtomic: amt, ParseSource: "transferfacts.tron_unfreeze_v2",
		}, nil
	case "withdraw_expire_unfreeze":
		if to != "" {
			return TransferFacts{}, fmt.Errorf("%w: withdraw_expire_unfreeze must not set toAddress", ErrInvalidPlan)
		}
		if res != "" {
			return TransferFacts{}, fmt.Errorf("%w: withdraw_expire_unfreeze must not set resource", ErrInvalidPlan)
		}
		if amt != "0" {
			return TransferFacts{}, fmt.Errorf("%w: withdraw_expire_unfreeze amountSun must be \"0\"", ErrInvalidPlan)
		}
		return TransferFacts{
			Family: FamilyTRON, Operation: OpWithdrawExpireUnfreeze, Network: net,
			From: owner, To: "", AmountAtomic: "0", ParseSource: "transferfacts.tron_withdraw_expire",
		}, nil
	default:
		return TransferFacts{}, fmt.Errorf("%w: unexpected tron ops planKind %q", ErrInvalidPlan, pk)
	}
}

func requirePositiveSun(amt string) error {
	if amt == "" {
		return fmt.Errorf("%w: missing amountSun", ErrInvalidPlan)
	}
	n := new(big.Int)
	if _, ok := n.SetString(amt, 10); !ok || n.Sign() <= 0 {
		return fmt.Errorf("%w: amountSun must be positive decimal", ErrInvalidPlan)
	}
	return nil
}

func requireEnergyOrEmpty(res string) error {
	if res != "" && !strings.EqualFold(res, "ENERGY") {
		return fmt.Errorf("%w: resource must be ENERGY or empty", ErrInvalidPlan)
	}
	return nil
}
