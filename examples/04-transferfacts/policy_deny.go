// Catalog slot 04 — offline SigningPolicy mock using transferfacts.
//
// Shows how Accept-time policy should consume facts (not soft-scan raw JSON):
//  - MaxAmountAtomic exceeded → ErrPolicyDenied
//  - RequireMemoOrTag with no tag → ErrPolicyDenied
//  - Amount under max → allow
//
// Slot 07 wires the same idea into a real Host.Accept path.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
	"github.com/moatsign/moatsign-mpc-sdk/transferfacts"
)

// checkPolicyMock mirrors Host amount/memo checks (trimmed). Known-family parse
// failures must deny — never fall back to ad-hoc JSON field scanning.
func checkPolicyMock(pol mpcsdk.SigningPolicy, plan []byte) error {
	needAmount := pol.MaxAmountAtomic != ""
	needMemo := pol.RequireMemoOrTag
	if !needAmount && !needMemo {
		return nil
	}
	facts, err := transferfacts.Parse(plan)
	if err != nil {
		if errors.Is(err, transferfacts.ErrUnsupportedPlan) {
			return fmt.Errorf("%w: unsupported plan for policy facts", mpcsdk.ErrPolicyDenied)
		}
		return fmt.Errorf("%w: plan facts invalid: %v", mpcsdk.ErrPolicyDenied, err)
	}
	if needAmount {
		max := new(big.Int)
		if _, ok := max.SetString(pol.MaxAmountAtomic, 10); !ok {
			return fmt.Errorf("%w: bad max_amount_atomic", mpcsdk.ErrInvalidRequest)
		}
		amt, ok := facts.AmountBig()
		if !ok {
			return fmt.Errorf("%w: missing amount facts", mpcsdk.ErrPolicyDenied)
		}
		if amt.Cmp(max) > 0 {
			return fmt.Errorf("%w: amount_atomic %s exceeds max %s", mpcsdk.ErrPolicyDenied, amt, pol.MaxAmountAtomic)
		}
	}
	if needMemo && !facts.HasMemoOrTag {
		return fmt.Errorf("%w: memo/tag required (family=%s)", mpcsdk.ErrPolicyDenied, facts.Family)
	}
	return nil
}

func runPolicyDeny() error {
	planOver, _ := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0xaaaa", "to": "0xbbbb",
		"value": "1000000000000000000", "gas": 21000, "kind": "eip1559", "planKind": "native",
		"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	err := checkPolicyMock(mpcsdk.SigningPolicy{MaxAmountAtomic: "1000"}, planOver)
	if !errors.Is(err, mpcsdk.ErrPolicyDenied) {
		return fmt.Errorf("max-amount: got %v want ErrPolicyDenied", err)
	}
	if mpcsdk.ErrorCode(err) != mpcsdk.CodePolicyDenied {
		return fmt.Errorf("code %q", mpcsdk.ErrorCode(err))
	}
	fmt.Printf("PASS policy-deny max-amount: %v\n", err)

	planNoMemo, _ := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0xaaaa", "to": "0xbbbb",
		"value": "10", "gas": 21000, "kind": "eip1559", "planKind": "native",
		"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	err = checkPolicyMock(mpcsdk.SigningPolicy{RequireMemoOrTag: true}, planNoMemo)
	if !errors.Is(err, mpcsdk.ErrPolicyDenied) {
		return fmt.Errorf("require-memo: got %v", err)
	}
	fmt.Printf("PASS policy-deny require-memo: %v\n", err)

	planOK, _ := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0xaaaa", "to": "0xbbbb",
		"value": "500", "gas": 21000, "kind": "eip1559", "planKind": "native",
		"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	if err := checkPolicyMock(mpcsdk.SigningPolicy{MaxAmountAtomic: "1000"}, planOK); err != nil {
		return err
	}
	fmt.Println("PASS policy-allow under max")
	return nil
}
