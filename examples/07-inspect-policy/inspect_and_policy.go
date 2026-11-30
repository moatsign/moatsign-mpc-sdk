// Catalog slot 07 — Client APIs for InspectRefs + SigningPolicy via a Host.
//
// Demonstrates the integrator pattern:
//	Open(Config{Host: …}) → CreateWallet → InspectRefs / SetSigningPolicy / SubmitSign
//
// Compared with slot 04: that mock is offline-only; here policy runs inside Accept.
//
// Run: go run .
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	mpcsdk "github.com/moatsign/moatsign-mpc-sdk"
)

func main() {
	if err := runHistorical(); err != nil {
		log.Fatalf("historical: %v", err)
	}
	if err := runFreshUnavailable(); err != nil {
		log.Fatalf("fresh: %v", err)
	}
	if err := runPolicyDeny(); err != nil {
		log.Fatalf("policy: %v", err)
	}
}

func runHistorical() error {
	host := NewMemoryHost("demo", "local")
	client, err := mpcsdk.Open(mpcsdk.Config{Host: host, TenantID: "demo", Environment: "local"})
	if err != nil {
		return err
	}
	defer client.Close()
	ctx := context.Background()

	_, err = client.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
		OperationID: "op-dkg", WalletID: "w1", Kind: mpcsdk.WalletKindHDRoot,
		Profile: "evm", Members: []string{"a", "b"}, Threshold: 2,
	})
	if err != nil {
		return err
	}

	res, err := client.InspectRefs(ctx, mpcsdk.InspectRefsRequest{
		KeyRefs: []string{"w1", "missing"}, Mode: mpcsdk.InspectModeHistorical,
	})
	if err != nil {
		return err
	}
	if res.Mode != mpcsdk.InspectModeHistorical || len(res.Items) != 2 {
		return fmt.Errorf("%+v", res)
	}
	if res.Items[0].Status != "registered" || res.Items[1].Status != "unknown" {
		return fmt.Errorf("items=%+v", res.Items)
	}
	fmt.Printf("PASS historical InspectRefs registered=%s unknown=%s\n", res.Items[0].KeyRef, res.Items[1].KeyRef)
	return nil
}

func runFreshUnavailable() error {
	host := NewMemoryHost("demo", "local")
	client, err := mpcsdk.Open(mpcsdk.Config{Host: host, TenantID: "demo", Environment: "local"})
	if err != nil {
		return err
	}
	defer client.Close()
	_, err = client.InspectRefs(context.Background(), mpcsdk.InspectRefsRequest{
		KeyRefs: []string{"w1"}, Mode: mpcsdk.InspectModeFresh,
	})
	if !errors.Is(err, mpcsdk.ErrInspectUnavailable) {
		return fmt.Errorf("got %v want ErrInspectUnavailable", err)
	}
	fmt.Printf("PASS fresh → inspect_unavailable: %v\n", err)
	return nil
}

func runPolicyDeny() error {
	host := NewMemoryHost("demo", "local")
	client, err := mpcsdk.Open(mpcsdk.Config{Host: host, TenantID: "demo", Environment: "local"})
	if err != nil {
		return err
	}
	defer client.Close()
	ctx := context.Background()

	_, err = client.CreateWallet(ctx, mpcsdk.CreateWalletRequest{
		OperationID: "op-dkg", WalletID: "w1", Kind: mpcsdk.WalletKindHDRoot,
		Profile: "evm", Members: []string{"a", "b"}, Threshold: 2,
	})
	if err != nil {
		return err
	}
	_, err = client.SetSigningPolicy(ctx, mpcsdk.SetSigningPolicyRequest{
		WalletID: "w1",
		Policy:   mpcsdk.SigningPolicy{MaxAmountAtomic: "1000"},
	})
	if err != nil {
		return err
	}

	plan, _ := json.Marshal(map[string]any{
		"chainId": "31337", "from": "0xaaaa", "to": "0xbbbb",
		"value": "1000000000000000000", "gas": 21000, "kind": "eip1559", "planKind": "native",
		"maxFeePerGas": "1", "maxPriorityFeePerGas": "1",
	})
	_, err = client.SubmitSign(ctx, mpcsdk.SubmitSignRequest{
		OperationID: "op-sign", KeyRef: "w1", Profile: "evm", Network: "anvil", Plan: plan,
	})
	if !errors.Is(err, mpcsdk.ErrPolicyDenied) {
		return fmt.Errorf("got %v want ErrPolicyDenied", err)
	}
	fmt.Printf("PASS Accept policy_denied: %v\n", err)
	return nil
}
