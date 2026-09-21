// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package config

import (
	"encoding/json"
	"testing"
)

func TestDeploymentCostCeilingNeverRoundsUp(t *testing.T) {
	for _, tc := range []struct {
		amount string
		want   int64
	}{{"0", 0}, {"300", 300000000}, {"300.0", 300000000}, {"3e2", 300000000}, {"0.0000009", 0}, {"0.0000019", 1}, {"1.23456789", 1234567}, {"1e-64", 0}, {"9223372036854.775807", 9223372036854775807}} {
		got, err := deploymentCostCeilingMicros(json.Number(tc.amount))
		if err != nil || got != tc.want {
			t.Fatalf("%s: got %d, err %v", tc.amount, got, err)
		}
	}
	for _, amount := range []string{"", "-1", "NaN", "1/2", "null", "9223372036854.775808", "1e65", "1e-65", "1e99999999", "01"} {
		if _, err := deploymentCostCeilingMicros(json.Number(amount)); err == nil {
			t.Fatal("invalid ceiling accepted", amount)
		}
	}
}
func TestProvisioningCostPolicyIsBoundToManifest(t *testing.T) {
	for _, enforce := range []bool{true, false} {
		manifest := provisioningManifestFixture(t)
		policy := nestedMap(t, manifest, "spec", "policy")
		policy["costCeilingUSDPerMonth"] = json.Number("12.3456789")
		policy["enforceCostCeiling"] = enforce
		document, err := DecodeManifest(marshalManifest(t, manifest))
		if err != nil {
			t.Fatal(err)
		}
		c, err := ProvisioningConfigurationFromManifest(document)
		if err != nil || c.MonthlyCostCeilingMicros() != 12345678 || c.EnforceCostCeiling() != enforce {
			t.Fatal("cost projection lost", err)
		}
		policy["costCeilingUSDPerMonth"] = json.Number("13")
		otherDocument, err := DecodeManifest(marshalManifest(t, manifest))
		if err != nil {
			t.Fatal(err)
		}
		other, err := ProvisioningConfigurationFromManifest(otherDocument)
		if err != nil || other.Revision() == c.Revision() || c.MonthlyCostCeilingMicros() != 12345678 {
			t.Fatal("policy mutable or hash unchanged", err)
		}
	}
}
