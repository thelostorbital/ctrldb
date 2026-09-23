// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestDeploymentPolicyRecordsRequireExactApprovedContents(t *testing.T) {
	plan, a, clock := deploymentApprovalFixture(t)
	review, err := plan.Review(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	policy := ApprovedPolicyV1{Schema: ApprovedPolicySchemaV1, SHA256: review.PolicySHA256, ApprovedBy: "previous@example.invalid", PlanID: "plan-1111111111111111"}
	ceiling := CostCeilingV1{Schema: CostCeilingSchemaV1, Environment: a.Scope().Environment, CeilingMicros: review.MonthlyCostCeilingMicros, EstimatedRunMicros: 0, Currency: "USD", ApprovedBy: "other@example.invalid", PlanID: "plan-2222222222222222"}
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	originals := [][]byte{encode(policy), encode(ceiling)}
	if err := CheckDeploymentPolicyRecords(a, originals[0], originals[1], clock.Now()); err != nil {
		t.Fatal("valid historical policy rejected", err)
	}
	for index, original := range originals {
		var fields map[string]json.RawMessage
		if json.Unmarshal(original, &fields) != nil {
			t.Fatal("fixture")
		}
		for field := range fields {
			for _, mode := range []string{"missing", "null", "alias", "duplicate"} {
				t.Run(strings.Join([]string{[]string{"policy", "ceiling"}[index], field, mode}, "/"), func(t *testing.T) {
					var changed map[string]json.RawMessage
					if json.Unmarshal(original, &changed) != nil {
						t.Fatal("fixture")
					}
					switch mode {
					case "missing":
						delete(changed, field)
					case "null":
						changed[field] = json.RawMessage("null")
					case "alias":
						changed[strings.ToUpper(field)] = changed[field]
						delete(changed, field)
					}
					raw := encode(changed)
					if mode == "duplicate" {
						raw = append([]byte(`{"`+field+`":`+string(fields[field])+`,`), raw[1:]...)
					}
					inputs := append([][]byte(nil), originals...)
					inputs[index] = raw
					if err := CheckDeploymentPolicyRecords(a, inputs[0], inputs[1], clock.Now()); !errors.Is(err, ErrSeedIncompatible) {
						t.Fatal("ambiguous policy accepted", err)
					}
				})
			}
		}
	}
	for _, fault := range []string{"hash", "ceiling", "environment", "currency", "negative-estimate", "negative-ceiling", "approver", "plan-id", "schema", "oversize", "expired", "zero-approval"} {
		t.Run(fault, func(t *testing.T) {
			p, c := policy, ceiling
			approval, at := a, clock.Now()
			expected := ErrSeedIncompatible
			switch fault {
			case "hash":
				p.SHA256 = strings.Repeat("f", 64)
				expected = ErrApprovedPolicyMismatch
			case "ceiling":
				c.CeilingMicros++
				expected = ErrApprovedPolicyMismatch
			case "environment":
				c.Environment = "foreign"
			case "currency":
				c.Currency = "EUR"
			case "negative-estimate":
				c.EstimatedRunMicros = -1
			case "negative-ceiling":
				c.CeilingMicros = -1
			case "approver":
				p.ApprovedBy = ""
			case "plan-id":
				c.PlanID = "invalid"
			case "schema":
				p.Schema = "unknown"
			case "expired":
				at = a.ValidUntil()
			case "zero-approval":
				approval = DeploymentApproval{}
			}
			pRaw := encode(p)
			if fault == "oversize" {
				pRaw = append(pRaw, []byte(strings.Repeat(" ", maxSeedObjectBytes))...)
			}
			if err := CheckDeploymentPolicyRecords(approval, pRaw, encode(c), at); !errors.Is(err, expected) {
				t.Fatal("invalid record accepted", err)
			}
		})
	}
}
