// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"testing"
	"time"
)

func TestBackupDelegationRejectsExpandedOrAmbiguousGrants(t *testing.T) {
	r := backupTransferFixture(t)
	now := time.Date(2026, 9, 18, 0, 0, 0, 0, time.UTC)
	for _, fault := range []string{"none", "reordered", "version omitted", "service operator", "wrong agent", "wrong operator", "extra member", "duplicate member", "extra binding", "duplicate binding", "condition", "missing etag", "null", "wrong case", "duplicate key", "trailing", "version", "missing operator"} {
		t.Run(fault, func(t *testing.T) {
			operator := "operator@example.invalid"
			if fault == "service operator" {
				operator = "operator@example-project.iam.gserviceaccount.com"
			}
			raw, err := TransferDelegationJSON(r, operator)
			if err != nil {
				t.Fatal(err)
			}
			var policy map[string]any
			if json.Unmarshal(raw, &policy) != nil {
				t.Fatal("fixture")
			}
			policy["etag"] = "policy-etag"
			bindings := policy["bindings"].([]any)
			agent := bindings[0].(map[string]any)
			switch fault {
			case "reordered":
				bindings[0], bindings[1] = bindings[1], bindings[0]
			case "version omitted":
				delete(policy, "version")
			case "wrong agent":
				agent["members"] = []string{"serviceAccount:project-999999999999@storage-transfer-service.iam.gserviceaccount.com"}
			case "wrong operator":
				bindings[1].(map[string]any)["members"] = []string{"user:foreign@example.invalid"}
			case "extra member", "duplicate member":
				members := agent["members"].([]any)
				extra := any("user:foreign@example.invalid")
				if fault == "duplicate member" {
					extra = members[0]
				}
				agent["members"] = append(members, extra)
			case "extra binding":
				policy["bindings"] = append(bindings, map[string]any{"role": "roles/owner", "members": []string{"user:operator@example.invalid"}})
			case "duplicate binding":
				bindings[1] = bindings[0]
			case "condition":
				agent["condition"] = map[string]string{"expression": "true", "title": "unexpected"}
			case "missing etag":
				delete(policy, "etag")
			case "null":
				policy["bindings"] = nil
			case "wrong case":
				policy["Etag"] = policy["etag"]
				delete(policy, "etag")
			case "version":
				policy["version"] = 2
			case "missing operator":
				operator = ""
			}
			raw, err = json.Marshal(policy)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "duplicate key" {
				raw = append([]byte(`{"etag":"other",`), raw[1:]...)
			}
			if fault == "trailing" {
				raw = append(raw, []byte(`{}`)...)
			}
			got, err := compareBackupDelegation(raw, r, operator, now)
			valid := fault == "none" || fault == "reordered" || fault == "version omitted" || fault == "service operator"
			if (err == nil) != valid {
				t.Fatal("unexpected delegation acceptance", err)
			}
			if !valid && got != (BackupDelegationObservation{}) {
				t.Fatal("partial evidence")
			}
			if valid && (got.TransferUniqueID != r.DR.Writer.UniqueID || got.Etag != "policy-etag" || got.PolicySHA256 == "" || got.ObservedAt != now) {
				t.Fatal("missing identity binding")
			}
		})
	}
}
