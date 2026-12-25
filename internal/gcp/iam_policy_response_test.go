// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strings"
	"testing"
)

func TestProjectPolicyResponsePreservesAllowPolicyAndValidatesAuditConfig(t *testing.T) {
	allow := `{"bindings":[{"role":"roles/viewer","members":["user:reader@example.invalid"]}],"etag":"AQAB","version":3}`
	want, err := iamParsePolicy([]byte(allow))
	if err != nil {
		t.Fatal(err)
	}
	for _, audit := range []string{"", `,"auditConfigs":[]`, `,"auditConfigs":[{"service":"storage.googleapis.com","auditLogConfigs":[{"logType":"DATA_WRITE","exemptedMembers":["group:auditors@example.invalid"]}]}]`} {
		raw := strings.TrimSuffix(allow, "}") + audit + "}"
		got, err := iamParseProjectPolicyResponse([]byte(raw))
		if err != nil || got.Etag != want.Etag || got.Version != want.Version || !iamEqualPolicyBindings(got, want) {
			t.Fatal("allow-policy response changed", err)
		}
		if audit != "" {
			if _, err := iamParsePolicy([]byte(raw)); err == nil {
				t.Fatal("project response broadened the ordinary policy parser")
			}
		}
	}
}

func TestProjectPolicyResponseRejectsMalformedOrUnknownFields(t *testing.T) {
	for _, raw := range []string{
		`null`, `{"bindings":[],"etag":"AQAB","version":3} {}`,
		`{"bindings":[],"etag":"AQAB","version":3,"unexpected":true}`,
		`{"bindings":[],"etag":"AQAB","version":3,"AuditConfigs":[]}`,
		`{"bindings":[],"etag":"AQAB","version":3,"auditConfigs":[],"auditConfigs":[]}`,
		`{"bindings":[],"etag":"AQAB","version":3,"auditConfigs":null}`,
		`{"bindings":[],"etag":"AQAB","version":3,"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"UNKNOWN"}]}]}`,
		`{"bindings":[],"etag":"AQAB","version":3,"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_WRITE","unknown":true}]}]}`,
		`{"bindings":[],"etag":"AQAB","version":3,"auditConfigs":[{"service":"allServices","auditLogConfigs":[{"logType":"DATA_WRITE","logType":"DATA_READ"}]}]}`,
		`{"bindings":[{"role":"roles/viewer","members":[]}],"etag":"AQAB","version":3,"auditConfigs":[]}`,
	} {
		if _, err := iamParseProjectPolicyResponse([]byte(raw)); err == nil {
			t.Fatal("invalid response accepted", raw)
		}
	}
}
