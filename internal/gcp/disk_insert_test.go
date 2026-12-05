// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strings"
	"testing"
)

func diskInsertTargetFixture(t *testing.T) sdkDiskInsertTarget {
	r, _, _ := provisionedDiskFixture(t)
	return sdkDiskInsertTarget{Account: "operator@example.invalid", Project: r.Project, Zone: r.Zone, RequestID: "11111111-2222-4333-8444-555555555555", Body: r.Body}
}
func TestDiskInsertTargetRefusesExpandedBody(t *testing.T) {
	good := diskInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid body refused")
	}
	for _, fault := range []string{"account", "project", "zone", "request", "size", "source", "field", "duplicate", "null", "label"} {
		v := good
		switch fault {
		case "account":
			v.Account = ""
		case "project":
			v.Project = "foreign-project"
		case "zone":
			v.Zone = "us-east1-b"
		case "request":
			v.RequestID = "00000000-0000-0000-0000-000000000000"
		case "size":
			v.Body = []byte(strings.Replace(string(v.Body), `"sizeGb":"20"`, `"sizeGb":"0"`, 1))
		case "source":
			v.Body = []byte(strings.Replace(string(v.Body), "/global/images/", "/global/snapshots/", 1))
		case "field":
			v.Body = []byte(strings.Replace(string(v.Body), `"name":`, `"resourcePolicies":["foreign"],"name":`, 1))
		case "duplicate":
			v.Body = []byte(strings.Replace(string(v.Body), `"sizeGb":"20"`, `"sizeGb":"20","sizeGb":"20"`, 1))
		case "null":
			v.Body = []byte(`null`)
		case "label":
			v.Body = []byte(strings.Replace(string(v.Body), `"ctrldb":"example"`, `"ctrldb":"invalid value"`, 1))
		}
		if v.valid() {
			t.Fatal("unsafe target accepted", fault)
		}
	}
}
