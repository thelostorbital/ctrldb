// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"strings"
	"testing"
)

func subnetInsertTargetFixture(t *testing.T) sdkSubnetInsertTarget {
	t.Helper()
	return sdkSubnetInsertTarget{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", NetworkID: "2001", RequestID: "11111111-2222-4333-8444-555555555555", Body: []byte(`{"name":"ctrldb-example-subnet","network":"projects/example-project/global/networks/ctrldb-example-network","ipCidrRange":"10.40.0.0/24","privateIpGoogleAccess":true,"purpose":"PRIVATE","stackType":"IPV4_ONLY","enableFlowLogs":false}`)}
}
func TestSubnetInsertTargetRefusesExpandedBody(t *testing.T) {
	good := subnetInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid body refused")
	}
	for _, bad := range []string{
		`null`,
		strings.Replace(string(good.Body), `"privateIpGoogleAccess":true`, `"privateIpGoogleAccess":false`, 1),
		strings.Replace(string(good.Body), `"PRIVATE"`, `"REGIONAL_MANAGED_PROXY"`, 1),
		strings.Replace(string(good.Body), `"IPV4_ONLY"`, `"IPV4_IPV6"`, 1),
		strings.Replace(string(good.Body), `"enableFlowLogs":false`, `"enableFlowLogs":true`, 1),
		strings.Replace(string(good.Body), `"10.40.0.0/24"`, `"192.168.0.0/15"`, 1),
		strings.Replace(string(good.Body), `"10.40.0.0/24"`, `"10.40.0.1/24"`, 1),
		strings.Replace(string(good.Body), `"10.40.0.0/24"`, `"0.0.0.0/0"`, 1),
		strings.Replace(string(good.Body), `projects/example-project/`, `projects/foreign-project/`, 1),
		strings.Replace(string(good.Body), `ctrldb-example-network`, `2999`, 1),
		strings.Replace(string(good.Body), `"name":`, `"secondaryIpRanges":[],"name":`, 1),
		strings.Replace(string(good.Body), `"enableFlowLogs":false`, `"enableFlowLogs":false,"enableFlowLogs":false`, 1),
		strings.Replace(string(good.Body), `,"enableFlowLogs":false`, ``, 1),
		strings.Replace(string(good.Body), `"name":`, `"Name":`, 1),
	} {
		v := good
		v.Body = []byte(bad)
		if v.valid() {
			t.Fatal("expanded request accepted", bad)
		}
	}
	for _, change := range []func(*sdkSubnetInsertTarget){func(v *sdkSubnetInsertTarget) { v.NetworkID = "ctrldb-example-network" }, func(v *sdkSubnetInsertTarget) { v.NetworkID = "0" }, func(v *sdkSubnetInsertTarget) { v.Region = "" }, func(v *sdkSubnetInsertTarget) { v.Account = "" }, func(v *sdkSubnetInsertTarget) { v.Project = "../foreign" }, func(v *sdkSubnetInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" }} {
		v := good
		change(&v)
		if v.valid() {
			t.Fatal("invalid target accepted")
		}
	}
}
