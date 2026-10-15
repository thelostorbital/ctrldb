// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func routerTargetFixture(t *testing.T) sdkRouterInsertTarget {
	t.Helper()
	body := provisionedRouterBody{Description: "ctrldb-provision/v1 review=" + strings.Repeat("a", 64), Name: "ctrldb-example-router", Network: "projects/example-project/global/networks/ctrldb-example-network", NATs: []provisionedRouterNAT{{Name: "ctrldb-example-nat", Type: "PUBLIC", Tier: "PREMIUM", Allocation: "AUTO_ONLY", SourceRanges: "LIST_OF_SUBNETWORKS", MinPorts: 64, Subnets: []provisionedNATSubnet{{Name: "projects/example-project/regions/us-central1/subnetworks/ctrldb-example-main", Ranges: []string{"PRIMARY_IP_RANGE"}}, {Name: "projects/example-project/regions/us-central1/subnetworks/ctrldb-example-restore", Ranges: []string{"PRIMARY_IP_RANGE"}}}}}}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return sdkRouterInsertTarget{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", RequestID: "11111111-2222-4333-8444-555555555555", NetworkID: "2001", SubnetIDs: []string{"3001", "3002"}, Body: raw}
}
func TestRouterInsertRejectsUnreviewedScope(t *testing.T) {
	good := routerTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid target")
	}
	for _, change := range []func(*sdkRouterInsertTarget){
		func(v *sdkRouterInsertTarget) { v.NetworkID = "ctrldb-example-network" },
		func(v *sdkRouterInsertTarget) { v.SubnetIDs = []string{"3001", "3001"} },
		func(v *sdkRouterInsertTarget) { v.SubnetIDs = []string{"3001"} },
		func(v *sdkRouterInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "PREMIUM", "STANDARD", 1))
		},
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "LIST_OF_SUBNETWORKS", "ALL_SUBNETWORKS_ALL_IP_RANGES", 1))
		},
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "PRIMARY_IP_RANGE", "ALL_IP_RANGES", 1))
		},
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "projects/example-project/regions/us-central1", "projects/foreign-project/regions/us-central1", 1))
		},
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), `"name":`, `"Name":`, 1))
		},
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), `"name":`, `"unreviewed":true,"name":`, 1))
		},
		func(v *sdkRouterInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), `"enableDynamicPortAllocation":false`, `"enableDynamicPortAllocation":null`, 1))
		},
		func(v *sdkRouterInsertTarget) {
			var b provisionedRouterBody
			_ = json.Unmarshal(v.Body, &b)
			b.Description = ""
			v.Body, _ = json.Marshal(b)
		},
	} {
		v := good
		change(&v)
		if v.valid() {
			t.Fatal("invalid target accepted", string(v.Body))
		}
	}
}
func TestRouterPermissionsBindFutureRouterAndNumericParent(t *testing.T) {
	base, raw := subnetPermissionsFixture(t)
	target := routerPermissionsTarget{base.Account, base.Project, base.Region, "ctrldb-example-router", base.NetworkID}
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "subnetworks", "routers"), "ctrldb-example-subnet", target.Name)
	got, err := parseRouterPermissions([]byte(raw), target)
	if err != nil || !got.granted() {
		t.Fatal("valid permissions", err)
	}
	for _, bad := range []string{
		strings.Replace(raw, "compute.routers.create", "compute.subnetworks.create", 1),
		strings.Replace(raw, "networks/2001", "networks/2999", 1),
		strings.Replace(raw, "ctrldb-example-router", "foreign-router", 1),
		strings.Replace(raw, `"boundary":"PAB_ACCESS_STATE_ALLOWED"`, `"boundary":"PAB_ACCESS_STATE_UNKNOWN_INFO"`, 1),
	} {
		if bad == raw {
			t.Fatal("unchanged mutation")
		}
		if got, err := parseRouterPermissions([]byte(bad), target); err == nil && got.granted() {
			t.Fatal("unbound/unknown permission accepted")
		}
	}
}
func TestRouterNATInventoryRejectsUnownedOrAmbiguousAddresses(t *testing.T) {
	good := `{"result":[{"natName":"example-nat","natIpInfoMappings":[{"natIp":"203.0.113.11","usage":"UNUSED","mode":"AUTO"}]}]}`
	if _, err := parseRouterNATIPs([]byte(good), "example-nat"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"result":[]}`, strings.Replace(good, `"natName":`, `"NatName":`, 1), strings.Replace(good, `"natIpInfoMappings":[{"natIp":"203.0.113.11","usage":"UNUSED","mode":"AUTO"}]`, `"natIpInfoMappings":null`, 1), strings.Replace(good, "AUTO", "MANUAL", 1), strings.Replace(good, "UNUSED", "UNKNOWN", 1), strings.Replace(good, "203.0.113.11", "10.0.0.1", 1), strings.Replace(good, "example-nat", "foreign", 1), strings.Replace(good, `"natIp":`, `"extra":1,"natIp":`, 1),
	} {
		if _, err := parseRouterNATIPs([]byte(bad), "example-nat"); err == nil {
			t.Fatal("ambiguous addresses accepted")
		}
	}
}

// Sanitized live Policy Troubleshooter response, including explicit PAB
// NOT_ENFORCED. This is parser evidence, not permission for another environment.
func TestRouterPermissionsSanitizedProviderResponse(t *testing.T) {
	raw, err := os.ReadFile("testdata/router-permissions-granted.json")
	if err != nil {
		t.Fatal(err)
	}
	target := routerPermissionsTarget{"operator@example.invalid", "example-project", "us-central1", "ctrldb-example-router", "2001"}
	got, err := parseRouterPermissions(raw, target)
	if err != nil || !got.granted() {
		t.Fatal("live shape rejected", err)
	}
}

func TestRouterReadbackAcceptsOnlyDocumentedEffectiveTimeouts(t *testing.T) {
	target := routerTargetFixture(t)
	var body provisionedRouterBody
	if err := json.Unmarshal(target.Body, &body); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	scope := "projects/example-project/regions/us-central1"
	submission := routerSubmission{target: target, routerID: "4001", routerName: body.Name, dispatchedAt: at}
	op := routerSubmissionWire{EndTime: at.Add(time.Second)}
	for _, seconds := range []int{0, 30, 120, -1, 1, 29, 31, 119, 121} {
		nat := natReadback{provisionedRouterNAT: body.NATs[0], EffectiveWait: seconds, Endpoints: []string{"ENDPOINT_TYPE_VM"}}
		rawNat, err := json.Marshal(nat)
		if err != nil {
			t.Fatal(err)
		}
		actual := provisionedRouterReadback{ID: "4001", Name: body.Name, SelfLink: "https://www.googleapis.com/compute/v1/" + scope + "/routers/" + body.Name, Created: at, Region: "https://www.googleapis.com/compute/v1/" + scope, Network: "https://www.googleapis.com/compute/v1/" + body.Network, Description: body.Description, NATs: []json.RawMessage{rawNat}}
		raw, err := json.Marshal(actual)
		if err != nil {
			t.Fatal(err)
		}
		_, err = matchProvisionedRouter(raw, submission, op)
		if (err == nil) != (seconds == 0 || seconds == 30 || seconds == 120) {
			t.Fatalf("timeout %d: %v", seconds, err)
		}
	}
}
func TestRouterNATInventoryBeforeAddressAllocation(t *testing.T) {
	raw := []byte(`{"result":[{"natName":"example-nat"}]}`)
	if _, err := parseRouterNATIPs(raw, "example-nat"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`null`, `{}`, `{"result":null}`, `{"result":[]}`, `{"result":[{"natName":"foreign-nat"}]}`, `{"result":[{"natName":"example-nat","unknown":true}]}`} {
		if _, err := parseRouterNATIPs([]byte(bad), "example-nat"); err == nil {
			t.Fatal("ambiguous empty inventory accepted", bad)
		}
	}
}
