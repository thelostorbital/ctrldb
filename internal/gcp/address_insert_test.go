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

func addressTargetFixture(t *testing.T) sdkAddressInsertTarget {
	t.Helper()
	b := provisionedAddressBody{Description: "ctrldb-provision/v1 review=" + strings.Repeat("a", 64), Name: "ctrldb-example-address", Address: "10.40.0.10", AddressType: "INTERNAL", Subnetwork: "projects/example-project/regions/us-central1/subnetworks/ctrldb-example-main", Purpose: "GCE_ENDPOINT"}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return sdkAddressInsertTarget{Account: "operator@example.invalid", Project: "example-project", Region: "us-central1", RequestID: "11111111-2222-4333-8444-555555555555", SubnetID: "3001", Body: raw}
}
func TestAddressInsertRejectsUnreviewedScope(t *testing.T) {
	good := addressTargetFixture(t)
	if !good.valid() {
		t.Fatal("target")
	}
	for _, change := range []func(*sdkAddressInsertTarget){
		func(v *sdkAddressInsertTarget) { v.SubnetID = "ctrldb-example-main" },
		func(v *sdkAddressInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
		func(v *sdkAddressInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "INTERNAL", "EXTERNAL", 1))
		},
		func(v *sdkAddressInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "GCE_ENDPOINT", "SHARED_LOADBALANCER_VIP", 1))
		},
		func(v *sdkAddressInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "10.40.0.10", "203.0.113.1", 1))
		},
		func(v *sdkAddressInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), "projects/example-project/", "projects/foreign-project/", 1))
		},
		func(v *sdkAddressInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), `"name":`, `"Name":`, 1))
		},
		func(v *sdkAddressInsertTarget) {
			v.Body = []byte(strings.Replace(string(v.Body), `"name":`, `"unknown":true,"name":`, 1))
		},
		func(v *sdkAddressInsertTarget) {
			var b provisionedAddressBody
			_ = json.Unmarshal(v.Body, &b)
			b.Description = ""
			v.Body, _ = json.Marshal(b)
		},
	} {
		v := good
		change(&v)
		if v.valid() {
			t.Fatal("unreviewed target accepted")
		}
	}
}
func TestAddressReadbackRequiresOriginalUnusedInternalReservation(t *testing.T) {
	target := addressTargetFixture(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var body provisionedAddressBody
	_ = json.Unmarshal(target.Body, &body)
	s := addressSubmission{target: target, addressID: "5001", addressName: body.Name, dispatchedAt: at}
	a := provisionedAddressReadback{provisionedAddressBody: body, ID: "5001", SelfLink: "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1/addresses/" + body.Name, Created: at, Region: "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1", Status: "RESERVED", Tier: "PREMIUM", IPVersion: "IPV4"}
	a.Subnetwork = "https://www.googleapis.com/compute/v1/" + body.Subnetwork
	op := addressSubmissionWire{EndTime: at.Add(time.Second)}
	raw, _ := json.Marshal(a)
	if _, err := matchProvisionedAddress(raw, s, op); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*provisionedAddressReadback){
		func(v *provisionedAddressReadback) { v.ID = "5999" }, func(v *provisionedAddressReadback) { v.Users = []string{"foreign-instance"} }, func(v *provisionedAddressReadback) { v.Status = "IN_USE" }, func(v *provisionedAddressReadback) {
			v.Subnetwork = "projects/example-project/regions/us-central1/subnetworks/3999"
		}, func(v *provisionedAddressReadback) { v.Created = at.Add(-time.Second) }, func(v *provisionedAddressReadback) { v.Address = "10.40.0.11" }, func(v *provisionedAddressReadback) { v.Tier = "STANDARD" },
	} {
		v := a
		change(&v)
		raw, _ := json.Marshal(v)
		if _, err := matchProvisionedAddress(raw, s, op); err == nil {
			t.Fatal("foreign/used/drifted reservation accepted")
		}
	}
}

// Sanitized live permission responses validate the provider's complete enums and tuples.
func TestAddressPermissionsBindOriginalSubnet(t *testing.T) {
	raw, err := os.ReadFile("testdata/address-permissions-granted.json")
	if err != nil {
		t.Fatal(err)
	}
	target := addressPermissionsTarget{"operator@example.invalid", "example-project", "us-central1", "ctrldb-example-address", "3001"}
	got, err := parseAddressPermissions(raw, target)
	if err != nil || !got.granted() {
		t.Fatal("permission fixture", err)
	}
	for _, pair := range [][2]string{{"compute.addresses.createInternal", "compute.addresses.create"}, {"subnetworks/3001", "subnetworks/3999"}, {"ctrldb-example-address", "foreign-address"}, {"PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_UNKNOWN_INFO"}} {
		bad := strings.Replace(string(raw), pair[0], pair[1], 1)
		if bad == string(raw) {
			t.Fatal("unchanged fixture")
		}
		if got, err := parseAddressPermissions([]byte(bad), target); err == nil && got.granted() {
			t.Fatal("unbound/unknown permission accepted")
		}
	}
}

func TestAddressSubmissionRejectsForeignOrAmbiguousOperation(t *testing.T) {
	target := addressTargetFixture(t)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	scope := "https://www.googleapis.com/compute/v1/projects/example-project/regions/us-central1"
	op := map[string]any{"kind": "compute#operation", "id": "9005", "name": "operation-example-address", "selfLink": scope + "/operations/operation-example-address", "targetId": "5001", "targetLink": scope + "/addresses/ctrldb-example-address", "operationType": "insert", "status": "RUNNING", "user": target.Account, "insertTime": at, "clientOperationId": target.RequestID, "region": scope}
	raw, _ := json.Marshal(op)
	s, err := parseAddressSubmission(raw, target, at, at.Add(time.Second))
	if err != nil || s.addressID != "5001" {
		t.Fatal("original pending insert", err)
	}
	for key, value := range map[string]any{"clientOperationId": "11111111-2222-4333-8444-555555555556", "targetLink": scope + "/addresses/foreign-address", "user": "foreign@example.invalid", "region": nil, "status": "UNKNOWN", "endTime": at, "unknownField": true} {
		changed := map[string]any{}
		for k, v := range op {
			changed[k] = v
		}
		changed[key] = value
		raw, _ := json.Marshal(changed)
		if _, err := parseAddressSubmission(raw, target, at, at.Add(time.Second)); err == nil {
			t.Fatal("ambiguous operation accepted", key)
		}
	}
}
