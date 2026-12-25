// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"
	"testing"
)

func networkInsertTargetFixture(t *testing.T) sdkNetworkInsertTarget {
	t.Helper()
	return sdkNetworkInsertTarget{Account: "operator@example.invalid", Project: "example-project", RequestID: "11111111-2222-4333-8444-555555555555", Body: []byte(`{"name":"ctrldb-example-network","autoCreateSubnetworks":false,"routingConfig":{"routingMode":"REGIONAL"},"mtu":1460}`)}
}
func TestNetworkInsertTargetRefusesExpandedBody(t *testing.T) {
	good := networkInsertTargetFixture(t)
	if !good.valid() {
		t.Fatal("valid body refused")
	}
	for _, bad := range []string{
		`null`,
		strings.Replace(string(good.Body), `"autoCreateSubnetworks":false`, `"autoCreateSubnetworks":true`, 1),
		strings.Replace(string(good.Body), `"REGIONAL"`, `"GLOBAL"`, 1),
		strings.Replace(string(good.Body), `"mtu":1460`, `"mtu":1500`, 1),
		strings.Replace(string(good.Body), `"name":`, `"resourceManagerTags":{},"name":`, 1),
		strings.Replace(string(good.Body), `"mtu":1460`, `"mtu":1460,"mtu":1460`, 1),
		strings.Replace(string(good.Body), `"autoCreateSubnetworks":false,`, ``, 1),
		strings.Replace(string(good.Body), `"name":`, `"Name":`, 1),
	} {
		v := good
		v.Body = []byte(bad)
		if v.valid() {
			t.Fatal("expanded request accepted", bad)
		}
	}
	for _, change := range []func(*sdkNetworkInsertTarget){func(v *sdkNetworkInsertTarget) { v.Account = "" }, func(v *sdkNetworkInsertTarget) { v.Project = "../foreign" }, func(v *sdkNetworkInsertTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" }} {
		v := good
		change(&v)
		if v.valid() {
			t.Fatal("invalid target accepted")
		}
	}
}

func TestNetworkInsertDescriptionIsClosedAndReadBack(t *testing.T) {
	target := networkInsertTargetFixture(t)
	var body provisionedNetworkBody
	if json.Unmarshal(target.Body, &body) != nil {
		t.Fatal("fixture")
	}
	body.Description = "ctrldb-provision/v1 review=" + strings.Repeat("a", 64)
	target.Body, _ = json.Marshal(body)
	if !target.valid() {
		t.Fatal("review marker refused")
	}
	s, op, raw := submittedNetworkFixture(t)
	s.target = target
	var wire networkSubmissionWire
	if json.Unmarshal([]byte(op), &wire) != nil {
		t.Fatal("fixture")
	}
	var object map[string]any
	if json.Unmarshal([]byte(raw), &object) != nil {
		t.Fatal("fixture")
	}
	for _, description := range []string{"", body.Description, "foreign"} {
		object["description"] = description
		encoded, _ := json.Marshal(object)
		_, err := matchSubmittedNetwork(encoded, s, wire)
		if (err == nil) != (description == body.Description) {
			t.Fatal("description mismatch accepted or exact marker refused", err)
		}
	}
	for _, invalid := range []string{"foreign", body.Description + " extra", "ctrldb-provision/v1 review=" + strings.Repeat("A", 64)} {
		body.Description = invalid
		target.Body, _ = json.Marshal(body)
		if target.valid() {
			t.Fatal("arbitrary description admitted")
		}
	}
}
