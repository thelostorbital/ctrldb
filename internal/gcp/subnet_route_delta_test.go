// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func subnetRouteDeltaFixture(t *testing.T, restore bool) (subnetSubmission, []networkRouteWire, networkRouteWire) {
	t.Helper()
	s, _, _, _ := submittedSubnetFixture(t)
	priority := uint64(1000)
	zero := uint64(0)
	network := "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/ctrldb-example-network"
	base := networkRouteWire{ID: "7001", Name: "default-route-example", SelfLink: "https://www.googleapis.com/compute/v1/projects/example-project/global/routes/default-route-example", Network: network, CreationTimestamp: s.dispatchedAt.Add(-time.Hour), Destination: "0.0.0.0/0", Gateway: "https://www.googleapis.com/compute/v1/projects/example-project/global/gateways/default-internet-gateway", Priority: &priority}
	added := networkRouteWire{ID: "7003", Name: "default-route-added", SelfLink: "https://www.googleapis.com/compute/v1/projects/example-project/global/routes/default-route-added", Network: network, CreationTimestamp: s.dispatchedAt.Add(500 * time.Millisecond), Destination: "10.40.0.0/24", NextHopNetwork: network, Priority: &zero}
	prior := []networkRouteWire{base}
	if restore {
		first := added
		first.ID = "7002"
		first.Name = "default-route-first"
		first.SelfLink = "https://www.googleapis.com/compute/v1/projects/example-project/global/routes/default-route-first"
		first.Destination = "10.41.0.0/24"
		first.CreationTimestamp = base.CreationTimestamp
		prior = append(prior, first)
	}
	return s, prior, added
}
func routeDeltaJSON(t *testing.T, routes []networkRouteWire) []byte {
	t.Helper()
	raw, err := json.Marshal(routes)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestSubnetRouteDeltaPreservesBothBaselines(t *testing.T) {
	for _, restore := range []bool{false, true} {
		s, prior, added := subnetRouteDeltaFixture(t, restore)
		after := append([]networkRouteWire{added}, prior...)
		got, err := parseSubnetRouteDelta(routeDeltaJSON(t, after), routeDeltaJSON(t, prior), s.target, s.dispatchedAt, s.receivedAt)
		if err != nil || got.IncarnationID != added.ID || got.Name != added.Name || !got.CreationTime.Equal(added.CreationTimestamp) {
			t.Fatal("missing added route", err)
		}
	}
}
func TestSubnetRouteDeltaRefusesDrift(t *testing.T) {
	for _, fault := range []string{"missing", "extra", "duplicate id", "duplicate name", "replacement", "gateway", "priority", "tags", "time", "cidr", "next hop", "foreign network", "wrong added cidr", "early", "late", "null priority", "prior overlap", "prior public spill", "prior future", "no default"} {
		t.Run(fault, func(t *testing.T) {
			s, prior, added := subnetRouteDeltaFixture(t, true)
			after := append(append([]networkRouteWire{}, prior...), added)
			switch fault {
			case "missing":
				after = after[1:]
			case "extra":
				after = append(after, added)
			case "duplicate id":
				after[1].ID = after[0].ID
			case "duplicate name":
				after[1].Name = after[0].Name
				after[1].SelfLink = after[0].SelfLink
			case "replacement":
				after[0].ID = "7999"
			case "gateway":
				after[0].Gateway = "https://www.googleapis.com/compute/v1/projects/example-project/global/gateways/other"
			case "priority":
				v := uint64(999)
				after[0].Priority = &v
			case "tags":
				after[0].Tags = []string{"unexpected"}
			case "time":
				after[0].CreationTimestamp = after[0].CreationTimestamp.Add(time.Second)
			case "cidr":
				after[1].Destination = "10.42.0.0/24"
			case "next hop":
				after[2].NextHopNetwork = "https://www.googleapis.com/compute/v1/projects/example-project/global/networks/other"
			case "foreign network":
				after[2].Network = "https://www.googleapis.com/compute/v1/projects/foreign-project/global/networks/ctrldb-example-network"
			case "wrong added cidr":
				after[2].Destination = "10.43.0.0/24"
			case "early":
				after[2].CreationTimestamp = s.dispatchedAt.Add(-time.Nanosecond)
			case "late":
				after[2].CreationTimestamp = s.receivedAt.Add(time.Nanosecond)
			case "null priority":
				after[2].Priority = nil
			case "prior overlap":
				prior[1].Destination = added.Destination
				after[1] = prior[1]
			case "prior public spill":
				prior[1].Destination = "192.168.0.0/15"
				after[1] = prior[1]
			case "prior future":
				prior[1].CreationTimestamp = s.dispatchedAt.Add(time.Nanosecond)
				after[1] = prior[1]
			case "no default":
				prior = prior[1:]
				after = after[1:]
			}
			got, err := parseSubnetRouteDelta(routeDeltaJSON(t, after), routeDeltaJSON(t, prior), s.target, s.dispatchedAt, s.receivedAt)
			if err == nil || got != (NetworkRouteEvidence{}) {
				t.Fatal("unsafe route evidence", got)
			}
		})
	}
}
func TestSubnetRouteDeltaRejectsAmbiguousJSON(t *testing.T) {
	s, prior, added := subnetRouteDeltaFixture(t, false)
	baseline := routeDeltaJSON(t, prior)
	raw := string(routeDeltaJSON(t, append(prior, added)))
	for _, bad := range []string{"null", "[]", raw + "{}", strings.Replace(raw, `"id":`, `"ID":`, 1), strings.Replace(raw, `"id":"7001"`, `"id":"7001","id":"7001"`, 1), strings.Replace(raw, `"nextHopGateway":`, `"unknown":true,"nextHopGateway":`, 1), strings.Replace(raw, `"nextHopGateway":"https://www.googleapis.com/compute/v1/projects/example-project/global/gateways/default-internet-gateway"`, `"nextHopGateway":null`, 1)} {
		if _, err := parseSubnetRouteDelta([]byte(bad), baseline, s.target, s.dispatchedAt, s.receivedAt); err == nil {
			t.Fatal("ambiguous inventory accepted")
		}
	}
	for _, bad := range []string{"null", "[]", string(baseline) + "{}", strings.Replace(string(baseline), `"id":`, `"ID":`, 1)} {
		if _, err := parseSubnetRouteDelta([]byte(raw), []byte(bad), s.target, s.dispatchedAt, s.receivedAt); err == nil {
			t.Fatal("ambiguous baseline accepted")
		}
	}
}
