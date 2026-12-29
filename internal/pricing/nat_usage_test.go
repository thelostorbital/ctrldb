// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package pricing

import (
	"math"
	"testing"
)

func TestPublicNATUsageCountsBothDirectionsAndAllocatedTime(t *testing.T) {
	usage := PublicNATUsage{Seconds: 3600, AssignedVMs: 2, ExternalIPs: 3, InboundBytes: 100, OutboundBytes: 200}
	for _, tc := range []struct {
		p       PublicNATProduct
		q, unit string
	}{{PublicNATGateway, "7200", "s"}, {PublicNATIP, "10800", "s"}, {PublicNATData, "300", "By"}} {
		q, unit, err := usage.BaseQuantity(tc.p)
		if err != nil || string(q) != tc.q || unit != tc.unit {
			t.Fatal(q, unit, err)
		}
	}
	idle := PublicNATUsage{Seconds: 3600, ExternalIPs: 1}
	q, _, err := idle.BaseQuantity(PublicNATIP)
	if err != nil || q != "3600" {
		t.Fatal("idle address charge lost", err)
	}
	usage = PublicNATUsage{Seconds: math.MaxInt64, AssignedVMs: 2, ExternalIPs: 2, InboundBytes: math.MaxInt64, OutboundBytes: math.MaxInt64}
	for _, p := range []PublicNATProduct{PublicNATGateway, PublicNATIP, PublicNATData} {
		q, _, err := usage.BaseQuantity(p)
		if err != nil || q != "18446744073709551614" {
			t.Fatal("intermediate overflow", q, err)
		}
	}
}
func TestPublicNATUsageRejectsUnpricedOrContradictoryUsage(t *testing.T) {
	for _, u := range []PublicNATUsage{{}, {Seconds: -1}, {Seconds: 1, AssignedVMs: -1}, {Seconds: 1, AssignedVMs: 33, ExternalIPs: 1}, {Seconds: 1, ExternalIPs: -1}, {Seconds: 1, InboundBytes: -1}, {Seconds: 1, OutboundBytes: -1}, {Seconds: 1, AssignedVMs: 1}, {Seconds: 1, ExternalIPs: 1, OutboundBytes: 1}} {
		if _, _, err := u.BaseQuantity(PublicNATGateway); err == nil {
			t.Fatal("invalid usage accepted", u)
		}
	}
	if _, _, err := (PublicNATUsage{Seconds: 1}).BaseQuantity("unknown"); err == nil {
		t.Fatal("unknown product accepted")
	}
}
