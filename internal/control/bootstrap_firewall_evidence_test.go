// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"bytes"
	"testing"
	"time"
)

func TestFirewallCreationEvidenceBindsCanonicalResourceWithoutRoutes(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	valid := func() BootstrapResultResourceV1 {
		return BootstrapResultResourceV1{
			ProviderID:      "projects/example-project/global/firewalls/test-iap",
			Outcome:         ResultCreated,
			NetworkCreation: &BootstrapNetworkCreationV1{IncarnationID: "1004", CreationTime: now, OperationID: "2001", OperationName: "operation-example", InsertTime: now, EndTime: now},
		}
	}
	for _, outcome := range []string{ResultCreated, ResultUnknown} {
		resource := valid()
		resource.Outcome = outcome
		if !validNetworkCreation(resource, "example-project", now) {
			t.Fatal("original firewall evidence rejected")
		}
	}
	for name, mutate := range map[string]func(*BootstrapResultResourceV1){
		"foreign project": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/foreign-project/global/firewalls/test-iap"
		},
		"regional resource": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/example-project/regions/us-central1/firewalls/test-iap"
		},
		"route cascade":     func(r *BootstrapResultResourceV1) { r.NetworkCreation.Routes = []BootstrapNetworkRouteV1{{}} },
		"future creation":   func(r *BootstrapResultResourceV1) { r.NetworkCreation.CreationTime = now.Add(time.Second) },
		"missing operation": func(r *BootstrapResultResourceV1) { r.NetworkCreation.OperationID = "" },
		"observed existing": func(r *BootstrapResultResourceV1) { r.Outcome = "already-present" },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid()
			mutate(&r)
			if validNetworkCreation(r, "example-project", now) {
				t.Fatal("invalid custody accepted")
			}
		})
	}
}

func TestFirewallCreationRecordRoundTripRejectsTampering(t *testing.T) {
	base, err := ParseBootstrapPhaseResultV1(fixtureProtocolDocuments(t)["result"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	base.Resources[0].ProviderID = "projects/example-project/global/firewalls/test-iap"
	base.Resources[0].NetworkCreation = networkEvidenceFixture(base.RecordedAt)
	base.Resources[0].NetworkCreation.Routes = nil
	_, encoded, err := SealBootstrapPhaseResultV1(base)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseBootstrapPhaseResultV1(encoded)
	if err != nil || decoded.Resources[0].NetworkCreation == nil || decoded.Resources[0].NetworkCreation.IncarnationID != "1001" {
		t.Fatalf("firewall evidence lost: %v", err)
	}
	for _, invalid := range [][]byte{
		bytes.Replace(encoded, []byte(`"incarnationId":"1001"`), []byte(`"incarnationId":"9999"`), 1),
		bytes.Replace(encoded, []byte(`"incarnationId":"1001"`), []byte(`"incarnationId":"1001","incarnationId":"9999"`), 1),
	} {
		if _, err := ParseBootstrapPhaseResultV1(invalid); err == nil {
			t.Fatal("corrupt firewall evidence accepted")
		}
	}
}
