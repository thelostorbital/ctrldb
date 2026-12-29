// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"testing"
	"time"
)

func TestRouterCreationEvidenceRequiresRegionalIdentityAndNoRoutes(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	valid := func() BootstrapResultResourceV1 {
		evidence := networkEvidenceFixture(now)
		evidence.Routes = nil
		return BootstrapResultResourceV1{ProviderID: "projects/example-project/regions/us-central1/routers/test-router", Outcome: ResultCreated, NetworkCreation: evidence}
	}
	for _, outcome := range []string{ResultCreated, ResultUnknown} {
		r := valid()
		r.Outcome = outcome
		if !validNetworkCreation(r, "example-project", now) {
			t.Fatal("valid router custody rejected")
		}
	}
	for name, mutate := range map[string]func(*BootstrapResultResourceV1){
		"foreign project": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/foreign-project/regions/us-central1/routers/test-router"
		},
		"global router": func(r *BootstrapResultResourceV1) {
			r.ProviderID = "projects/example-project/global/routers/test-router"
		},
		"NAT child":            func(r *BootstrapResultResourceV1) { r.ProviderID += "/nats/test-nat" },
		"automatic route":      func(r *BootstrapResultResourceV1) { r.NetworkCreation.Routes = networkEvidenceFixture(now).Routes },
		"missing operation":    func(r *BootstrapResultResourceV1) { r.NetworkCreation.OperationID = "" },
		"existing observation": func(r *BootstrapResultResourceV1) { r.Outcome = "already-present" },
	} {
		t.Run(name, func(t *testing.T) {
			r := valid()
			mutate(&r)
			if validNetworkCreation(r, "example-project", now) {
				t.Fatal("unproven router custody accepted")
			}
		})
	}
	base, err := ParseBootstrapPhaseResultV1(fixtureProtocolDocuments(t)["result"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	base.Resources[0].ProviderID = valid().ProviderID
	base.Resources[0].NetworkCreation = networkEvidenceFixture(base.RecordedAt)
	base.Resources[0].NetworkCreation.Routes = nil
	_, encoded, err := SealBootstrapPhaseResultV1(base)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseBootstrapPhaseResultV1(encoded)
	if err != nil || decoded.Resources[0].NetworkCreation == nil {
		t.Fatal("router proof lost on immutable roundtrip", err)
	}
}
