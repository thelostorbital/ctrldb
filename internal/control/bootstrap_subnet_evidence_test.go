// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import "testing"

func TestSubnetCreationRecordRetainsRegionalCustodyAndRoute(t *testing.T) {
	base, err := ParseBootstrapPhaseResultV1(fixtureProtocolDocuments(t)["result"].encoded)
	if err != nil {
		t.Fatal(err)
	}
	base.Resources[0].ProviderID = "projects/example-project/regions/us-central1/subnetworks/test-subnet"
	base.Resources[0].NetworkCreation = networkEvidenceFixture(base.RecordedAt)
	_, encoded, err := SealBootstrapPhaseResultV1(base)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseBootstrapPhaseResultV1(encoded)
	if err != nil || decoded.Resources[0].NetworkCreation.IncarnationID != "1001" || len(decoded.Resources[0].NetworkCreation.Routes) != 1 {
		t.Fatalf("subnet custody lost: %v", err)
	}
	for _, provider := range []string{"projects/foreign-project/regions/us-central1/subnetworks/test-subnet", "projects/example-project/regions/us-central1/routers/test-subnet", "projects/example-project/global/subnetworks/test-subnet", "projects/example-project/regions//subnetworks/test-subnet"} {
		changed := base
		changed.Resources = append([]BootstrapResultResourceV1(nil), base.Resources...)
		changed.Resources[0].ProviderID = provider
		if _, _, err := SealBootstrapPhaseResultV1(changed); err == nil {
			t.Fatal("invalid regional custody accepted")
		}
	}
	base.Resources[0].NetworkCreation.Routes = nil
	if _, _, err := SealBootstrapPhaseResultV1(base); err == nil {
		t.Fatal("complete subnet without route accepted")
	}
	base.Resources[0].Outcome = ResultUnknown
	base.Outcome, base.ErrorClass, base.NextLifecycleState = ResultUnknown, ResultErrorUnknown, ResultRecoveryRequired
	if _, _, err := SealBootstrapPhaseResultV1(base); err != nil {
		t.Fatalf("partial subnet custody lost: %v", err)
	}
}
