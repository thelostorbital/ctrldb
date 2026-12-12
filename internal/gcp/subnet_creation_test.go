// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func subnetCreationFixture() string {
	data, _ := json.Marshal([]networkCreationWire{{ID: subnetIncarnation, Name: "ctrldb-test-subnet", SelfLink: computeBase + "regions/us-central1/subnetworks/ctrldb-test-subnet", CreationTimestamp: fixedClock()}})
	return string(data)
}
func subnetInsertionFixture() string {
	var ops []networkInsertionWire
	_ = json.Unmarshal([]byte(networkInsertionFixture()), &ops)
	ops[0].ID = "2002"
	ops[0].SelfLink = computeBase + "regions/us-central1/operations/operation-example"
	ops[0].TargetID = subnetIncarnation
	ops[0].TargetLink = computeBase + "regions/us-central1/subnetworks/ctrldb-test-subnet"
	data, _ := json.Marshal(ops)
	return strings.Replace(string(data), `,"error":null`, "", 1)
}
func subnetRoutesFixture() string {
	var routes []networkRouteWire
	_ = json.Unmarshal([]byte(networkRoutesFixture()), &routes)
	priority := uint64(0)
	routes = append(routes, networkRouteWire{ID: "3002", Name: "default-route-r-example", SelfLink: computeBase + "global/routes/default-route-r-example", Network: computeBase + "global/networks/ctrldb-test-vpc", NextHopNetwork: computeBase + "global/networks/ctrldb-test-vpc", CreationTimestamp: fixedClock(), Destination: "10.40.0.0/24", Priority: &priority})
	data, _ := json.Marshal(routes)
	return string(data)
}

func TestSubnetCreationPreservesOriginalIdentityAndAutomaticRoute(t *testing.T) {
	intent := networkIntent(bootstrap.IntentSubnet)
	target := networkTarget(t)
	for _, replaced := range []bool{false, true} {
		script := createScript(intent.Kind)
		if replaced {
			script[len(script)-1] = ok(strings.Replace(presentSubnet, `"id":"`+subnetIncarnation+`"`, `"id":"9999"`, 1))
		}
		client, fake := testNetworkClient(t, script...)
		result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
		if replaced {
			assertNetworkFailure(t, "subnet replacement", err, NetworkFailureUnverified, domain.MutationOccurred)
		} else if err != nil {
			t.Fatal(err)
		}
		if len(result.Created) != 1 || result.Created[0].IncarnationID != subnetIncarnation || result.Created[0].CreationEvidence == nil || result.Created[0].CreationEvidence.OperationID != "2002" || len(result.Created[0].CreationEvidence.Routes) != 1 || result.Created[0].CreationEvidence.Routes[0].IncarnationID != "3002" || countCreates(fake.calls) != 1 {
			t.Fatalf("original subnet custody lost: %#v", result)
		}
	}
}

func TestSubnetCreationRejectsWrongRegionAndUnprovenRoute(t *testing.T) {
	for name, change := range map[string]func([]networkFakeStep){
		"operation wrong region": func(s []networkFakeStep) {
			s[6] = ok(strings.Replace(subnetInsertionFixture(), "regions/us-central1/operations/", "regions/us-east1/operations/", 1))
		},
		"route absent": func(s []networkFakeStep) { s[7] = ok(networkRoutesFixture()) },
		"route wrong CIDR": func(s []networkFakeStep) {
			s[7] = ok(strings.Replace(subnetRoutesFixture(), "10.40.0.0/24", "10.41.0.0/24", 1))
		},
		"baseline changed": func(s []networkFakeStep) {
			s[7] = ok(strings.Replace(subnetRoutesFixture(), `"id":"3001"`, `"id":"3999"`, 1))
		},
		"baseline priority changed": func(s []networkFakeStep) {
			var routes []networkRouteWire
			_ = json.Unmarshal([]byte(subnetRoutesFixture()), &routes)
			priority := *routes[0].Priority + 1
			routes[0].Priority = &priority
			raw, _ := json.Marshal(routes)
			s[7] = ok(string(raw))
		},
		"baseline tags changed": func(s []networkFakeStep) {
			var routes []networkRouteWire
			_ = json.Unmarshal([]byte(subnetRoutesFixture()), &routes)
			routes[0].Tags = []string{"foreign-tag"}
			raw, _ := json.Marshal(routes)
			s[7] = ok(string(raw))
		},
		"route predates insertion": func(s []networkFakeStep) {
			wire := subnetRoutesFixture()
			at := fixedClock().Format(time.RFC3339Nano)
			index := strings.LastIndex(wire, at)
			s[7] = ok(wire[:index] + strings.Replace(wire[index:], at, fixedClock().Add(-time.Second).Format(time.RFC3339Nano), 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			intent := networkIntent(bootstrap.IntentSubnet)
			target := networkTarget(t)
			script := createScript(intent.Kind)
			change(script)
			client, fake := testNetworkClient(t, script...)
			result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			if err == nil || countCreates(fake.calls) != 1 {
				t.Fatal("unproven custody or retry")
			}
			if name == "operation wrong region" {
				if len(result.Created) != 0 {
					t.Fatal("wrong regional operation accepted")
				}
			} else if len(result.Created) != 1 || result.Created[0].IncarnationID != subnetIncarnation || len(result.Created[0].CreationEvidence.Routes) != 0 {
				t.Fatal("partial original custody lost or unproven route adopted")
			}
		})
	}
}

func TestSubnetCreationRejectsRouteBaselineBeforeMutation(t *testing.T) {
	intent := networkIntent(bootstrap.IntentSubnet)
	target := networkTarget(t)
	for _, wire := range []string{"null", "[]", subnetRoutesFixture()} {
		client, fake := testNetworkClient(t, ok("[]"), ok("[]"), ok("[]"), ok(wire))
		result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
		if err == nil || len(result.Created) != 0 {
			t.Fatal("ambiguous route baseline accepted")
		}
		assertNoCreate(t, fake.calls)
	}
}
