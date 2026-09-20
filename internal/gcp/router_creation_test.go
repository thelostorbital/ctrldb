// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/domain"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func routerCreationFixture() string {
	data, _ := json.Marshal([]networkCreationWire{{ID: routerIncarnation, Name: "ctrldb-test-router", SelfLink: computeBase + "regions/us-central1/routers/ctrldb-test-router", CreationTimestamp: fixedClock()}})
	return string(data)
}
func routerInsertionFixture() string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(subnetInsertionFixture(), "subnetworks/ctrldb-test-subnet", "routers/ctrldb-test-router"), `"targetId":"1002"`, `"targetId":"`+routerIncarnation+`"`), `"id":"2002"`, `"id":"2003"`)
}

func TestRouterCreationPreservesOriginalParentIdentity(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		t.Run(map[bool]string{false: "original", true: "replacement"}[replaced], func(t *testing.T) {
			intent := networkIntent(bootstrap.IntentNAT)
			target := networkTarget(t)
			script := createScript(intent.Kind)
			if replaced {
				script[4] = ok(strings.ReplaceAll(presentRouter, `"id":"`+routerIncarnation+`"`, `"id":"9999"`))
			}
			client, fake := testNetworkClient(t, script...)
			result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			if replaced {
				assertNetworkFailure(t, "router replaced", err, NetworkFailureUnverified, domain.MutationOccurred)
			} else if err != nil {
				t.Fatal(err)
			}
			if len(result.Created) == 0 || result.Created[0].IncarnationID != routerIncarnation || result.Created[0].CreationEvidence == nil || result.Created[0].CreationEvidence.OperationID != "2003" || len(result.Created[0].CreationEvidence.Routes) != 0 {
				t.Fatalf("lost original router custody: %#v", result)
			}
			if replaced && countCreates(fake.calls) != 1 {
				t.Fatal("continued NAT creation after router replacement")
			}
		})
	}
}

func TestRouterCreationRejectsAmbiguousInsertionAndRetainsKnownIdentity(t *testing.T) {
	for name, change := range map[string]func([]networkFakeStep){
		"pending operation": func(s []networkFakeStep) { s[1] = ok(`[{"id":"9001","status":"RUNNING"}]`) },
		"failed create":     func(s []networkFakeStep) { s[2] = networkFakeStep{err: context.Canceled} },
		"wrong region": func(s []networkFakeStep) {
			s[3].stdout = strings.ReplaceAll(s[3].stdout, "regions/us-central1/", "regions/us-east1/")
		},
		"wrong original target": func(s []networkFakeStep) {
			s[3].stdout = strings.ReplaceAll(s[3].stdout, `"targetId":"`+routerIncarnation+`"`, `"targetId":"9999"`)
		},
		"post-read failed": func(s []networkFakeStep) { s[4] = networkFakeStep{exitCode: 1} },
	} {
		t.Run(name, func(t *testing.T) {
			intent := networkIntent(bootstrap.IntentNAT)
			target := networkTarget(t)
			script := createScript(intent.Kind)
			change(script)
			client, fake := testNetworkClient(t, script...)
			result, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			if err == nil {
				t.Fatal("ambiguous creation accepted")
			}
			if name == "pending operation" {
				assertNoCreate(t, fake.calls)
			} else if countCreates(fake.calls) != 1 {
				t.Fatal("retried creation or continued NAT")
			}
			if name == "post-read failed" {
				if len(result.Created) != 1 || result.Created[0].CreationEvidence == nil || result.Created[0].IncarnationID != routerIncarnation {
					t.Fatal("known original router identity lost")
				}
			} else if len(result.Created) != 0 {
				t.Fatal("unproven router adopted")
			}
		})
	}
}

func TestRouterObservationProjectsEveryAttachedDependency(t *testing.T) {
	args := routerObserveArguments(commandContext{}, "test-router")
	format := ""
	for _, arg := range args {
		if strings.HasPrefix(arg, "--format=") {
			format = arg
		}
	}
	// gcloud omits array children with dot-only paths, producing a false empty
	// dependency inventory even when a router has active NAT configuration.
	for _, field := range []string{"nats[].name", "interfaces[].name", "bgpPeers[].name"} {
		if !strings.Contains(format, field) {
			t.Fatalf("router dependency projection lacks %s", field)
		}
	}
}
