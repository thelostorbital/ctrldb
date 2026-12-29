// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"strings"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
)

func TestNATObservationUsesOriginalParentWithoutInventingIncarnation(t *testing.T) {
	intent := networkIntent(bootstrap.IntentNAT)
	target := networkTarget(t)
	client, fake := testNetworkClient(t, presentScript(intent.Kind)...)
	result, err := client.VerifyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
	if err != nil {
		t.Fatal(err)
	}
	nat := result.Resources[1]
	if nat.IncarnationID != "" || nat.ParentIncarnationID != result.Resources[0].IncarnationID || nat.ParentIncarnationID != routerIncarnation {
		t.Fatalf("fictional NAT identity: %#v", nat)
	}
	for _, call := range fake.calls[1:] {
		args := strings.Join(call, " ")
		if strings.Contains(args, "--router=ctrldb-test-router") || strings.Contains(args, "--filter=name=ctrldb-test-router") || strings.Contains(args, "fingerprint") {
			t.Fatal("NAT read uses replaceable name or fictional version")
		}
	}
	assertNoCreate(t, fake.calls)
}

func TestNATObservationRejectsParentReplacementAndChangedConfiguration(t *testing.T) {
	for name, wire := range map[string]string{
		"replacement":           strings.Replace(presentNATOwner, `"id":"`+routerIncarnation+`"`, `"id":"9999"`, 1),
		"configuration changed": strings.Replace(presentNATOwner, "ALL_SUBNETWORKS_ALL_IP_RANGES", "LIST_OF_SUBNETWORKS", 1),
		"NAT disappeared":       strings.Replace(presentNATOwner, presentNAT, "[]", 1),
		"fictional fingerprint": strings.Replace(presentNATOwner, `"id":`, `"fingerprint":"ulgdg-dGCms=","id":`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			intent := networkIntent(bootstrap.IntentNAT)
			target := networkTarget(t)
			client, fake := testNetworkClient(t, ok(presentRouter), ok(presentNAT), ok(wire))
			result, err := client.VerifyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target)
			if err == nil || len(result.Resources) != 1 {
				t.Fatal("unproven NAT observation accepted", err)
			}
			assertNoCreate(t, fake.calls)
		})
	}
}

func TestNATT8BindsParentIdentityAndRejectsReplacement(t *testing.T) {
	script := completeNetworkT8Script()
	client, fake, target, fixture := prepareNetworkT8(t, script...)
	evidence, err := client.verifyNetworkForT8(context.Background(), fixture.claim, fixture.envelope, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range evidence.resources {
		if r.Kind == bootstrap.ResourceNAT {
			if r.IncarnationID != "" || r.ParentIncarnationID != routerIncarnation {
				t.Fatal("T8 invents NAT incarnation")
			}
		} else if r.IncarnationID == "" || r.ParentIncarnationID != "" {
			t.Fatal("T8 confuses parent and resource identity")
		}
	}
	assertNoCreate(t, fake.calls)
	for i := range script {
		if script[i].stdout == presentNATOwner {
			script[i].stdout = strings.Replace(presentNATOwner, `"id":"`+routerIncarnation+`"`, `"id":"9999"`, 1)
		}
	}
	client, fake, target, fixture = prepareNetworkT8(t, script...)
	if _, err := client.verifyNetworkForT8(context.Background(), fixture.claim, fixture.envelope, target); err == nil {
		t.Fatal("T8 accepted a replacement parent")
	}
	assertNoCreate(t, fake.calls)
}

func TestNATNullInventoryCannotAuthorizeCreation(t *testing.T) {
	intent := networkIntent(bootstrap.IntentNAT)
	target := networkTarget(t)
	client, fake := testNetworkClient(t, ok(presentRouter), ok("null"))
	if _, err := client.ApplyStep(context.Background(), networkAuthorization(intent, target.Preflight), intent, networkStepResources(intent.Kind), target); err == nil {
		t.Fatal("null NAT inventory treated as authoritative absence")
	}
	assertNoCreate(t, fake.calls)
}
