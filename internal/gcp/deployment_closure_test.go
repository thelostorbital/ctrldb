// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"testing"
)

// Closure is reachable only from a verified activation of the same provider;
// every other state refuses before any provider read or lock mutation.
func TestDeploymentClosureRequiresVerifiedActivation(t *testing.T) {
	session := &deploymentHostSession{}
	for name, r := range map[string]*approvedDeploymentPrerequisites{
		"nil":             nil,
		"no provider":     {HostEnrollment: []byte("{}")},
		"not enrolled":    {provider: &approvedPrivateNetwork{phase: "application-firewall-verified", hostSession: session}},
		"no alerts":       {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "host-activated", hostSession: session}},
		"no DR copy":      {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "monitoring-installed", hostSession: session}},
		"no app firewall": {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "dr-transfer-verified", hostSession: session}},
		"enrolled only":   {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "host-enrolled", hostSession: session}},
		"poisoned":        {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "application-firewall-verified", failed: true, hostSession: session}},
		"already closing": {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "application-firewall-verified", closing: true, hostSession: session}},
		"released":        {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "released", hostSession: session}},
		"no session":      {HostEnrollment: []byte("{}"), provider: &approvedPrivateNetwork{phase: "application-firewall-verified"}},
	} {
		if _, err := r.completeDeployment(context.Background()); err == nil {
			t.Fatal("closure admitted", name)
		}
		if r != nil && r.provider != nil && r.provider.phase == "released" && name != "released" {
			t.Fatal("refused closure changed phase", name)
		}
	}
}
