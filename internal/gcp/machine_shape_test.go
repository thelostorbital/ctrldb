// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"strings"
	"testing"
)

// Sanitized shape captured from the actual gcloud 560 machine-types list
// projection. No live project or resource identifiers are retained.
const shortZoneMachine = `[{"guestCpus":2,"isSharedCpu":false,"memoryMb":8192,"name":"e2-standard-2","selfLink":"https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2","zone":"us-central1-a"}]`

func TestMachineTypesAcceptsProviderShortZoneOnlyWithExactSelfLink(t *testing.T) {
	command := commandContext{project: "example-project", zone: "us-central1-a"}
	machines, err := parseMachineTypes([]byte(shortZoneMachine), command)
	if err != nil || len(machines) != 1 || machines[0].Zone != command.zone {
		t.Fatalf("machines=%+v err=%v", machines, err)
	}
	for name, data := range map[string]string{
		"foreign project":  strings.Replace(shortZoneMachine, "projects/example-project/", "projects/foreign-project/", 1),
		"foreign zone":     strings.Replace(shortZoneMachine, "zones/us-central1-a/", "zones/us-east1-b/", 1),
		"wrong collection": strings.Replace(shortZoneMachine, "/machineTypes/", "/instances/", 1),
		"wrong name":       strings.Replace(shortZoneMachine, "machineTypes/e2-standard-2", "machineTypes/e2-standard-4", 1),
		"missing selflink": strings.Replace(shortZoneMachine, "https://www.googleapis.com/compute/v1/projects/example-project/zones/us-central1-a/machineTypes/e2-standard-2", "", 1),
		"unknown field":    strings.Replace(shortZoneMachine, `"guestCpus":2`, `"unexpected":true,"guestCpus":2`, 1),
		"duplicate field":  strings.Replace(shortZoneMachine, `"guestCpus":2`, `"guestCpus":2,"guestCpus":2`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseMachineTypes([]byte(data), command); err == nil {
				t.Fatal("accepted ambiguous provider identity")
			}
		})
	}
}
