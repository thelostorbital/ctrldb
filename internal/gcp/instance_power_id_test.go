// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
)

func instancePowerIDFixture(action string) sdkInstancePowerIDTarget {
	return sdkInstancePowerIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		InstanceID: "4001", RequestID: "11111111-2222-4333-8444-555555555555", Action: action,
	}
}

func TestNumericInstancePowerRejectsNamesUnboundSelectorsAndOtherActions(t *testing.T) {
	for _, action := range []string{"stop", "start"} {
		if !instancePowerIDFixture(action).valid() {
			t.Fatal("numeric VM power selector rejected:", action)
		}
	}
	good := instancePowerIDFixture("stop")
	for _, change := range []func(*sdkInstancePowerIDTarget){
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "ctrldb-example-vm" },
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "0" },
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "04001" },
		func(v *sdkInstancePowerIDTarget) { v.InstanceID = "18446744073709551616" },
		func(v *sdkInstancePowerIDTarget) { v.Project = "../foreign" },
		func(v *sdkInstancePowerIDTarget) { v.Zone = "../foreign" },
		func(v *sdkInstancePowerIDTarget) { v.Account = "" },
		func(v *sdkInstancePowerIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "delete" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "reset" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "suspend" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "" },
		func(v *sdkInstancePowerIDTarget) { v.Action = "Stop" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe VM power selector accepted", bad)
		}
	}
}
