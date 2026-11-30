// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
)

func instanceDeleteIDFixture() sdkInstanceDeleteIDTarget {
	return sdkInstanceDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		InstanceID: "4001", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericInstanceDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := instanceDeleteIDFixture()
	if !good.valid() {
		t.Fatal("numeric VM selector rejected")
	}
	for _, change := range []func(*sdkInstanceDeleteIDTarget){
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "ctrldb-example-vm" },
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "0" },
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "04001" },
		func(v *sdkInstanceDeleteIDTarget) { v.InstanceID = "18446744073709551616" },
		func(v *sdkInstanceDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkInstanceDeleteIDTarget) { v.Zone = "../foreign" },
		func(v *sdkInstanceDeleteIDTarget) { v.Account = "" },
		func(v *sdkInstanceDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe VM deletion selector accepted")
		}
	}
}
