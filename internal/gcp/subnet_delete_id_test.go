// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
)

func subnetDeleteIDFixture() sdkSubnetDeleteIDTarget {
	return sdkSubnetDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Region: "us-central1",
		SubnetID: "4001", SubnetName: "ctrldb-example-subnet", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericSubnetDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := subnetDeleteIDFixture()
	if !good.valid() {
		t.Fatal("numeric subnet selector rejected")
	}
	for _, change := range []func(*sdkSubnetDeleteIDTarget){
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "ctrldb-example-subnet" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "0" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "04001" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetID = "18446744073709551616" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetName = "" },
		func(v *sdkSubnetDeleteIDTarget) { v.SubnetName = "../foreign" },
		func(v *sdkSubnetDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkSubnetDeleteIDTarget) { v.Region = "../foreign" },
		func(v *sdkSubnetDeleteIDTarget) { v.Account = "" },
		func(v *sdkSubnetDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe subnet deletion selector accepted")
		}
	}
}
