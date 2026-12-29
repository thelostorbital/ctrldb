// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
)

func networkDeleteIDFixture() sdkNetworkDeleteIDTarget {
	return sdkNetworkDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project",
		NetworkID: "2001", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericNetworkDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := networkDeleteIDFixture()
	if !good.valid() {
		t.Fatal("original numeric selector rejected")
	}
	for _, change := range []func(*sdkNetworkDeleteIDTarget){
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "ctrldb-example-network" },
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "0" },
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "02001" },
		func(v *sdkNetworkDeleteIDTarget) { v.NetworkID = "18446744073709551616" },
		func(v *sdkNetworkDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkNetworkDeleteIDTarget) { v.Account = "" },
		func(v *sdkNetworkDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe network deletion selector accepted")
		}
	}
}
