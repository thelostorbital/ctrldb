// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
)

func diskDeleteIDFixture() sdkDiskDeleteIDTarget {
	return sdkDiskDeleteIDTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		DiskID: "4001", DiskName: "ctrldb-example-disk", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericDiskDeleteRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := diskDeleteIDFixture()
	if !good.valid() {
		t.Fatal("numeric disk selector rejected")
	}
	for _, change := range []func(*sdkDiskDeleteIDTarget){
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "ctrldb-example-disk" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "0" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "04001" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskID = "18446744073709551616" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskName = "" },
		func(v *sdkDiskDeleteIDTarget) { v.DiskName = "../foreign" },
		func(v *sdkDiskDeleteIDTarget) { v.Project = "../foreign" },
		func(v *sdkDiskDeleteIDTarget) { v.Zone = "../foreign" },
		func(v *sdkDiskDeleteIDTarget) { v.Account = "" },
		func(v *sdkDiskDeleteIDTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe disk deletion selector accepted")
		}
	}
}
