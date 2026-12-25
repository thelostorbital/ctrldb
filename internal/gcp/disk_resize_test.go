// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"
)

func diskResizeFixture() sdkDiskResizeTarget {
	return sdkDiskResizeTarget{
		Account: "operator@example.invalid", Project: "example-project", Zone: "us-central1-a",
		OldSizeGiB: 100, NewSizeGiB: 200, DiskID: "4001", DiskName: "ctrldb-example-disk", RequestID: "11111111-2222-4333-8444-555555555555",
	}
}

func TestNumericDiskResizeRejectsNamesAndUnboundSelectors(t *testing.T) {
	good := diskResizeFixture()
	if !good.valid() {
		t.Fatal("numeric disk selector rejected")
	}
	for _, change := range []func(*sdkDiskResizeTarget){
		func(v *sdkDiskResizeTarget) { v.NewSizeGiB = v.OldSizeGiB },
		func(v *sdkDiskResizeTarget) { v.NewSizeGiB = v.OldSizeGiB - 1 },
		func(v *sdkDiskResizeTarget) { v.OldSizeGiB = 0 },
		func(v *sdkDiskResizeTarget) { v.NewSizeGiB = 65537 },
		func(v *sdkDiskResizeTarget) { v.DiskID = "ctrldb-example-disk" },
		func(v *sdkDiskResizeTarget) { v.DiskID = "0" },
		func(v *sdkDiskResizeTarget) { v.DiskID = "04001" },
		func(v *sdkDiskResizeTarget) { v.DiskID = "18446744073709551616" },
		func(v *sdkDiskResizeTarget) { v.DiskName = "" },
		func(v *sdkDiskResizeTarget) { v.DiskName = "../foreign" },
		func(v *sdkDiskResizeTarget) { v.Project = "../foreign" },
		func(v *sdkDiskResizeTarget) { v.Zone = "../foreign" },
		func(v *sdkDiskResizeTarget) { v.Account = "" },
		func(v *sdkDiskResizeTarget) { v.RequestID = "00000000-0000-0000-0000-000000000000" },
	} {
		bad := good
		change(&bad)
		if bad.valid() {
			t.Fatal("unsafe disk resize selector accepted")
		}
	}
}
