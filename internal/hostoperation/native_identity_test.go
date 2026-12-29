// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"os"
	"runtime"
	"testing"
)

// Read-only opt-in check against the fixed metadata endpoint on a separately
// owned disposable VM. This verifies metadata transport/shape, not acquisition
// of a signed host release, controller ownership or mounted-volume identity.
func TestNativeGuestIdentity(t *testing.T) {
	if os.Getenv("CTRLDB_NATIVE_IDENTITY_VERIFY") != "1" {
		t.Skip("requires an explicitly owned disposable GCE host")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		t.Fatal("requires root Linux AMD64")
	}
	request := Request{Project: os.Getenv("CTRLDB_NATIVE_PROJECT"), Zone: os.Getenv("CTRLDB_NATIVE_ZONE"), InstanceID: os.Getenv("CTRLDB_NATIVE_INSTANCE_ID"), BootDevice: os.Getenv("CTRLDB_NATIVE_BOOT"), DataDevice: os.Getenv("CTRLDB_NATIVE_DEVICE")}
	client := metadataClient()
	defer client.CloseIdleConnections()
	if err := verifyHostIdentity(context.Background(), client, request); err != nil {
		t.Fatal(err)
	}
	request.InstanceID = "1"
	if err := verifyHostIdentity(context.Background(), client, request); err == nil {
		t.Fatal("wrong instance identity admitted")
	}
}
