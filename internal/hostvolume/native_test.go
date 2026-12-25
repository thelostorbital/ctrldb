// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostvolume_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostvolume"
)

// Opt-in observation only. The external disposable-host harness must establish
// resource ownership and perform any format/mount steps under its own ledger.
// This test never creates, modifies, mounts, formats or deletes a device.
func TestNativeMountedVolume(t *testing.T) {
	if os.Getenv("CTRLDB_NATIVE_VOLUME_VERIFY") != "1" {
		t.Skip("requires an explicitly prepared disposable Linux host")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		t.Fatal("requires root Linux AMD64")
	}
	layout, err := hostlayout.New(os.Getenv("CTRLDB_NATIVE_STACK"), os.Getenv("CTRLDB_NATIVE_MOUNT"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := hostvolume.Inspect(ctx, layout, os.Getenv("CTRLDB_NATIVE_DEVICE"), os.Getenv("CTRLDB_NATIVE_UUID"))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if err := v.Revalidate(ctx); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(v.Receipt())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("observed volume: %s", data)
	copied := *v
	v.Close()
	if copied.Revalidate(ctx) == nil {
		t.Fatal("closed observation reused")
	}
}

// The external harness changes only its owned mount after the READY marker.
// The test retains the original descriptor and verifies real revalidation drift.
// Run with -test.timeout=60s; missing coordination must not hang a test session.
func TestNativeMountedVolumeDrift(t *testing.T) {
	if os.Getenv("CTRLDB_NATIVE_VOLUME_DRIFT") != "1" {
		t.Skip("requires explicit disposable-mount drift coordination")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		t.Fatal("requires root Linux AMD64")
	}
	layout, err := hostlayout.New(os.Getenv("CTRLDB_NATIVE_STACK"), os.Getenv("CTRLDB_NATIVE_MOUNT"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	v, err := hostvolume.Inspect(ctx, layout, os.Getenv("CTRLDB_NATIVE_DEVICE"), os.Getenv("CTRLDB_NATIVE_UUID"))
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if _, err := fmt.Fprintln(os.Stdout, "CTRLDB_VOLUME_READY"); err != nil {
		t.Fatal(err)
	}
	var signal [1]byte
	if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil || signal[0] != 'r' {
		t.Fatal("missing drift coordination")
	}
	if ctx.Err() != nil {
		t.Fatal("drift observation expired")
	}
	if err := v.Revalidate(ctx); err == nil {
		t.Fatal("changed mount accepted")
	}
	if ctx.Err() != nil {
		t.Fatal("deadline is not mount-drift evidence")
	}
}
