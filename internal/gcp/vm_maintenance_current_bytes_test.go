// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func maintenanceByteRouteFixture(now time.Time) CurrentVMMaintenanceRouteObservation {
	sizes := []string{"7", "11", "13", "17"}
	pairs := make([]maintenanceBytePair, len(sizes))
	for i, size := range sizes {
		name := "original/backup/file" + string(rune('a'+i))
		pairs[i] = maintenanceBytePair{
			Home: RestoreObject{Bucket: "example-home", Name: name, Size: size, CRC32C: "AAAAAA==", Generation: "123", TimeCreated: now.Add(-time.Hour)},
			DR:   RestoreObject{Bucket: "example-dr", Name: name, Size: size, CRC32C: "AAAAAA==", Generation: "456", TimeCreated: now.Add(-time.Minute)},
		}
	}
	return CurrentVMMaintenanceRouteObservation{HistorySHA256: strings.Repeat("a", 64), HomeSHA256: strings.Repeat("b", 64),
		DRSHA256: strings.Repeat("c", 64), InputSHA256: strings.Repeat("d", 64), ByteReceiptSHA256: strings.Repeat("e", 64),
		ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute), pairs: pairs}
}

func TestCurrentMaintenanceRouteBytesVerifyEveryHomeAndDRGeneration(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	route := maintenanceByteRouteFixture(now)
	called := make([]backupObjectReadTarget, 0, 8)
	read := func(_ context.Context, target backupObjectReadTarget) (backupObjectDigest, error) {
		called = append(called, target)
		if !target.valid() {
			t.Fatal("invalid generation-specific byte target")
		}
		index := int(target.object[len(target.object)-1] - 'a')
		return backupObjectDigest{Bytes: target.size, CRC32C: target.crc32c, SHA256: strings.Repeat(string(rune('a'+index)), 64)}, nil
	}
	clock := func() time.Time { return time.Now().UTC() }
	proof, err := verifyCurrentMaintenanceRouteBytes(context.Background(), route, "operator@example.invalid", "example-project", 96, clock, read)
	if err != nil || proof.Schema != "OriginalVMMaintenanceRouteBytesV1" || proof.Objects != 4 || proof.DownloadedBytes != 96 ||
		proof.HistorySHA256 != route.HistorySHA256 || proof.InputSHA256 != route.InputSHA256 || proof.ByteReceiptSHA256 != route.ByteReceiptSHA256 ||
		proof.HomeRouteSHA256 != route.HomeSHA256 || proof.SelectedPairsSHA256 == "" || proof.VerifiedPairsSHA256 == "" ||
		len(called) != 8 || !clock().Before(proof.ValidUntil) {
		t.Fatal("complete current route was not verified", err)
	}
	for i := 0; i < len(called); i += 2 {
		if called[i].bucket != "example-home" || called[i+1].bucket != "example-dr" ||
			called[i].object != called[i+1].object || called[i].generation != "123" || called[i+1].generation != "456" {
			t.Fatal("route did not read the exact independent generations")
		}
	}
	called = nil
	older := maintenanceByteRouteFixture(now.Add(-time.Hour))
	logicalClock := func() time.Time { return time.Now().UTC().Add(-time.Hour) }
	if proof, err := verifyCurrentMaintenanceRouteBytes(context.Background(), older, "operator@example.invalid", "example-project", 96, logicalClock, read); err != nil || proof.Objects != 4 || len(called) != 8 {
		t.Fatal("valid short logical deadline was treated as an expired wall-clock deadline", err)
	}
	called = nil
	if proof, err := verifyCurrentMaintenanceRouteBytes(context.Background(), route, "operator@example.invalid", "example-project", 95, clock, read); err == nil || proof != (OriginalVMMaintenanceRouteBytes{}) || len(called) != 0 {
		t.Fatal("underbudget route reached a byte read")
	}
	wrong := route
	wrong.pairs = append([]maintenanceBytePair(nil), route.pairs...)
	wrong.pairs[1].DR.CRC32C = "AQAAAA=="
	if proof, err := verifyCurrentMaintenanceRouteBytes(context.Background(), wrong, "operator@example.invalid", "example-project", 96, clock, read); err == nil || proof != (OriginalVMMaintenanceRouteBytes{}) || len(called) != 0 {
		t.Fatal("different DR descriptor reached a byte read")
	}
	called = nil
	readDifferentDR := func(ctx context.Context, target backupObjectReadTarget) (backupObjectDigest, error) {
		digest, err := read(ctx, target)
		if target.bucket == "example-dr" && target.object == route.pairs[3].DR.Name {
			digest.SHA256 = strings.Repeat("f", 64)
		}
		return digest, err
	}
	if proof, err := verifyCurrentMaintenanceRouteBytes(context.Background(), route, "operator@example.invalid", "example-project", 96, clock, readDifferentDR); err == nil || proof != (OriginalVMMaintenanceRouteBytes{}) || len(called) != 8 {
		t.Fatal("different last DR payload was accepted")
	}
	called = nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readCancelled := func(ctx context.Context, target backupObjectReadTarget) (backupObjectDigest, error) {
		result, err := read(ctx, target)
		cancel()
		return result, err
	}
	if proof, err := verifyCurrentMaintenanceRouteBytes(ctx, route, "operator@example.invalid", "example-project", 96, clock, readCancelled); err == nil || proof != (OriginalVMMaintenanceRouteBytes{}) || len(called) != 1 {
		t.Fatal("canceled first download continued to DR")
	}
}
