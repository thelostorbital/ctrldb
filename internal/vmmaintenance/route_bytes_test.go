// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package vmmaintenance

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestRouteBytesRequiresCanonicalFreshCompleteBinding(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	v := RouteBytes{Schema: "OriginalVMMaintenanceRouteBytesV1", HistorySHA256: strings.Repeat("a", 64),
		InputSHA256: strings.Repeat("b", 64), ByteReceiptSHA256: strings.Repeat("c", 64),
		HomeRouteSHA256: strings.Repeat("d", 64), SelectedPairsSHA256: strings.Repeat("e", 64),
		VerifiedPairsSHA256: strings.Repeat("f", 64), Objects: 4, DownloadedBytes: 32,
		ObservedAt: now.Add(-time.Second), CompletedAt: now, ValidUntil: now.Add(time.Minute)}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRouteBytes(raw, now)
	if err != nil || parsed != v || !parsed.Matches(v.HistorySHA256, v.InputSHA256, v.ByteReceiptSHA256, now) {
		t.Fatal("canonical current byte result refused", err)
	}
	if parsed.Matches(v.HistorySHA256, v.InputSHA256, strings.Repeat("0", 64), now) || parsed.ValidAt(v.ValidUntil) {
		t.Fatal("wrong receipt or expired result retained")
	}
	for _, bad := range []RouteBytes{
		func() RouteBytes { x := v; x.Objects = 3; return x }(),
		func() RouteBytes { x := v; x.DownloadedBytes = 7; return x }(),
		func() RouteBytes { x := v; x.VerifiedPairsSHA256 = "bad"; return x }(),
		func() RouteBytes { x := v; x.CompletedAt = v.ObservedAt.Add(-time.Second); return x }(),
		func() RouteBytes {
			x := v
			x.ValidUntil = v.ObservedAt.Add(MaxRouteBytesLifetime + time.Second)
			return x
		}(),
	} {
		candidate, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := ParseRouteBytes(candidate, now); err == nil || result != (RouteBytes{}) {
			t.Fatal("invalid recovery byte result accepted")
		}
	}
	for _, bad := range [][]byte{
		append(append([]byte(nil), raw...), ' '),
		append(append([]byte(nil), raw...), []byte(`{}`)...),
		append([]byte(`{"unknown":1,`), raw[1:]...),
		append([]byte(`{"schema":"OriginalVMMaintenanceRouteBytesV1",`), raw[1:]...),
	} {
		if result, err := ParseRouteBytes(bad, now); err == nil || result != (RouteBytes{}) {
			t.Fatal("noncanonical recovery byte result accepted")
		}
	}
}
