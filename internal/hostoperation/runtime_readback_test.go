// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

func runtimeReadbackRequest(expires time.Time) RuntimeTransferRequest {
	return RuntimeTransferRequest{Schema: "HostRuntimeTransferV1", OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "12345", BootDevice: "example-boot", DataDevice: "mongodb-data", Stack: "/opt/ctrldb-test", BundleSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", CatalogSHA256: hostruntime.CatalogSHA256(), ExpiresAt: expires}
}

// Attempt44 (2026-10-17): the readback ran after the ~5-minute transfer
// authorization expired. Verification may then use a separate readback
// deadline if the request was valid when the receipt was recorded; staging
// stays strict.
func TestRuntimeReadbackValidityIsHistoricalAndBounded(t *testing.T) {
	now := time.Now().UTC()
	expired := now.Add(-30 * time.Second).Truncate(time.Second)
	recorded := expired.Add(-2 * time.Minute)
	readback := now.Add(2 * time.Minute).Truncate(time.Second)
	r := runtimeReadbackRequest(expired)
	staging := &runtimeTransferAuthority{request: r}
	if staging.validFor(now) {
		t.Fatal("staging accepted an expired transfer request")
	}
	verify := &runtimeTransferAuthority{request: r, verifyUntil: readback, verifyRecordedAt: recorded}
	if !verify.validFor(now) {
		t.Fatal("read-only verification refused inside its readback deadline")
	}
	for name, a := range map[string]*runtimeTransferAuthority{
		"readback deadline passed":      {request: r, verifyUntil: now.Add(-time.Second).Truncate(time.Second), verifyRecordedAt: recorded},
		"readback deadline too far":     {request: r, verifyUntil: now.Add(6 * time.Minute).Truncate(time.Second), verifyRecordedAt: recorded},
		"readback deadline not seconds": {request: r, verifyUntil: readback.Add(time.Millisecond), verifyRecordedAt: recorded},
		"receipt after request expiry":  {request: r, verifyUntil: readback, verifyRecordedAt: expired.Add(time.Second)},
		"receipt long before expiry":    {request: r, verifyUntil: readback, verifyRecordedAt: expired.Add(-6 * time.Minute)},
	} {
		if a.validFor(now) {
			t.Fatal("unsafe readback validity accepted:", name)
		}
	}
	local := readback.In(time.FixedZone("x", 3600))
	if validRuntimeReadbackDeadline(local, now) {
		t.Fatal("non-UTC readback deadline accepted")
	}
}
