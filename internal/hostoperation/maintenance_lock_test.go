// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

// Writer compatibility is tested separately in hostlock against control's real
// writer. These fixture bytes exercise the native provider-read boundary.
func maintenanceHeldFixture(acquired, heartbeat time.Time, sequence uint64, acquisition string) []byte {
	raw := []byte(fmt.Sprintf(`{"schema":"ctrldb.ctrlboard.dev/lock/v2","project":"example-project","environment":"example","state":"held","workflowId":"WF-DISK-GROWTH-01","operationId":"op-1234567890abcdef","planId":"plan-1234567890abcdef","planV1Hash":"%s","planDocumentSha256":"%s","contractHash":"%s","envelopeSha256":"%s","envelopeBindingSha256":"%s","acquisitionId":"%s","holder":{"account":"operator@example.test","workstationId":"ws-11111111111111111111111111111111","hostname":"example-workstation","pid":123,"sessionId":"22222222222222222222222222222222"},"acquiredAt":"%s","heartbeatAt":"%s","leaseUntil":"%s","authorizationValidUntil":"%s","excludesHostAutomations":true,"readers":[],"client":{"schema":"ctrldb.ctrlboard.dev/lock-client/v1","heartbeatSequence":%d},"cliVersion":"v0.0.0-test","recordSha256":""}`,
		strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64), strings.Repeat("e", 64), acquisition,
		acquired.Format(time.RFC3339Nano), heartbeat.Format(time.RFC3339Nano), heartbeat.Add(5*time.Minute).Format(time.RFC3339Nano), acquired.Add(time.Hour).Format(time.RFC3339Nano), sequence))
	sum := sha256.Sum256(raw)
	return bytes.Replace(raw, []byte(`"recordSha256":""`), []byte(`"recordSha256":"`+hex.EncodeToString(sum[:])+`"`), 1)
}

func TestMaintenanceLockObservationProvesOriginalAcquisition(t *testing.T) {
	for _, renewed := range []bool{false, true} {
		at := time.Now().UTC().Add(-time.Minute)
		raw := maintenanceHeldFixture(at, at, 1, strings.Repeat("3", 32))
		previous, err := hostlock.ParseHeld(raw, "example-project", "example", at)
		if err != nil {
			t.Fatal(err)
		}
		if renewed {
			raw = maintenanceHeldFixture(at, at.Add(30*time.Second), 2, strings.Repeat("3", 32))
		}
		target, resources, metadata, api, calls := automationLockContentFixture(t, "", nil, raw)
		generation := "999"
		if renewed {
			generation = "998"
		}
		o, err := observeMaintenanceLock(context.Background(), target, resources, previous, generation, metadata, api)
		if err != nil || *calls != 5 || !o.fresh(target, time.Now().UTC()) || o.generation != "999" || o.held.AcquisitionSHA256() != previous.AcquisitionSHA256() {
			t.Fatal("current owned acquisition refused", err, *calls)
		}
		if o.fresh(target, o.validUntil) || o.fresh(target, o.observedAt.Add(-time.Nanosecond)) {
			t.Fatal("freshness boundary")
		}
		target.BucketGeneration = "999999999"
		if o.fresh(target, time.Now().UTC()) {
			t.Fatal("retargeted proof")
		}
	}
}

func TestMaintenanceLockRefusesForeignUncertainAndExpiredOwnership(t *testing.T) {
	for _, fault := range []string{"released", "new acquisition", "rewritten same record", "changed record same generation", "invalid prior generation", "sequence regressed", "unsequenced heartbeat", "expired prior", "zero prior", "bucket replacement", "bucket changes after", "foreign bucket project", "bucket creation changes", "unknown field", "duplicate field", "generation changes", "metadata changes", "leading-zero generation", "foreign object", "wrong size", "future creation", "wrong checksum", "tampered bytes", "oversize", "canceled during", "canceled before", "denied", "missing lock", "redirect", "encoding", "transport", "wrong account", "invalid target"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := time.Now().UTC().Add(-time.Minute)
			if fault == "expired prior" {
				at = time.Now().UTC().Add(-6 * time.Minute)
			}
			raw := maintenanceHeldFixture(at, at, 2, strings.Repeat("3", 32))
			previous, err := hostlock.ParseHeld(raw, "example-project", "example", at)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "changed record same generation":
				raw = maintenanceHeldFixture(at, at.Add(time.Second), 3, strings.Repeat("3", 32))
			case "zero prior":
				previous = hostlock.Held{}
			case "released":
				raw = automationReleasedFixture()
			case "new acquisition":
				raw = maintenanceHeldFixture(at, at, 2, strings.Repeat("4", 32))
			case "sequence regressed":
				raw = maintenanceHeldFixture(at, at, 1, strings.Repeat("3", 32))
			case "unsequenced heartbeat":
				raw = maintenanceHeldFixture(at, at.Add(time.Second), 2, strings.Repeat("3", 32))
			case "expired prior":
				raw = maintenanceHeldFixture(at, time.Now().UTC().Add(-time.Second), 3, strings.Repeat("3", 32))
			}
			target, resources, metadata, api, calls := automationLockContentFixture(t, fault, cancel, raw)
			if fault == "canceled before" {
				cancel()
			}
			if fault == "invalid target" {
				target.BucketGeneration = "0"
			}
			generation := "999"
			if fault == "rewritten same record" {
				generation = "998"
			}
			if fault == "invalid prior generation" {
				generation = "0"
			}
			o, err := observeMaintenanceLock(ctx, target, resources, previous, generation, metadata, api)
			if err != hostlock.ErrHeldUnavailable || o.generation != "" || o.held.SHA256() != "" {
				t.Fatal("invalid ownership accepted", err)
			}
			if (fault == "invalid prior generation" || fault == "zero prior" || fault == "expired prior" || fault == "canceled before" || fault == "wrong account" || fault == "invalid target") && *calls != 0 {
				t.Fatal("provider access after admission refusal")
			}
		})
	}
}

func TestAutomationNeverAcceptsValidHeldMaintenanceLock(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute)
	raw := maintenanceHeldFixture(at, at, 1, strings.Repeat("3", 32))
	target, resources, metadata, api, _ := automationLockContentFixture(t, "", nil, raw)
	if o, err := observeAutomationLock(context.Background(), target, resources, metadata, api); err != hostlock.ErrUnavailable || o.digest != "" {
		t.Fatal("held maintenance lock permitted normal automation")
	}
}
