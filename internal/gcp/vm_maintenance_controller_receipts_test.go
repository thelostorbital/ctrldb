// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"strings"
	"testing"
	"time"
)

func TestMaintenanceConcreteReceiptCommandRefusalPoisonsSession(t *testing.T) {
	for _, kind := range []string{"begin", "pause", "drain", "bridge", "empty refresh", "invalid session refresh"} {
		t.Run(kind, func(t *testing.T) {
			s := &maintenanceControllerSession{}
			var err error
			switch kind {
			case "begin":
				err = s.begin(time.Now().UTC())
			case "pause":
				_, err = s.pausePITR(time.Now().UTC())
			case "drain":
				_, err = s.drainPITR(time.Now().UTC())
			case "bridge":
				_, err = s.bridgePITR(time.Now().UTC())
			case "empty refresh":
				err = s.refresh(nil, time.Now().UTC())
			default:
				err = s.refresh([]byte(`{}`), time.Now().UTC())
			}
			if err == nil || !s.failed {
				t.Fatal("refusal left session reusable")
			}
		})
	}
	var missing *maintenanceControllerSession
	if missing.begin(time.Now().UTC()) == nil || missing.refresh(nil, time.Now().UTC()) == nil {
		t.Fatal("nil session accepted")
	}
}

func TestMaintenancePauseReceiptBindsStorageAndObservation(t *testing.T) {
	now := time.Now().UTC()
	configuration, manifest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	original := hostmongo.PBMPITRMaintenanceState{Storage: hostmongo.PBMStorageSnapshot{ConfigID: strings.Repeat("1", 24), DocumentSHA256: strings.Repeat("c", 64), ConfigurationSHA256: configuration, ManifestSHA256: manifest, Epoch: hostmongo.Timestamp{Seconds: 10, Increment: 2}, ClusterTime: hostmongo.Timestamp{Seconds: 10, Increment: 3}, ObservedAt: now}}
	for _, fault := range []string{"none", "enabled", "configuration", "manifest", "config ID", "document", "zero epoch", "earlier clock", "earlier increment", "old observation", "future observation", "zero start"} {
		t.Run(fault, func(t *testing.T) {
			p := original
			started := now.Add(-time.Second)
			switch fault {
			case "enabled":
				p.Enabled = true
			case "configuration":
				p.Storage.ConfigurationSHA256 = strings.Repeat("d", 64)
			case "manifest":
				p.Storage.ManifestSHA256 = strings.Repeat("d", 64)
			case "config ID":
				p.Storage.ConfigID = strings.Repeat("g", 24)
			case "document":
				p.Storage.DocumentSHA256 = ""
			case "zero epoch":
				p.Storage.Epoch = hostmongo.Timestamp{}
			case "earlier clock":
				p.Storage.ClusterTime.Seconds = 9
			case "earlier increment":
				p.Storage.ClusterTime.Increment = 1
			case "old observation":
				p.Storage.ObservedAt = started.Add(-time.Nanosecond)
			case "future observation":
				p.Storage.ObservedAt = now.Add(time.Nanosecond)
			case "zero start":
				started = time.Time{}
			}
			if validMaintenancePauseReceipt(p, configuration, manifest, started, now) != (fault == "none") {
				t.Fatal("incorrect pause receipt decision")
			}
		})
	}
}
