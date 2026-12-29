// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
)

func TestMongoReadinessRefusesMissingOriginalService(t *testing.T) {
	for _, s := range []*StartedMongo{nil, {}, {engine: &EngineObservation{}}} {
		if ready, err := s.VerifyReady(context.Background()); err == nil || ready != nil {
			t.Fatal("unstarted service became ready")
		}
	}
	for _, s := range []*ReadyMongo{nil, {}, {service: &StartedMongo{}}, {service: &StartedMongo{engine: &EngineObservation{}}}} {
		if s.Revalidate(context.Background()) == nil {
			t.Fatal("unproven readiness accepted")
		}
	}
}
func TestMongoReadinessRejectsChangedProcess(t *testing.T) {
	now := time.Now().UTC()
	original := hostdocker.ServiceRunningReceipt{Schema: "HostMongoServiceRunningV1", Creation: hostdocker.ServiceCreationReceipt{ContainerID: "synthetic", DaemonID: "synthetic-daemon"}, ProviderCreatedAt: now.Add(-time.Minute), ProviderStartedAt: now.Add(-time.Second), PID: 123, ObservedAt: now}
	for _, fault := range []string{"none", "PID", "start", "creation", "container", "daemon", "schema", "zero PID"} {
		t.Run(fault, func(t *testing.T) {
			next := original
			next.ObservedAt = now.Add(time.Second)
			switch fault {
			case "PID":
				next.PID++
			case "start":
				next.ProviderStartedAt = next.ProviderStartedAt.Add(time.Nanosecond)
			case "creation":
				next.ProviderCreatedAt = next.ProviderCreatedAt.Add(time.Nanosecond)
			case "container":
				next.Creation.ContainerID = "other"
			case "daemon":
				next.Creation.DaemonID = "other"
			case "schema":
				next.Schema = "unknown"
			case "zero PID":
				next.PID = 0
			}
			if sameMongoProcess(original, next) != (fault == "none") {
				t.Fatal("process comparison lost original identity")
			}
		})
	}
}
