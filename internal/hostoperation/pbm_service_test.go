// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostdocker"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

// This fixture exercises receipt custody on a real filesystem only. It is not
// a substitute for native engine observation or completed initialization.
func pbmReceiptFixture(t *testing.T) (*pbmServiceAuthority, hostdocker.ServiceCreationReceipt) {
	t.Helper()
	jobs, mongo, password, now := pbmStageFixture(t)
	inputs, err := jobs.stagePBMInputs(context.Background(), mongo, password, now, os.Geteuid(), os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(inputs.Close)
	c := jobs.claim
	c.active = "mdb-pbm-init"
	layout, err := hostlayout.New(mongo.engine.StackDirectory(), mongo.engine.DataMount())
	if err != nil {
		t.Fatal(err)
	}
	service, err := hostdocker.RenderPBMService(hostdocker.PBMServiceRequest{Layout: layout, ClaimSHA256: c.Digest(), BundleSHA256: c.record.Request.BundleSHA256, OperationID: c.record.Request.OperationID, ExpiresAt: c.record.Request.ExpiresAt}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	admission, err := pbmWrite(c, "pbm.service.admission.json", map[string]string{"schema": "synthetic-receipt-test", "claimSHA256": c.Digest()})
	if err != nil {
		t.Fatal(err)
	}
	a := &pbmServiceAuthority{inputs: inputs, service: service, admission: admission, daemon: "fictional-daemon-id", createTime: time.Now().UTC().Add(-time.Second), createAttempted: true}
	r := hostdocker.ServiceCreationReceipt{Schema: "HostPBMServiceCreationV1", DaemonID: a.daemon, ContainerID: strings.Repeat("e", 64), ServiceSHA256: service.SHA256(), Name: service.Name(), ObservedAt: time.Now().UTC()}
	return a, r
}

func TestPBMCreationReceiptRejectsWrongCustody(t *testing.T) {
	for _, fault := range []string{"none", "daemon", "recipe", "name", "short ID", "future", "before intent", "admission drift", "claim drift", "wrong step"} {
		t.Run(fault, func(t *testing.T) {
			a, r := pbmReceiptFixture(t)
			c := a.inputs.inputs.claim
			var err error
			switch fault {
			case "daemon":
				r.DaemonID = "foreign"
			case "recipe":
				r.ServiceSHA256 = strings.Repeat("f", 64)
			case "name":
				r.Name = "foreign"
			case "short ID":
				r.ContainerID = "short"
			case "future":
				r.ObservedAt = time.Now().UTC().Add(time.Hour)
			case "before intent":
				r.ObservedAt = a.createTime.Add(-time.Second)
			case "admission drift":
				err = c.root.WriteFile(a.admission.name, []byte("tampered"), 0600)
			case "claim drift":
				err = c.root.WriteFile(claimName, []byte("tampered"), 0600)
			case "wrong step":
				c.active = engineStartStep
			}
			if err != nil {
				t.Fatal(err)
			}
			err = a.RecordPBMCreated(context.Background(), r)
			if (err == nil) != (fault == "none") {
				t.Fatal("wrong receipt accepted or valid receipt refused", fault, err)
			}
			if fault == "none" {
				if a.RecordPBMCreated(context.Background(), r) == nil {
					t.Fatal("receipt replayed")
				}
				if a.creation == nil || *a.creation != r {
					t.Fatal("original ID lost")
				}
			} else if _, err := c.root.Lstat("pbm.service.create.result.json"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote success")
			}
		})
	}
}

func TestPBMAdmissionCannotUseInitializationFixtureAsNativeProof(t *testing.T) {
	s := sequenceFixture(t)
	if _, err := (&EngineJob{state: s}).StartPBM(context.Background(), &StagedPBMInputs{}); err == nil {
		t.Fatal("missing native proof admitted")
	}
	if _, err := s.inputs.claim.root.Lstat("pbm.service.admission.json"); !os.IsNotExist(err) {
		t.Fatal("refusal admitted service")
	}
	if s.inputs.claim.active == "" {
		t.Fatal("refusal released claim")
	}
}

func TestPBMStartAndRunningReceiptsRemainBoundToCreation(t *testing.T) {
	a, creation := pbmReceiptFixture(t)
	ctx := context.Background()
	if err := a.RecordPBMCreated(ctx, creation); err != nil {
		t.Fatal(err)
	}
	a.providerCreatedAt = a.createTime.Add(100 * time.Millisecond)
	a.startTime = time.Now().UTC().Add(-100 * time.Millisecond)
	start := hostdocker.ServiceStartReceipt{Schema: "HostPBMServiceStartV1", Creation: creation, ProviderCreatedAt: a.providerCreatedAt, ObservedAt: time.Now().UTC(), ProviderAcknowledged: true}
	wrong := start
	wrong.Creation.ContainerID = strings.Repeat("f", 64)
	if a.RecordPBMStarted(ctx, wrong) == nil {
		t.Fatal("foreign start receipt accepted")
	}
	if err := a.RecordPBMStarted(ctx, start); err != nil {
		t.Fatal(err)
	}
	if a.RecordPBMStarted(ctx, start) == nil {
		t.Fatal("start receipt replayed")
	}
	running := hostdocker.ServiceRunningReceipt{Schema: "HostPBMServiceRunningV1", Creation: creation, ProviderCreatedAt: a.providerCreatedAt, ProviderStartedAt: a.startTime, ObservedAt: time.Now().UTC(), PID: 4242}
	bad := running
	bad.PID = 0
	if a.RecordPBMRunning(ctx, bad) == nil {
		t.Fatal("missing process accepted")
	}
	bad = running
	bad.ProviderStartedAt = a.startTime.Add(-time.Nanosecond)
	if a.RecordPBMRunning(ctx, bad) == nil {
		t.Fatal("process started before approved intent accepted")
	}
	bad = running
	bad.ProviderCreatedAt = bad.ProviderCreatedAt.Add(time.Millisecond)
	if a.RecordPBMRunning(ctx, bad) == nil {
		t.Fatal("different incarnation accepted")
	}
	if err := a.RecordPBMRunning(ctx, running); err != nil {
		t.Fatal(err)
	}
	c := a.inputs.inputs.claim
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := a.verifyRecordsLocked(); err != nil {
		t.Fatal(err)
	}
	if err := c.root.WriteFile(a.runningEvidence.name, []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if a.verifyRecordsLocked() == nil {
		t.Fatal("running evidence drift accepted")
	}
	if c.active != "mdb-pbm-init" {
		t.Fatal("receipt recording released continuous fence")
	}
}
