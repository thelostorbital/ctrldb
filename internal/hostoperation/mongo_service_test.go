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

// Isolate durable receipt validation from native process/mount prerequisites.
// This helper grants no provider capability and never runs a Docker request.
func mongoServiceReceiptFixture(t *testing.T) (*mongoServiceAuthority, hostdocker.ServiceCreationReceipt) {
	t.Helper()
	root, request, key, now := fixture(t)
	c := acquire(t, root, request, key, now)
	c.active = engineStartStep
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	service, err := hostdocker.RenderMongoService(hostdocker.MongoServiceRequest{Layout: layout, ClaimSHA256: c.Digest(), BundleSHA256: request.BundleSHA256, OperationID: request.OperationID, ExpiresAt: request.ExpiresAt}, now)
	if err != nil {
		t.Fatal(err)
	}
	a := &mongoServiceAuthority{claim: c, service: service, daemon: "fictional-daemon-id", createAttempted: true, createTime: now}
	receipt := hostdocker.ServiceCreationReceipt{Schema: "HostMongoServiceCreationV1", DaemonID: a.daemon, ContainerID: strings.Repeat("a", 64), ServiceSHA256: service.SHA256(), Name: service.Name(), ObservedAt: time.Now().UTC()}
	return a, receipt
}
func TestMongoServiceRecordsPinOriginalProviderEvidence(t *testing.T) {
	a, creation := mongoServiceReceiptFixture(t)
	if err := a.RecordServiceCreated(context.Background(), creation); err != nil {
		t.Fatal(err)
	}
	if err := a.RecordServiceCreated(context.Background(), creation); err == nil {
		t.Fatal("creation receipt overwritten")
	}
	a.startAttempted = true
	a.startTime = time.Now().UTC()
	a.providerCreatedAt = a.createTime
	started := hostdocker.ServiceStartReceipt{Schema: "HostMongoServiceStartV1", Creation: creation, ProviderCreatedAt: a.providerCreatedAt, ObservedAt: time.Now().UTC(), ProviderAcknowledged: true}
	if err := a.RecordServiceStarted(context.Background(), started); err != nil {
		t.Fatal(err)
	}
	if a.verifyRecordsLocked() != nil {
		t.Fatal("records not bound")
	}
	if err := a.RecordServiceStarted(context.Background(), started); err == nil {
		t.Fatal("start receipt overwritten")
	}
	if err := a.claim.root.WriteFile("mongo.service.start.result.json", []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	if a.verifyRecordsLocked() == nil {
		t.Fatal("tampered result accepted")
	}
	if _, err := a.claim.root.Lstat(claimName); err != nil {
		t.Fatal("claim released")
	}
}
func TestMongoServiceCreationRecordRefusalsWriteNothing(t *testing.T) {
	for _, fault := range []string{"ID", "name", "digest", "daemon", "future", "before intent", "schema", "no intent", "wrong fence"} {
		t.Run(fault, func(t *testing.T) {
			a, r := mongoServiceReceiptFixture(t)
			switch fault {
			case "ID":
				r.ContainerID = "short"
			case "name":
				r.Name = "foreign"
			case "digest":
				r.ServiceSHA256 = strings.Repeat("f", 64)
			case "daemon":
				r.DaemonID = "foreign-daemon"
			case "future":
				r.ObservedAt = time.Now().UTC().Add(time.Hour)
			case "before intent":
				r.ObservedAt = a.createTime.Add(-time.Second)
			case "schema":
				r.Schema = "unknown"
			case "no intent":
				a.daemon = ""
			case "wrong fence":
				a.claim.active = ""
			}
			if a.RecordServiceCreated(context.Background(), r) == nil {
				t.Fatal("unbound creation recorded")
			}
			if _, err := a.claim.root.Lstat("mongo.service.create.result.json"); !os.IsNotExist(err) {
				t.Fatal("refusal wrote receipt")
			}
		})
	}
}
func TestMongoServiceStartRecordRequiresExactCreationTime(t *testing.T) {
	a, r := mongoServiceReceiptFixture(t)
	if err := a.RecordServiceCreated(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	a.startTime = time.Now().UTC()
	a.providerCreatedAt = a.createTime
	started := hostdocker.ServiceStartReceipt{Schema: "HostMongoServiceStartV1", Creation: r, ProviderCreatedAt: a.providerCreatedAt.Add(time.Nanosecond), ObservedAt: time.Now().UTC(), ProviderAcknowledged: true}
	if a.RecordServiceStarted(context.Background(), started) == nil {
		t.Fatal("changed provider creation time accepted")
	}
	if _, err := a.claim.root.Lstat("mongo.service.start.result.json"); !os.IsNotExist(err) {
		t.Fatal("refusal wrote receipt")
	}
}
func TestMongoServiceMutationRefusesMissingNativeProof(t *testing.T) {
	a, r := mongoServiceReceiptFixture(t)
	if a.BeforeServiceCreate(context.Background(), a.service, a.daemon) == nil {
		t.Fatal("missing original engine proof accepted")
	}
	if a.BeforeServiceStart(context.Background(), r, a.createTime) == nil {
		t.Fatal("missing original creation accepted")
	}
	for _, name := range []string{"mongo.service.create.intent.json", "mongo.service.start.intent.json"} {
		if _, err := a.claim.root.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refusal wrote intent")
		}
	}
	for _, observation := range []*EngineObservation{nil, {}} {
		if _, err := observation.StartMongo(context.Background(), nil); err == nil {
			t.Fatal("missing engine/data accepted")
		}
	}
}
