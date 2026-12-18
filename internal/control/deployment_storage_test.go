// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// The fixture exercises the actual three controllers and their durable files.
// Synthetic provider responses establish ordering/custody, not live GCP proof.
type storageSequenceProbe struct {
	t         *testing.T
	approval  DeploymentApproval
	directory StateDirectory
	clock     *coordinatorClock
	calls     []string
	fault     string
	creation  DeploymentAuditBucketCreationEvidence
	ownerBody []byte
}

func (p *storageSequenceProbe) call(name string) error {
	p.calls = append(p.calls, name)
	if name == p.fault {
		return errors.New("synthetic provider uncertainty")
	}
	return nil
}
func (p *storageSequenceProbe) saved(kind, stage string) {
	p.t.Helper()
	pattern := filepath.Join(p.directory.Path(), "*")
	files, err := filepath.Glob(pattern)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err == nil && bytes.Contains(raw, []byte(kind+stage)) {
			return
		}
	}
	p.t.Fatal("missing durable predecessor", kind, stage)
}
func (p *storageSequenceProbe) RevalidateAuditBucket(ctx context.Context, a DeploymentApproval) ([]byte, time.Time, error) {
	if ctx.Err() != nil || !bytes.Equal(a.JSON(), p.approval.JSON()) {
		p.t.Fatal("wrong audit approval")
	}
	return []byte(`{"gate":"audit"}`), p.clock.Now().Add(time.Minute), p.call("audit-admit")
}
func (p *storageSequenceProbe) InsertAuditBucket(_ context.Context, _ provision.AuditBucketCreationRequest, _ []byte) ([]byte, error) {
	p.saved("DeploymentAuditBucket", "IntentV1")
	return []byte(`{"original":"audit"}`), p.call("audit-insert")
}
func (p *storageSequenceProbe) VerifyAuditBucket(_ context.Context, _ provision.AuditBucketCreationRequest, _, _ []byte, _, _ time.Time) ([]byte, time.Time, error) {
	p.saved("DeploymentAuditBucket", "ResponseV1")
	return []byte(`{"verified":"audit"}`), p.clock.Now().Add(time.Minute), p.call("audit-verify")
}
func (p *storageSequenceProbe) RevalidateOwner(_ context.Context, a DeploymentApproval, e DeploymentAuditBucketCreationEvidence, n AuditObjectName, body []byte) ([]byte, time.Time, error) {
	p.saved("DeploymentAuditBucket", "CreationV1")
	name, err := e.ValidateOwnerIntent(a, body, p.clock.Now())
	if err != nil || name.String() != n.String() {
		p.t.Fatal("missing original creation", err)
	}
	p.creation, p.ownerBody = e, bytes.Clone(body)
	return []byte(`{"gate":"owner"}`), p.clock.Now().Add(time.Minute), p.call("owner-admit")
}
func (p *storageSequenceProbe) InsertOwner(_ context.Context, _ AuditObjectName, body, _ []byte) ([]byte, error) {
	p.saved("DeploymentAuditOwner", "AdmissionV1")
	if !bytes.Equal(body, p.ownerBody) {
		p.t.Fatal("owner intent changed")
	}
	return []byte(`{"original":"owner"}`), p.call("owner-insert")
}
func (p *storageSequenceProbe) VerifyOwner(_ context.Context, _ AuditObjectName, body, _ []byte, _, received time.Time) (ObjectDescriptor, []byte, time.Time, error) {
	p.saved("DeploymentAuditOwner", "ResponseV1")
	d := DescribeContent(body)
	d.Generation = 7
	d.TimeCreated = received
	return d, []byte(`{"verified":"owner"}`), p.clock.Now().Add(time.Minute), p.call("owner-verify")
}
func (p *storageSequenceProbe) RevalidateControlBucket(_ context.Context, a DeploymentApproval, e DeploymentAuditBucketCreationEvidence, owner DeploymentAuditOwnerEvidence) ([]byte, time.Time, error) {
	p.saved("DeploymentAuditOwner", "VerifiedV1")
	_, d, body, err := owner.ValidateCreation(a, e, p.clock.Now())
	if err != nil || d.Generation != 7 || !bytes.Equal(body, p.ownerBody) || !bytes.Equal(e.JSON(), p.creation.JSON()) {
		p.t.Fatal("control lost original election", err)
	}
	return []byte(`{"gate":"control"}`), p.clock.Now().Add(time.Minute), p.call("control-admit")
}
func (p *storageSequenceProbe) InsertControlBucket(_ context.Context, _ provision.ControlBucketCreationRequest, _ []byte) ([]byte, error) {
	p.saved("DeploymentControlBucket", "IntentV1")
	return []byte(`{"original":"control"}`), p.call("control-insert")
}
func (p *storageSequenceProbe) VerifyControlBucket(_ context.Context, _ provision.ControlBucketCreationRequest, _, _ []byte, _, _ time.Time) ([]byte, time.Time, error) {
	p.saved("DeploymentControlBucket", "ResponseV1")
	return []byte(`{"verified":"control"}`), p.clock.Now().Add(time.Minute), p.call("control-verify")
}

func TestDeploymentStorageConnectsCreationElectionAndControl(t *testing.T) {
	order := []string{"audit-admit", "audit-insert", "audit-verify", "owner-admit", "owner-insert", "owner-verify", "control-admit", "control-insert", "control-verify"}
	for _, fault := range []string{"", "audit-insert", "owner-admit", "owner-insert", "control-admit", "control-insert"} {
		t.Run("stop-"+fault, func(t *testing.T) {
			_, a, clock := deploymentApprovalFixture(t)
			p := &storageSequenceProbe{t: t, approval: a, directory: fixtureStateDirectory(t), clock: clock, fault: fault}
			holder := fixtureHolderV2()
			holder.Account = a.Scope().Account
			o := DeploymentStorageOptions{Approval: a, Directory: p.directory, Holder: holder, Audit: p, Election: p, Control: p}
			got, err := createDeploymentStorage(context.Background(), o, clock.Now)
			if (err == nil) != (fault == "") || (len(got.JSON()) != 0) != (fault == "") {
				t.Fatal("unexpected bootstrap result", err)
			}
			n := len(order)
			for i, call := range order {
				if call == fault {
					n = i + 1
					break
				}
			}
			if !reflect.DeepEqual(p.calls, order[:n]) {
				t.Fatal("unsafe sequence", p.calls)
			}
			if fault == "audit-insert" || fault == "owner-insert" || fault == "control-insert" {
				var original interface{ OriginalResponse() []byte }
				if !errors.As(err, &original) || len(original.OriginalResponse()) == 0 {
					t.Fatal("lost ambiguous response")
				}
			}
			before := len(p.calls)
			if _, err := createDeploymentStorage(context.Background(), o, clock.Now); err == nil {
				t.Fatal("bootstrap replayed")
			}
			// A restart may re-read admission, but never redispatch an existing attempt.
			if len(p.calls) != before+1 || p.calls[before] != "audit-admit" {
				t.Fatal("restart redispatched", p.calls[before:])
			}
		})
	}
}

func TestDeploymentStorageRejectsIncompleteConfigurationBeforeProvider(t *testing.T) {
	_, a, clock := deploymentApprovalFixture(t)
	p := &storageSequenceProbe{t: t, approval: a, directory: fixtureStateDirectory(t), clock: clock}
	holder := fixtureHolderV2()
	holder.Account = a.Scope().Account
	original := DeploymentStorageOptions{Approval: a, Directory: p.directory, Holder: holder, Audit: p, Election: p, Control: p}
	for _, fault := range []string{"audit", "election", "control", "holder", "expired", "directory"} {
		o := original
		switch fault {
		case "audit":
			o.Audit = nil
		case "election":
			o.Election = nil
		case "control":
			o.Control = nil
		case "holder":
			o.Holder.Account = "foreign@example.invalid"
		case "expired":
			o.Approval = DeploymentApproval{}
		case "directory":
			o.Directory = StateDirectory{}
		}
		if _, err := createDeploymentStorage(context.Background(), o, clock.Now); err == nil || len(p.calls) != 0 {
			t.Fatal("invalid options reached provider", fault)
		}
	}
}
