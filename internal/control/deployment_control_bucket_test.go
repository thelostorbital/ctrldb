// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type deploymentControlProbe struct {
	clock                    *coordinatorClock
	step                     *deploymentControlBucketStep
	fault                    string
	cancel                   context.CancelFunc
	gates, inserts, verifies int
	original                 []byte
	afterGate                func()
	afterInsert              func()
}

func (p *deploymentControlProbe) RevalidateControlBucket(ctx context.Context, approval DeploymentApproval, creation DeploymentAuditBucketCreationEvidence, owner DeploymentAuditOwnerEvidence) ([]byte, time.Time, error) {
	p.gates++
	if _, _, _, err := owner.ValidateCreation(approval, creation, p.clock.Now()); err != nil {
		return nil, time.Time{}, err
	}
	if ctx.Err() != nil || !approval.ValidAt(p.clock.Now()) {
		return nil, time.Time{}, errors.New("invalid gate")
	}
	until := p.clock.Now().Add(time.Minute)
	switch p.fault {
	case "denied":
		return nil, time.Time{}, errors.New("SYNTHETIC_SECRET_DENIAL")
	case "gate expiry":
		until = p.clock.Now()
	case "gate backward":
		p.clock.Advance(-time.Second)
	case "gate canceled":
		p.cancel()
	case "malformed admission":
		return []byte(`{`), until, nil
	case "nil admission":
		return nil, until, nil
	}
	if p.afterGate != nil {
		p.afterGate()
	}
	return []byte(`{"syntheticAdmission":true}`), until, nil
}
func (p *deploymentControlProbe) InsertControlBucket(ctx context.Context, request provision.ControlBucketCreationRequest, admission []byte) ([]byte, error) {
	p.inserts++
	j := p.step.journal
	if ctx.Err() != nil || j == nil || j.unchanged() != nil || len(j.records) != 1 || !bytes.Equal(request.Body, j.request.Body) || !bytes.Equal(admission, []byte(`{"syntheticAdmission":true}`)) {
		return nil, errors.New("missing intent or admission")
	}
	request.Body[0] = '!'
	admission[0] = '!'
	switch p.fault {
	case "insert error":
		return bytes.Clone(p.original), errors.New("SYNTHETIC_SECRET_PROVIDER_ERROR")
	case "insert canceled":
		p.cancel()
	case "insert expiry":
		p.clock.Advance(time.Minute)
	case "insert backward":
		p.clock.Advance(-time.Second)
	case "empty response":
		return nil, nil
	case "changed intent":
		if err := os.WriteFile(j.path("intent"), []byte(`{}`), 0600); err != nil {
			return nil, err
		}
	}
	if p.afterInsert != nil {
		p.afterInsert()
	}
	return bytes.Clone(p.original), nil
}
func (p *deploymentControlProbe) VerifyControlBucket(ctx context.Context, request provision.ControlBucketCreationRequest, admission, response []byte, dispatched, received time.Time) ([]byte, time.Time, error) {
	p.verifies++
	if ctx.Err() != nil || !bytes.Equal(request.Body, p.step.journal.request.Body) || !bytes.Equal(response, p.original) || !bytes.Equal(admission, []byte(`{"syntheticAdmission":true}`)) || received.Before(dispatched) {
		return nil, time.Time{}, errors.New("changed verification input")
	}
	request.Body[0] = '!'
	response[0] = '!'
	until := p.clock.Now().Add(30 * time.Second)
	switch p.fault {
	case "verify error":
		return []byte(`{"partial":true}`), until, errors.New("SYNTHETIC_SECRET_VERIFICATION_ERROR")
	case "verify canceled":
		p.cancel()
	case "verify expiry":
		until = p.clock.Now()
	case "verify backward":
		p.clock.Advance(-time.Second)
	case "verify malformed":
		return []byte(`{partial`), until, nil
	case "verify empty":
		return nil, until, nil
	}
	return []byte(`{"syntheticReadback":true}`), until, nil
}

func TestDeploymentControlCreationOrdersAndPreservesEvidence(t *testing.T) {
	cases := []struct {
		fault             string
		inserts, verifies int
	}{
		{"none", 1, 1}, {"denied", 0, 0}, {"gate expiry", 0, 0}, {"gate backward", 0, 0}, {"gate canceled", 0, 0},
		{"malformed admission", 0, 0}, {"nil admission", 0, 0}, {"canceled before", 0, 0}, {"expired before", 0, 0},
		{"intent conflict", 0, 0}, {"response conflict", 0, 0}, {"verification conflict", 0, 0}, {"verified conflict", 0, 0},
		{"insert error", 1, 0}, {"insert canceled", 1, 0}, {"insert expiry", 1, 0}, {"insert backward", 1, 0}, {"empty response", 1, 0}, {"changed intent", 1, 0},
		{"verify error", 1, 1}, {"verify canceled", 1, 1}, {"verify expiry", 1, 1}, {"verify backward", 1, 1}, {"verify malformed", 1, 1}, {"verify empty", 1, 1},
	}
	for _, c := range cases {
		t.Run(c.fault, func(t *testing.T) {
			approval, clock, owner := completedAuditElectionFixture(t)
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &deploymentControlProbe{clock: clock, fault: c.fault, cancel: cancel, original: []byte(`{"originalInsertion":true}`)}
			step, err := newDeploymentControlBucketStep(approval, directory, p, clock.Now, owner)
			if err != nil {
				t.Fatal(err)
			}
			p.step = step
			switch c.fault {
			case "canceled before":
				cancel()
			case "expired before":
				clock.Advance(time.Hour)
			case "intent conflict", "response conflict", "verification conflict", "verified conflict":
				kind := c.fault[:len(c.fault)-len(" conflict")]
				j := &deploymentControlBucketJournal{directory: directory, approval: approval}
				if err := os.WriteFile(j.path(kind), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := step.Execute(ctx)
			if (err == nil) != (c.fault == "none") || (len(step.verified) != 0) != (c.fault == "none") {
				t.Fatal("unexpected completion", err)
			}
			if p.inserts != c.inserts || p.verifies != c.verifies {
				t.Fatal("unsafe provider sequence", p.inserts, p.verifies)
			}
			if c.inserts != 0 && c.fault != "empty response" && !bytes.Equal(raw, p.original) {
				t.Fatal("original response lost")
			}
			if c.inserts != 0 && c.fault != "changed intent" {
				saved, readErr := readPrivateFile(step.journal.path("response"), deploymentControlJournalLimit)
				if readErr != nil {
					t.Fatal("response not persisted", readErr)
				}
				var record struct{ Response []byte }
				if json.Unmarshal(saved, &record) != nil || !bytes.Equal(record.Response, raw) || bytes.Contains(saved, []byte("SECRET")) {
					t.Fatal("response bytes/error sanitization")
				}
			}
			if c.verifies != 0 {
				if _, readErr := readPrivateFile(step.journal.path("verification"), deploymentControlJournalLimit); readErr != nil {
					t.Fatal("verification attempt lost", readErr)
				}
			}
			evidence, custodyErr := step.creationEvidence(approval)
			if (custodyErr == nil) != (c.fault == "none") {
				t.Fatal("unexpected custody", custodyErr)
			}
			if c.fault == "none" {
				evidenceBytes := evidence.JSON()
				if !bytes.Equal(evidenceBytes, step.verified) {
					t.Fatal("custody omitted original records")
				}
				evidenceBytes[0] = '!'
				if !bytes.Equal(evidence.JSON(), step.verified) {
					t.Fatal("caller changed custody")
				}
				if _, err := step.creationEvidence(DeploymentApproval{}); err == nil {
					t.Fatal("foreign approval received custody")
				}
				saved, readErr := readPrivateFile(step.journal.path("verified"), deploymentControlJournalLimit)
				if readErr != nil || !bytes.Equal(saved, step.verified) {
					t.Fatal("completion not durable", readErr)
				}
			}
			gates, inserts, verifies := p.gates, p.inserts, p.verifies
			if _, err := step.Execute(context.Background()); err == nil || p.gates != gates || p.inserts != inserts || p.verifies != verifies {
				t.Fatal("creation retried")
			}
		})
	}
}

func TestDeploymentControlCreationRejectsInvalidConstruction(t *testing.T) {
	approval, clock, owner := completedAuditElectionFixture(t)
	directory := fixtureStateDirectory(t)
	provider := &deploymentControlProbe{clock: clock}
	if _, err := newDeploymentControlBucketStep(DeploymentApproval{}, directory, provider, clock.Now, owner); err == nil {
		t.Fatal("missing approval")
	}
	if _, err := newDeploymentControlBucketStep(approval, directory, nil, clock.Now, owner); err == nil {
		t.Fatal("missing provider")
	}
	if _, err := newDeploymentControlBucketStep(approval, directory, provider, nil, owner); err == nil {
		t.Fatal("missing clock")
	}
	if _, err := newDeploymentControlBucketStep(approval, StateDirectory{}, provider, clock.Now, owner); err == nil {
		t.Fatal("missing directory")
	}
	var step *deploymentControlBucketStep
	if _, err := step.Execute(context.Background()); err == nil {
		t.Fatal("nil step")
	}
}

func TestDeploymentControlCreationCustodyRejectsChangedRecords(t *testing.T) {
	approval, clock, owner := completedAuditElectionFixture(t)
	provider := &deploymentControlProbe{clock: clock, original: []byte(`{"originalInsertion":true}`)}
	step, err := newDeploymentControlBucketStep(approval, fixtureStateDirectory(t), provider, clock.Now, owner)
	if err != nil {
		t.Fatal(err)
	}
	provider.step = step
	if _, err := step.creationEvidence(approval); err == nil {
		t.Fatal("unexecuted step issued custody")
	}
	if _, err := step.Execute(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(step.journal.path("response"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := step.creationEvidence(approval); err == nil {
		t.Fatal("changed journal issued custody")
	}
}

func completedAuditElectionFixture(t *testing.T) (DeploymentApproval, *coordinatorClock, DeploymentAuditOwnerEvidence) {
	t.Helper()
	s, _, clock, holder := auditOwnerStepFixture(t, true)
	prepared, err := s.prepareOwner(holder)
	if err != nil {
		t.Fatal(err)
	}
	provider := &auditElectionProbe{step: s, prepared: prepared, clock: clock}
	owner, err := s.electOwner(context.Background(), prepared, provider)
	if err != nil {
		t.Fatal(err)
	}
	return s.approval, clock, owner
}

func TestDeploymentControlRequiresUnchangedAuditElection(t *testing.T) {
	for _, fault := range []string{"missing-owner", "saved-json", "foreign-creation", "changed-election-before", "changed-election-at-admission", "changed-election-after-insert", "replaced-election"} {
		t.Run(fault, func(t *testing.T) {
			approval, clock, owner := completedAuditElectionFixture(t)
			provider := &deploymentControlProbe{clock: clock, original: []byte(`{"originalInsertion":true}`)}
			changed := func() {
				t.Helper()
				if err := os.WriteFile(owner.prepared.path+".verified", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "missing-owner":
				owner = DeploymentAuditOwnerEvidence{}
			case "saved-json":
				owner = DeploymentAuditOwnerEvidence{document: owner.JSON()}
			case "foreign-creation":
				other, probe, _, _ := auditOwnerStepFixture(t, false)
				probe.original = []byte(`{"differentOriginalInsertion":true}`)
				if _, err := other.Execute(context.Background()); err != nil {
					t.Fatal(err)
				}
				owner.source = other
			case "changed-election-at-admission":
				provider.afterGate = changed
			case "changed-election-after-insert":
				provider.afterInsert = changed
			}
			step, err := newDeploymentControlBucketStep(approval, fixtureStateDirectory(t), provider, clock.Now, owner)
			if fault == "missing-owner" || fault == "saved-json" || fault == "foreign-creation" {
				if err == nil {
					t.Fatal("invalid election admitted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			provider.step = step
			if fault == "changed-election-before" {
				changed()
			}
			if fault == "replaced-election" {
				path := owner.prepared.path + ".verified"
				if err := os.WriteFile(path+".replacement", owner.JSON(), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".replacement", path); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := step.Execute(context.Background())
			if err == nil || len(step.verified) != 0 {
				t.Fatal("changed election allowed completion")
			}
			expected := 0
			if fault == "changed-election-after-insert" {
				expected = 1
				saved, readErr := readPrivateFile(step.journal.path("response"), deploymentControlJournalLimit)
				if readErr != nil || !bytes.Equal(raw, provider.original) || len(saved) == 0 {
					t.Fatal("ambiguous response lost", readErr)
				}
			}
			if provider.inserts != expected || provider.verifies != 0 {
				t.Fatal("provider continued after custody loss")
			}
		})
	}
}
