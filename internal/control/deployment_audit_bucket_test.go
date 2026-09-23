// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type deploymentAuditProbe struct {
	clock                    *coordinatorClock
	step                     *deploymentAuditBucketStep
	fault                    string
	cancel                   context.CancelFunc
	gates, inserts, verifies int
	original                 []byte
}

func (p *deploymentAuditProbe) RevalidateAuditBucket(ctx context.Context, approval DeploymentApproval) ([]byte, time.Time, error) {
	p.gates++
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
	return []byte(`{"syntheticAdmission":true}`), until, nil
}
func (p *deploymentAuditProbe) InsertAuditBucket(ctx context.Context, request provision.AuditBucketCreationRequest, admission []byte) ([]byte, error) {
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
	return bytes.Clone(p.original), nil
}
func (p *deploymentAuditProbe) VerifyAuditBucket(ctx context.Context, request provision.AuditBucketCreationRequest, admission, response []byte, dispatched, received time.Time) ([]byte, time.Time, error) {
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

func TestDeploymentAuditCreationOrdersAndPreservesEvidence(t *testing.T) {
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
			_, approval, clock := deploymentApprovalFixture(t)
			directory := fixtureStateDirectory(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &deploymentAuditProbe{clock: clock, fault: c.fault, cancel: cancel, original: []byte(`{"originalInsertion":true}`)}
			step, err := newDeploymentAuditBucketStep(approval, directory, p, clock.Now)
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
				j := &deploymentAuditBucketJournal{directory: directory, approval: approval}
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

func TestDeploymentAuditCreationRejectsInvalidConstruction(t *testing.T) {
	_, approval, clock := deploymentApprovalFixture(t)
	directory := fixtureStateDirectory(t)
	provider := &deploymentAuditProbe{clock: clock}
	if _, err := newDeploymentAuditBucketStep(DeploymentApproval{}, directory, provider, clock.Now); err == nil {
		t.Fatal("missing approval")
	}
	if _, err := newDeploymentAuditBucketStep(approval, directory, nil, clock.Now); err == nil {
		t.Fatal("missing provider")
	}
	if _, err := newDeploymentAuditBucketStep(approval, directory, provider, nil); err == nil {
		t.Fatal("missing clock")
	}
	if _, err := newDeploymentAuditBucketStep(approval, StateDirectory{}, provider, clock.Now); err == nil {
		t.Fatal("missing directory")
	}
	var step *deploymentAuditBucketStep
	if _, err := step.Execute(context.Background()); err == nil {
		t.Fatal("nil step")
	}
}

func TestDeploymentAuditCreationCustodyRejectsChangedRecords(t *testing.T) {
	_, approval, clock := deploymentApprovalFixture(t)
	provider := &deploymentAuditProbe{clock: clock, original: []byte(`{"originalInsertion":true}`)}
	step, err := newDeploymentAuditBucketStep(approval, fixtureStateDirectory(t), provider, clock.Now)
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

func TestAuditBucketJournalPreservesSeparateCreationAndRetentionReview(t *testing.T) {
	plan, approval, clock := deploymentApprovalFixture(t)
	directory := fixtureStateDirectory(t)
	admission := []byte(`{"syntheticAdmission":true}`)
	audit, err := prepareDeploymentAuditBucketJournal(directory, approval, admission, clock.Now().Add(time.Minute), clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	control, err := prepareDeploymentControlBucketJournal(directory, approval, admission, clock.Now().Add(time.Minute), clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if audit.path("intent") == control.path("intent") {
		t.Fatal("audit/control journals overlap")
	}
	expected, err := plan.AuditBucketRequest(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	saved, err := readPrivateFile(audit.path("intent"), deploymentControlJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	var intent struct {
		Schema  string
		Request provision.AuditBucketCreationRequest
	}
	if json.Unmarshal(saved, &intent) != nil || intent.Schema != "DeploymentAuditBucketIntentV1" || !bytes.Equal(intent.Request.Body, expected.Body) || intent.Request.RetentionAfterOwnership != expected.RetentionAfterOwnership {
		t.Fatal("audit intent changed reviewed settings")
	}
	dispatchedAt := clock.Now()
	request, err := audit.dispatchRequest(dispatchedAt)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(request.Body, &body) != nil || body["retentionPolicy"] != nil || body["lifecycle"] != nil {
		t.Fatal("retention action entered insert body")
	}
	request.Body[0] = '!'
	request.RetentionAfterOwnership.RetentionSeconds = 0
	if !bytes.Equal(audit.request.Body, expected.Body) || audit.request.RetentionAfterOwnership != expected.RetentionAfterOwnership {
		t.Fatal("caller changed saved audit request")
	}
	if err := audit.recordResponse([]byte(`{"syntheticOriginal":true}`), true, dispatchedAt, clock.Now()); err != nil {
		t.Fatal(err)
	}
	saved, err = readPrivateFile(audit.path("response"), deploymentControlJournalLimit)
	if err != nil {
		t.Fatal(err)
	}
	var response struct{ Schema string }
	if json.Unmarshal(saved, &response) != nil || response.Schema != "DeploymentAuditBucketResponseV1" {
		t.Fatal("wrong audit response schema")
	}
	if _, err := control.dispatchRequest(clock.Now()); err != nil {
		t.Fatal("audit records blocked unrelated control journal", err)
	}
}

func TestDeploymentAuditCreationConcurrentAttemptsDoNotRedispatch(t *testing.T) {
	_, approval, clock := deploymentApprovalFixture(t)
	provider := &deploymentAuditProbe{clock: clock, original: []byte(`{"originalInsertion":true}`)}
	step, err := newDeploymentAuditBucketStep(approval, fixtureStateDirectory(t), provider, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	provider.step = step
	var wg sync.WaitGroup
	outcomes := make(chan bool, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := step.Execute(context.Background()); outcomes <- err == nil }()
	}
	wg.Wait()
	close(outcomes)
	successes := 0
	for success := range outcomes {
		if success {
			successes++
		}
	}
	if successes != 1 || provider.gates != 1 || provider.inserts != 1 || provider.verifies != 1 {
		t.Fatal("audit creation repeated", successes, provider.gates, provider.inserts, provider.verifies)
	}
}
