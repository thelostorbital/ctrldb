// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

type auditElectionProbe struct {
	step                     *deploymentAuditBucketStep
	prepared                 deploymentAuditOwnerPreparation
	clock                    *coordinatorClock
	fault                    string
	cancel                   context.CancelFunc
	gates, inserts, verifies int
}

func (p *auditElectionProbe) RevalidateOwner(ctx context.Context, a DeploymentApproval, e DeploymentAuditBucketCreationEvidence, n AuditObjectName, body []byte) ([]byte, time.Time, error) {
	p.gates++
	if ctx.Err() != nil || !bytes.Equal(a.JSON(), p.step.approval.JSON()) || len(e.JSON()) == 0 || !bytes.Equal(body, p.prepared.JSON()) || n.String() == "" {
		return nil, time.Time{}, errors.New("gate input")
	}
	if p.fault == "denied" {
		return nil, time.Time{}, errors.New("sensitive denial")
	}
	until := p.clock.Now().Add(time.Minute)
	if p.fault == "expired-gate" {
		until = p.clock.Now()
	}
	return []byte(`{"syntheticAdmission":true}`), until, nil
}
func (p *auditElectionProbe) InsertOwner(ctx context.Context, n AuditObjectName, body, admission []byte) ([]byte, error) {
	p.inserts++
	if ctx.Err() != nil || n.String() == "" || !bytes.Equal(body, p.prepared.JSON()) || !bytes.Equal(admission, []byte(`{"syntheticAdmission":true}`)) {
		return nil, errors.New("insert input")
	}
	if _, err := os.Stat(p.prepared.path + ".admission"); err != nil {
		return nil, err
	}
	body[0] = '!'
	admission[0] = '!'
	raw := []byte(`{"syntheticOriginalResponse":"sensitive-provider-value"}`)
	switch p.fault {
	case "insert-error":
		return raw, errors.New("sensitive provider failure")
	case "insert-cancel":
		p.cancel()
	case "insert-expiry":
		p.clock.Advance(time.Minute)
	case "insert-rollback":
		p.clock.Advance(-time.Second)
	case "changed-intent":
		if err := os.WriteFile(p.prepared.path, []byte(`{}`), 0600); err != nil {
			return raw, err
		}
	case "empty-response":
		return nil, nil
	}
	return raw, nil
}
func (p *auditElectionProbe) VerifyOwner(ctx context.Context, n AuditObjectName, body, response []byte, sent, received time.Time) (ObjectDescriptor, []byte, time.Time, error) {
	p.verifies++
	if ctx.Err() != nil || n.String() == "" || !bytes.Equal(body, p.prepared.JSON()) || len(response) == 0 || received.Before(sent) {
		return ObjectDescriptor{}, nil, time.Time{}, errors.New("verify input")
	}
	d := DescribeContent(body)
	d.Generation = 7
	d.TimeCreated = received
	until := p.clock.Now().Add(time.Minute)
	proof := []byte(`{"syntheticOriginalGenerationReadback":true}`)
	switch p.fault {
	case "verify-error":
		return d, proof, until, errors.New("sensitive verification failure")
	case "verify-expiry":
		until = p.clock.Now()
	case "verify-cancel":
		p.cancel()
	case "wrong-content":
		d.Size++
	case "missing-generation":
		d.Generation = 0
	case "future-creation":
		d.TimeCreated = received.Add(time.Second)
	case "empty-proof":
		proof = nil
	}
	return d, proof, until, nil
}

func TestDeploymentAuditElectionPreservesSingleAttemptAndAmbiguity(t *testing.T) {
	for _, fault := range []string{"none", "denied", "expired-gate", "insert-error", "insert-cancel", "insert-expiry", "insert-rollback", "changed-intent", "empty-response", "verify-error", "verify-expiry", "verify-cancel", "wrong-content", "missing-generation", "future-creation", "empty-proof", "prior-response"} {
		t.Run(fault, func(t *testing.T) {
			s, _, clock, holder := auditOwnerStepFixture(t, true)
			prepared, err := s.prepareOwner(holder)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			p := &auditElectionProbe{step: s, prepared: prepared, clock: clock, fault: fault, cancel: cancel}
			if fault == "prior-response" {
				if err := os.WriteFile(prepared.path+".response", []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := s.electOwner(ctx, prepared, p)
			if (err == nil) != (fault == "none") {
				t.Fatal("election result", err)
			}
			if fault == "none" {
				if len(got.JSON()) == 0 || p.gates != 1 || p.inserts != 1 || p.verifies != 1 {
					t.Fatal("election incomplete")
				}
				copy := got.JSON()
				copy[0] = '!'
				if bytes.Equal(copy, got.JSON()) {
					t.Fatal("evidence alias")
				}
			} else {
				if len(got.JSON()) != 0 {
					t.Fatal("partial owner evidence")
				}
				if p.inserts > 0 && fault != "empty-response" {
					var original interface{ OriginalResponse() []byte }
					if !errors.As(err, &original) || len(original.OriginalResponse()) == 0 {
						t.Fatal("original response lost", err)
					}
					if bytes.Contains([]byte(fmt.Sprintf("%+v", err)), []byte("sensitive-provider-value")) {
						t.Fatal("provider evidence leaked")
					}
				}
			}
			if (fault == "denied" || fault == "expired-gate" || fault == "prior-response") && p.inserts != 0 {
				t.Fatal("failed admission wrote")
			}
			if p.inserts > 0 && fault != "changed-intent" {
				if _, err := os.Stat(prepared.path + ".response"); err != nil {
					t.Fatal("dispatched response not durable", err)
				}
			}
			if fault != "none" {
				if _, err := os.Stat(prepared.path + ".verified"); !os.IsNotExist(err) {
					t.Fatal("failed election persisted success", err)
				}
			}
			before := p.gates + p.inserts + p.verifies
			if _, err := s.electOwner(context.Background(), prepared, p); err == nil {
				t.Fatal("election replayed")
			}
			if p.gates+p.inserts+p.verifies != before {
				t.Fatal("replay reached provider")
			}
		})
	}
}

func TestDeploymentAuditElectionConcurrentCopiesDispatchOnce(t *testing.T) {
	s, _, clock, holder := auditOwnerStepFixture(t, true)
	prepared, err := s.prepareOwner(holder)
	if err != nil {
		t.Fatal(err)
	}
	p := &auditElectionProbe{step: s, prepared: prepared, clock: clock, fault: "none"}
	results := make(chan error, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() { <-start; _, err := s.electOwner(context.Background(), prepared, p); results <- err }()
	}
	close(start)
	success := 0
	for i := 0; i < 2; i++ {
		if <-results == nil {
			success++
		}
	}
	if success != 1 || p.gates != 1 || p.inserts != 1 || p.verifies != 1 {
		t.Fatal("duplicate owner dispatch", success, p.gates, p.inserts, p.verifies)
	}
}
