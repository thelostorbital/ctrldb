// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func auditOwnerStepFixture(t *testing.T, complete bool) (*deploymentAuditBucketStep, *deploymentAuditProbe, *coordinatorClock, BootstrapHolderV1) {
	t.Helper()
	_, approval, clock := deploymentApprovalFixture(t)
	probe := &deploymentAuditProbe{clock: clock, original: []byte(`{"syntheticInsertion":true}`)}
	step, err := newDeploymentAuditBucketStep(approval, fixtureStateDirectory(t), probe, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	probe.step = step
	if complete {
		if _, err := step.Execute(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	holder := fixtureHolderV2()
	holder.Account = approval.Scope().Account
	return step, probe, clock, holder
}

func TestDeploymentAuditOwnerIntentRequiresOriginalCompletedCreation(t *testing.T) {
	for _, fault := range []string{"none", "incomplete", "foreign-holder", "impersonated", "expired", "rollback", "changed-creation"} {
		t.Run(fault, func(t *testing.T) {
			s, probe, clock, holder := auditOwnerStepFixture(t, fault != "incomplete")
			switch fault {
			case "foreign-holder":
				holder.Account = "foreign@example.invalid"
			case "impersonated":
				holder.Impersonated = "service@example.invalid"
			case "expired":
				clock.Advance(time.Hour)
			case "rollback":
				clock.Advance(-time.Second)
			case "changed-creation":
				if err := os.WriteFile(s.journal.path("verified"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := probe.gates + probe.inserts + probe.verifies
			p, err := s.prepareOwner(holder)
			if (err == nil) != (fault == "none") {
				t.Fatal("preparation result", err)
			}
			if probe.gates+probe.inserts+probe.verifies != before {
				t.Fatal("local preparation contacted provider")
			}
			if fault != "none" {
				if len(p.JSON()) != 0 {
					t.Fatal("partial preparation escaped")
				}
				return
			}
			if !p.validFor(s, clock.Now()) || p.validFor(s, p.validUntil) || p.validFor(s, p.preparedAt.Add(-time.Nanosecond)) {
				t.Fatal("preparation scope or expiry")
			}
			var saved struct {
				Schema, ParticipantID, CreationSHA256 string
				Scope                                 DeploymentOwnershipScope
				Holder                                BootstrapHolderV1
			}
			if json.Unmarshal(p.JSON(), &saved) != nil || saved.Schema != "DeploymentAuditOwnerIntentV1" || len(saved.ParticipantID) != 32 || saved.CreationSHA256 != p.creationSHA256 || saved.Scope != s.approval.Scope() || saved.Holder != holder {
				t.Fatal("intent binding")
			}
			copy := p.JSON()
			copy[0] = '!'
			if !p.validFor(s, clock.Now()) {
				t.Fatal("returned bytes alias durable intent")
			}
			original := p.JSON()
			if _, err := s.prepareOwner(holder); err == nil {
				t.Fatal("second election intent accepted")
			}
			current, err := os.ReadFile(p.path)
			if err != nil || !bytes.Equal(current, original) || !p.validFor(s, clock.Now()) {
				t.Fatal("repeat changed original intent", err)
			}
			if err := os.WriteFile(p.path, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			if p.validFor(s, clock.Now()) {
				t.Fatal("changed intent accepted")
			}
		})
	}
}

func TestDeploymentAuditOwnerIntentSerializesLocalPreparationAndDetectsReplacement(t *testing.T) {
	s, _, clock, holder := auditOwnerStepFixture(t, true)
	type result struct {
		prepared deploymentAuditOwnerPreparation
		err      error
	}
	results := make(chan result, 2)
	start := make(chan struct{})
	for i := 0; i < 2; i++ {
		go func() { <-start; p, err := s.prepareOwner(holder); results <- result{p, err} }()
	}
	close(start)
	count := 0
	var winner deploymentAuditOwnerPreparation
	for i := 0; i < 2; i++ {
		r := <-results
		if r.err == nil {
			count++
			winner = r.prepared
		}
	}
	if count != 1 || !winner.validFor(s, clock.Now()) {
		t.Fatal("local election intent was not exclusive", count)
	}
	replacement := winner.path + ".replacement"
	if err := os.WriteFile(replacement, winner.JSON(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, winner.path); err != nil {
		t.Fatal(err)
	}
	if winner.validFor(s, clock.Now()) {
		t.Fatal("same-byte replacement accepted")
	}
}

func TestDeploymentAuditOwnerBindingRejectsSubstitution(t *testing.T) {
	s, _, clock, holder := auditOwnerStepFixture(t, true)
	p, err := s.prepareOwner(holder)
	if err != nil {
		t.Fatal(err)
	}
	creation, err := s.creationEvidence(s.approval)
	if err != nil {
		t.Fatal(err)
	}
	var original deploymentAuditOwnerIntent
	if err := json.Unmarshal(p.JSON(), &original); err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "missing-creation", "foreign-creation", "account", "impersonation", "scope", "creation-hash", "nonce", "future", "before-creation", "extended-consent", "expired", "unknown-field", "duplicate-field", "noncanonical", "case-alias"} {
		t.Run(fault, func(t *testing.T) {
			intent := original
			evidence := creation
			at := clock.Now()
			switch fault {
			case "missing-creation":
				evidence = DeploymentAuditBucketCreationEvidence{}
			case "foreign-creation":
				other, probe, _, _ := auditOwnerStepFixture(t, false)
				probe.original = []byte(`{"differentOriginalInsertion":true}`)
				if _, err := other.Execute(context.Background()); err != nil {
					t.Fatal(err)
				}
				evidence, err = other.creationEvidence(other.approval)
				if err != nil {
					t.Fatal(err)
				}
			case "account":
				intent.Holder.Account = "other@example.invalid"
			case "impersonation":
				intent.Holder.Impersonated = "other@example.invalid"
			case "scope":
				intent.Scope.Project = "other-synthetic-project"
			case "creation-hash":
				intent.CreationSHA256 = "wrong"
			case "nonce":
				intent.ParticipantID = "00"
			case "future":
				intent.PreparedAt = at.Add(time.Second)
			case "before-creation":
				intent.PreparedAt = at.Add(-time.Second)
			case "extended-consent":
				intent.AuthorizationValidUntil = intent.AuthorizationValidUntil.Add(time.Second)
			case "expired":
				at = s.approval.ValidUntil()
			}
			raw, err := json.Marshal(intent)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "unknown-field":
				raw = append([]byte(`{"Unknown":true,`), raw[1:]...)
			case "duplicate-field":
				raw = append([]byte(`{"Schema":"DeploymentAuditOwnerIntentV1",`), raw[1:]...)
			case "noncanonical":
				raw = append(raw, ' ')
			case "case-alias":
				raw = bytes.Replace(raw, []byte(`"Schema"`), []byte(`"schema"`), 1)
			}
			name, err := evidence.ValidateOwnerIntent(s.approval, raw, at)
			if fault == "none" {
				if err != nil || name.String() != "operations/"+s.approval.Scope().Environment+"/"+s.approval.Scope().OperationID+"/deployment/owner.json" {
					t.Fatal("valid binding rejected", err)
				}
			} else if err == nil || name.String() != "" {
				t.Fatal("invalid binding escaped", fault)
			}
		})
	}
}
