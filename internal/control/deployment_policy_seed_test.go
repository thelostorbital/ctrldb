// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type policySeedProbe struct {
	ControlStore
	clock                 *coordinatorClock
	step                  *deploymentPolicySeedStep
	fault                 string
	creates, gates, reads int
	cancel                context.CancelFunc
}

func (p *policySeedProbe) RevalidatePolicySeeds(ctx context.Context, a DeploymentApproval, e OwnershipEvidence, estimate int64, report func(string)) ([]byte, time.Time, error) {
	p.gates++
	if ctx.Err() != nil || !a.ValidAt(p.clock.Now()) || !e.FreshAt(p.clock.Now()) || estimate != 123 {
		return nil, time.Time{}, errors.New("binding")
	}
	until := p.clock.Now().Add(time.Minute)
	switch p.fault {
	case "renew during create", "ownership gap during create":
		until = p.clock.Now().Add(10 * time.Minute)
	case "fresh second admission":
		if p.gates == 1 {
			until = p.clock.Now().Add(2 * time.Second)
		} else {
			p.clock.Advance(2 * time.Second)
			until = p.clock.Now().Add(time.Minute)
		}
	case "denied":
		if report != nil {
			report("SYNTHETIC_SECRET")
		}
		return nil, time.Time{}, errors.New("SYNTHETIC_SECRET")
	case "second denied":
		if report != nil {
			report("custody refresh")
		}
		if p.gates == 2 {
			return nil, time.Time{}, errors.New("SYNTHETIC_SECRET")
		}
	case "expired":
		until = p.clock.Now()
	case "backward":
		p.clock.Advance(-time.Second)
	case "late orphan":
		if p.gates == 2 {
			if err := os.WriteFile(p.step.path("1.result"), []byte(`{}`), 0600); err != nil {
				return nil, time.Time{}, err
			}
		}
	case "first drift":
		if p.gates == 2 {
			seeds, err := DeploymentPolicySeedObjects(a, estimate, p.clock.Now())
			if err != nil {
				return nil, time.Time{}, err
			}
			object, err := p.ControlStore.Read(ctx, seeds[0].Name)
			if err != nil {
				return nil, time.Time{}, err
			}
			store := p.ControlStore
			if _, err := store.CompareAndSwap(ctx, seeds[0].Name, object.Descriptor.Generation, []byte(`{}`)); err != nil {
				return nil, time.Time{}, err
			}
		}
	case "receipt":
		return []byte(`{`), until, nil
	}
	return []byte(`{"synthetic":true}`), until, nil
}
func (p *policySeedProbe) ReadPolicySeeds(ctx context.Context) ([2]*StoredObject, error) {
	var state [2]*StoredObject
	seeds, err := DeploymentPolicySeedObjects(p.step.approval, 123, p.clock.Now())
	if err != nil {
		return state, err
	}
	for i, seed := range seeds {
		object, err := p.Read(ctx, seed.Name)
		if errors.Is(err, ErrObjectNotFound) {
			continue
		}
		if err != nil {
			return [2]*StoredObject{}, err
		}
		state[i] = &object
	}
	if p.creates > 0 && p.fault == "swapped pair" {
		state[0], state[1] = state[1], state[0]
	}
	if p.creates > 0 && p.fault == "missing pair" {
		state = [2]*StoredObject{}
	}
	return state, nil
}

func (p *policySeedProbe) Read(ctx context.Context, name ControlObjectName) (StoredObject, error) {
	p.reads++
	object, err := p.ControlStore.Read(ctx, name)
	if err == nil && p.fault == "readback" {
		object.Descriptor.Generation++
	}
	if err == nil && p.fault == "pair drift" && p.creates == 2 && strings.HasSuffix(name.String(), "/manifest-approved.json") {
		object.Content = []byte(`{}`)
	}
	return object, err
}
func (p *policySeedProbe) Create(ctx context.Context, name ControlObjectName, raw []byte) (ObjectDescriptor, error) {
	p.creates++
	prefix := p.step.path(string(rune('0'+p.creates-1)) + ".intent")
	intent, err := os.ReadFile(prefix)
	var record struct {
		Name       string
		Content    []byte
		Ownership  json.RawMessage
		ValidUntil time.Time
	}
	if err != nil || json.Unmarshal(intent, &record) != nil || record.Name != name.String() || !bytes.Equal(record.Content, raw) || len(record.Ownership) == 0 {
		return ObjectDescriptor{}, errors.New("no durable intent")
	}
	if _, ok := ctx.Deadline(); !ok {
		return ObjectDescriptor{}, errors.New("unbounded")
	}
	p.clock.Advance(time.Second)
	descriptor, err := p.ControlStore.Create(ctx, name, raw)
	if err != nil {
		return descriptor, err
	}
	// The store contract: a create returns only after reading the object
	// back exactly, as the provider store does.
	if back, err := p.Read(ctx, name); err != nil || back.Descriptor != descriptor || !bytes.Equal(back.Content, raw) {
		return descriptor, errors.New("synthetic readback mismatch")
	}
	switch p.fault {
	case "renew during create":
		for i := 0; i < 4; i++ {
			p.clock.Advance(OwnershipEvidenceReuse + time.Second)
			if _, err := p.step.owner.Observe(ctx); err != nil {
				return descriptor, err
			}
		}
	case "ownership gap during create":
		p.clock.Advance(OwnershipEvidenceValidity + time.Second)
	case "ambiguous":
		return descriptor, &ambiguousDeploymentResponse{raw: []byte(`{"synthetic":"original"}`)}
	case "second ambiguous":
		if p.creates == 2 {
			return descriptor, &ambiguousDeploymentResponse{raw: []byte(`{"synthetic":"second"}`)}
		}
	case "canceled":
		p.cancel()
	case "late":
		p.clock.Advance(time.Hour)
	case "bad descriptor":
		descriptor.Generation = 0
	case "intent drift":
		if err := os.Rename(p.step.path("intent"), p.step.path("intent")+".old"); err != nil {
			return descriptor, err
		}
		if err := os.WriteFile(p.step.path("intent"), []byte(`{}`), 0600); err != nil {
			return descriptor, err
		}
	}
	return descriptor, nil
}
func policySeedFixture(t *testing.T, fault string, withImage ...bool) (*deploymentPolicySeedStep, *policySeedProbe, *DeploymentOwnership, context.Context) {
	t.Helper()
	_, a, clock := deploymentApprovalFixture(t, withImage...)
	clock.Advance(time.Second)
	lock, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), a.Scope().Environment)
	if err != nil {
		t.Fatal(err)
	}
	holder := fixtureHolderV2()
	holder.Account = a.Scope().Account
	ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
	manager, err := acquireApprovedDeploymentOwnership(DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: fixtureStateDirectory(t), Store: lock, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test"}, clock.Now, ticker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopDeploymentManager(t, manager) })
	owner, err := bindDeploymentOwnership(context.Background(), manager, a.Scope(), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	probe := &policySeedProbe{ControlStore: NewMemoryControlStoreWithClock(clock.Now), clock: clock, fault: fault, cancel: cancel}
	step, err := newDeploymentPolicySeedStep(owner, a, 123, probe, probe, fixtureStateDirectory(t), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	probe.step = step
	return step, probe, owner, ctx
}
func TestDeploymentPolicySeedStepPreservesOriginalAcquisitionAndWrites(t *testing.T) {
	for _, fault := range []string{"none", "denied", "second denied", "expired", "backward", "receipt", "ambiguous", "second ambiguous", "canceled", "late", "bad descriptor", "intent drift", "readback", "pair drift", "swapped pair", "missing pair", "late orphan", "first drift", "preexisting policy", "preexisting ceiling", "orphan result", "canceled before"} {
		t.Run(fault, func(t *testing.T) {
			step, p, owner, ctx := policySeedFixture(t, fault)
			seeds, err := DeploymentPolicySeedObjects(step.approval, 123, p.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "preexisting policy", "preexisting ceiling":
				index := 0
				if fault == "preexisting ceiling" {
					index = 1
				}
				if _, err := p.ControlStore.Create(ctx, seeds[index].Name, seeds[index].Content); err != nil {
					t.Fatal(err)
				}
			case "orphan result":
				if err := os.WriteFile(step.path("1.result"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "canceled before":
				p.cancel()
			}
			got, err := step.Execute(ctx)
			// Drift after a verified create is not re-read by this step (owner
			// decision 2026-10-13: each resource is read back once); the next
			// stage admission reads the pair again.
			trusted := fault == "first drift" || fault == "pair drift" || fault == "swapped pair" || fault == "missing pair"
			if trusted {
				if err != nil || len(got) != 2 || p.creates != 2 {
					t.Fatal("trusted creation stopped", err, p.creates)
				}
				return
			}
			if fault == "none" {
				if err != nil || len(got) != 2 || p.creates != 2 || p.gates != 2 {
					t.Fatal("seed failed", err, p.creates, p.gates)
				}
				for i, outcome := range got {
					object, err := p.ControlStore.Read(ctx, seeds[i].Name)
					if err != nil || outcome.Preexisting || outcome.Descriptor != object.Descriptor || !bytes.Equal(object.Content, seeds[i].Content) {
						t.Fatal("wrong original seed")
					}
				}
				policy, _ := p.ControlStore.Read(ctx, seeds[0].Name)
				ceiling, _ := p.ControlStore.Read(ctx, seeds[1].Name)
				if CheckDeploymentPolicyRecords(step.approval, policy.Content, ceiling.Content, p.clock.Now()) != nil {
					t.Fatal("invalid seed contents")
				}
				snapshot, _, _, err := owner.manager.Snapshot(context.Background())
				if err != nil || snapshot.Record.State != LockStateHeld || snapshot.Record.AcquisitionID != owner.original.Record.AcquisitionID {
					t.Fatal("ownership changed")
				}
				proof, err := os.ReadFile(step.path("verified"))
				var saved struct {
					Outcomes []struct {
						Name       string
						Descriptor ObjectDescriptor
					}
				}
				if err != nil || json.Unmarshal(proof, &saved) != nil || len(saved.Outcomes) != 2 {
					t.Fatal("completion journal missing", err)
				}
				for i, outcome := range saved.Outcomes {
					if outcome.Name != seeds[i].Name.String() || outcome.Descriptor != got[i].Descriptor {
						t.Fatal("durable object identity missing")
					}
				}
			} else {
				if err == nil || got != nil || strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
					t.Fatal("invalid completion", err)
				}
				if fault == "second denied" && !strings.Contains(err.Error(), "policy admission gate: custody refresh") {
					t.Fatal("gate failure stage missing", err)
				}
				if fault == "denied" && !strings.Contains(err.Error(), "policy admission gate: unrecognized stage") {
					t.Fatal("untrusted stage was not sanitized", err)
				}
				if fault == "receipt" && !strings.Contains(err.Error(), "policy admission receipt validation") {
					t.Fatal("receipt failure stage missing", err)
				}
				if _, err := os.Stat(step.path("verified")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("failed pair marked complete")
				}
				want := 0
				switch fault {
				case "late orphan", "first drift", "second denied", "ambiguous", "canceled", "late", "bad descriptor", "intent drift", "readback", "swapped pair", "missing pair":
					want = 1
				case "second ambiguous", "pair drift":
					want = 2
				}
				if p.creates != want {
					t.Fatal("unexpected creates", p.creates, want)
				}
				if want > 0 {
					var failure *deploymentPolicySeedFailure
					if !errors.As(err, &failure) || len(failure.Attempts()) != want {
						t.Fatal("attempt identities lost", err)
					}
					for i, attempt := range failure.Attempts() {
						if attempt.Name != seeds[i].Name.String() {
							t.Fatal("wrong attempt identity")
						}
						if fault == "intent drift" && attempt.Descriptor.Generation == 0 {
							t.Fatal("journal failure lost original descriptor")
						}
					}
					copy := failure.Attempts()
					copy[0].Name = "changed"
					if failure.Attempts()[0].Name == "changed" || strings.Contains(fmt.Sprintf("%#v", err), seeds[0].Name.String()) {
						t.Fatal("attempt aliases or error formatting exposes provider details")
					}
				}
				if strings.Contains(fault, "ambiguous") {
					var original interface{ OriginalResponse() []byte }
					if !errors.As(err, &original) || len(original.OriginalResponse()) == 0 {
						t.Fatal("lost ambiguous bytes")
					}
					journal, readErr := os.ReadFile(step.path(strconv.Itoa(p.creates-1) + ".result"))
					var saved struct {
						OriginalResponse   []byte
						TransportSucceeded bool
					}
					if readErr != nil || json.Unmarshal(journal, &saved) != nil || saved.TransportSucceeded || !bytes.Equal(saved.OriginalResponse, original.OriginalResponse()) {
						t.Fatal("original ambiguous response not durable", readErr)
					}
				}
			}
			before := p.creates
			if _, err := step.Execute(context.Background()); err == nil || p.creates != before {
				t.Fatal("redispatched")
			}
		})
	}
}

func TestDeploymentPolicySeedSuccessfulWriteReportsFailedCompletionCheck(t *testing.T) {
	for _, row := range []struct{ fault, stage string }{
		{"ownership gap during create", "policy create ownership completion"},
		{"bad descriptor", "policy create descriptor content"},
	} {
		t.Run(row.fault, func(t *testing.T) {
			step, probe, _, ctx := policySeedFixture(t, row.fault)
			outcomes, err := step.Execute(ctx)
			var failure *deploymentPolicySeedFailure
			if err == nil || outcomes != nil || !strings.Contains(err.Error(), row.stage) || !errors.As(err, &failure) {
				t.Fatal("post-write failure lost its specific stage", err)
			}
			attempts := failure.Attempts()
			if probe.creates != 1 || len(attempts) != 1 || !attempts[0].TransportSucceeded {
				t.Fatal("successful write was lost or repeated")
			}
			var result struct{ TransportSucceeded bool }
			raw, readErr := os.ReadFile(step.path("0.result"))
			if readErr != nil || json.Unmarshal(raw, &result) != nil || !result.TransportSucceeded {
				t.Fatal("original successful result not preserved")
			}
			if _, statErr := os.Stat(step.path("0.verified")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("failed completion marked verified")
			}
			if _, err := step.Execute(context.Background()); err == nil || probe.creates != 1 {
				t.Fatal("failed completion permitted redispatch")
			}
		})
	}
}
func TestDeploymentPolicySeedsBindApprovedPolicyAndRejectInvalidInputs(t *testing.T) {
	plan, a, clock := deploymentApprovalFixture(t)
	review, err := plan.Review(clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	seeds, err := DeploymentPolicySeedObjects(a, 123, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	var policy ApprovedPolicyV1
	var ceiling CostCeilingV1
	if json.Unmarshal(seeds[0].Content, &policy) != nil || json.Unmarshal(seeds[1].Content, &ceiling) != nil || policy.SHA256 != review.PolicySHA256 || policy.PlanID != a.record.PlanID || policy.ApprovedBy != a.Scope().Account || ceiling.EstimatedRunMicros != 123 || ceiling.CeilingMicros != review.MonthlyCostCeilingMicros {
		t.Fatal("wrong policy binding")
	}
	for _, fault := range []string{"zero", "expired", "negative", "before", "over-ceiling"} {
		approval, at, estimate := a, clock.Now(), int64(123)
		switch fault {
		case "zero":
			approval = DeploymentApproval{}
		case "expired":
			at = a.ValidUntil()
		case "negative":
			estimate = -1
		case "before":
			at = at.Add(-time.Second)
		case "over-ceiling":
			estimate = review.MonthlyCostCeilingMicros + 1
		}
		if got, err := DeploymentPolicySeedObjects(approval, estimate, at); err == nil || got != nil {
			t.Fatal("invalid seeds", fault)
		}
	}
	step, p, owner, _ := policySeedFixture(t, "none")
	foreign, err := PrepareDeploymentApproval(plan, "op-2222222222222222", a.Scope().Account, a.Scope().Project, a.Scope().PlanSHA256, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newDeploymentPolicySeedStep(owner, foreign, 123, p, p, step.directory, clock.Now); err == nil {
		t.Fatal("foreign approval/ownership accepted")
	}
}

func TestDeploymentPolicySeedsUseEachFreshAdmissionDeadline(t *testing.T) {
	step, probe, _, ctx := policySeedFixture(t, "fresh second admission")
	got, err := step.Execute(ctx)
	if err != nil || len(got) != 2 || probe.creates != 2 || probe.gates != 2 {
		t.Fatal("fresh second policy admission retained first price deadline", err, probe.creates, probe.gates)
	}
	var first, second struct{ ValidUntil time.Time }
	a, err := os.ReadFile(step.path("0.intent"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(step.path("1.intent"))
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(a, &first) != nil || json.Unmarshal(b, &second) != nil || !first.ValidUntil.Before(second.ValidUntil) || !first.ValidUntil.Before(probe.clock.Now()) || second.ValidUntil.After(step.approval.ValidUntil()) {
		t.Fatal("distinct reviewed write windows not preserved")
	}
}

func TestDeploymentPolicySeedCreateRequiresContinuousOwnership(t *testing.T) {
	for _, fault := range []string{"renew during create", "ownership gap during create"} {
		t.Run(fault, func(t *testing.T) {
			step, probe, _, ctx := policySeedFixture(t, fault)
			outcomes, err := step.Execute(ctx)
			if fault == "renew during create" {
				if err != nil || len(outcomes) != 2 {
					t.Fatal("continuous renewals failed", err)
				}
			} else {
				if err == nil || probe.creates != 1 {
					t.Fatal("ownership gap did not stop subsequent write", err, probe.creates)
				}
				if _, err := os.Stat(step.path("0.verified")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("lost ownership was verified", err)
				}
			}
		})
	}
}
