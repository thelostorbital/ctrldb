// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func deploymentApprovalFixture(t testing.TB, withImage ...bool) (provision.Plan, DeploymentApproval, *coordinatorClock) {
	t.Helper()
	raw, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), "    target: three-member", "    target: single-member", 1)
	text = strings.Replace(text, "    subnet: ctrldb-staging\n", "    subnet: ctrldb-staging\n    networkProvisioning: {cidr: 10.20.0.0/24, router: ctrldb-staging-router, nat: ctrldb-staging-nat}\n", 1)
	manifest, err := config.DecodeManifest([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	clock := &coordinatorClock{now: fixtureNow}
	provider := func(path string) string { return "projects/" + cfg.Project() + "/" + path }
	seed := observation.Seed{Account: "operator@example.invalid", Project: cfg.Project(), Region: cfg.Region(), Zone: cfg.Zone(), ObservedAt: fixtureNow, ValidUntil: fixtureNow.Add(time.Minute), Schemas: observation.ProvisioningSchemas(), Exhaustive: true,
		Regions:      []observation.Region{{Name: cfg.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("regions/" + cfg.Region())}},
		Zones:        []observation.Zone{{Name: cfg.Zone(), Region: cfg.Region(), Availability: observation.AvailabilityUp, ProviderID: provider("zones/" + cfg.Zone())}},
		MachineTypes: []observation.MachineType{{Name: cfg.MachineType(), Zone: cfg.Zone(), GuestCPUs: 2, MemoryMiB: 4096, ProviderID: provider("zones/" + cfg.Zone() + "/machineTypes/" + cfg.MachineType())}}}
	for _, name := range observation.ProvisioningInventoryAPIs() {
		seed.APIs = append(seed.APIs, observation.APIService{Name: name, State: observation.APIEnabled})
	}
	accounts, _ := provision.PrerequisiteServiceAccounts(cfg)
	for i, account := range accounts {
		seed.Resources = append(seed.Resources, observation.Resource{Kind: observation.ResourceServiceAccount, Name: account, Project: cfg.Project(), Location: "global", ProviderID: "projects/" + cfg.Project() + "/serviceAccounts/" + account, ImmutableID: fmt.Sprintf("1%020d", i)})
	}
	inventory, err := observation.NewProvisioningInventory(seed, cfg.Revision())
	if err != nil {
		t.Fatal(err)
	}
	request := provision.Request{Configuration: cfg, Inventory: inventory, Account: seed.Account, Now: fixtureNow}
	if len(withImage) == 1 && withImage[0] {
		request.BootImage = deploymentDiskImageFixture(t, request)
		// The VM's first-boot script pins the reviewed ctrldb-bootstrap.
		pin := func(c string) string { return strings.Repeat(c, 64) }
		request.HostExecutor = &provision.HostExecutorReview{Schema: "HostExecutorReviewV1", Version: "0.1.1-dev", BootstrapSHA256: pin("c"), ArchiveSHA256: pin("d"), BundleSHA256: pin("e"), ReleaseKeySHA256: pin("f"), SignatureSHA256: pin("1"), Files: 3}
	}
	plan, err := provision.Compile(request)
	if err != nil {
		t.Fatal(err)
	}
	review, err := plan.Review(fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := PrepareDeploymentApproval(plan, "op-1111111111111111", seed.Account, cfg.Project(), review.DocumentSHA256, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	return plan, approval, clock
}
func TestDeploymentApprovalPreservesExactConsentWithoutReadiness(t *testing.T) {
	plan, approval, clock := deploymentApprovalFixture(t)
	parsed, err := ParseDeploymentApproval(approval.JSON())
	if err != nil || !parsed.ValidAt(clock.Now()) {
		t.Fatal("approval round trip", err)
	}
	review, _ := plan.Review(clock.Now())
	if review.ApprovalReady || len(review.Blockers) == 0 || string(parsed.PlanJSON()) != string(plan.JSON()) {
		t.Fatal("consent changed readiness or plan")
	}
	raw := parsed.JSON()
	raw[0] = '!'
	if !parsed.ValidAt(clock.Now()) {
		t.Fatal("caller changed consent")
	}
	for _, fault := range []string{"account", "project", "hash", "operation", "expired evidence", "future", "zero"} {
		t.Run(fault, func(t *testing.T) {
			account, project, hash, operation, at := review.Account, review.Project, review.DocumentSHA256, approval.record.OperationID, clock.Now()
			switch fault {
			case "account":
				account = "foreign@example.invalid"
			case "project":
				project = "foreign-project"
			case "hash":
				hash = strings.Repeat("f", 64)
			case "operation":
				operation = "invalid"
			case "expired evidence":
				at = review.EvidenceExpiresAt
			case "future":
				at = at.Add(-time.Second)
			case "zero":
				at = time.Time{}
			}
			if _, err := PrepareDeploymentApproval(plan, operation, account, project, hash, at); err == nil {
				t.Fatal("invalid consent accepted")
			}
		})
	}
	for _, fault := range []string{"scope", "plan", "deadline", "hash", "unknown", "duplicate", "trailing"} {
		t.Run(fault, func(t *testing.T) {
			r := approval.record
			switch fault {
			case "scope":
				r.Project = "foreign-project"
			case "plan":
				r.Plan = json.RawMessage(`{}`)
			case "deadline":
				r.ValidUntil = r.ValidUntil.Add(time.Second)
			case "hash":
				r.ApprovalSHA256 = strings.Repeat("f", 64)
			}
			raw, _ := json.Marshal(r)
			switch fault {
			case "unknown":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "duplicate":
				raw = append([]byte(`{"schema":"DeploymentApprovalV1",`), raw[1:]...)
			case "trailing":
				raw = append(raw, '\n')
			}
			if _, err := ParseDeploymentApproval(raw); err == nil {
				t.Fatal("altered consent accepted")
			}
		})
	}
	if approval.ValidAt(approval.ValidUntil()) || approval.ValidAt(clock.Now().Add(-time.Second)) {
		t.Fatal("approval accepted outside fixed window")
	}
	if _, err := ParseDeploymentApproval(approval.JSON()); err != nil {
		t.Fatal("historical parsing rejected", err)
	}
}

type deploymentAdmissionProbe struct {
	clock *coordinatorClock
	fault string
	calls int
}

func (p *deploymentAdmissionProbe) RevalidateDeploymentOwnership(ctx context.Context, a DeploymentApproval) ([]byte, time.Time, error) {
	p.calls++
	if ctx.Err() != nil || !a.ValidAt(p.clock.Now()) {
		return nil, time.Time{}, errors.New("invalid context")
	}
	if p.fault == "denied" {
		return nil, time.Time{}, errors.New("SYNTHETIC_SECRET_DENIAL")
	}
	until := p.clock.Now().Add(time.Minute)
	if strings.HasPrefix(p.fault, "admission expiry") {
		until = p.clock.Now().Add(time.Second)
	}
	if p.fault == "malformed receipt" {
		return []byte(`{`), until, nil
	}
	if p.fault == "missing deadline" {
		until = time.Time{}
	}
	if p.fault == "expired" {
		until = p.clock.Now()
	}
	if p.fault == "backward" {
		p.clock.Advance(-time.Second)
	}
	return []byte(`{"schema":"SyntheticAdmissionV1"}`), until, nil
}
func TestApprovedDeploymentAcquisitionRequiresConsentAndFreshAdmission(t *testing.T) {
	for _, fault := range []string{"none", "wrong holder", "missing approval", "denied", "expired", "backward", "duplicate attempt", "changed after write", "admission expiry before write", "admission expiry after write", "missing gate", "malformed receipt", "missing deadline", "canceled before", "canceled after write"} {
		t.Run(fault, func(t *testing.T) {
			_, approval, clock := deploymentApprovalFixture(t)
			clock.Advance(time.Second)
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), approval.record.Environment)
			if err != nil {
				t.Fatal(err)
			}
			probe := &deploymentLockProbe{EnvironmentLockStore: store}
			gate := &deploymentAdmissionProbe{clock: clock, fault: fault}
			holder := fixtureHolderV2()
			holder.Account = approval.record.Account
			o := DeploymentAcquisitionOptions{Context: context.Background(), Approval: approval, Holder: holder, Directory: fixtureStateDirectory(t), Store: probe, Revalidator: gate, CLIVersion: "v0.0.0-test"}
			switch fault {
			case "admission expiry before write":
				probe.EnvironmentLockStore = &delayedDeploymentRead{EnvironmentLockStore: store, clock: clock}
			case "admission expiry after write":
				probe.afterWrite = func(*BootstrapLockHandleV2) error { clock.Advance(2 * time.Second); return nil }
			case "wrong holder":
				o.Holder.Account = "foreign@example.invalid"
			case "missing approval":
				o.Approval = DeploymentApproval{}
			case "duplicate attempt":
				if err := writePrivateFileExclusive(filepath.Join(o.Directory.path, "deployment-approval-"+approval.record.OperationID+".json"), approval.JSON()); err != nil {
					t.Fatal(err)
				}
			case "changed after write":
				probe.afterWrite = func(*BootstrapLockHandleV2) error {
					return os.WriteFile(filepath.Join(o.Directory.path, "deployment-approval-"+approval.record.OperationID+".json"), []byte(`{}`), 0600)
				}
			}
			ctx, cancel := context.WithCancel(o.Context)
			defer cancel()
			o.Context = ctx
			switch fault {
			case "missing gate":
				o.Revalidator = nil
			case "canceled before":
				cancel()
			case "canceled after write":
				probe.afterWrite = func(*BootstrapLockHandleV2) error { cancel(); return nil }
			}
			ticker := &controllableTicker{ticks: make(chan time.Time), stopped: make(chan struct{})}
			manager, err := acquireApprovedDeploymentOwnership(o, clock.Now, ticker)
			if manager != nil {
				defer stopDeploymentManager(t, manager)
			}
			if fault == "none" {
				if err != nil || manager == nil || probe.creates != 1 {
					t.Fatal("approved acquisition failed", err)
				}
				clock.Advance(time.Second)
				owner, err := bindDeploymentOwnership(context.Background(), manager, approval.Scope(), clock.Now)
				if err != nil || owner == nil {
					t.Fatal("approved owner not usable", err)
				}
				snapshot, err := store.ReadExact(context.Background())
				if err != nil || snapshot.Record.PlanDocumentSHA256 != approval.record.PlanDocumentSHA256 || !snapshot.Record.AuthorizationValidUntil.Equal(approval.ValidUntil()) {
					t.Fatal("approval lineage or deadline lost", err)
				}
			} else {
				if err == nil || manager != nil {
					t.Fatal("invalid admission acquired")
				}
				expected := 0
				if fault == "changed after write" || fault == "admission expiry after write" || fault == "canceled after write" {
					expected = 1
				}
				if probe.creates != expected {
					t.Fatal("unexpected provider writes", probe.creates)
				}
				if expected == 1 {
					h, err := store.ReadExact(context.Background())
					if err != nil || h.Record.State != LockStateHeld {
						t.Fatal("ambiguous lock erased")
					}
				}
			}
		})
	}
}

type delayedDeploymentRead struct {
	EnvironmentLockStore
	clock *coordinatorClock
}

func (s *delayedDeploymentRead) ReadExact(ctx context.Context) (BootstrapLockHandleV2, error) {
	h, err := s.EnvironmentLockStore.ReadExact(ctx)
	s.clock.Advance(2 * time.Second)
	return h, err
}

// Provider details deliberately include sensitive-looking synthetic content.
// The public acquisition boundary must preserve bytes without displaying them.
type ambiguousDeploymentResponse struct{ raw []byte }

func (e *ambiguousDeploymentResponse) Error() string            { return "SYNTHETIC_PROVIDER_DETAIL" }
func (e *ambiguousDeploymentResponse) OriginalResponse() []byte { return e.raw }

func TestApprovedDeploymentAcquisitionPreservesOriginalResponse(t *testing.T) {
	for _, previous := range []string{"absent", "released"} {
		t.Run(previous, func(t *testing.T) {
			_, approval, clock := deploymentApprovalFixture(t)
			clock.Advance(time.Second)
			store, err := NewEnvironmentLockStore(NewMemoryControlStoreWithClock(clock.Now), approval.record.Environment)
			if err != nil {
				t.Fatal(err)
			}
			if previous == "released" {
				r := fixtureHeldLockV2(t)
				r.Project, r.Environment = approval.Scope().Project, approval.Scope().Environment
				r, _, err = SealLockRecordV2(r)
				if err != nil {
					t.Fatal(err)
				}
				h, err := store.CreateHeld(context.Background(), r)
				if err != nil {
					t.Fatal(err)
				}
				released, err := ReleasedLockRecordV2(h.Record, r.CLIVersion)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := store.CompareAndSwap(context.Background(), h.Descriptor.Generation, released); err != nil {
					t.Fatal(err)
				}
			}
			original := []byte(`{"synthetic":"SYNTHETIC_RESPONSE_DETAIL","partial":true}`)
			providerErr := &ambiguousDeploymentResponse{bytes.Clone(original)}
			probe := &deploymentLockProbe{EnvironmentLockStore: store, afterWrite: func(*BootstrapLockHandleV2) error { return fmt.Errorf("SYNTHETIC_OUTER_DETAIL: %w", providerErr) }}
			holder := fixtureHolderV2()
			holder.Account = approval.Scope().Account
			options := DeploymentAcquisitionOptions{Context: context.Background(), Approval: approval, Holder: holder, Directory: fixtureStateDirectory(t), Store: probe, Revalidator: &deploymentAdmissionProbe{clock: clock}, CLIVersion: "v0.0.0-test"}
			manager, err := acquireApprovedDeploymentOwnership(options, clock.Now, nil)
			if manager != nil {
				stopDeploymentManager(t, manager)
				t.Fatal("ambiguous acquisition started actor")
			}
			var evidence interface{ OriginalResponse() []byte }
			if err == nil || !errors.As(err, &evidence) || !bytes.Equal(evidence.OriginalResponse(), original) {
				t.Fatal("original provider response lost", err)
			}
			if !errors.Is(err, ErrInvalidBootstrapRecord) {
				t.Fatal("lost safe failure classification")
			}
			for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
				if fmt.Sprintf(format, err) != err.Error() {
					t.Fatal("debug formatting exposed private fields")
				}
			}
			for current := err; current != nil; current = errors.Unwrap(current) {
				if strings.Contains(fmt.Sprintf("%v %+v %#v", current, current, current), "SYNTHETIC_") {
					t.Fatal("provider evidence exposed in diagnostic")
				}
			}
			providerErr.raw[0] = '!'
			copy := evidence.OriginalResponse()
			copy[0] = '!'
			if !bytes.Equal(evidence.OriginalResponse(), original) {
				t.Fatal("failure evidence was mutable")
			}
			h, readErr := store.ReadExact(context.Background())
			if readErr != nil || h.Record.State != LockStateHeld {
				t.Fatal("ambiguous ownership was released")
			}
			before := probe.creates + probe.swaps
			if manager, retryErr := acquireApprovedDeploymentOwnership(options, clock.Now, nil); retryErr == nil || manager != nil || probe.creates+probe.swaps != before {
				t.Fatal("ambiguous acquisition retried")
			}
		})
	}
}

func BenchmarkDeploymentApprovalValidAt(b *testing.B) {
	_, approval, clock := deploymentApprovalFixture(b)
	at := clock.Now()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !approval.ValidAt(at) {
			b.Fatal("valid approval refused")
		}
	}
}

func TestDeploymentApprovalValidationSealCannotBlessChangedConsent(t *testing.T) {
	_, original, clock := deploymentApprovalFixture(t)
	for _, fault := range []string{"none", "no seal", "record scope", "record deadline", "record plan", "document bytes", "matching changed record and document", "borrowed seal", "before approval", "at expiry"} {
		t.Run(fault, func(t *testing.T) {
			a, err := ParseDeploymentApproval(original.JSON())
			if err != nil {
				t.Fatal(err)
			}
			at := clock.Now()
			switch fault {
			case "no seal":
				a = DeploymentApproval{record: a.record, document: a.document}
			case "record scope":
				a.record.Account = "other@example.invalid"
			case "record deadline":
				a.record.ValidUntil = a.record.ValidUntil.Add(time.Second)
			case "record plan":
				a.record.Plan[0] = '!'
			case "document bytes":
				a.document[0] = '!'
			case "matching changed record and document":
				a.record.Project = "other-project"
				a.document, err = json.Marshal(a.record)
				if err != nil {
					t.Fatal(err)
				}
			case "borrowed seal":
				plan, parseErr := provision.Parse(a.PlanJSON())
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				other, prepareErr := PrepareDeploymentApproval(plan, "op-2222222222222222", a.record.Account, a.record.Project, a.record.PlanDocumentSHA256, at)
				if prepareErr != nil {
					t.Fatal(prepareErr)
				}
				a.validatedSHA256 = other.validatedSHA256
			case "before approval":
				at = a.record.ApprovedAt.Add(-time.Nanosecond)
			case "at expiry":
				at = a.ValidUntil()
			}
			if a.ValidAt(at) != (fault == "none") {
				t.Fatal("changed, unvalidated or expired consent accepted", fault)
			}
			if !original.ValidAt(clock.Now()) {
				t.Fatal("detached imported approval mutated original")
			}
		})
	}
	exposed := original.PlanJSON()
	exposed[0] = '!'
	if !original.ValidAt(clock.Now()) {
		t.Fatal("public plan bytes changed sealed approval")
	}
}

func TestDeploymentReviewedPlanPreservesExactValidatedConsent(t *testing.T) {
	_, original, clock := deploymentApprovalFixture(t)
	for _, fault := range []string{"none", "missing plan", "changed plan bytes", "changed record", "missing seal"} {
		t.Run(fault, func(t *testing.T) {
			a, err := ParseDeploymentApproval(original.JSON())
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "missing plan":
				a.reviewedPlan = provision.Plan{}
			case "changed plan bytes":
				a.record.Plan[0] = '!'
			case "changed record":
				a.record.Project = "foreign-project"
			case "missing seal":
				a.validatedSHA256 = [sha256.Size]byte{}

			}
			plan, err := a.ReviewedPlan()
			if (err == nil) != (fault == "none") {
				t.Fatal("changed reviewed plan admitted", err)
			}
			if fault == "none" {
				if !bytes.Equal(plan.JSON(), a.PlanJSON()) {
					t.Fatal("different reviewed bytes")
				}
				exported := plan.JSON()
				exported[0] = '!'
				if _, err := a.ReviewedPlan(); err != nil || !a.ValidAt(clock.Now()) {
					t.Fatal("caller changed approval", err)
				}
				// Historical review data remains readable, but it cannot extend consent.
				if a.ValidAt(a.ValidUntil()) {
					t.Fatal("expired consent became current")
				}
			}
			if !original.ValidAt(clock.Now()) {
				t.Fatal("import changed original")
			}
		})
	}
}
