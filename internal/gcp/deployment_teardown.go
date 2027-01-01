// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// teardownOperations isolates provider effects so ordering, identity,
// single-dispatch and absence rules are testable without GCP.
type teardownOperations struct {
	now   func() time.Time
	wait  func(context.Context, time.Duration) error
	stage func(string)
	read  func(teardownTarget) (teardownObservation, error)
	// remove proves current ownership, records intent, dispatches the single
	// deletion or reviewed protection change and records its raw result. It never retries.
	remove func(step string, target teardownTarget) ([]byte, error)
	record func(kind string, value any) error
}

// TeardownOutcome is the verified end state of one reviewed resource.
type TeardownOutcome struct {
	Step  string `json:"step"`
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	State string `json:"state"`
}

const (
	teardownPoll       = 5 * time.Second
	teardownOperationT = 10 * time.Minute
	teardownAbsenceT   = 5 * time.Minute
)

// runTeardown deletes every reviewed resource in dependency order. A resource
// already absent is verified absent twice and recorded; a present resource
// must match its recorded identity exactly, is deleted once with a fresh
// precondition and must then be observed absent twice. Any foreign identity,
// failed dispatch or unconfirmed absence stops the teardown. A separately
// reviewed protection change must be verified before deleting a protected VM.
func runTeardown(ctx context.Context, ops teardownOperations, review provision.TeardownReview) ([]TeardownOutcome, error) {
	base := teardownTarget{Account: review.Account, Project: review.Project}
	var outcomes []TeardownOutcome
	for _, r := range review.Resources {
		if ctx.Err() != nil {
			return outcomes, teardownStep(r.Step + " > context ended")
		}
		ops.stage(r.Step)
		state, err := teardownResource(ctx, ops, base, r, review.Resources)
		if err != nil {
			return outcomes, teardownRefusal(r.Step, err)
		}
		outcomes = append(outcomes, TeardownOutcome{Step: r.Step, Kind: r.Kind, Name: r.Name, State: state})
	}
	return outcomes, nil
}

func teardownReadTarget(base teardownTarget, r provision.TeardownResource) (teardownTarget, error) {
	t := base
	t.Kind, t.Name = r.Kind, r.Name
	switch r.Kind {
	case "compute-firewall-application", "compute-firewall-admin":
		t.Kind, t.Name = "compute-firewall", r.ID
	case "compute-network", "compute-address", "compute-router", "compute-subnetwork", "compute-instance", "compute-disk":
		t.Name, t.Scope = r.ID, r.Location
	case "compute-instance-protection":
		t.Kind, t.Name, t.Scope = "compute-instance", r.ID, r.Location
	case "service-account":
		t.Name = r.ID
	case "project-binding":
		t.Kind, t.Name = "project-policy", base.Project

	}
	if !t.validRead() {
		return teardownTarget{}, errTeardown
	}
	return t, nil
}

// teardownCurrent reports whether the observed resource is the recorded
// incarnation, and returns the fresh precondition fields for deletion. Any
// other identity at the recorded name refuses.
type teardownCurrent struct {
	present              bool
	protected            bool
	etag, metageneration string
	policy               json.RawMessage
}

func teardownIdentify(r provision.TeardownResource, o teardownObservation) (teardownCurrent, error) {
	if !o.Exists {
		return teardownCurrent{}, nil
	}
	var v struct {
		DeletionProtection *bool  `json:"deletionProtection"`
		Created            string `json:"creationTimestamp"`
		Zone               string `json:"zone"`
		Disks              []struct {
			AutoDelete *bool `json:"autoDelete"`
		} `json:"disks"`
		ID             string            `json:"id"`
		Name           string            `json:"name"`
		UniqueID       string            `json:"uniqueId"`
		Email          string            `json:"email"`
		Deleted        bool              `json:"deleted"`
		Etag           string            `json:"etag"`
		CreateTime     string            `json:"createTime"`
		Generation     json.Number       `json:"generation"`
		Metageneration json.Number       `json:"metageneration"`
		Type           string            `json:"type"`
		Status         string            `json:"status"`
		CreationTime   string            `json:"creationTime"`
		Bindings       []json.RawMessage `json:"bindings"`
		Version        int               `json:"version"`
	}
	if json.Unmarshal(o.Resource, &v) != nil {
		return teardownCurrent{}, errTeardown
	}
	c := teardownCurrent{present: true, etag: v.Etag, metageneration: v.Metageneration.String()}
	same := false
	switch r.Kind {
	case "compute-firewall-application", "compute-firewall-admin", "compute-network", "compute-address", "compute-router", "compute-subnetwork":
		same = v.ID == r.ID && v.Name == r.Name
	case "compute-disk":
		same = v.ID == r.ID && v.Name == r.Name && teardownSameTime(v.Created, r.Created) && strings.HasSuffix(v.Zone, "/zones/"+r.Location)
	case "compute-instance-protection", "compute-instance":
		same = v.ID == r.ID && v.Name == r.Name && teardownSameTime(v.Created, r.Created) && strings.HasSuffix(v.Zone, "/zones/"+r.Location) && v.DeletionProtection != nil && v.Disks != nil
		if !same {
			return teardownCurrent{}, errTeardown
		}
		c.protected = *v.DeletionProtection
		for _, disk := range v.Disks {
			if disk.AutoDelete == nil || *disk.AutoDelete {
				return teardownCurrent{}, errTeardown
			}
		}
	case "service-account":
		same = v.UniqueID == r.ID && v.Email == r.Name
	case "iam-role":
		if v.Name == r.Name && v.Deleted {
			return teardownCurrent{}, nil
		}
		same = v.Name == r.Name
	case "secret":
		same = teardownSameSecret(v.Name, r.Name) && teardownSameTime(v.CreateTime, r.ID)
	case "alert-policy", "alert-channel":
		same = v.Name == r.Name
	case "metric-descriptor":
		same = v.Type == r.ID
	case "bucket":
		same = v.Name == r.Name && v.Generation.String() == r.ID
	case "transfer-job":
		if v.Name == r.Name && v.Status == "DELETED" {
			return teardownCurrent{}, nil
		}
		same = v.Name == r.Name && teardownSameTime(v.CreationTime, r.ID)
	case "project-binding":
		updated, found, err := teardownWithoutMember(o.Resource, r.Name, r.ID)
		if err != nil || !teardownPolicyVersion(v.Version, v.Bindings) || v.Etag == "" {
			return teardownCurrent{}, errTeardown
		}
		if !found {
			return teardownCurrent{}, nil
		}
		c.policy = updated
		same = true
	}
	if !same {
		return teardownCurrent{}, errTeardown
	}
	return c, nil
}

// teardownPolicyVersion accepts the version that Google returns for a policy
// with these bindings. It is 3 while any binding has a condition. Once the
// last one is gone it is 1, although version 3 was requested and written: a
// new project has no other conditional binding (live, 1 January 2027).
func teardownPolicyVersion(version int, bindings []json.RawMessage) bool {
	if version == 3 {
		return true
	}
	for _, raw := range bindings {
		var binding struct {
			Condition json.RawMessage `json:"condition"`
		}
		if json.Unmarshal(raw, &binding) != nil || len(binding.Condition) != 0 {
			return false
		}
	}
	return version == 1
}

func teardownSameSecret(observed, recorded string) bool {
	_, a, okA := strings.Cut(observed, "/secrets/")
	_, b, okB := strings.Cut(recorded, "/secrets/")
	return okA && okB && a == b
}

func teardownSameTime(observed, recorded string) bool {
	a, errA := time.Parse(time.RFC3339Nano, observed)
	b, errB := time.Parse(time.RFC3339Nano, recorded)
	return errA == nil && errB == nil && a.Equal(b)
}

// teardownWithoutMember returns the complete policy with exactly one member
// removed from the bindings of one role, dropping a binding left empty. The
// etag and every other binding are kept, so the write fails on any race.
func teardownWithoutMember(raw []byte, role, member string) (json.RawMessage, bool, error) {
	var policy map[string]any
	if json.Unmarshal(raw, &policy) != nil {
		return nil, false, errTeardown
	}
	bindings, _ := policy["bindings"].([]any)
	found := false
	kept := []any{}
	for _, entry := range bindings {
		binding, ok := entry.(map[string]any)
		if !ok {
			return nil, false, errTeardown
		}
		members, _ := binding["members"].([]any)
		if binding["role"] == role && slices.Contains(members, any(member)) {
			found = true
			remaining := slices.DeleteFunc(slices.Clone(members), func(m any) bool { return m == member })
			if len(remaining) == 0 {
				continue
			}
			binding["members"] = remaining
		}
		kept = append(kept, binding)
	}
	policy["bindings"] = kept
	policy["version"] = 3 // What a write must ask for, whatever the read returned.
	updated, err := json.Marshal(policy)
	return updated, found, err
}

func teardownDeleteTarget(read teardownTarget, r provision.TeardownResource, c teardownCurrent) (teardownTarget, error) {
	t := read
	if r.Kind == "compute-instance-protection" {
		t.Kind = r.Kind
	}
	switch t.Kind {
	case "compute-firewall", "compute-network", "compute-address", "compute-router", "compute-subnetwork", "compute-instance-protection", "compute-instance", "compute-disk":
		id, err := newMonitoringRequestID()
		if err != nil {
			return teardownTarget{}, errTeardown
		}
		t.RequestID = id
	case "project-policy":
		t.Kind, t.Body = "project-binding", c.policy
	case "secret", "iam-role":
		t.Etag = c.etag
	case "bucket":
		t.Metageneration = c.metageneration
	}
	if !t.validDelete() {
		return teardownTarget{}, errTeardown
	}
	return t, nil
}

// teardownBucketContents is a bucket whose objects are deleted while the
// bucket is kept: apply requires a project guard that denies bucket deletion
// to every principal, so a temporary bucket (the restore copy) can be emptied
// but never removed. Its outcome is "emptied-retained".
const teardownBucketContents = "bucket-contents"

// teardownAccountSettleT bounds the re-reads of an account that IAM refuses
// to read by ID while the project list already shows it.
const teardownAccountSettleT = 2 * time.Minute

// teardownSettleRead repeats only a read refused while the account is still
// listed (errTeardownAccountListed), every teardownPoll until
// teardownAccountSettleT has passed. A just-created account is listed before
// IAM answers a read of it by ID: live attempt 162 (17 Dec 2026) created its
// restore account at 05:47:27, and both the creation readback and the
// cleanup's first read were refused while the account was listed. A listed
// account is never taken as absent; any answer or other error is returned as
// it is.
func teardownSettleRead(ctx context.Context, now func() time.Time, wait func(context.Context, time.Duration) error, read func(teardownTarget) (teardownObservation, error), target teardownTarget) (teardownObservation, error) {
	o, err := read(target)
	if !errors.Is(err, errTeardownAccountListed) || now == nil || wait == nil {
		return o, err
	}
	// The attempt count also bounds the loop when the clock does not advance.
	deadline := now().Add(teardownAccountSettleT)
	for i := 0; i < int(teardownAccountSettleT/teardownPoll) && errors.Is(err, errTeardownAccountListed) && now().Add(teardownPoll).Before(deadline); i++ {
		if wait(ctx, teardownPoll) != nil {
			return o, err
		}
		o, err = read(target)
	}
	return o, err
}

func teardownResource(ctx context.Context, ops teardownOperations, base teardownTarget, r provision.TeardownResource, resources []provision.TeardownResource) (string, error) {
	retain := r.Kind == teardownBucketContents
	if retain {
		r.Kind = "bucket"
	}
	read, err := teardownReadTarget(base, r)
	if err != nil {
		return "", teardownStep("read target")
	}
	// observe names its refusal: the provider read, the attached disks or
	// the recorded identity.
	observe := func(stage string) (teardownCurrent, error) {
		var o teardownObservation
		var err error
		if stage == "absence" {
			o, err = ops.read(read)
		} else {
			o, err = teardownSettleRead(ctx, ops.now, ops.wait, ops.read, read)
		}
		if err != nil && stage == "absence" && errors.Is(err, errTeardownAccountListed) {
			// The account list lags a deletion: not yet absent, keep waiting.
			return teardownCurrent{present: true}, nil
		}
		if err != nil {
			return teardownCurrent{}, teardownStep(stage + " > provider read")
		}
		if o.Exists && (r.Kind == "compute-instance" || r.Kind == "compute-instance-protection") {
			if err := teardownInstanceDisks(ops.read, base, r, resources, o.Resource); err != nil {
				return teardownCurrent{}, teardownStep(stage + " > attached disks")
			}
		}
		current, err := teardownIdentify(r, o)
		if err != nil {
			return teardownCurrent{}, teardownStep(stage + " > recorded identity")
		}
		return current, nil
	}
	current, err := observe("first read")
	if err != nil {
		return "", err
	}
	if !current.present {
		again, err := observe("absence recheck")
		if err != nil {
			return "", err
		}
		if again.present {
			return "", teardownStep("absence recheck > reappeared")
		}
		if ops.record(r.Step+"-absent", struct {
			Schema   string
			Resource provision.TeardownResource
		}{"DeploymentTeardownAbsentV1", r}) != nil {
			return "", teardownStep("absence record")
		}
		return "absent", nil
	}
	if r.Kind == "compute-instance" && current.protected {
		return "", teardownStep("deletion protection still enabled")
	}
	if r.Kind == "compute-instance-protection" && !current.protected {
		again, err := observe("protection recheck")
		if err != nil {
			return "", err
		}
		if !again.present || again.protected {
			return "", teardownStep("protection recheck > changed")
		}
		if ops.record(r.Step+"-already-disabled", struct {
			Schema   string
			Resource provision.TeardownResource
		}{"DeploymentTeardownProtectionAlreadyDisabledV1", r}) != nil {
			return "", teardownStep("protection record")
		}
		return "already-disabled", nil
	}
	if r.Kind == "bucket" {
		if err := teardownBucketObjects(ctx, ops, base, r); err != nil {
			return "", teardownStep("bucket objects")
		}
		if current, err = observe("bucket recheck"); err != nil {
			return "", err
		}
		if !current.present {
			return "", teardownStep("bucket recheck > absent")
		}
		if retain {
			if ops.record(r.Step+"-emptied", struct {
				Schema   string
				Resource provision.TeardownResource
			}{"DeploymentTeardownBucketEmptiedV1", r}) != nil {
				return "", teardownStep("emptied record")
			}
			return "emptied-retained", nil
		}
	}
	target, err := teardownDeleteTarget(read, r, current)
	if err != nil {
		return "", teardownStep("delete target")
	}
	raw, err := ops.remove(r.Step, target)
	if err != nil {
		return "", teardownRefusal("dispatch", err)
	}
	if _, compute := teardownComputeScope[target.Kind]; compute {
		if err := teardownComputeOperation(ctx, ops, base, target, raw); err != nil {
			return "", teardownRefusal("operation", err)
		}
	}
	if r.Kind == "compute-instance-protection" {
		for i := 0; i < 2; i++ {
			again, err := observe("protection verification")
			if err != nil {
				return "", err
			}
			if !again.present || again.protected {
				return "", teardownStep("protection verification > not disabled")
			}
		}
		if ops.record(r.Step+"-verified", struct {
			Schema   string
			Resource provision.TeardownResource
			Response json.RawMessage
		}{"DeploymentTeardownProtectionDisabledV1", r, json.RawMessage(validJSONOrNull(raw))}) != nil {
			return "", teardownStep("verified record")
		}
		return "protection-disabled", nil
	}
	// Some deletions complete asynchronously; require two consecutive absent
	// observations within a bounded window.
	deadline := ops.now().Add(teardownAbsenceT)
	absent := 0
	for absent < 2 {
		current, err := observe("absence")
		switch {
		case err != nil:
			return "", err
		case !current.present:
			absent++
			continue
		}
		absent = 0
		if !ops.now().Add(teardownPoll).Before(deadline) {
			return "", teardownStep("absence > still present at deadline")
		}
		if ops.wait(ctx, teardownPoll) != nil {
			return "", teardownStep("absence > wait ended")
		}
	}
	if ops.record(r.Step+"-verified", struct {
		Schema   string
		Resource provision.TeardownResource
		Response json.RawMessage
	}{"DeploymentTeardownVerifiedV1", r, json.RawMessage(validJSONOrNull(raw))}) != nil {
		return "", teardownStep("verified record")
	}
	return "deleted", nil
}

// teardownComputeOperation waits for the original deletion operation.
func teardownComputeOperation(ctx context.Context, ops teardownOperations, base teardownTarget, deleted teardownTarget, raw []byte) error {
	var operation struct {
		Name     string `json:"name"`
		TargetID string `json:"targetId"`
	}
	if json.Unmarshal(raw, &operation) != nil || operation.Name == "" || operation.TargetID != deleted.Name || !teardownProtectionOperationMatches(deleted, raw) {
		return teardownStep("dispatch response")
	}
	t := base
	t.Kind, t.Name = "compute-operation", operation.Name
	t.ScopeKind, t.Scope = teardownComputeScope[deleted.Kind], deleted.Scope
	deadline := ops.now().Add(teardownOperationT)
	for {
		o, err := ops.read(t)
		var op struct {
			Name   string          `json:"name"`
			Status string          `json:"status"`
			Error  json.RawMessage `json:"error"`
		}
		switch {
		case err != nil:
			return teardownStep("provider read")
		case !o.Exists || json.Unmarshal(o.Resource, &op) != nil || op.Name != operation.Name || !teardownProtectionOperationMatches(deleted, o.Resource):
			return teardownStep("foreign or missing operation")
		case len(op.Error) != 0 && !bytes.Equal(op.Error, []byte("null")):
			return teardownStep("provider error")
		case op.Status == "DONE":
			return nil
		case !ops.now().Add(teardownPoll).Before(deadline):
			return teardownStep("not done at deadline")
		case ops.wait(ctx, teardownPoll) != nil:
			return teardownStep("wait ended")
		}
	}
}

// Protection changes must remain bound to the original dispatch at every poll.
func teardownProtectionOperationMatches(target teardownTarget, raw []byte) bool {
	if target.Kind != "compute-instance-protection" {
		return true
	}
	var op struct {
		TargetID          string          `json:"targetId"`
		ClientOperationID string          `json:"clientOperationId"`
		User              string          `json:"user"`
		Zone              string          `json:"zone"`
		Status            string          `json:"status"`
		Error             json.RawMessage `json:"error"`
	}
	if json.Unmarshal(raw, &op) != nil || (len(op.Error) != 0 && !bytes.Equal(op.Error, []byte("null"))) {
		return false
	}
	return op.TargetID == target.Name && op.ClientOperationID == target.RequestID && op.User == target.Account &&
		teardownComputePath(op.Zone) == "projects/"+target.Project+"/zones/"+target.Scope &&
		slices.Contains([]string{"PENDING", "RUNNING", "DONE"}, op.Status)
}

// teardownBucketObjects removes every live and noncurrent object generation
// of one recorded bucket, each by its exact generation, then requires the
// listing to be empty. Soft-deleted objects remain billed until expiry.
func teardownBucketObjects(ctx context.Context, ops teardownOperations, base teardownTarget, r provision.TeardownResource) error {
	list := base
	list.Kind, list.Name = "objects", r.Name
	o, err := ops.read(list)
	var listing struct {
		Objects []struct {
			Name       string      `json:"name"`
			Generation json.Number `json:"generation"`
		} `json:"objects"`
	}
	if err != nil || !o.Exists || json.Unmarshal(o.Resource, &listing) != nil {
		return errTeardown
	}
	if ops.record(r.Step+"-objects", struct {
		Schema  string
		Bucket  string
		Objects json.RawMessage
	}{"DeploymentTeardownObjectsV1", r.Name, o.Resource}) != nil {
		return errTeardown
	}
	for i, object := range listing.Objects {
		if ctx.Err() != nil {
			return errTeardown
		}
		t := base
		t.Kind, t.Bucket, t.Name, t.Generation = "object", r.Name, object.Name, object.Generation.String()
		if !t.validDelete() {
			return errTeardown
		}
		if _, err := ops.remove(fmt.Sprintf("%s-object-%05d", r.Step, i+1), t); err != nil {
			return errTeardown
		}
	}
	o, err = ops.read(list)
	if err != nil || !o.Exists || json.Unmarshal(o.Resource, &listing) != nil || len(listing.Objects) != 0 {
		return errTeardown
	}
	return nil
}

func validTeardownOutcomeState(outcome TeardownOutcome) bool {
	if outcome.State == "absent" {
		return true
	}
	if outcome.Kind == "compute-instance-protection" {
		return outcome.State == "protection-disabled" || outcome.State == "already-disabled"
	}
	if outcome.Kind == teardownBucketContents {
		return outcome.State == "emptied-retained"
	}
	return outcome.State == "deleted"
}
