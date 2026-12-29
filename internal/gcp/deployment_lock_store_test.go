// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestDeploymentLockWriteFailureFormattingKeepsProviderEvidencePrivate(t *testing.T) {
	raw := []byte(`{"unexpectedProviderField":"synthetic-sensitive-response"}`)
	failure := &deploymentLockWriteFailure{response: bytes.Clone(raw)}
	for _, format := range []string{"%s", "%v", "%+v", "%#v", "%q", "%x", "%X"} {
		t.Run(format, func(t *testing.T) {
			if got := fmt.Sprintf(format, failure); got != errDeploymentLockInsert.Error() {
				t.Fatal("failure formatting must contain only the sanitized diagnostic")
			}
		})
	}
	if !errors.Is(failure, errDeploymentLockInsert) || !bytes.Equal(failure.OriginalResponse(), raw) {
		t.Fatal("sanitization lost typed failure or original evidence")
	}
	returned := failure.OriginalResponse()
	returned[0] = '!'
	if !bytes.Equal(failure.OriginalResponse(), raw) {
		t.Fatal("caller modified retained evidence")
	}
}

type syntheticDeploymentLockGate struct {
	access             deploymentControlAccess
	deny, allowRelease bool
	calls              int
	afterRead          func()
	// during sees the revalidation context, as a provider read would.
	during func(context.Context)
}

func (g *syntheticDeploymentLockGate) RevalidateLockStore(ctx context.Context, _ control.DeploymentApproval, owned *control.BootstrapLockHandleV2, next *control.LockRecordV2) (deploymentControlAccess, []byte, time.Time, error) {
	g.calls++
	if g.during != nil {
		g.during(ctx)
	}
	if g.afterRead != nil {
		g.afterRead()
	}
	if g.deny || (next != nil && next.State == control.LockStateReleased && (!g.allowRelease || owned == nil)) {
		return deploymentControlAccess{}, nil, time.Time{}, errors.New("synthetic gate rejection")
	}
	return g.access, []byte(`{"schema":"SyntheticAdmissionOnly"}`), g.access.validUntil, nil
}

func approvedStoreRecord(t *testing.T, a control.DeploymentApproval, now time.Time) control.LockRecordV2 {
	t.Helper()
	target := deploymentLockInsertTargetFixture(t)
	r, err := control.ParseLockRecordV2(target.Content)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		WorkflowID      string `json:"workflowId"`
		PlanID          string `json:"planId"`
		PlanBytesSHA256 string `json:"planBytesSha256"`
		StepsSHA256     string `json:"stepsSha256"`
	}
	if json.Unmarshal(a.JSON(), &wire) != nil {
		t.Fatal("approval")
	}
	scope := a.Scope()
	r.WorkflowID = wire.WorkflowID
	r.Project = scope.Project
	r.Environment = scope.Environment
	r.OperationID = scope.OperationID
	r.PlanID = wire.PlanID
	r.PlanV1Hash = wire.PlanBytesSHA256
	r.PlanDocumentSHA256 = scope.PlanSHA256
	r.ContractHash = wire.StepsSHA256
	r.EnvelopeSHA256 = scope.EnvelopeSHA256
	r.EnvelopeBindingSHA256 = scope.EnvelopeSHA256
	r.Holder.Account = scope.Account
	r.Holder.Impersonated = ""
	acquired, heartbeat, lease, authorization := now, now, now.Add(control.EnvironmentLockLease), a.ValidUntil()
	r.AcquiredAt, r.HeartbeatAt, r.LeaseUntil, r.AuthorizationValidUntil = &acquired, &heartbeat, &lease, &authorization
	r.Client.HeartbeatSequence = 1
	r, _, err = control.SealLockRecordV2(r)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type deploymentStoreFixture struct {
	store                 *deploymentLockStore
	gate                  *syntheticDeploymentLockGate
	records               []control.LockRecordV2
	now                   *time.Time
	marker, sdk, metadata string
}

func newDeploymentStoreFixture(t *testing.T, absent bool, recordDelay ...time.Duration) deploymentStoreFixture {
	t.Helper()
	mode := "released"
	if absent {
		mode = "absent"
	}
	c, a, access, sdk := currentDeploymentLockFixture(t, mode)
	baseline, err := c.observeDeploymentLock(context.Background(), a, access)
	if err != nil {
		t.Fatal(err)
	}
	now := fixedClock()
	c.clock = func() time.Time { return now }
	recordAt := now
	if len(recordDelay) > 0 {
		recordAt = recordAt.Add(recordDelay[0])
	}
	record := approvedStoreRecord(t, a, recordAt)
	renewAt := recordAt.Add(time.Second)
	if len(recordDelay) > 1 {
		renewAt = recordAt.Add(recordDelay[1])
	}
	renewed, err := control.RenewLockRecordV2(record, renewAt, record.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	released, err := control.ReleasedLockRecordV2(renewed, record.CLIVersion)
	if err != nil {
		t.Fatal(err)
	}
	records := []control.LockRecordV2{record, renewed, released}
	guard := deletionGuardFixture(t)
	canonicalGuard, err := parseDeploymentDeletionGuard(guard.Original, guard, now)
	if err != nil {
		t.Fatal(err)
	}
	guard.Original = canonicalGuard
	access.guard, access.guardSHA256 = guard, backupHash(canonicalGuard)
	gate := &syntheticDeploymentLockGate{access: access}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := control.NewStateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := newDeploymentLockStore(c, a, directory, gate)
	if err != nil {
		t.Fatal(err)
	}
	name, err := control.LockObjectName(a.Scope().Environment)
	if err != nil {
		t.Fatal(err)
	}
	metadataPath := filepath.Join(dir, "provider-metadata")
	marker := filepath.Join(dir, "provider-writes")
	count := filepath.Join(dir, "provider-counter")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	metadata := func(content []byte, generation uint64, created time.Time) map[string]any {
		var sum [4]byte
		binary.BigEndian.PutUint32(sum[:], control.DescribeContent(content).CRC32C)
		return map[string]any{"bucket": access.original.Identity.Name, "name": name.String(), "generation": strconv.FormatUint(generation, 10), "metageneration": "1", "size": strconv.Itoa(len(content)), "crc32c_hash": base64.StdEncoding.EncodeToString(sum[:]), "timeCreated": created.Format(time.RFC3339Nano)}
	}
	encode := func(value any) []byte {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	initial := []byte("[]")
	if baseline.exists {
		initial = encode([]any{metadata(baseline.handle.Bytes, baseline.handle.Descriptor.Generation, baseline.handle.Descriptor.TimeCreated)})
	}
	if err := os.WriteFile(metadataPath, initial, 0600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" + lockFixtureIdentityScript("guard-valid", guard) + "if [ \"$4\" = " + quote(deploymentLockInsertProgram) + " ]; then\nn=0; if [ -f " + quote(count) + " ]; then n=$(cat " + quote(count) + "); fi\ncase \"$n\" in\n"
	for i, r := range records {
		content := encode(r)
		generation := uint64(125 + i)
		expected := generation - 1
		if i == 0 && absent {
			expected = 0
		}
		target := sdkDeploymentLockInsertTarget{Account: a.Scope().Account, Project: a.Scope().Project, Bucket: access.original.Identity.Name, Object: name.String(), ExpectedGeneration: expected, Content: content}
		request, err := target.requestJSON()
		if err != nil {
			t.Fatal(err)
		}
		createdAt := recordAt
		if i > 0 {
			createdAt = renewAt.Add(time.Duration(i-1) * time.Second)
		}
		wire := metadata(content, generation, createdAt)
		current := encode([]any{wire})
		wire["crc32c"] = wire["crc32c_hash"]
		delete(wire, "crc32c_hash")
		wire["contentType"] = "application/json"
		response := encode(wire)
		script += strconv.Itoa(i) + ") [ \"$6\" = " + quote(string(request)) + " ] || exit 87\nprintf '%s' " + quote(string(current)) + " > " + quote(metadataPath) + "\nprintf '%s' " + quote(strconv.Itoa(i+1)) + " > " + quote(count) + "\nprintf x >> " + quote(marker) + "\nprintf '%s' " + quote(string(response)) + ";;\n"
		pinned := objectURL(access.original.Identity.Name, name.String()) + "#" + strconv.FormatUint(generation, 10)
		scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(content), 0)
	}
	script += "*) exit 88;;\nesac\nelif [ \"$4\" = " + quote(sdkRecordReadProgram) + " ]; then cat " + quote(metadataPath) + "\nelse exit 89\nfi\n"
	if err := os.WriteFile(fixtureInterpreter(t, sdk), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	// The official clients read the same provider metadata and guard.
	if value, ok := lockFixtures.Load(sdk); ok {
		provider := value.(*lockFixtureProvider)
		provider.mu.Lock()
		provider.metadataFile, provider.guard, provider.mode = metadataPath, access.guard.Original, "guard-valid"
		provider.mu.Unlock()
	}
	return deploymentStoreFixture{store, gate, records, &now, marker, sdk, metadataPath}
}

func TestDeploymentLockStoreAcquiresRenewsAndReleasesThroughProviderPath(t *testing.T) {
	for _, absent := range []bool{false, true} {
		t.Run(strconv.FormatBool(absent), func(t *testing.T) {
			f := newDeploymentStoreFixture(t, absent)
			initial, err := f.store.ReadExact(context.Background())
			if absent {
				if !errors.Is(err, control.ErrObjectNotFound) {
					t.Fatal(err)
				}
			} else if err != nil || initial.Record.State != control.LockStateReleased {
				t.Fatal(err)
			}
			var held control.BootstrapLockHandleV2
			if absent {
				held, err = f.store.CreateHeld(context.Background(), f.records[0])
			} else {
				held, err = f.store.CompareAndSwap(context.Background(), 124, f.records[0])
			}
			if err != nil || held.Descriptor.Generation != 125 {
				t.Fatal("acquire", err)
			}
			*f.now = f.now.Add(time.Second)
			if _, err := f.store.CompareAndSwap(context.Background(), 124, f.records[1]); !errors.Is(err, control.ErrPreconditionFailed) {
				t.Fatal("stale generation", err)
			}
			renewed, err := f.store.CompareAndSwap(context.Background(), 125, f.records[1])
			if err != nil || renewed.Descriptor.Generation != 126 {
				t.Fatal("renew", err)
			}
			f.gate.allowRelease = true
			*f.now = f.now.Add(time.Second)
			released, err := f.store.CompareAndSwap(context.Background(), 126, f.records[2])
			if err != nil || released.Record.State != control.LockStateReleased || released.Descriptor.Generation != 127 {
				t.Fatal("release", err)
			}
			observed, err := f.store.ReadExact(context.Background())
			if err != nil || observed.Descriptor != released.Descriptor {
				t.Fatal("released readback", err)
			}
			calls, err := os.ReadFile(f.marker)
			if err != nil || string(calls) != "xxx" {
				t.Fatal("dispatch count", err)
			}
			files, err := filepath.Glob(filepath.Join(f.store.directory.Path(), "deployment-lock-*.admission.json"))
			if err != nil || len(files) != 3 {
				t.Fatal("admission journal", err)
			}
		})
	}
}

func TestDeploymentLockStoreRejectsUnapprovedRecordBeforeGate(t *testing.T) {
	f := newDeploymentStoreFixture(t, false)
	next := f.records[0]
	next.PlanV1Hash = strings.Repeat("f", 64)
	before := len(commandLog(t, f.sdk))
	if _, err := f.store.CompareAndSwap(context.Background(), 124, next); err == nil {
		t.Fatal("foreign plan admitted")
	}
	if f.gate.calls != 0 || len(commandLog(t, f.sdk)) != before {
		t.Fatal("invalid input reached provider")
	}
	if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
		t.Fatal("mutation dispatched")
	}
}

func TestDeploymentLockStoreAdmissionAndReleaseFailuresDoNotWrite(t *testing.T) {
	for _, mode := range []string{"admission", "release"} {
		t.Run(mode, func(t *testing.T) {
			f := newDeploymentStoreFixture(t, false)
			expected := uint64(124)
			next := f.records[0]
			if mode == "release" {
				if _, err := f.store.CompareAndSwap(context.Background(), 124, next); err != nil {
					t.Fatal(err)
				}
				expected = 125
				next, _ = control.ReleasedLockRecordV2(f.records[0], f.records[0].CLIVersion)
			} else {
				f.gate.deny = true
			}
			if _, err := f.store.CompareAndSwap(context.Background(), expected, next); err == nil {
				t.Fatal("missing admission accepted")
			}
			callsBefore := f.gate.calls
			f.gate.deny = false
			f.gate.allowRelease = true
			if _, err := f.store.CompareAndSwap(context.Background(), expected, next); err == nil {
				t.Fatal("failed store reused")
			}
			if f.gate.calls != callsBefore {
				t.Fatal("failed instance revalidated")
			}
			writes, _ := os.ReadFile(f.marker)
			want := ""
			if mode == "release" {
				want = "x"
			}
			if string(writes) != want {
				t.Fatal("unapproved write", string(writes))
			}
		})
	}
}

func TestDeploymentLockStorePreservesAmbiguousResponseAndNeverRedispatches(t *testing.T) {
	f := newDeploymentStoreFixture(t, false)
	interpreter := fixtureInterpreter(t, f.sdk)
	script, err := os.ReadFile(interpreter)
	if err != nil {
		t.Fatal(err)
	}
	script = []byte(strings.ReplaceAll(string(script), ";;\n", "\nexit 23;;\n"))
	if err := os.WriteFile(interpreter, script, 0700); err != nil {
		t.Fatal(err)
	}
	handle, err := f.store.CompareAndSwap(context.Background(), 124, f.records[0])
	var failure interface{ OriginalResponse() []byte }
	if err == nil || handle.Descriptor.Generation != 0 || !errors.As(err, &failure) {
		t.Fatal("ambiguous result lost", err)
	}
	// Over HTTP an ambiguous write is a failed exchange (here 503 after the
	// fixture's write): the original evidence is the closed failure diagnostic.
	original := failure.OriginalResponse()
	if !json.Valid(original) || !bytes.Contains(original, []byte(`"schema":"DeploymentObjectWriteFailureV1"`)) || !bytes.Contains(original, []byte(`"outcome":"unknown"`)) || strings.Contains(err.Error(), "125") {
		t.Fatal("response unavailable or leaked", string(original))
	}
	original[0] = '!'
	if !json.Valid(failure.OriginalResponse()) {
		t.Fatal("mutable failure evidence")
	}
	if _, err := f.store.CompareAndSwap(context.Background(), 124, f.records[0]); err == nil {
		t.Fatal("ambiguous store reused")
	}
	writes, _ := os.ReadFile(f.marker)
	if string(writes) != "x" {
		t.Fatal("redispatched", string(writes))
	}
}

func TestDeploymentLockStoreRejectsBucketReplacementAfterSuccessfulUpload(t *testing.T) {
	f := newDeploymentStoreFixture(t, false)
	key := "storage_buckets_describe_gs:__" + f.gate.access.original.Identity.Name
	raw, err := os.ReadFile(filepath.Join(f.sdk, "responses", key))
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(raw, &wire) != nil {
		t.Fatal("bucket fixture")
	}
	wire["generation"] = "1234567890123457"
	changed, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	scriptResponseSequence(t, f.sdk, key, string(raw), string(raw), string(changed))
	handle, err := f.store.CompareAndSwap(context.Background(), 124, f.records[0])
	var failure interface{ OriginalResponse() []byte }
	if err == nil || handle.Descriptor.Generation != 0 || !errors.As(err, &failure) || !json.Valid(failure.OriginalResponse()) {
		t.Fatal("bucket replacement admitted", err)
	}
	writes, _ := os.ReadFile(f.marker)
	if string(writes) != "x" {
		t.Fatal("incorrect dispatch count")
	}
	verified, err := filepath.Glob(filepath.Join(f.store.directory.Path(), "deployment-lock-*.verification.json"))
	if err != nil || len(verified) != 0 {
		t.Fatal("replacement marked verified", err)
	}
}

func TestDeploymentLockStoreNeverAcquiresExistingHeldRecord(t *testing.T) {
	for _, expired := range []bool{false, true} {
		t.Run(strconv.FormatBool(expired), func(t *testing.T) {
			f := newDeploymentStoreFixture(t, false)
			held := f.records[0]
			if expired {
				acquired, heartbeat, lease := f.now.Add(-time.Hour), f.now.Add(-59*time.Minute), f.now.Add(-54*time.Minute)
				held.AcquiredAt, held.HeartbeatAt, held.LeaseUntil = &acquired, &heartbeat, &lease
				held.Client = &control.LockClientV1{Schema: control.LockClientSchemaV1, HeartbeatSequence: 2}
			}
			_, content, err := control.SealLockRecordV2(held)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(f.metadata)
			if err != nil {
				t.Fatal(err)
			}
			var rows []map[string]any
			if json.Unmarshal(raw, &rows) != nil {
				t.Fatal("metadata fixture")
			}
			var sum [4]byte
			binary.BigEndian.PutUint32(sum[:], control.DescribeContent(content).CRC32C)
			rows[0]["size"] = strconv.Itoa(len(content))
			rows[0]["crc32c_hash"] = base64.StdEncoding.EncodeToString(sum[:])
			raw, err = json.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.metadata, raw, 0600); err != nil {
				t.Fatal(err)
			}
			name, _ := control.LockObjectName(held.Environment)
			pinned := objectURL(f.gate.access.original.Identity.Name, name.String()) + "#124"
			scriptResponse(t, f.sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(content), 0)
			if _, err := f.store.CompareAndSwap(context.Background(), 124, f.records[0]); err == nil {
				t.Fatal("held record adopted")
			}
			if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
				t.Fatal("held lock overwritten")
			}
		})
	}
}

func TestDeploymentLockRecordRequiresEveryApprovalBinding(t *testing.T) {
	f := newDeploymentStoreFixture(t, false)
	encoded, err := json.Marshal(f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	if !deploymentLockMatchesApproval(f.records[0], f.store.approval, *f.now) {
		t.Fatal("fixture")
	}
	for _, fault := range []string{"workflow", "project", "environment", "operation", "plan-id", "plan-bytes", "plan-document", "steps", "approval", "binding", "holder", "impersonation", "authorization", "future-heartbeat", "old-heartbeat", "expired-lease"} {
		t.Run(fault, func(t *testing.T) {
			var r control.LockRecordV2
			if json.Unmarshal(encoded, &r) != nil {
				t.Fatal("record")
			}
			switch fault {
			case "workflow":
				r.WorkflowID = "WF-OTHER-01"
			case "project":
				r.Project = "foreign-project"
			case "environment":
				r.Environment = "foreign"
			case "operation":
				r.OperationID = "op-2222222222222222"
			case "plan-id":
				r.PlanID = "plan-2222222222222222"
			case "plan-bytes":
				r.PlanV1Hash = strings.Repeat("f", 64)
			case "plan-document":
				r.PlanDocumentSHA256 = strings.Repeat("f", 64)
			case "steps":
				r.ContractHash = strings.Repeat("f", 64)
			case "approval":
				r.EnvelopeSHA256 = strings.Repeat("f", 64)
			case "binding":
				r.EnvelopeBindingSHA256 = strings.Repeat("f", 64)
			case "holder":
				r.Holder.Account = "other@example.invalid"
			case "impersonation":
				r.Holder.Impersonated = "other@example.invalid"
			case "authorization":
				at := f.store.approval.ValidUntil().Add(time.Second)
				r.AuthorizationValidUntil = &at
			case "future-heartbeat":
				at := f.now.Add(time.Second)
				r.HeartbeatAt = &at
			case "old-heartbeat":
				at := f.now.Add(-control.OwnershipEvidenceValidity)
				r.HeartbeatAt = &at
			case "expired-lease":
				at := *f.now
				r.LeaseUntil = &at
			}
			if deploymentLockMatchesApproval(r, f.store.approval, *f.now) {
				t.Fatal("approval mismatch accepted", fault)
			}
			if deploymentLiveLockMatchesApproval(r, f.store.approval, *f.now) != (fault == "old-heartbeat") {
				t.Fatal("owned predecessor must retain every binding and live lease; only new-write freshness differs", fault)
			}
		})
	}
}

func TestDeploymentLockSlowAdmissionCannotDispatchStaleRecord(t *testing.T) {
	for _, previous := range []bool{false, true} {
		for _, delay := range []time.Duration{control.OwnershipEvidenceValidity, control.OwnershipEvidenceValidity + 10*time.Second} {
			t.Run(fmt.Sprintf("absent=%t/delay=%s", previous, delay), func(t *testing.T) {
				f := newDeploymentStoreFixture(t, previous)
				started := *f.now
				// Keep permission evidence and consent live so this exercises record
				// freshness, not an unrelated permission-expiry refusal.
				f.gate.access.validUntil = started.Add(5 * time.Minute)
				f.gate.afterRead = func() { *f.now = started.Add(delay) }
				var err error
				if previous {
					_, err = f.store.CreateHeld(context.Background(), f.records[0])
				} else {
					_, err = f.store.CompareAndSwap(context.Background(), 124, f.records[0])
				}
				if err == nil {
					t.Fatal("stale proposed record admitted")
				}
				if _, statErr := os.Stat(f.marker); !os.IsNotExist(statErr) {
					t.Fatal("slow admission reached provider mutation", statErr)
				}
				if f.gate.calls != 1 {
					t.Fatal("unexpected admission count", f.gate.calls)
				}
				// Clock rollback must not resurrect a terminally refused store.
				*f.now = started
				f.gate.afterRead = nil
				if _, err = f.store.CreateHeld(context.Background(), f.records[0]); err == nil {
					t.Fatal("refused store resurrected")
				}
				if _, statErr := os.Stat(f.marker); !os.IsNotExist(statErr) {
					t.Fatal("retry reached provider mutation", statErr)
				}
			})
		}
	}
}

func TestDeploymentLockStoreRefusesGuardDriftAfterWrite(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	guard := deletionGuardFixture(t)
	canonical, err := parseDeploymentDeletionGuard(guard.Original, guard, *f.now)
	if err != nil {
		t.Fatal(err)
	}
	guard.Original = canonical
	f.gate.access.guard = guard
	f.gate.access.guardSHA256 = backupHash(canonical)
	// The provider changes the guard after accepting the upload. Preserve that
	// upload's response, but never report acquisition or retry the mutation.
	path := fixtureInterpreter(t, f.sdk)
	script, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	identity := lockFixtureIdentityScript("guard-valid", guard)
	changed := lockFixtureIdentityScript("guard-valid", guard)
	changed = strings.ReplaceAll(changed, "original-policy-uid", "replacement-policy-uid")
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	branch := "if [ -e " + quote(f.marker) + " ]; then\n" + changed + "else\n" + identity + "fi\n"
	updated := strings.Replace(string(script), identity, branch, 1)
	if updated == string(script) {
		t.Fatal("fixture identity route missing")
	}
	if err := os.WriteFile(path, []byte(updated), 0700); err != nil {
		t.Fatal(err)
	}
	if value, ok := lockFixtures.Load(f.sdk); ok {
		provider := value.(*lockFixtureProvider)
		provider.mu.Lock()
		provider.guard = guard.Original
		provider.guardMarker, provider.changedGuard = f.marker, json.RawMessage(strings.ReplaceAll(string(guard.Original), "original-policy-uid", "replacement-policy-uid"))
		provider.mu.Unlock()
	}
	got, err := f.store.CreateHeld(context.Background(), f.records[0])
	var failure *deploymentLockWriteFailure
	if err == nil || !errors.As(err, &failure) || len(failure.OriginalResponse()) == 0 || len(got.Bytes) != 0 || f.store.owned != nil || !f.store.failed {
		t.Fatal("guard drift did not preserve ambiguous upload", err)
	}
	writes, err := os.ReadFile(f.marker)
	if err != nil || string(writes) != "x" {
		t.Fatal("expected exactly one dispatched upload", err)
	}
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err == nil {
		t.Fatal("ambiguous acquisition retried")
	}
	after, err := os.ReadFile(f.marker)
	if err != nil || !bytes.Equal(writes, after) {
		t.Fatal("failed store wrote again", err)
	}
}

func TestDeploymentLockStoreRejectsUnguardedAdmissionBeforeIO(t *testing.T) {
	for _, fault := range []string{"missing guard", "missing binding", "wrong account", "wrong project", "changed guard"} {
		t.Run(fault, func(t *testing.T) {
			f := newDeploymentStoreFixture(t, true)
			switch fault {
			case "missing guard":
				f.gate.access.guard = deploymentDeletionGuardRequest{}
			case "missing binding":
				f.gate.access.guardSHA256 = ""
			case "wrong account":
				f.gate.access.guard.Account = "another@example.invalid"
			case "wrong project":
				f.gate.access.guard.Project = "another-project"
			case "changed guard":
				f.gate.access.guard.Original = bytes.ReplaceAll(f.gate.access.guard.Original, []byte("YWJj"), []byte("ZGVm"))
			}
			before := len(commandLog(t, f.sdk))
			got, err := f.store.CreateHeld(context.Background(), f.records[0])
			if err == nil || len(got.Bytes) != 0 || !f.store.failed || f.store.owned != nil {
				t.Fatal("unguarded admission accepted", err)
			}
			if len(commandLog(t, f.sdk)) != before {
				t.Fatal("invalid admission reached provider")
			}
			if _, err := os.Stat(f.marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("invalid admission dispatched upload", err)
			}
			// Restoring a gate cannot revive a failed store or retry a dispatch.
			if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err == nil {
				t.Fatal("failed store revived")
			}
			if len(commandLog(t, f.sdk)) != before {
				t.Fatal("failed store contacted provider")
			}
		})
	}
}

func TestDeploymentLockStorePinsFirstGuardAcrossRevalidation(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.ReadExact(context.Background()); !errors.Is(err, control.ErrObjectNotFound) {
		t.Fatal("initial guarded absence", err)
	}
	originalHash := f.store.guardSHA256
	changed := bytes.ReplaceAll(f.gate.access.guard.Original, []byte("YWJj"), []byte("ZGVm"))
	f.gate.access.guard.Original = changed
	f.gate.access.guardSHA256 = backupHash(changed)
	before := len(commandLog(t, f.sdk))
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err == nil || !f.store.failed || f.store.guardSHA256 != originalHash {
		t.Fatal("changed gate guard replaced the original admission", err)
	}
	if len(commandLog(t, f.sdk)) != before {
		t.Fatal("changed guard reached provider")
	}
	if _, err := os.Stat(f.marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("changed guard dispatched", err)
	}
}

// The acquisition readback must finish inside 30 s of the acquisition
// timestamp, so the readback right after a verified write reads the lock
// object inside that write's custody evidence instead of repeating the full
// gate. Later reads reuse that custody until it expires.
func TestDeploymentLockStoreImmediateReadbackReusesWriteCustody(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.ReadExact(context.Background()); !errors.Is(err, control.ErrObjectNotFound) {
		t.Fatal(err)
	}
	held, err := f.store.CreateHeld(context.Background(), f.records[0])
	if err != nil {
		t.Fatal("acquire", err)
	}
	calls := f.gate.calls
	f.gate.deny = true
	*f.now = f.now.Add(5 * time.Second)
	observed, err := f.store.ReadExact(context.Background())
	if err != nil || observed.Descriptor != held.Descriptor || !bytes.Equal(observed.Bytes, held.Bytes) || f.gate.calls != calls {
		t.Fatal("immediate readback did not reuse write custody", err, f.gate.calls-calls)
	}
	// Later reads reuse the write's custody, inside the renewal margin too,
	// while enough of it remains for the caller's own reads; then the full
	// gate runs again (and refuses here).
	*f.now = f.now.Add(deploymentLockReadbackReuse)
	if _, err := f.store.ReadExact(context.Background()); err != nil || f.gate.calls != calls {
		t.Fatal("read inside the write's custody repeated the gate", err, f.gate.calls-calls)
	}
	if !f.now.Add(f.store.custodyMargin()).After(f.store.custodyUntil) {
		*f.now = f.store.custodyUntil.Add(-f.store.custodyMargin())
		if _, err := f.store.ReadExact(context.Background()); err != nil || f.gate.calls != calls {
			t.Fatal("read inside the renewal margin took the full gate", err, f.gate.calls-calls)
		}
	}
	*f.now = f.store.custodyUntil.Add(-f.store.custodyFloor())
	if _, err := f.store.ReadExact(context.Background()); err == nil || f.gate.calls != calls+1 || !f.store.failed {
		t.Fatal("read after the write's custody skipped the gate", err, f.gate.calls-calls)
	}
}

func TestDeploymentLockStoreExactReadCanCrossReuseDeadlineWithinCustody(t *testing.T) {
	for _, expireCustody := range []bool{false, true} {
		t.Run(fmt.Sprint("expireCustody=", expireCustody), func(t *testing.T) {
			f := newDeploymentStoreFixture(t, true)
			held, err := f.store.CreateHeld(context.Background(), f.records[0])
			if err != nil {
				t.Fatal(err)
			}
			*f.now = f.store.ownedUntil.Add(-time.Second)
			calls, commands := f.gate.calls, len(commandLog(t, f.sdk))
			crossed := false
			f.store.read.clock = func() time.Time {
				if !crossed && len(commandLog(t, f.sdk)) > commands {
					crossed = true
					*f.now = f.store.ownedUntil.Add(time.Second)
					if expireCustody {
						*f.now = f.store.custodyUntil
					}
				}
				return *f.now
			}
			observed, err := f.store.ReadExact(withFreshReads(context.Background()))
			if !crossed || f.gate.calls != calls {
				t.Fatal("expected exact provider read inside existing custody")
			}
			if expireCustody {
				if err == nil || !f.store.failed {
					t.Fatal("expired custody accepted")
				}
				return
			}
			if err != nil || observed.Descriptor != held.Descriptor || !bytes.Equal(observed.Bytes, held.Bytes) {
				t.Fatal("reuse deadline cut off independently verified current lock", err)
			}
		})
	}
}

func TestDeploymentLockStoreRefreshesCustodyInTheBackground(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	f.store.refreshes = true
	if _, err := f.store.ReadExact(context.Background()); !errors.Is(err, control.ErrObjectNotFound) {
		t.Fatal(err)
	}
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	calls := f.gate.calls
	old := f.store.custodyUntil
	// The synthetic gate's next observation is valid for longer.
	f.gate.access.validUntil = old.Add(time.Minute)
	// Inside the margin a read keeps the cheap path and starts one
	// background full gate, which renews the custody evidence.
	*f.now = old.Add(-(f.store.custodyMargin() + f.store.custodyFloor()) / 2)
	if _, err := f.store.ReadExact(context.Background()); err != nil {
		t.Fatal("read inside the margin", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		f.store.mu.Lock()
		renewed, refreshing := f.store.custodyUntil.After(old), f.store.refreshing
		f.store.mu.Unlock()
		if renewed && !refreshing {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("custody not refreshed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if f.gate.calls != calls+1 {
		t.Fatal("background refresh ran the gate", f.gate.calls-calls, "times")
	}
	// A refused refresh leaves the old evidence to expire; at the floor the
	// observation runs the full gate itself.
	f.gate.deny = true
	*f.now = f.store.custodyUntil.Add(-f.store.custodyFloor())
	if _, err := f.store.ReadExact(context.Background()); err == nil {
		t.Fatal("custody floor skipped the gate")
	}
}

func TestDeploymentLockStoreImmediateReadbackRefusesReplacedRecord(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal("acquire", err)
	}
	// Another writer replaces the lock object after verification.
	raw, err := os.ReadFile(f.metadata)
	if err != nil {
		t.Fatal(err)
	}
	replaced := strings.Replace(string(raw), `"125"`, `"999"`, 1)
	if replaced == string(raw) {
		t.Fatal("fixture generation missing")
	}
	if err := os.WriteFile(f.metadata, []byte(replaced), 0600); err != nil {
		t.Fatal(err)
	}
	// Inside the duplicate window the write's own two readbacks stand; the
	// next read after it reads the object again and refuses the replacement.
	*f.now = f.now.Add(readDedupWindow)
	if _, err := f.store.ReadExact(context.Background()); err == nil || !f.store.failed {
		t.Fatal("replaced record accepted", err)
	}
}

// A custody refresh already brackets the exact current lock media with two
// metadata reads. Waiting behind it must not force the immediate ownership
// observer to repeat those same reads merely because the earlier CAS aged.
func TestDeploymentLockStoreCustodyReadbackIsImmediatelyReusable(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	held, err := f.store.CreateHeld(context.Background(), f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	*f.now = f.now.Add(readDedupWindow + time.Second)
	f.gate.afterRead = func() { *f.now = f.now.Add(8 * time.Second) }
	f.store.refreshCustody()
	if f.store.failed || !f.store.last.Equal(*f.now) {
		t.Fatal("custody refresh failed")
	}
	count := len(commandLog(t, f.sdk))
	observed, err := f.store.ReadExact(withFreshReads(context.Background()))
	if err != nil || observed.Descriptor != held.Descriptor || !bytes.Equal(observed.Bytes, held.Bytes) {
		t.Fatal("exact refreshed readback", err)
	}
	if len(commandLog(t, f.sdk)) != count {
		t.Fatal("waiting observer repeated the custody refresh's exact readback")
	}
	// This is only the existing short duplicate window, not an extension of
	// custody, ownership evidence, the lease or approval.
	*f.now = f.now.Add(readDedupWindow)
	if _, err = f.store.ReadExact(withFreshReads(context.Background())); err != nil {
		t.Fatal(err)
	}
	if len(commandLog(t, f.sdk)) == count {
		t.Fatal("later observer skipped required readback")
	}
}

func TestDeploymentLockStoreFailedCustodyRefreshCannotRefreshReadback(t *testing.T) {
	for _, fault := range []string{"permission", "replaced"} {
		t.Run(fault, func(t *testing.T) {
			f := newDeploymentStoreFixture(t, true)
			if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
				t.Fatal(err)
			}
			original := f.store.verifiedAt
			*f.now = f.now.Add(readDedupWindow + time.Second)
			if fault == "permission" {
				f.gate.deny = true
			} else {
				raw, err := os.ReadFile(f.metadata)
				if err != nil {
					t.Fatal(err)
				}
				replaced := strings.Replace(string(raw), `"125"`, `"999"`, 1)
				if replaced == string(raw) {
					t.Fatal("missing generation")
				}
				if err = os.WriteFile(f.metadata, []byte(replaced), 0600); err != nil {
					t.Fatal(err)
				}
			}
			f.store.refreshCustody()
			if !f.store.verifiedAt.Equal(original) {
				t.Fatal("failed refresh advanced exact-readback time")
			}
			if fault == "replaced" {
				if _, err := f.store.ReadExact(context.Background()); err == nil || !f.store.failed {
					t.Fatal("replaced lock accepted")
				}
				return
			}
			count := len(commandLog(t, f.sdk))
			if _, err := f.store.ReadExact(withFreshReads(context.Background())); err != nil {
				t.Fatal(err)
			}
			if len(commandLog(t, f.sdk)) == count {
				t.Fatal("refused refresh allowed stale readback reuse")
			}
		})
	}
}

// A full policy admission must not monopolize the mutex used by the actor.
func TestDeploymentLockStorePolicyPreparationAllowsOwnershipRead(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	held, err := f.store.CreateHeld(context.Background(), f.records[0])
	if err != nil {
		t.Fatal(err)
	}
	old := f.store.custodyUntil
	*f.now = old.Add(-f.store.custodyMargin())
	f.gate.access.validUntil = old.Add(time.Minute)
	entered, release := make(chan struct{}), make(chan struct{})
	f.gate.afterRead = func() { close(entered); <-release }
	result := make(chan error, 1)
	go func() { result <- f.store.preparePolicyCustody(context.Background()) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("preparation never started")
	}
	// The gate is blocked. An ownership observation must still get the lock.
	observed := make(chan error, 1)
	go func() {
		got, err := f.store.ReadExact(context.Background())
		if err == nil && got.Descriptor != held.Descriptor {
			err = errors.New("changed ownership")
		}
		observed <- err
	}()
	select {
	case err := <-observed:
		close(release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		close(release)
		<-result
		t.Fatal("custody preparation blocked the ownership observer")
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if !f.store.custodyUntil.After(old) {
		t.Fatal("custody did not advance")
	}
}

func TestDeploymentLockStorePolicyPreparationRefusesFailedRefresh(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal(err)
	}
	old := f.store.custodyUntil
	*f.now = old.Add(-f.store.custodyMargin())
	f.gate.deny = true
	if err := f.store.preparePolicyCustody(context.Background()); err == nil {
		t.Fatal("failed refresh admitted policy work")
	}
	if !f.store.custodyUntil.Equal(old) {
		t.Fatal("failure extended custody")
	}
}

func TestDeploymentLockStorePolicyPreparationCancellation(t *testing.T) {
	f := newDeploymentStoreFixture(t, true)
	if _, err := f.store.CreateHeld(context.Background(), f.records[0]); err != nil {
		t.Fatal(err)
	}
	old := f.store.custodyUntil
	*f.now = old.Add(-f.store.custodyMargin())
	entered, release := make(chan struct{}), make(chan struct{})
	f.gate.afterRead = func() { close(entered); <-release }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- f.store.preparePolicyCustody(ctx) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("preparation never started")
	}
	f.store.mu.Lock()
	done := f.store.refreshDone
	f.store.mu.Unlock()
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("canceled preparation accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation did not unblock preparation")
	}
	close(release)
	<-done
}
