// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

type policyStoreFixture struct {
	lock                      deploymentStoreFixture
	store                     *deploymentPolicyStore
	metadata, rows, responses []string
	marker                    string
}

func newPolicyStoreFixture(t *testing.T, mode string) policyStoreFixture {
	t.Helper()
	f := newDeploymentStoreFixture(t, false)
	if _, err := f.store.CompareAndSwap(context.Background(), 124, f.records[0]); err != nil {
		t.Fatal(err)
	}
	s, err := newDeploymentPolicyStore(f.store, 123)
	if err != nil {
		t.Fatal(err)
	}
	permissionFault := ""
	if mode == "policy-permission" {
		permissionFault = "denied-4"
	}
	installPolicyAccessSDK(t, f.store.read, f.sdk, f.store.approval, f.store.original, permissionFault, f.gate.access.guard)
	scriptResponse(t, f.sdk, "iam_policies_get_"+f.gate.access.guard.PolicyID, string(f.gate.access.guard.Original), 0)
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "'\"'\"'") + "'" }
	marker := filepath.Join(f.store.directory.Path(), "policy-writes")
	fixture := policyStoreFixture{lock: f, store: s, marker: marker}
	targets := make([]sdkDeploymentPolicyInsertTarget, 2)
	for i, seed := range s.seeds {
		target := sdkDeploymentPolicyInsertTarget{Approval: f.store.approval, EstimatedRunMicros: 123, Bucket: f.store.original.Identity.Name, Object: seed.Name.String(), Content: seed.Content}
		targets[i] = target
		request, err := target.requestJSON(*f.now)
		if err != nil {
			t.Fatal(err)
		}
		var input struct{ CRC32C string }
		if json.Unmarshal(request, &input) != nil {
			t.Fatal("fixture")
		}
		wire := map[string]any{"bucket": target.Bucket, "name": target.Object, "generation": strconv.Itoa(201 + i), "metageneration": "1", "size": strconv.Itoa(len(seed.Content)), "crc32c": input.CRC32C, "timeCreated": f.now.Format(time.RFC3339Nano), "contentType": "application/json"}
		response, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		fixture.responses = append(fixture.responses, string(response))
		wire["crc32c_hash"] = wire["crc32c"]
		delete(wire, "crc32c")
		delete(wire, "contentType")
		row, err := json.Marshal([]any{wire})
		if err != nil {
			t.Fatal(err)
		}
		fixture.rows = append(fixture.rows, string(row))
		path := filepath.Join(f.store.directory.Path(), "policy-meta-"+strconv.Itoa(i))
		fixture.metadata = append(fixture.metadata, path)
		if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
			t.Fatal(err)
		}
		pinned := objectURL(target.Bucket, target.Object) + "#" + strconv.Itoa(201+i)
		scriptResponse(t, f.sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(seed.Content), 0)
	}
	if mode == "preexisting" {
		if err := os.WriteFile(fixture.metadata[1], []byte(fixture.rows[1]), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Policy reads ask for plain identity; lock reads ask for identity + guard.
	// Match the exact request instead of returning the guarded envelope to both.
	identityTarget, err := json.Marshal(sdkIdentitySnapshotTarget{Account: f.store.approval.Scope().Account, Project: f.store.approval.Scope().Project})
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nif [ \"$4\" = " + quote(sdkIdentitySnapshotProgram) + " ] && [ \"$6\" = " + quote(string(identityTarget)) + " ]; then printf '%s' " + quote(identitySnapshotFixture) + "; exit 0; fi\n"
	script += lockFixtureIdentityScript("guard-valid", f.gate.access.guard) + "if [ \"$4\" = " + quote(deploymentLockInsertProgram) + " ]; then\n"
	for i, target := range targets {
		request, _ := target.requestJSON(*f.now)
		script += "if [ \"$6\" = " + quote(string(request)) + " ]; then\n[ \"$(cat " + quote(fixture.metadata[i]) + ")\" = '[]' ] || exit 87\nprintf '%s' " + quote(fixture.rows[i]) + " > " + quote(fixture.metadata[i]) + "\nprintf x >> " + quote(marker) + "\nprintf '%s' " + quote(fixture.responses[i]) + "\n"
		switch mode {
		case "ambiguous":
			script += "exit 23\n"
		case "competing":
			if i == 0 {
				script += "printf '%s' " + quote(fixture.rows[1]) + " > " + quote(fixture.metadata[1]) + "\n"
			}
		case "lost-lock":
			script += "printf '[]' > " + quote(f.metadata) + "\n"
		case "journal-failure":
			script += "for intent in " + quote(f.store.directory.Path()) + "/deployment-policy-*.intent.json; do mkdir \"${intent%.intent.json}.response.json\"; done\n"
		}
		script += "exit 0\nfi\n"
	}
	script += "exit 88\nelif [ \"$4\" = " + quote(sdkRecordReadProgram) + " ]; then\n"
	lockName, _ := control.LockObjectName(f.store.approval.Scope().Environment)
	names := []string{lockName.String(), s.seeds[0].Name.String(), s.seeds[1].Name.String()}
	paths := []string{f.metadata, fixture.metadata[0], fixture.metadata[1]}
	for i, name := range names {
		target := sdkRecordReadTarget{Account: f.store.approval.Scope().Account, Project: f.store.approval.Scope().Project, Bucket: f.store.original.Identity.Name, Object: name, Mode: "get"}
		raw, _ := json.Marshal(target)
		script += "if [ \"$6\" = " + quote(string(raw)) + " ]; then cat " + quote(paths[i]) + "; exit 0; fi\n"
	}
	script += "fi\nexit 89\n"
	chainFixtureInterpreter(t, f.sdk, []string{sdkIdentitySnapshotProgram, deploymentLockInsertProgram, sdkRecordReadProgram}, script)
	return fixture
}

func TestDeploymentPolicyStoreCreatesAndReadsBothOriginalSeeds(t *testing.T) {
	f := newPolicyStoreFixture(t, "")
	for _, seed := range f.store.seeds {
		if _, err := f.store.Read(context.Background(), seed.Name); !errors.Is(err, control.ErrObjectNotFound) {
			t.Fatal("initial absence", err)
		}
	}
	for i, seed := range f.store.seeds {
		descriptor, err := f.store.Create(context.Background(), seed.Name, seed.Content)
		if err != nil || uint64(descriptor.Generation) != uint64(201+i) {
			t.Fatal("create", err)
		}
		object, err := f.store.Read(context.Background(), seed.Name)
		if err != nil || object.Descriptor != descriptor || !bytes.Equal(object.Content, seed.Content) {
			t.Fatal("original read", err)
		}
		object.Content[0] = '!'
		if !json.Valid(seed.Content) {
			t.Fatal("caller altered approved seed")
		}
	}
	writes, _ := os.ReadFile(f.marker)
	if string(writes) != "xx" {
		t.Fatal("incorrect policy dispatch count")
	}
	if f.lock.store.released || f.lock.store.owned.Record.State != control.LockStateHeld {
		t.Fatal("policy store released ownership")
	}
	for _, kind := range []string{"intent", "admission", "response", "submission", "readback", "verification"} {
		files, err := filepath.Glob(filepath.Join(f.lock.store.directory.Path(), "deployment-policy-*."+kind+".json"))
		if err != nil || len(files) != 2 {
			t.Fatal("missing durable records", kind, err)
		}
	}
	seed := f.store.seeds[0]
	if _, err := f.store.Create(context.Background(), seed.Name, seed.Content); err == nil {
		t.Fatal("original overwritten")
	}
	writes, _ = os.ReadFile(f.marker)
	if string(writes) != "xx" {
		t.Fatal("repeated create dispatched")
	}
}

func TestDeploymentPolicyStoreRefusesBeforeUpload(t *testing.T) {
	for _, mode := range []string{"preexisting", "denied", "policy-permission", "released", "expired", "wrong-content", "wrong-name", "changed-lock"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyStoreFixture(t, mode)
			seed := f.store.seeds[0]
			switch mode {
			case "denied":
				// A revoked permission is enforced once the reused custody of the
				// newest verified lock write lapses (at most the evidence lifetime).
				f.lock.gate.deny = true
				f.lock.store.custodyUntil = time.Time{}
			case "released":
				f.lock.store.released = true
			case "expired":
				*f.lock.now = *f.lock.store.owned.Record.LeaseUntil
			case "wrong-content":
				seed.Content = []byte("{}")
			case "wrong-name":
				seed.Name, _ = control.LockObjectName(f.lock.store.approval.Scope().Environment)
			case "changed-lock":
				if err := os.WriteFile(f.lock.metadata, []byte("[]"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.store.Create(context.Background(), seed.Name, seed.Content); err == nil {
				t.Fatal("unsafe create")
			}
			if _, err := os.Stat(f.marker); !os.IsNotExist(err) {
				t.Fatal("rejected write dispatched")
			}
			if _, err := f.store.Read(context.Background(), f.store.seeds[0].Name); err == nil {
				t.Fatal("failed store reused")
			}
		})
	}
}

func TestDeploymentPolicyStorePreservesAmbiguousWritesWithoutRetry(t *testing.T) {
	for _, mode := range []string{"ambiguous", "journal-failure", "competing", "lost-lock"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyStoreFixture(t, mode)
			seed := f.store.seeds[0]
			d, err := f.store.Create(context.Background(), seed.Name, seed.Content)
			if mode == "competing" || mode == "lost-lock" {
				// The exact readback verified this create; a competing seed or
				// a lost lock is caught by the next store operation, which then
				// dispatches nothing (owner decision 2026-10-13).
				if err != nil || d.Generation == 0 {
					t.Fatal("verified create refused", err)
				}
				second := f.store.seeds[1]
				if _, err := f.store.Create(context.Background(), second.Name, second.Content); err == nil {
					t.Fatal(mode, "not caught by the next operation")
				}
				if writes, _ := os.ReadFile(f.marker); string(writes) != "x" {
					t.Fatal("dispatched after", mode)
				}
				return
			}
			var evidence interface{ OriginalResponse() []byte }
			if err == nil || d.Generation != 0 || !errors.As(err, &evidence) || !policyEvidenceMatches(mode, evidence.OriginalResponse(), f.responses[0]) {
				t.Fatal("ambiguous evidence lost", err, string(evidence.OriginalResponse()))
			}
			if fmt.Sprintf("%#v", err) != errDeploymentPolicyInsert.Error() {
				t.Fatal("debug evidence leak")
			}
			copied := evidence.OriginalResponse()
			copied[0] = '!'
			if !policyEvidenceMatches(mode, evidence.OriginalResponse(), f.responses[0]) {
				t.Fatal("mutable error evidence")
			}
			if _, err := f.store.Create(context.Background(), seed.Name, seed.Content); err == nil {
				t.Fatal("ambiguous write retried")
			}
			writes, _ := os.ReadFile(f.marker)
			if string(writes) != "x" {
				t.Fatal("not exactly one attempt")
			}
			files, err := filepath.Glob(filepath.Join(f.lock.store.directory.Path(), "deployment-policy-*.verification.json"))
			if err != nil || len(files) != 0 {
				t.Fatal("ambiguous write marked verified")
			}
		})
	}
}

func TestDeploymentPolicyStoreRequiresAcquiredOwnership(t *testing.T) {
	f := newDeploymentStoreFixture(t, false)
	if _, err := newDeploymentPolicyStore(f.store, 123); err == nil {
		t.Fatal("unacquired store admitted")
	}
	if _, err := f.store.CompareAndSwap(context.Background(), 124, f.records[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := newDeploymentPolicyStore(f.store, -1); err == nil {
		t.Fatal("negative estimate")
	}
	*f.now = f.now.Add(time.Hour)
	if _, err := newDeploymentPolicyStore(f.store, 123); err == nil {
		t.Fatal("expired ownership admitted")
	}
}

func TestDeploymentPolicyStoreRejectsReplacementOfItsFirstSeed(t *testing.T) {
	f := newPolicyStoreFixture(t, "")
	first, second := f.store.seeds[0], f.store.seeds[1]
	if _, err := f.store.Create(context.Background(), first.Name, first.Content); err != nil {
		t.Fatal(err)
	}
	replaced := strings.ReplaceAll(f.rows[0], `"generation":"201"`, `"generation":"203"`)
	if err := os.WriteFile(f.metadata[0], []byte(replaced), 0600); err != nil {
		t.Fatal(err)
	}
	pinned := objectURL(f.lock.store.original.Identity.Name, first.Name.String()) + "#203"
	scriptResponse(t, f.lock.sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(first.Content), 0)
	if _, err := f.store.Create(context.Background(), second.Name, second.Content); err == nil {
		t.Fatal("replaced first seed admitted")
	}
	writes, _ := os.ReadFile(f.marker)
	if string(writes) != "x" {
		t.Fatal("second seed dispatched after replacement")
	}
}

func TestDeploymentPolicyStoreConcurrentCreatesDoNotOverwrite(t *testing.T) {
	f := newPolicyStoreFixture(t, "")
	seed := f.store.seeds[0]
	var wait sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_, err := f.store.Create(context.Background(), seed.Name, seed.Content)
			results <- err
		}()
	}
	wait.Wait()
	close(results)
	succeeded := 0
	for err := range results {
		if err == nil {
			succeeded++
		}
	}
	writes, _ := os.ReadFile(f.marker)
	if succeeded != 1 || string(writes) != "x" {
		t.Fatal("competing create did not dispatch exactly once")
	}
}

func TestDeploymentPolicyStoreRefusesFullGateInsideCreate(t *testing.T) {
	f := newPolicyStoreFixture(t, "")
	*f.lock.now = f.lock.store.custodyUntil.Add(-f.lock.store.custodyFloor())
	before := f.lock.gate.calls
	seed := f.store.seeds[0]
	if _, err := f.store.Create(context.Background(), seed.Name, seed.Content); err == nil {
		t.Fatal("unprepared create succeeded")
	}
	if f.lock.gate.calls != before {
		t.Fatal("create ran the full gate while blocking ownership renewal")
	}
	if _, err := os.Stat(f.marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unprepared create dispatched", err)
	}
}

func TestDeploymentPolicyStoreAllowsOwnershipObservationDuringPolicyReads(t *testing.T) {
	for _, lose := range []bool{false, true} {
		t.Run(strconv.FormatBool(lose), func(t *testing.T) {
			f := newPolicyStoreFixture(t, "")
			seed := f.store.seeds[0]
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			previous := processTrace
			processTrace = func(args []string, mutation string) {
				if mutation == "" && strings.Contains(strings.Join(args, " "), seed.Name.String()) {
					once.Do(func() { close(entered); <-release })
				}
			}
			defer func() { processTrace = previous }()
			// The official client reads back through the API, not a process.
			previousHook := emulationRequestHook
			emulationRequestHook = func(r *http.Request) {
				if r.Method == http.MethodGet && strings.Contains(r.URL.Path, seed.Name.String()) {
					if _, err := os.Stat(f.marker); err == nil {
						once.Do(func() { close(entered); <-release })
					}
				}
			}
			defer func() { emulationRequestHook = previousHook }()
			result := make(chan error, 1)
			go func() { _, err := f.store.Create(context.Background(), seed.Name, seed.Content); result <- err }()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("policy read not reached")
			}
			observed := make(chan error, 1)
			go func() {
				_, err := f.lock.store.ReadExact(context.Background())
				if lose {
					f.lock.store.mu.Lock()
					f.lock.store.failed = true
					f.lock.store.mu.Unlock()
				}
				observed <- err
			}()
			select {
			case err := <-observed:
				close(release)
				if err != nil {
					<-result
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				close(release)
				<-result
				t.Fatal("policy read blocked ownership observation")
			}
			err := <-result
			if (err != nil) != lose {
				t.Fatal("policy result", err)
			}
			writes, _ := os.ReadFile(f.marker)
			if lose && len(writes) != 0 {
				t.Fatal("lost ownership dispatched policy write")
			}
			if !lose && string(writes) != "x" {
				t.Fatal("policy create missing")
			}
		})
	}
}

func TestDeploymentPolicyReadbackDoesNotBlockOwnershipAndPreservesDispatchedWrite(t *testing.T) {
	for _, mode := range []string{"same acquisition", "lost ownership", "changed acquisition"} {
		t.Run(mode, func(t *testing.T) {
			f := newPolicyStoreFixture(t, "")
			seed := f.store.seeds[0]
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			previous := processTrace
			processTrace = func(args []string, mutation string) {
				if mutation == "" && strings.Contains(strings.Join(args, " "), seed.Name.String()) {
					if _, err := os.Stat(f.marker); err == nil {
						once.Do(func() { close(entered); <-release })
					}
				}
			}
			defer func() { processTrace = previous }()
			// The official client reads back through the API, not a process.
			previousHook := emulationRequestHook
			emulationRequestHook = func(r *http.Request) {
				if r.Method == http.MethodGet && strings.Contains(r.URL.Path, seed.Name.String()) {
					if _, err := os.Stat(f.marker); err == nil {
						once.Do(func() { close(entered); <-release })
					}
				}
			}
			defer func() { emulationRequestHook = previousHook }()
			result := make(chan error, 1)
			go func() { _, err := f.store.Create(context.Background(), seed.Name, seed.Content); result <- err }()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				close(release)
				<-result
				t.Fatal("post-dispatch readback not reached")
			}
			observed := make(chan error, 1)
			go func() {
				_, err := f.lock.store.ReadExact(context.Background())
				f.lock.store.mu.Lock()
				if mode == "lost ownership" {
					f.lock.store.failed = true
				}
				if mode == "changed acquisition" {
					f.lock.store.owned.Record.AcquisitionID = "different"
				}
				f.lock.store.mu.Unlock()
				observed <- err
			}()
			select {
			case err := <-observed:
				close(release)
				if err != nil {
					<-result
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				close(release)
				<-result
				<-observed
				t.Fatal("policy readback blocked ownership observation")
			}
			err := <-result
			if mode == "same acquisition" {
				if err != nil {
					t.Fatal("verified creation failed", err)
				}
			} else {
				var original interface{ OriginalResponse() []byte }
				if err == nil || !errors.As(err, &original) || !bytes.Equal(original.OriginalResponse(), []byte(f.responses[0])) {
					t.Fatal("lost ownership did not retain original dispatched response", err)
				}
				if _, retryErr := f.store.Create(context.Background(), seed.Name, seed.Content); retryErr == nil {
					t.Fatal("failed creation permitted retry")
				}
			}
			writes, _ := os.ReadFile(f.marker)
			if string(writes) != "x" {
				t.Fatal("dispatched write was repeated or lost")
			}
		})
	}
}

// chainFixtureInterpreter installs a fixture script as the SDK interpreter that
// answers the listed programs and forwards every other program to the
// interpreter installed before it, as one production runtime would.
func chainFixtureInterpreter(t *testing.T, config string, programs []string, script string) {
	t.Helper()
	previous := fixtureInterpreter(t, config)
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	cases := make([]string, 0, len(programs))
	for _, program := range programs {
		cases = append(cases, quote(program))
	}
	body := strings.TrimPrefix(script, "#!/bin/sh\n")
	chained := "#!/bin/sh\n" + sdkIdentityFixtureMarker + "\ncase \"$4\" in\n" + strings.Join(cases, "|") + ") ;;\n*) exec " + quote(previous) + " \"$@\";;\nesac\n" + body
	path := filepath.Join(t.TempDir(), "python")
	if err := os.WriteFile(path, []byte(chained), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(config, "responses", "info"))
	var info map[string]any
	if err != nil || json.Unmarshal(raw, &info) != nil {
		t.Fatal("fixture info", err)
	}
	info["basic"].(map[string]any)["python_location"] = path
	updated, _ := json.Marshal(info)
	scriptResponse(t, config, "info", string(updated), 0)
}

// policyEvidenceMatches checks the preserved original response. A failed
// exchange (ambiguous) preserves the closed failure diagnostic; a successful
// upload preserves the provider response, which the transport may re-encode.
func policyEvidenceMatches(mode string, got []byte, fixture string) bool {
	if mode == "ambiguous" {
		return json.Valid(got) && bytes.Contains(got, []byte(`"schema":"DeploymentObjectWriteFailureV1"`)) && bytes.Contains(got, []byte(`"outcome":"unknown"`))
	}
	var g, w any
	return json.Unmarshal(got, &g) == nil && json.Unmarshal([]byte(fixture), &w) == nil && reflect.DeepEqual(g, w)
}
