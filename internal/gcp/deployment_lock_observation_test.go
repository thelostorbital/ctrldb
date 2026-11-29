// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

func currentDeploymentLockFixture(t *testing.T, mode string) (*ReadClient, sdkRuntime, control.DeploymentApproval, deploymentControlAccess, string) {
	t.Helper()
	c, sdk, a, original, bucket := deploymentControlAccessFixture(t)
	now := fixedClock()
	profile, _, err := deploymentControlTarget(a, original, now)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := provision.Parse(a.PlanJSON())
	if err != nil {
		t.Fatal(err)
	}
	request, err := plan.ControlBucketRequest(now)
	if err != nil {
		t.Fatal(err)
	}
	bucketRaw := backupBucketJSON(t, bucket)
	settings, err := compareDeploymentControlBucket(bucketRaw, profile, original, request, "123456789", now)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(map[string]string{"BucketSettingsSHA256": settings})
	// Synthetic access observation; the separate access-reader tests exercise
	// credential and allow/deny/PAB verification. This test covers its consumer.
	access := deploymentControlAccess{scope: a.Scope(), original: original, projectNumber: "123456789", observedAt: now, validUntil: now.Add(time.Minute), document: doc}
	key := "storage_buckets_describe_gs:__" + original.Identity.Name
	scriptResponse(t, sdk, key, string(bucketRaw), 0)
	target := deploymentLockInsertTargetFixture(t)
	r, err := control.ParseLockRecordV2(target.Content)
	if err != nil {
		t.Fatal(err)
	}
	r.Project = a.Scope().Project
	r.Environment = a.Scope().Environment
	if mode == "held-expired" || mode == "legacy-held" {
		acquired, heartbeat, lease, authorized := now.Add(-time.Hour), now.Add(-59*time.Minute), now.Add(-54*time.Minute), now.Add(time.Hour)
		r.AcquiredAt, r.HeartbeatAt, r.LeaseUntil, r.AuthorizationValidUntil = &acquired, &heartbeat, &lease, &authorized
		r.Client.HeartbeatSequence = 2
	} else {
		r, err = control.ReleasedLockRecordV2(r, "0.1.1-dev")
		if err != nil {
			t.Fatal(err)
		}
	}
	if mode == "foreign-environment" {
		r.Environment = "foreign"
	}
	_, content, err := control.SealLockRecordV2(r)
	if err != nil {
		t.Fatal(err)
	}
	if mode == "legacy-held" || mode == "legacy-released" {
		legacy := control.LockRecordV1{Schema: control.LockRecordSchemaV1, Environment: r.Environment, State: r.State, Readers: []string{}, CLIVersion: r.CLIVersion}
		if r.State == control.LockStateHeld {
			legacy.WorkflowID, legacy.OperationID, legacy.PlanID = r.WorkflowID, r.OperationID, r.PlanID
			legacy.Holder = &control.LockHolder{Account: r.Holder.Account, Hostname: r.Holder.Hostname, PID: r.Holder.PID}
			legacy.AcquiredAt, legacy.HeartbeatAt, legacy.LeaseUntil = r.AcquiredAt, r.HeartbeatAt, r.LeaseUntil
			legacy.ExcludesHostAutomations = true
		}
		content, err = json.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
	}
	name, err := control.LockObjectName(a.Scope().Environment)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := control.DescribeContent(content)
	var sum [4]byte
	binary.BigEndian.PutUint32(sum[:], descriptor.CRC32C)
	metadata := map[string]any{"bucket": original.Identity.Name, "name": name.String(), "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(content)), "crc32c_hash": base64.StdEncoding.EncodeToString(sum[:]), "timeCreated": now.Add(-time.Second).Format(time.RFC3339Nano)}
	encode := func() string { return sdkRecordMetadataFixtureJSON(t, metadata) }
	switch mode {
	case "metadata-alias":
		metadata["Generation"] = metadata["generation"]
		delete(metadata, "generation")
	case "metadata-null":
		metadata["size"] = nil
	case "future-object":
		metadata["timeCreated"] = now.Add(time.Second).Format(time.RFC3339Nano)
	case "object-before-bucket":
		metadata["timeCreated"] = original.TimeCreated.Add(-time.Second).Format(time.RFC3339Nano)
	}
	before, after := encode(), encode()
	switch mode {
	case "absent":
		before, after = "[]", "[]"
	case "appeared":
		before = "[]"
	case "disappeared":
		after = "[]"
	case "replaced":
		metadata["generation"] = "125"
		after = encode()
	case "bucket-replaced":
		bucket["generation"] = "1234567890123457"
		scriptResponseSequence(t, sdk, key, string(bucketRaw), string(backupBucketJSON(t, bucket)))
	case "bucket-settings":
		bucket["metageneration"] = "7"
		scriptResponseSequence(t, sdk, key, string(bucketRaw), string(backupBucketJSON(t, bucket)))
	case "foreign-project":
		access.projectNumber = "987654321"
	case "expired-access":
		access.validUntil = now
	}
	python := filepath.Join(t.TempDir(), "python")
	count := python + ".once"
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	identityScript := lockFixtureIdentityScript(mode)
	if strings.HasPrefix(mode, "guard-") {
		guard := deletionGuardFixture(t)
		canonical, err := parseDeploymentDeletionGuard(guard.Original, guard, now)
		if err != nil {
			t.Fatal(err)
		}
		guard.Original = canonical
		access.guard, access.guardSHA256 = guard, backupHash(canonical)
		identityScript = lockFixtureIdentityScript(mode, guard)
	}
	script := "#!/bin/sh\n" + identityScript + "if [ -e " + quote(count) + " ]; then printf '%s' " + quote(after) + "; else printf x > " + quote(count) + "; printf '%s' " + quote(before) + "; fi\n"
	if mode == "denied" {
		script += "exit 23\n"
	}
	if err := os.WriteFile(python, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for suffix, raw := range map[string]string{".before": before, ".after": after} {
		if err := os.WriteFile(python+suffix, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(python)
	if err != nil {
		t.Fatal(err)
	}
	_ = info
	runtime := discoverFixtureRuntime(t, c, sdk, python)
	// The official clients observe the same scripted provider behaviour.
	provider := &lockFixtureProvider{bucket: original.Identity.Name, object: name.String(), before: before, after: after, denied: mode == "denied", mode: mode}
	if strings.HasPrefix(mode, "guard-") {
		provider.guard = access.guard.Original
	}
	registerLockFixture(t, sdk, provider)
	pinned := objectURL(original.Identity.Name, name.String()) + "#124"
	if mode == "corrupt" {
		content = append(content, ' ')
	}
	scriptResponse(t, sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(content), 0)
	return c, runtime, a, access, sdk
}

func TestCurrentDeploymentLockDistinguishesAbsentReleasedAndExpiredHeld(t *testing.T) {
	for _, mode := range []string{"absent", "released", "held-expired"} {
		t.Run(mode, func(t *testing.T) {
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, mode)
			result, err := c.observeDeploymentLock(context.Background(), runtime, a, access)
			if err != nil || !result.freshFor(a, access.original, fixedClock()) || result.validUntil != access.validUntil {
				t.Fatal("observation", err)
			}
			if result.exists != (mode != "absent") {
				t.Fatal("wrong existence")
			}
			if mode == "held-expired" && (result.handle.Record.State != control.LockStateHeld || !result.handle.Record.LeaseUntil.Before(fixedClock())) {
				t.Fatal("expired owner inferred released")
			}
			if mode == "released" && result.handle.Record.State != control.LockStateReleased {
				t.Fatal("released state lost")
			}
			cats := 0
			if !identityBracketsObjectReads(t, c) {
				t.Fatal("lock read not bracketed by fresh identity observations")
			}
			for _, line := range commandLog(t, sdk) {
				if strings.HasPrefix(line, "storage cat ") {
					cats++
					if !strings.Contains(line, "#124") {
						t.Fatal("unpinned read")
					}
				}
			}
			if (mode == "absent" && cats != 0) || (mode != "absent" && cats != 1) {
				t.Fatal("media read count", cats)
			}
			if result.freshFor(a, access.original, result.validUntil) {
				t.Fatal("expiry extended")
			}
		})
	}
}

func TestCurrentDeploymentLockRejectsDriftAndMissingEvidence(t *testing.T) {
	for _, mode := range []string{"appeared", "disappeared", "replaced", "bucket-replaced", "bucket-settings", "foreign-project", "expired-access", "foreign-environment", "metadata-alias", "metadata-null", "future-object", "object-before-bucket", "corrupt", "denied", "rollback", "expires-during-read", "canceled", "missing-approval", "missing-access", "identity-drift", "access-project-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			c, runtime, a, access, _ := currentDeploymentLockFixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "rollback":
				c.clock = func() time.Time { return fixedClock().Add(-time.Second) }
			case "expires-during-read":
				calls := 0
				c.clock = func() time.Time {
					calls++
					if calls > 4 {
						return fixedClock().Add(time.Minute)
					}
					return fixedClock()
				}
			case "canceled":
				cancel()
			case "missing-approval":
				a = control.DeploymentApproval{}
			case "missing-access":
				access = deploymentControlAccess{}
			case "access-project-mismatch":
				// Access evidence verified for another project number cannot
				// authorize lock reads bound to the current identity.
				access.projectNumber = "987654321"
			}
			result, err := c.observeDeploymentLock(ctx, runtime, a, access)
			if err == nil || result.exists || len(result.document) != 0 || len(result.handle.Bytes) != 0 {
				t.Fatal("ambiguous baseline accepted", err)
			}
		})
	}
}

func TestCurrentDeploymentLockRejectsLegacyWireRecords(t *testing.T) {
	for _, mode := range []string{"legacy-held", "legacy-released"} {
		t.Run(mode, func(t *testing.T) {
			// Metadata size and CRC are computed from the complete V1 payload,
			// so refusal must not depend on a corrupt provider response.
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, mode)
			result, err := c.observeDeploymentLock(context.Background(), runtime, a, access)
			if err == nil || result.exists || len(result.document) != 0 || len(result.handle.Bytes) != 0 {
				t.Fatal("legacy cloud record accepted", err)
			}
			reads := 0
			for _, line := range commandLog(t, sdk) {
				if strings.HasPrefix(line, "storage cat ") {
					reads++
					if !strings.Contains(line, "#124") {
						t.Fatal("legacy payload was not generation-pinned")
					}
				}
			}
			if reads != 1 {
				t.Fatal("legacy payload did not reach the provider reader", reads)
			}
		})
	}
}

// The constant script routes only the embedded identity snapshot program;
// metadata and mutation programs continue through their existing fixtures.
func lockFixtureIdentityScript(mode string, guards ...deploymentDeletionGuardRequest) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	raw := identitySnapshotFixture
	if len(guards) == 1 && mode != "guard-missing" {
		encoded, _ := json.Marshal(struct {
			Identity json.RawMessage `json:"identity"`
			Guard    json.RawMessage `json:"guard"`
		}{json.RawMessage(raw), guards[0].Original})
		raw = string(encoded)
	}
	script := sdkIdentityFixtureMarker + "\nif [ \"$4\" = " + quote(sdkIdentitySnapshotProgram) + " ]; then\nprintf 'sdk-lock-identity\\n' >> \"$CLOUDSDK_CONFIG/commands.log\"\n"
	if mode == "guard-denied" {
		script += "exit 23\n"
	}
	if mode == "guard-drift" {
		script += "if [ -e \"$CLOUDSDK_CONFIG/identity-once\" ]; then printf '%s' " + quote(strings.ReplaceAll(raw, "original-policy-uid", "replacement-policy-uid")) + "; exit 0; fi\nprintf x > \"$CLOUDSDK_CONFIG/identity-once\"\n"
	}
	if mode == "identity-drift" {
		script += "if [ -e \"$CLOUDSDK_CONFIG/identity-once\" ]; then printf '%s' " + quote(strings.ReplaceAll(raw, "123456789", "987654321")) + "; exit 0; fi\nprintf x > \"$CLOUDSDK_CONFIG/identity-once\"\n"
	}
	// Only a snapshot that requests the guard receives the guard-bound form.
	if len(guards) == 1 && mode != "guard-missing" {
		script += "case \"$6\" in *'\"guard\"'*) ;; *) printf '%s' " + quote(identitySnapshotFixture) + "; exit 0;; esac\n"
	}
	return script + "printf '%s' " + quote(raw) + "; exit 0; fi\n"
}

func TestCurrentDeploymentLockPreservesGuardBinding(t *testing.T) {
	for _, mode := range []string{"guard-valid", "guard-drift", "guard-missing", "guard-denied", "guard-unbound", "guard-tampered"} {
		t.Run(mode, func(t *testing.T) {
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, mode)
			switch mode {
			case "guard-unbound":
				access.guardSHA256 = ""
			case "guard-tampered":
				access.guard.Original = []byte(strings.ReplaceAll(string(access.guard.Original), "YWJj", "ZGVm"))
			}
			_ = sdk
			sentBefore := len(c.googleIdentity.base.(*gcloudEmulation).sent())
			got, err := c.observeDeploymentLock(context.Background(), runtime, a, access)
			if (err == nil) != (mode == "guard-valid") {
				t.Fatal("guard result", err)
			}
			if mode == "guard-valid" {
				var receipt struct{ GuardSHA256 string }
				if json.Unmarshal(got.document, &receipt) != nil || receipt.GuardSHA256 != access.guardSHA256 || !got.exists {
					t.Fatal("guard evidence lost")
				}
			} else if len(got.document) != 0 || got.exists || len(got.handle.Bytes) != 0 {
				t.Fatal("partial readback escaped")
			}
			sent := c.googleIdentity.base.(*gcloudEmulation).sent()[sentBefore:]
			guardReads := 0
			for _, request := range sent {
				if request.Method != http.MethodGet {
					t.Fatal("observation mutated", request.Method, request.URL.Path)
				}
				if strings.Contains(request.URL.Path, "/denypolicies/") {
					guardReads++
				}
			}
			if (mode == "guard-valid" || mode == "guard-drift") && guardReads < 2 {
				t.Fatal("missing guard bracket", guardReads)
			}
			if (mode == "guard-unbound" || mode == "guard-tampered") && len(sent) != 0 {
				t.Fatal("invalid binding reached provider")
			}
		})
	}
}

// Every lock-object read is bound to the project number verified by its
// control access evidence. A caller context without that number, or with a
// different one, is refused before any provider read.
func TestDeploymentLockObjectRequiresAccessProjectNumber(t *testing.T) {
	for _, number := range []string{"", "987654321"} {
		t.Run("number="+number, func(t *testing.T) {
			c, runtime, a, access, sdk := currentDeploymentLockFixture(t, "released")
			before := len(commandLog(t, sdk))
			scope := a.Scope()
			common := commandContext{account: scope.Account, project: scope.Project, projectNumber: number}
			object, err := c.readDeploymentLockObject(context.Background(), runtime, a, access, common, access.original.Identity.Name, func() bool { return true })
			if err == nil || object.exists || len(object.handle.Bytes) != 0 {
				t.Fatal("lock read accepted without the verified project number", err)
			}
			if after := len(commandLog(t, sdk)); after != before {
				t.Fatal("provider read dispatched before project binding", after-before)
			}
		})
	}
	c, runtime, a, access, _ := currentDeploymentLockFixture(t, "released")
	scope := a.Scope()
	common := commandContext{account: scope.Account, project: scope.Project, projectNumber: access.projectNumber}
	if _, err := c.readDeploymentLockObject(context.Background(), runtime, a, access, common, access.original.Identity.Name, func() bool { return true }); err != nil {
		t.Fatal("verified project number refused", err)
	}
}

// identityBracketsObjectReads reports whether a fresh project identity read
// precedes the first and follows the last lock-object read.
func identityBracketsObjectReads(t *testing.T, c *ReadClient) bool {
	t.Helper()
	sent := c.googleIdentity.base.(*gcloudEmulation).sent()
	firstObject, lastObject, firstIdentity, lastIdentity := -1, -1, -1, -1
	for i, request := range sent {
		if request.URL.Host == "storage.googleapis.com" && strings.Contains(request.URL.Path, "/o/") {
			if firstObject < 0 {
				firstObject = i
			}
			lastObject = i
		}
		if request.URL.Host == "cloudresourcemanager.googleapis.com" && request.Method == http.MethodGet && strings.HasPrefix(request.URL.Path, "/v1/projects/") {
			if firstIdentity < 0 {
				firstIdentity = i
			}
			lastIdentity = i
		}
	}
	return firstObject >= 0 && firstIdentity >= 0 && firstIdentity < firstObject && lastIdentity > lastObject
}
