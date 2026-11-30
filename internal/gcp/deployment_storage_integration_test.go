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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// Actual controllers mint custody. The owner/control adapters then use the SDK
// process boundary. Only the spending/cleanup gate is
// synthetic: this fixture does not establish complete production admission.
type storageAdapterFixture struct {
	ownerContent       []byte
	t                  *testing.T
	c                  *ReadClient
	sdk, python, fault string
	a                  control.DeploymentApproval
	bucket             auditBucketSubmission
	now                time.Time
	guard              deploymentDeletionGuardRequest
	controlResponse    []byte
	ownerResponse      []byte
}

func (f *storageAdapterFixture) RevalidateAuditCreation(_ context.Context, a control.DeploymentApproval, prerequisites deploymentBucketCreationPrerequisites) ([]byte, time.Time, error) {
	if !prerequisites.freshFor(a, f.now) || prerequisites.request.ResourceID != "audit" {
		f.t.Fatal("initial prerequisites missing")
	}
	if f.fault == "creation-gate-denied" {
		return nil, time.Time{}, errAuditBucketInsert
	}
	return []byte(`{"syntheticSpendingCleanup":true}`), f.now.Add(time.Minute), nil
}
func (f *storageAdapterFixture) RevalidateAuditOwner(_ context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, name control.AuditObjectName, content []byte) (deploymentAuditOwnerAccess, []byte, time.Time, error) {
	f.t.Helper()
	if _, err := creation.ValidateOwnerIntent(a, content, f.now); err != nil {
		f.t.Fatal(err)
	}
	bucket, err := auditSubmissionFromCreation(creation.JSON(), a, f.now)
	if err != nil {
		f.t.Fatal("original audit custody missing", err)
	}
	f.bucket = bucket
	policy, err := parseDeploymentDeletionGuard(f.guard.Original, f.guard, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	f.guard.Original = policy
	if len(f.ownerResponse) == 0 {
		var checksum [4]byte
		binary.BigEndian.PutUint32(checksum[:], control.DescribeContent(content).CRC32C)
		f.ownerResponse = marshalAuditCustody(f.t, map[string]any{"bucket": f.bucket.original.Identity.Name, "name": name.String(), "generation": "124", "metageneration": "1", "size": strconv.Itoa(len(content)), "crc32c": base64.StdEncoding.EncodeToString(checksum[:]), "timeCreated": f.now.Format(time.RFC3339Nano), "contentType": "application/json"})
	}
	f.ownerContent = bytes.Clone(content)
	f.installSDK(content)
	access := deploymentAuditOwnerAccess{scope: a.Scope(), original: f.bucket.original, projectNumber: f.bucket.projectNumber, object: name.String(), contentSHA256: backupHash(content), guardSHA256: backupHash(policy), observedAt: f.now, validUntil: f.now.Add(time.Minute), document: []byte(`{"syntheticGate":true}`), guard: f.guard}
	return access, []byte(`{"syntheticSpendingCleanup":true}`), access.validUntil, nil
}
func (f *storageAdapterFixture) installSDK(content []byte) {
	f.t.Helper()
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	row := []byte(`[]`)
	object := ""
	if len(f.ownerResponse) > 0 {
		var metadata map[string]any
		if json.Unmarshal(f.ownerResponse, &metadata) != nil {
			f.t.Fatal("owner fixture")
		}
		object = metadata["name"].(string)
		metadata["crc32c_hash"] = metadata["crc32c"]
		delete(metadata, "crc32c")
		delete(metadata, "contentType")
		row = marshalAuditCustody(f.t, []map[string]any{metadata})
	}
	var controlWire map[string]any
	if json.Unmarshal(f.controlResponse, &controlWire) != nil {
		f.t.Fatal("control fixture")
	}
	auditName, controlName := f.bucket.original.Identity.Name, controlWire["name"].(string)
	script := "#!/bin/sh\n" + lockFixtureIdentityScript("", f.guard)
	script += "if [ \"$4\" = " + quote(deploymentLockInsertProgram) + " ]; then printf 'owner-insert\\n' >> \"$CLOUDSDK_CONFIG/commands.log\"; printf '%s' " + quote(string(f.ownerResponse)) + "; exit 0; fi\n"
	script += "if [ \"$4\" = " + quote(controlBucketInsertProgram) + " ]; then case \"$6\" in\n"
	for _, step := range []struct {
		name, marker string
		response     []byte
	}{{auditName, "audit", f.bucket.response}, {controlName, "control", f.controlResponse}} {
		code := "0"
		if f.fault == "uncertain-"+step.marker {
			code = "23"
		}
		script += "*" + quote(step.name) + "*) printf '" + step.marker + "-insert\\n' >> \"$CLOUDSDK_CONFIG/commands.log\"; printf '%s' " + quote(string(step.response)) + "; exit " + code + ";;\n"
	}
	script += "*) exit 9;; esac; fi\ncase \"$4\" in *BucketNameInventoryV1*) case \"$6\" in\n"
	for _, name := range []string{auditName, controlName} {
		absent := strings.Replace(bucketNameEmptyFixture, "example-audit", name, 1)
		script += "*" + quote(name) + "*) printf '%s' " + quote(absent) + "; exit 0;;\n"
	}
	script += "*) exit 9;; esac;; esac\ncase \"$6\" in\n"
	script += "esac\nprintf '%s' " + quote(string(row)) + "\n"
	if err := os.WriteFile(f.python, []byte(script), 0700); err != nil {
		f.t.Fatal(err)
	}
	if object != "" {
		pinned := objectURL(f.bucket.original.Identity.Name, object) + "#124"
		scriptResponse(f.t, f.sdk, "storage_cat_"+strings.ReplaceAll(pinned, "/", "_"), string(content), 0)
	}
}

type delayedStorageAudit struct {
	*deploymentAuditBucketProvider
	fixture *storageAdapterFixture
}

func (p *delayedStorageAudit) InsertAuditBucket(ctx context.Context, request provision.AuditBucketCreationRequest, admission []byte) ([]byte, error) {
	f := p.fixture
	f.now = f.now.Add(time.Millisecond)
	var wire map[string]any
	if json.Unmarshal(f.bucket.response, &wire) != nil {
		f.t.Fatal("audit response")
	}
	created := f.now.Format(time.RFC3339Nano)
	wire["timeCreated"], wire["updated"] = created, created
	wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "0", "effectiveTime": created}
	f.bucket.response = marshalAuditCustody(f.t, wire)
	scriptResponse(f.t, f.sdk, "storage_buckets_describe_gs:__"+wire["name"].(string), string(f.bucket.response), 0)
	f.installSDK(nil)
	if f.fault == "audit-request-changed" {
		request.RetentionAfterOwnership.RetentionSeconds++
	}
	if f.fault == "audit-expired" {
		f.now = f.now.Add(2 * time.Minute)
	}
	raw, err := p.deploymentAuditBucketProvider.InsertAuditBucket(ctx, request, admission)
	f.now = f.now.Add(time.Millisecond)
	return raw, err
}

type delayedStorageControl struct {
	*deploymentControlBucketProvider
	fixture *storageAdapterFixture
}

func (p *delayedStorageControl) RevalidateControlBucket(ctx context.Context, a control.DeploymentApproval, creation control.DeploymentAuditBucketCreationEvidence, owner control.DeploymentAuditOwnerEvidence) ([]byte, time.Time, error) {
	// Original insertion access has expired. Admission must refresh permissions,
	// while preserving the original owner object and original direct response.
	p.fixture.now = fixedClock().Add(2 * time.Minute)
	return p.deploymentControlBucketProvider.RevalidateControlBucket(ctx, a, creation, owner)
}

func (p *delayedStorageControl) InsertControlBucket(ctx context.Context, request provision.ControlBucketCreationRequest, admission []byte) ([]byte, error) {
	f := p.fixture
	// Make the adapter transport interval strictly narrower than the controller
	// journal's dispatch interval, as it is with a real clock.
	f.now = f.now.Add(time.Millisecond)
	var wire map[string]any
	if json.Unmarshal(f.controlResponse, &wire) != nil {
		f.t.Fatal("control response")
	}
	created := f.now.Format(time.RFC3339Nano)
	wire["timeCreated"], wire["updated"] = created, created
	wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "2592000", "effectiveTime": created}
	f.controlResponse = marshalAuditCustody(f.t, wire)
	scriptResponse(f.t, f.sdk, "storage_buckets_describe_gs:__"+wire["name"].(string), string(f.controlResponse), 0)
	f.installSDK(f.ownerContent)
	raw, err := p.deploymentControlBucketProvider.InsertControlBucket(ctx, request, admission)
	f.now = f.now.Add(time.Millisecond)
	return raw, err
}

func TestDeploymentStorageControllersUseOwnerAndControlSDKAdapters(t *testing.T) {
	for _, fault := range []string{"none", "uncertain-audit", "uncertain-control", "creation-gate-denied", "audit-request-changed", "audit-expired"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, a, bucket, _ := auditCreationRecordFixture(t)
			f := &storageAdapterFixture{t: t, c: c, sdk: sdk, a: a, bucket: bucket, now: fixedClock(), guard: deletionGuardFixture(t), fault: fault}
			// The official Troubleshooter answers the project creation checks
			// and the IAM API the deletion guard, both from the fixture.
			decisions := map[string]string{}
			for _, permission := range []string{"storage.buckets.create", "storage.buckets.list", "serviceusage.services.use"} {
				decisions[permission] = strings.Replace(projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"), "compute.networks.create", permission, 1)
			}
			registerProjectIAMDecisions(t, sdk, decisions)
			scriptResponse(t, sdk, "iam_policies_get_"+f.guard.PolicyID, string(f.guard.Original), 0)
			c.clock = func() time.Time { return f.now }
			c.evidenceTTL = 2 * time.Minute
			plan, err := provision.Parse(a.PlanJSON())
			if err != nil {
				t.Fatal(err)
			}
			controlRequest, err := plan.ControlBucketRequest(f.now)
			if err != nil {
				t.Fatal(err)
			}
			var body provisionedControlBucketBody
			var wire map[string]any
			if json.Unmarshal(controlRequest.Body, &body) != nil || json.Unmarshal(bucket.response, &wire) != nil {
				t.Fatal("control body")
			}
			created := fixedClock().Add(2 * time.Minute).Format(time.RFC3339Nano)
			wire["name"], wire["generation"], wire["timeCreated"], wire["updated"] = body.Name, "1234567890123499", created, created
			wire["softDeletePolicy"] = map[string]any{"retentionDurationSeconds": "2592000", "effectiveTime": created}
			f.controlResponse = marshalAuditCustody(t, wire)
			scriptResponse(t, sdk, "storage_buckets_describe_gs:__"+body.Name, string(f.controlResponse), 0)
			scriptResponse(t, sdk, "services_list", `[{"config":{"name":"storage.googleapis.com"},"state":"ENABLED"},{"config":{"name":"policytroubleshooter.googleapis.com"},"state":"ENABLED"}]`, 0)
			f.python = filepath.Join(t.TempDir(), "python")
			if err := os.WriteFile(f.python, []byte("#!/bin/sh\nexit 9\n"), 0700); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(f.python)
			if err != nil {
				t.Fatal(err)
			}
			runtime := sdkRuntime{root: filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable)), python: f.python, pythonInfo: info}
			sdkInfo := marshalAuditCustody(t, map[string]any{"basic": map[string]string{"python_location": f.python, "version": "586.0.0"}, "installation": map[string]string{"sdk_root": runtime.root}})
			scriptResponse(t, sdk, "info", string(sdkInfo), 0)
			f.installSDK(nil)
			auditProvider, err := newDeploymentAuditBucketProvider(c, runtime, f)
			if err != nil {
				t.Fatal(err)
			}
			election, err := newDeploymentAuditOwnerProvider(c, runtime, f)
			if err != nil {
				t.Fatal(err)
			}
			controlProvider, err := newDeploymentControlBucketProvider(election)
			if err != nil {
				t.Fatal(err)
			}
			path, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			directory, err := control.NewStateDirectory(path)
			if err != nil {
				t.Fatal(err)
			}
			holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("a", 32), Hostname: "example-host", PID: 123, SessionID: strings.Repeat("b", 32)}
			got, err := control.CreateDeploymentStorage(context.Background(), control.DeploymentStorageOptions{Clock: c.clock, Approval: a, Directory: directory, Holder: holder, Audit: &delayedStorageAudit{auditProvider, f}, Election: election, Control: &delayedStorageControl{controlProvider, f}})
			calls := strings.Join(commandLog(t, sdk), "\n")
			switch fault {
			case "none":
				if err != nil {
					t.Fatal("connected bootstrap failed", err, controlProvider.state, election.state)
				}
				submission, err := controlSubmissionFromCreation(got.JSON(), a, f.now)
				if err != nil || submission.original.Generation != 1234567890123499 {
					t.Fatal("original control custody missing", err)
				}
			case "creation-gate-denied", "audit-request-changed", "audit-expired":
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("denied creation continued")
				}
			default:
				// The provider failed the insert (503): its outcome is unknown,
				// and the original failure record is preserved, not a guess.
				var original interface{ OriginalResponse() []byte }
				expected := []byte(`{"category":"http","httpStatus":503,"outcome":"unknown","schema":"ControlBucketInsertFailureV1"}`)
				if fault == "uncertain-audit" {
					expected = []byte(`{"category":"http","httpStatus":503,"outcome":"unknown","schema":"AuditBucketInsertFailureV1"}`)
				}
				if err == nil || len(got.JSON()) != 0 || !errors.As(err, &original) || !bytes.Equal(original.OriginalResponse(), expected) {
					t.Fatal("uncertain insertion lost or accepted", err, auditProvider.state, controlProvider.state, election.state)
				}
			}
			auditCount, ownerCount, controlCount := 1, 1, 1
			if fault == "uncertain-audit" {
				ownerCount, controlCount = 0, 0
			}
			if fault == "creation-gate-denied" || fault == "audit-request-changed" || fault == "audit-expired" {
				auditCount, ownerCount, controlCount = 0, 0, 0
			}
			if strings.Count(calls, "audit-insert") != auditCount || strings.Count(calls, "owner-insert") != ownerCount || strings.Count(calls, "control-insert") != controlCount {
				t.Fatal("creation count", calls)
			}
		})
	}
}
