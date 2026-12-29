// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

func growthOriginalBootRecords(t *testing.T, s *diskGrowthSource) ed25519.PrivateKey {
	t.Helper()
	var plan struct{ Manifest json.RawMessage }
	if json.Unmarshal(s.plan.JSON(), &plan) != nil {
		t.Fatal("plan")
	}
	document, err := config.DecodeManifest(plan.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Spec struct {
			MongoDB struct {
				ReplicaSet string `json:"replicaSet"`
			} `json:"mongodb"`
		} `json:"spec"`
	}
	if json.Unmarshal(plan.Manifest, &spec) != nil {
		t.Fatal("replica set")
	}
	original, err := s.originalInitialBucket("control")
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pin := backupHash(public)
	layout, err := hostlayout.New(s.inputs.StackDirectory, s.inputs.DataMount)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	runtimeDir, err := hostruntime.SourceDirectory(s.inputs.StackDirectory)
	if err != nil {
		t.Fatal(err)
	}
	at := approvedAt(s.approval).Add(time.Minute)
	op := s.approval.Scope().OperationID
	request := hostoperation.Request{OperationID: op, Project: s.host.Project, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, FilesystemUUID: s.volume.FilesystemUUID, BootDevice: s.host.Boot.Device, DataDevice: s.host.Data.Device, ManifestSHA256: cfg.Revision(), PlanSHA256: s.approval.Scope().PlanSHA256, BundleSHA256: s.inputs.Executor.BundleSHA256, EngineSHA256: engine.SHA256(), ReplicaSet: spec.Spec.MongoDB.ReplicaSet, MemberDNS: "mongo.example.internal", Scripts: []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}, ExpiresAt: at.Add(3 * time.Minute).Truncate(time.Second), EscrowControllerKeySHA256: pin, PBMControllerKeySHA256: pin}
	runner := growthSourceJSON(t, hostoperation.RunnerInput{Schema: "HostRunnerInputV1", Request: request, Manifest: plan.Manifest, RuntimeDirectory: runtimeDir})
	if _, err := hostoperation.ParseRunnerInput(runner, at); err != nil {
		t.Fatal("runner", err)
	}
	prefix := "deployment-host-enrollment-" + op
	growthSourceWrite(t, s.directory, prefix+".inputs.json", hostoperation.SessionEnrollmentInput{Schema: "HostSessionEnrollmentV1", PublicKey: public, RunnerInput: runner})
	receipt := hostoperation.SessionEnrollmentReceipt{Schema: "HostSessionEnrollmentResultV1", OperationID: op, SessionKeySHA256: pin, InputSHA256: backupHash(runner), BundleSHA256: request.BundleSHA256, RecordedAt: at, ExpiresAt: request.ExpiresAt}
	result := growthSourceWrite(t, s.directory, prefix+".receipt.json", receipt)
	pending := receipt
	pending.Schema = "HostSessionEnrollmentIntentV1"
	pending.RecordedAt = at.Add(-time.Second)
	verification := hosttransport.EnrollmentVerification{Schema: "HostEnrollmentVerificationV1", SessionKeySHA256: pin, InputSHA256: backupHash(runner), Intent: growthSourceJSON(t, pending), Result: result}
	growthSourceWrite(t, s.directory, prefix+".readback.json", struct {
		Verification hosttransport.EnrollmentVerification
		Succeeded    bool
	}{verification, true})
	resources := hostoperation.BootResourceIdentity{Project: s.host.Project, ProjectNumber: s.number, Zone: s.host.Zone, InstanceName: s.host.Instance.Name, InstanceID: s.host.Instance.ID, ServiceAccount: cfg.HostServiceAccount(), BootDisk: hostoperation.BootDiskIdentity{Name: s.host.Boot.Name, ID: s.host.Boot.ID, DeviceName: s.host.Boot.Device}, DataDisk: hostoperation.BootDiskIdentity{Name: s.host.Data.Name, ID: s.host.Data.ID, DeviceName: s.host.Data.Device}}
	c := hostoperation.BootConfiguration{Control: hostlock.Target{Project: s.host.Project, ProjectNumber: s.number, Environment: cfg.Environment(), Bucket: original.Identity.Name, BucketGeneration: fmt.Sprint(original.Generation), BucketCreatedAt: original.TimeCreated}, PrivateAddress: cfg.PrivateAddress(), ReplicaSet: request.ReplicaSet, MemberDNS: request.MemberDNS, Resources: resources, StackDirectory: layout.StackDirectory(), DataMount: layout.DataMount(), FilesystemUUID: s.volume.FilesystemUUID, ManifestSHA256: cfg.Revision(), BundleSHA256: request.BundleSHA256, EngineSHA256: engine.SHA256(), RuntimeSHA256: hostruntime.CatalogSHA256()}
	c.BackupSchedule.Time, c.BackupSchedule.JitterMinutes = cfg.BackupSchedule()
	stack, err := host.RenderStack(netip.MustParseAddr(c.PrivateAddress), c.ReplicaSet, layout)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"config/mongod.json", "engine/containerd.toml", "engine/daemon.json", "secrets/mongod-keyfile", "secrets/pbm-agent.yaml", "tls/mongod/ca.pem", "tls/mongod/mongod.pem", "tls/pbm/ca.pem"} {
		digest := strings.Repeat("c", 64)
		switch path {
		case "config/mongod.json":
			digest = backupHash(stack.MongodJSON())
		case "engine/containerd.toml":
			digest = backupHash(engine.ContainerdTOML())
		case "engine/daemon.json":
			digest = backupHash(engine.DaemonJSON())
		}
		c.Files = append(c.Files, hostoperation.BootFileDigest{Path: path, SHA256: digest})
	}
	issued := at.Add(10 * time.Second)
	boot := hostoperation.BootAuthorization{Schema: "HostBootAuthorizationV1", OperationID: op, ClaimSHA256: strings.Repeat("d", 64), Configuration: c, ProtectionSHA256: strings.Repeat("e", 64), CompletionSHA256: strings.Repeat("f", 64), IssuedAt: issued, InstallBefore: issued.Add(30 * time.Second)}
	raw := growthSourceJSON(t, boot)
	if _, err := hostoperation.VerifyBootAuthorization(public, raw, ed25519.Sign(key, raw), issued); err != nil {
		t.Fatal("boot grant", err)
	}
	// Reused ownership may predate issuance, but must cover the recorded result.
	growthSourceWrite(t, s.directory, "host-admission-"+op+".activation.intent.json", struct {
		Schema              string
		Ownership           json.RawMessage
		Document, Signature []byte
	}{"DeploymentHostActivationIntentV1", growthSourceOwner(t, s.approval, issued.Add(-time.Second)), raw, ed25519.Sign(key, raw)})
	units, err := hostsystemd.RenderAutomation(c.StackDirectory, c.DataMount, c.BundleSHA256, pin, c.BackupSchedule)
	if err != nil {
		t.Fatal(err)
	}
	activated := issued.Add(5 * time.Second)
	automation := hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: "example-systemd", Written: units.Names(), ReplyAccepted: true, Started: units.Timers(), Verified: true, ObservedAt: activated}
	activation := hostoperation.ActivationResult{Schema: "HostActivationResultV1", ClaimSHA256: boot.ClaimSHA256, AuthorizationSHA256: backupHash(raw), Automation: automation, RecordedAt: activated}
	frame := hostoperation.ControllerFrame{Kind: "activation-result", Document: growthSourceJSON(t, struct {
		Schema    string                         `json:"schema"`
		Receipt   hostoperation.ActivationResult `json:"receipt"`
		Succeeded bool                           `json:"succeeded"`
	}{"HostControllerActivationResultV1", activation, true})}
	growthSourceWrite(t, s.directory, "host-admission-"+op+".activation.result.json", struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}{"DeploymentHostActivationResultV1", frame})
	return key
}

func TestDiskGrowthBootEvidenceBindsOriginalEnrollmentAndActivation(t *testing.T) {
	dir, a, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, a.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	growthInitialBucketRecords(t, source)
	growthOriginalBootRecords(t, source)
	evidence, err := source.originalBootEvidence()
	if err != nil || evidence.grant == nil || evidence.grant.InstallableAt(now) || evidence.storage.SHA256() == "" {
		t.Fatal("historical boot evidence", err)
	}
	names := []string{"deployment-host-enrollment-" + a.Scope().OperationID + ".inputs.json", "deployment-host-enrollment-" + a.Scope().OperationID + ".receipt.json", "deployment-host-enrollment-" + a.Scope().OperationID + ".readback.json", "host-admission-" + a.Scope().OperationID + ".activation.intent.json", "host-admission-" + a.Scope().OperationID + ".activation.result.json"}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir.Path(), name)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := os.WriteFile(path, original, 0600); err != nil {
					t.Fatal(err)
				}
			}()
			if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
				t.Fatal(err)
			}
			fresh, err := readDiskGrowthSource(dir, a.Scope().OperationID, now)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.originalBootEvidence(); err == nil {
				t.Fatal("incomplete host history accepted")
			}
		})
	}
}

func TestDiskGrowthBootEvidenceRejectsResignedDrift(t *testing.T) {
	dir, a, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, a.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	growthInitialBucketRecords(t, source)
	key := growthOriginalBootRecords(t, source)
	name := "host-admission-" + a.Scope().OperationID + ".activation.intent.json"
	path := filepath.Join(dir.Path(), name)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"instance", "data disk", "control generation", "service account", "private address", "operation", "filesystem", "enrollment key", "signature", "late issuance"} {
		t.Run(fault, func(t *testing.T) {
			var intent struct {
				Schema              string
				Ownership           json.RawMessage
				Document, Signature []byte
			}
			if json.Unmarshal(original, &intent) != nil {
				t.Fatal("intent")
			}
			var boot hostoperation.BootAuthorization
			if json.Unmarshal(intent.Document, &boot) != nil {
				t.Fatal("boot")
			}
			switch fault {
			case "instance":
				boot.Configuration.Resources.InstanceID = "999999"
			case "data disk":
				boot.Configuration.Resources.DataDisk.ID = "999998"
			case "control generation":
				boot.Configuration.Control.BucketGeneration = "999997"
			case "service account":
				boot.Configuration.Resources.ServiceAccount = "foreign@" + boot.Configuration.Resources.Project + ".iam.gserviceaccount.com"
			case "private address":
				boot.Configuration.PrivateAddress = "10.99.0.9"
				layout, e := hostlayout.New(boot.Configuration.StackDirectory, boot.Configuration.DataMount)
				if e != nil {
					t.Fatal(e)
				}
				stack, e := host.RenderStack(netip.MustParseAddr(boot.Configuration.PrivateAddress), boot.Configuration.ReplicaSet, layout)
				if e != nil {
					t.Fatal(e)
				}
				boot.Configuration.Files[0].SHA256 = backupHash(stack.MongodJSON())
			case "operation":
				boot.OperationID = "op-ffffffffffffffff"
			case "filesystem":
				boot.Configuration.FilesystemUUID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
			case "late issuance":
				boot.IssuedAt = source.completion.CompletedAt.Add(time.Second)
				boot.InstallBefore = boot.IssuedAt.Add(30 * time.Second)
			}
			intent.Document = growthSourceJSON(t, boot)
			intent.Signature = ed25519.Sign(key, intent.Document)
			if fault == "enrollment key" {
				_, other, e := ed25519.GenerateKey(rand.Reader)
				if e != nil {
					t.Fatal(e)
				}
				intent.Signature = ed25519.Sign(other, intent.Document)
			}
			if fault == "signature" {
				intent.Signature[0] ^= 1
			}
			if fault != "enrollment key" && fault != "signature" && fault != "late issuance" {
				if _, e := hostoperation.VerifyBootAuthorization(key.Public().(ed25519.PublicKey), intent.Document, intent.Signature, boot.IssuedAt); e != nil {
					t.Fatal("drift fixture must remain a valid signed grant", e)
				}
			}
			growthSourceWrite(t, dir, name, intent)
			fresh, e := readDiskGrowthSource(dir, a.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fresh.originalBootEvidence(); e == nil {
				t.Fatal("foreign boot evidence accepted")
			}
		})
	}
}
