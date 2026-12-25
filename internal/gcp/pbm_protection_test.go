// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Composition tests deliberately manufacture package-private evidence. Actual
// provider observation is tested separately; this does not certify live GCP.
func pbmProtectionFixture(t *testing.T) (BackupConfigurationRequest, BackupAccessObservation, HostDiskBinding, HostBackupIdentity, hostoperation.Request, time.Time) {
	t.Helper()
	r := backupTransferFixture(t)
	var manifest map[string]any
	if err := json.Unmarshal(r.Home.Configuration.Manifest().JSON(), &manifest); err != nil {
		t.Fatal(err)
	}
	spec := manifest["spec"].(map[string]any)
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	pbm := spec["pbm"].(map[string]any)
	pbm["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	pbm["backup"].(map[string]any)["parallelCollections"] = 1
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	r.Home.Configuration, r.DR.Configuration = c, c
	binding, err := backupConfigurationRequestBinding(r)
	if err != nil {
		t.Fatal(err)
	}
	target, _, _, _ := hostDiskFixture(t)
	target.Instance.Name, target.Data.Name = c.Instance(), c.DataDisk()
	now := fixedClock()
	data := []byte(`{"compositionFixture":true}`)
	access := BackupAccessObservation{data: data, hash: backupHash(data), requestSHA256: binding, account: target.Account, observedAt: now.Add(-time.Minute), validUntil: now.Add(2 * time.Minute)}
	disks := HostDiskBinding{target: target, observedAt: now.Add(-10 * time.Second), validUntil: now.Add(40 * time.Second)}
	identity := HostBackupIdentity{target: target, writer: r.Home.Writer, observedAt: now.Add(-5 * time.Second), validUntil: now.Add(50 * time.Second), digest: strings.Repeat("a", 64)}
	request := hostoperation.Request{Project: target.Project, Zone: target.Zone, InstanceID: target.Instance.ID, BootDevice: target.Boot.Device, DataDevice: target.Data.Device, ManifestSHA256: c.Revision(), ExpiresAt: now.Add(time.Minute)}
	return r, access, disks, identity, request, now
}

func TestPBMProtectionBindsCompleteEvidenceAndEarliestExpiry(t *testing.T) {
	r, access, disks, identity, request, now := pbmProtectionFixture(t)
	proof, err := BindPBMProtection(r, access, disks, identity, request, now)
	if err != nil {
		t.Fatal(err)
	}
	if proof.ObservedAt() != access.ObservedAt() || proof.ValidUntil() != disks.ValidUntil() || proof.SHA256() != backupHash(proof.JSON()) {
		t.Fatal("binding refreshed or extended evidence")
	}
	data := proof.JSON()
	data[0] ^= 1
	if proof.SHA256() != backupHash(proof.JSON()) {
		t.Fatal("evidence bytes alias caller")
	}
	request.ExpiresAt = now.Add(time.Second)
	proof, err = BindPBMProtection(r, access, disks, identity, request, now)
	if err != nil || proof.ValidUntil() != request.ExpiresAt {
		t.Fatal("host approval expiry ignored")
	}
}

func TestPBMProtectionRejectsMixedOrExpiredEvidence(t *testing.T) {
	for _, fault := range []string{"missing access", "missing disks", "missing identity", "account", "manifest", "bucket", "writer", "instance", "data disk", "expired access", "expired disks", "expired identity", "future", "corrupt access"} {
		t.Run(fault, func(t *testing.T) {
			r, access, disks, identity, request, now := pbmProtectionFixture(t)
			switch fault {
			case "missing access":
				access = BackupAccessObservation{}
			case "missing disks":
				disks = HostDiskBinding{}
			case "missing identity":
				identity = HostBackupIdentity{}
			case "account":
				access.account = "foreign@example.invalid"
			case "manifest":
				request.ManifestSHA256 = strings.Repeat("f", 64)
			case "bucket":
				r.HomeBucket.Generation++
			case "writer":
				identity.writer.UniqueID = "323456789012345678901"
			case "instance":
				identity.target.Instance.ID = "9999"
			case "data disk":
				identity.target.Data.ID = "9999"
			case "expired access":
				access.validUntil = now
			case "expired disks":
				disks.validUntil = now
			case "expired identity":
				identity.validUntil = now
			case "future":
				identity.observedAt = now.Add(time.Second)
			case "corrupt access":
				access.data = []byte(`{}`)
			}
			proof, err := BindPBMProtection(r, access, disks, identity, request, now)
			if err == nil || proof.SHA256() != "" || len(proof.JSON()) != 0 {
				t.Fatal("partial or mismatching protection admitted")
			}
		})
	}
}

func TestPBMProtectionConsumptionRequiresOriginalHostRequest(t *testing.T) {
	r, access, disks, identity, request, now := pbmProtectionFixture(t)
	request.Scripts = []string{"mdb-pbm-init"}
	proof, err := BindPBMProtection(r, access, disks, identity, request, now)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedPBMStorage(r.Home.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	account := disks.Target().Account
	if !proof.MatchesHostRequest(account, request, desired, now) {
		t.Fatal("original request rejected")
	}
	otherManifest := backupDenyManifest(t, r.Home.Configuration, func(p map[string]any) {
		p["replication"].(map[string]any)["drVersioning"].(map[string]any)["noncurrentRetentionDays"] = 61
	})
	otherStorage, err := host.RenderProvisionedPBMStorage(otherManifest)
	if err != nil || otherStorage.SHA256() != desired.SHA256() || otherStorage.ManifestRevision() == desired.ManifestRevision() {
		t.Fatal("invalid same-storage different-manifest fixture", err)
	}
	if proof.MatchesHostRequest(account, request, otherStorage, now) {
		t.Fatal("same storage bytes allowed an unreviewed manifest")
	}
	mutations := map[string]func(*hostoperation.Request){
		"key":        func(r *hostoperation.Request) { r.PBMControllerKeySHA256 = strings.Repeat("b", 64) },
		"filesystem": func(r *hostoperation.Request) { r.FilesystemUUID = "replaced" },
		"operation":  func(r *hostoperation.Request) { r.OperationID = "op-ffffffffffffffff" },
		"project":    func(r *hostoperation.Request) { r.Project = "other-project" },
		"zone":       func(r *hostoperation.Request) { r.Zone = "us-central1-b" },
		"instance":   func(r *hostoperation.Request) { r.InstanceID = "9999" },
		"boot":       func(r *hostoperation.Request) { r.BootDevice = "other-boot" },
		"data":       func(r *hostoperation.Request) { r.DataDevice = "other-data" },
		"manifest":   func(r *hostoperation.Request) { r.ManifestSHA256 = strings.Repeat("c", 64) },
		"plan":       func(r *hostoperation.Request) { r.PlanSHA256 = strings.Repeat("d", 64) },
		"bundle":     func(r *hostoperation.Request) { r.BundleSHA256 = strings.Repeat("e", 64) },
		"engine":     func(r *hostoperation.Request) { r.EngineSHA256 = strings.Repeat("f", 64) },
		"ca":         func(r *hostoperation.Request) { r.CASHA256 = strings.Repeat("a", 64) },
		"replica":    func(r *hostoperation.Request) { r.ReplicaSet = "other" },
		"dns":        func(r *hostoperation.Request) { r.MemberDNS = "other.example.invalid" },
		"scripts":    func(r *hostoperation.Request) { r.Scripts = []string{"mdb-user-init"} },
		"expiry":     func(r *hostoperation.Request) { r.ExpiresAt = r.ExpiresAt.Add(time.Second) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := request
			mutate(&candidate)
			if proof.MatchesHostRequest(account, candidate, desired, now) {
				t.Fatal("protection evidence reused for changed request")
			}
		})
	}
	if proof.MatchesHostRequest("other@example.invalid", request, desired, now) || proof.MatchesHostRequest(account, request, host.PBMStorageConfiguration{}, now) || proof.MatchesHostRequest(account, request, desired, proof.ValidUntil()) || proof.MatchesHostRequest(account, request, desired, proof.ObservedAt().Add(-time.Nanosecond)) || (PBMProtectionObservation{}).MatchesHostRequest(account, request, desired, now) {
		t.Fatal("wrong account, missing configuration or invalid evidence lifetime accepted")
	}
	request.Scripts[0] = "replaced"
	if proof.MatchesHostRequest(account, request, desired, now) {
		t.Fatal("source slice mutation changed immutable binding")
	}
	request.Scripts[0] = "mdb-pbm-init"
	if !proof.MatchesHostRequest(account, request, desired, now) {
		t.Fatal("original request binding was lost")
	}
	proof.data = []byte(`{}`)
	if proof.MatchesHostRequest(account, request, desired, now) {
		t.Fatal("corrupt evidence accepted")
	}
}

type protectionReaderFixture struct {
	access   BackupAccessObservation
	identity HostBackupIdentity
	disks    HostDiskBinding
	calls    []string
	hook     func(string)
	fail     string
}

func (f *protectionReaderFixture) step(ctx context.Context, name string) error {
	f.calls = append(f.calls, name)
	if f.hook != nil {
		f.hook(name)
	}
	if name == f.fail {
		return errors.New("synthetic provider failure")
	}
	return ctx.Err()
}
func (f *protectionReaderFixture) ObserveBackupAccess(ctx context.Context, _ string, _ BackupConfigurationRequest) (BackupAccessObservation, error) {
	return f.access, f.step(ctx, "access")
}
func (f *protectionReaderFixture) ObserveHostBackupIdentity(ctx context.Context, _ HostDiskTarget, _ IAMServiceAccountObservation) (HostBackupIdentity, error) {
	return f.identity, f.step(ctx, "identity")
}
func (f *protectionReaderFixture) ObserveHostDisks(ctx context.Context, _ HostDiskTarget) (HostDiskBinding, error) {
	return f.disks, f.step(ctx, "disks")
}

func TestObservePBMProtectionOrdersReadsAndPreservesOriginalRequestDeadline(t *testing.T) {
	r, access, disks, identity, request, now := pbmProtectionFixture(t)
	request.Scripts = []string{"mdb-pbm-init"}
	original := request
	original.Scripts = append([]string(nil), request.Scripts...)
	reader := &protectionReaderFixture{access: access, identity: identity, disks: disks}
	reader.hook = func(stage string) {
		if stage == "access" {
			request.Scripts[0] = "changed-by-caller"
		}
	}
	got, err := observePBMProtection(context.Background(), reader, func() time.Time { return now }, 5*time.Second, disks.Target().Account, r, disks.Target(), request)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := host.RenderProvisionedPBMStorage(r.Home.Configuration)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reader.calls, []string{"access", "identity", "disks"}) || got.ValidUntil() != now.Add(5*time.Second) || !got.MatchesHostRequest(disks.Target().Account, original, desired, now) || got.MatchesHostRequest(disks.Target().Account, request, desired, now) {
		t.Fatal("read order, outer expiry or original request binding lost")
	}
}

func TestObservePBMProtectionStopsAtEachFailedOrExpiredStage(t *testing.T) {
	for _, stage := range []string{"access", "identity", "disks"} {
		for _, fault := range []string{"provider", "cancel", "expiry", "clock regression"} {
			t.Run(stage+"/"+fault, func(t *testing.T) {
				r, access, disks, identity, request, now := pbmProtectionFixture(t)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				at := now
				reader := &protectionReaderFixture{access: access, identity: identity, disks: disks}
				reader.hook = func(current string) {
					if current != stage {
						return
					}
					switch fault {
					case "provider":
						reader.fail = stage
					case "cancel":
						cancel()
					case "expiry":
						at = request.ExpiresAt
					case "clock regression":
						at = now.Add(-time.Second)
					}
				}
				got, err := observePBMProtection(ctx, reader, func() time.Time { return at }, time.Minute, disks.Target().Account, r, disks.Target(), request)
				if err == nil || got.SHA256() != "" || reader.calls[len(reader.calls)-1] != stage {
					t.Fatal("partial proof or subsequent read after failure")
				}
				if pbmObservationFailureStage(err) != stage || err.Error() != errBackupDeny.Error() {
					t.Fatal("missing fixed observation stage or unsafe error text")
				}
			})
		}
	}
}

func TestObservePBMProtectionRejectsRetargetingBeforeProvider(t *testing.T) {
	for _, fault := range []string{"account", "project", "manifest", "instance", "data disk", "expired", "bucket"} {
		t.Run(fault, func(t *testing.T) {
			r, access, disks, identity, request, now := pbmProtectionFixture(t)
			target := disks.Target()
			account := target.Account
			switch fault {
			case "account":
				account = "foreign@example.invalid"
			case "project":
				request.Project = "other-project"
			case "manifest":
				request.ManifestSHA256 = strings.Repeat("f", 64)
			case "instance":
				target.Instance.Name = "foreign-node"
			case "data disk":
				target.Data.Name = "foreign-data"
			case "expired":
				request.ExpiresAt = now
			case "bucket":
				r.DR.Class = BackupHome
			}
			reader := &protectionReaderFixture{access: access, identity: identity, disks: disks}
			got, err := observePBMProtection(context.Background(), reader, func() time.Time { return now }, time.Minute, account, r, target, request)
			if err == nil || got.SHA256() != "" || len(reader.calls) != 0 {
				t.Fatal("invalid scope reached provider")
			}
		})
	}
}
