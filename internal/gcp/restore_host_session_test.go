// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"go.mongodb.org/mongo-driver/v2/bson"
)

// restoreGateFixture is the restore session's gate after its target passed
// installation, volume, runtime and enrollment, with those verified records
// journaled exactly as the stages leave them.
type restoreGateFixture struct {
	s        *restoreHostSession
	request  hostoperation.Request
	evidence control.OwnershipEvidence
	journals map[string]*deploymentWriteJournalFiles
	clock    func() time.Time
}

func newRestoreGateFixture(t *testing.T) restoreGateFixture {
	t.Helper()
	f := newMaintenanceSessionFixture(t)
	pinned, _, _, _, _, _ := pbmProtectionFixture(t)
	cfg := pinned.Home.Configuration
	path, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(path, 0700) != nil {
		t.Fatal("private directory")
	}
	dir, err := control.NewStateDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	env := &restoreHostEnvironment{read: &ReadClient{clock: f.clock}, approval: f.approval, configuration: cfg, directory: dir,
		review:   provision.RestoreReview{Source: provision.RestoreSource{Member: "source.example.internal:27017"}, Backup: provision.RestoreBackup{Name: "ctrldb-" + bson.NewObjectID().Hex()}},
		verified: map[string][]byte{}, journals: map[string]*deploymentWriteJournalFiles{}}
	for _, stage := range []string{"restore-install", "restore-volume", "restore-runtime", "restore-enrollment"} {
		j := &deploymentWriteJournalFiles{directory: dir, directoryInfo: info, prefix: "restore-" + stage + "-op", records: map[string]deploymentLockJournalFile{}}
		if err := j.write("verified", map[string]string{"Schema": "RestoreStageVerifiedV1", "Stage": stage}); err != nil {
			t.Fatal(err)
		}
		env.journals[stage], env.verified[stage] = j, j.records["verified"].data
	}
	now := f.clock()
	hostRequest := hostoperation.Request{OperationID: "op-" + strings.Repeat("1", 16), Project: cfg.Project(), Zone: cfg.Zone(), InstanceID: "1234567890123", ManifestSHA256: strings.Repeat("a", 64), ExpiresAt: now.Add(20 * time.Minute).Truncate(time.Second)}
	s := &restoreHostSession{env: env, request: &hostRequest, issued: map[string][]byte{}, verified: map[string][]byte{}, until: now.Add(10 * time.Minute)}
	evidence, err := f.owner.Observe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Each precondition of the gate's current authority, named on failure.
	at := f.clock()
	if !f.approval.ValidUntil().After(at) {
		t.Fatal("fixture approval already expired", f.approval.ValidUntil(), at)
	}
	if !evidence.FreshAt(at) {
		t.Fatal("fixture ownership evidence not fresh")
	}
	if !env.priorVerified("restore-install", "restore-volume", "restore-runtime", "restore-enrollment") {
		t.Fatal("fixture stage records not verified")
	}
	if _, err := host.RenderProvisionedPBMStorage(cfg); err != nil {
		t.Fatal("fixture configuration has no PBM storage", err)
	}
	return restoreGateFixture{s, hostRequest, evidence, env.journals, f.clock}
}

var (
	restoreGateClaim     = strings.Repeat("d", 64)
	restoreGateContainer = strings.Repeat("c", 64)
)

func (f restoreGateFixture) issue(kind string) ([]byte, error) {
	return f.s.IssueHostProtection(context.Background(), kind, f.request, restoreGateClaim, restoreGateContainer, f.evidence, f.s.until)
}

// completeStorage records the sealed copied-storage chain the restores depend on.
func (f restoreGateFixture) completeStorage() {
	f.s.storageStep = len(hostoperation.PBMStorageSteps())
	f.s.verified["storage"] = []byte(`{"Schema":"HostPBMStorageV1"}`)
}

func TestRestoreHostSessionIssuesRestorePermitsOnlyInOrder(t *testing.T) {
	f := newRestoreGateFixture(t)
	ctx := context.Background()
	if document, err := f.issue("restore-base"); err == nil || document != nil {
		t.Fatal("restore permitted before the copied storage was sealed")
	}
	f.completeStorage()
	if document, err := f.issue("restore-pitr"); err == nil || document != nil {
		t.Fatal("point-in-time restore permitted before the verified base restore")
	}
	if _, err := f.issue("escrow"); err == nil {
		t.Fatal("deployment command permitted on a restore target")
	}
	base, err := f.issue("restore-base")
	if err != nil {
		t.Fatal(err)
	}
	var permit hostoperation.RestoreRehearsalPermit
	if json.Unmarshal(base, &permit) != nil || permit.Kind != "restore-base" || permit.OplogSeconds != 0 ||
		permit.BackupName != f.s.env.review.Backup.Name || permit.SourceMember != f.s.env.review.Source.Member ||
		permit.Request.ClaimSHA256 != restoreGateClaim || permit.Request.ContainerID != restoreGateContainer || permit.Request.InstanceID != f.request.InstanceID ||
		!permit.Request.ExpiresAt.Equal(f.request.ExpiresAt) || permit.ValidUntil.After(permit.ObservedAt.Add(hostoperation.RestorePermitLifetime("restore-base"))) || hostoperation.RestorePermitLifetime("restore-base") != 5*time.Minute {
		t.Fatal("base permit does not bind the reviewed backup, source and target", string(base))
	}
	// The host accepts exactly what the gate issued once the controller signs it.
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostoperation.VerifyRestoreRehearsalPermit(public, base, ed25519.Sign(key, base), f.clock()); err != nil {
		t.Fatal("target refuses the gate's base permit", err)
	}
	if again, err := f.issue("restore-base"); err == nil || again != nil {
		t.Fatal("base restore permitted twice")
	}
	altered := append([]byte(nil), base...)
	altered[len(altered)-2] ^= 1
	if f.s.RevalidateHostProtection(ctx, "restore-base", f.request, f.evidence, altered) == nil {
		t.Fatal("altered permit revalidated")
	}
	other := f.request
	other.InstanceID = "9999999999999"
	if f.s.RevalidateHostProtection(ctx, "restore-base", other, f.evidence, base) == nil {
		t.Fatal("permit revalidated for another target")
	}
	if err := f.s.RevalidateHostProtection(ctx, "restore-base", f.request, f.evidence, base); err != nil {
		t.Fatal(err)
	}
	now := f.clock()
	last := uint32(now.Add(-time.Hour).Unix())
	end := uint32(now.Add(-2 * time.Minute).Unix())
	snapshot := hostmongo.BackupSnapshot{Name: permit.BackupName, LastWrite: hostmongo.Timestamp{Seconds: last, Increment: 1}}
	receipt, _ := json.Marshal(hostoperation.RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: restoreGateClaim, Kind: "restore-base", Backup: snapshot, Window: &hostmongo.PITRWindow{Backup: snapshot, End: hostmongo.Timestamp{Seconds: end, Increment: 1}}, Verified: true})
	if err := f.s.VerifyHostProtectionResult(ctx, "restore-base", f.request, f.evidence, base, receipt); err != nil {
		t.Fatal(err)
	}
	if f.s.VerifyHostProtectionResult(ctx, "restore-base", f.request, f.evidence, base, receipt) == nil {
		t.Fatal("base result recorded twice")
	}
	pitr, err := f.issue("restore-pitr")
	if err != nil {
		t.Fatal(err)
	}
	permit = hostoperation.RestoreRehearsalPermit{}
	if json.Unmarshal(pitr, &permit) != nil || permit.Kind != "restore-pitr" || permit.BackupName != snapshot.Name || permit.OplogSeconds != end-60 || permit.OplogSeconds <= last {
		t.Fatal("point-in-time permit is not one minute before the copied window's end", string(pitr))
	}
	if _, err := hostoperation.VerifyRestoreRehearsalPermit(public, pitr, ed25519.Sign(key, pitr), f.clock()); err != nil {
		t.Fatal("target refuses the gate's point-in-time permit", err)
	}
}

// Admission renewal may extend the session between the controller's
// observation and issuance; the permit stays within the observed window
// (race run 3735cb6a), and an observed window already over issues nothing.
func TestRestoreHostSessionPermitStaysWithinObservedWindow(t *testing.T) {
	f := newRestoreGateFixture(t)
	f.completeStorage()
	ctx := context.Background()
	if document, err := f.s.IssueHostProtection(ctx, "restore-base", f.request, restoreGateClaim, restoreGateContainer, f.evidence, f.clock().Add(-time.Second)); err == nil || document != nil || len(f.s.issued) != 0 {
		t.Fatal("permit issued after the observed window ended")
	}
	observed := f.clock().Add(10 * time.Second)
	if !observed.Before(f.s.until) {
		t.Fatal("fixture session window does not outlast the observed window")
	}
	document, err := f.s.IssueHostProtection(ctx, "restore-base", f.request, restoreGateClaim, restoreGateContainer, f.evidence, observed)
	if err != nil {
		t.Fatal(err)
	}
	var permit hostoperation.RestoreRehearsalPermit
	if json.Unmarshal(document, &permit) != nil || permit.ValidUntil.After(observed) {
		t.Fatal("permit outlives the observed window", string(document))
	}
}

func TestRestoreHostSessionStopsWithoutCurrentAuthority(t *testing.T) {
	for _, fault := range []string{"failed", "expired", "tampered-enrollment", "other-request"} {
		t.Run(fault, func(t *testing.T) {
			f := newRestoreGateFixture(t)
			f.completeStorage()
			request := f.request
			switch fault {
			case "failed":
				f.s.failed = true
			case "expired":
				f.s.until = f.clock().Add(-time.Second)
			case "tampered-enrollment":
				if err := os.WriteFile(f.journals["restore-enrollment"].path("verified"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			case "other-request":
				request.Zone = "other-zone1-a"
			}
			document, err := f.s.IssueHostProtection(context.Background(), "restore-base", request, restoreGateClaim, restoreGateContainer, f.evidence, f.s.until)
			if err == nil || document != nil || len(f.s.issued) != 0 {
				t.Fatal("restore permitted without current authority")
			}
		})
	}
}
