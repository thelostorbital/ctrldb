// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"golang.org/x/crypto/ssh"
)

func TestEscrowWriteReadbackBindsEveryHostReportedVersion(t *testing.T) {
	for _, fault := range []string{"valid", "name", "key", "etag", "created", "hash", "missing", "extra", "duplicate host", "duplicate provider"} {
		t.Run(fault, func(t *testing.T) {
			request, _ := escrowMetadataFixture(t)
			var receipt hostoperation.EscrowWriteReceipt
			var metadata []escrowVersionMetadata
			for _, claim := range request.Versions {
				at := fixedClock().Add(-time.Second)
				receipt.Versions = append(receipt.Versions, hostoperation.EscrowVersionWrite{Key: claim.Key, Version: claim.Version, SHA256: claim.HostReportedSHA256, Etag: `"etag"`, AddedAt: at})
				metadata = append(metadata, escrowVersionMetadata{Key: claim.Key, Version: claim.Version, CreatedAt: at, Etag: `"etag"`, HostReportedSHA256: claim.HostReportedSHA256})
			}
			switch fault {
			case "name":
				metadata[0].Version += "1"
			case "key":
				metadata[0].Key = "foreign"
			case "etag":
				metadata[0].Etag = `"changed"`
			case "created":
				metadata[0].CreatedAt = metadata[0].CreatedAt.Add(time.Nanosecond)
			case "hash":
				metadata[0].HostReportedSHA256 = strings.Repeat("b", 64)
			case "missing":
				metadata = metadata[:3]
			case "extra":
				metadata = append(metadata, metadata[0])
			case "duplicate host":
				receipt.Versions[1] = receipt.Versions[0]
			case "duplicate provider":
				metadata[1] = metadata[0]
			}
			if escrowClaimsMetadataMatches(receipt.Versions, metadata) != (fault == "valid") {
				t.Fatal("host receipt metadata binding", fault)
			}
		})
	}
}

func TestEscrowWriteReadbackRequiresOriginalSession(t *testing.T) {
	for _, session := range []*deploymentHostSession{nil, {}, {access: &deploymentHostInstaller{}}} {
		if _, err := session.observeEscrowProgress(context.Background()); err == nil {
			t.Fatal("unbound readback")
		}
	}
}

func publishApplyEscrowVersions(sdk string, desired host.EscrowConfiguration, receipt hostoperation.EscrowWriteReceipt, fault string) error {
	replicas := []map[string]string{}
	for _, region := range desired.ReplicationRegions() {
		replicas = append(replicas, map[string]string{"location": region})
	}
	for i, version := range receipt.Versions {
		parts := strings.Split(version.Version, "/")
		if len(parts) != 6 {
			return errors.New("escrow version identity")
		}
		state := "ENABLED"
		if fault == "disabled" && i == 0 {
			state = "DISABLED"
		}
		metadata := []map[string]any{{"name": version.Version, "createTime": version.AddedAt, "state": state, "etag": version.Etag, "clientSpecifiedPayloadChecksum": true, "replicationStatus": map[string]any{"userManaged": map[string]any{"replicas": replicas}}}}
		for projection, value := range map[string]any{escrowVersionsProjection: metadata, "json(name,state)": []secretVersionRow{{Name: version.Version, State: state}}} {
			raw, err := json.Marshal(value)
			if err != nil {
				return err
			}
			name := "secrets_versions_list_" + parts[3] + "." + backupHash([]byte("--format="+projection))
			if err := os.WriteFile(filepath.Join(sdk, "responses", name), raw, 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

func TestApplyApprovedDeploymentEscrowReadbackRefusalThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		// Escrow version listings: Go requests to the composite provider plus
		// any legacy projected listings in the SDK command log.
		versionReads := func() int {
			log, _ := os.ReadFile(filepath.Join(f.State.SDK, "commands.log"))
			return strings.Count(string(log), "--format="+escrowVersionsProjection) + compositeRequestCount(f.Path, http.MethodGet, `secretmanager\.googleapis\.com/v1/projects/[^/]+/secrets/[^/]+/versions`)
		}
		peer := func(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput) error {
			// Let the controller observe the disabled version and retry the
			// read once, then disconnect. No later host step may be issued.
			done := make(chan struct{})
			defer close(done)
			watchStarted := false
			var readbackRefused atomic.Bool
			watch := func() {
				ticker := time.NewTicker(100 * time.Millisecond)
				defer ticker.Stop()
				deadline := time.NewTimer(time.Minute)
				defer deadline.Stop()
				for {
					select {
					case <-done:
						return
					case <-deadline.C:
						_ = conn.Close()
						return
					case <-ticker.C:
						if versionReads() >= 2 {
							readbackRefused.Store(true)
							_ = conn.Close()
							return
						}
					}
				}
			}
			err := serveProtectedHostSession(conn, server, enrollment, 1, nil, func(desired host.EscrowConfiguration, receipt hostoperation.EscrowWriteReceipt) error {
				if err := publishApplyEscrowVersions(f.State.SDK, desired, receipt, "disabled"); err != nil {
					return err
				}
				if !watchStarted {
					watchStarted = true
					go watch()
				}
				return nil
			})
			if readbackRefused.Load() && (errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)) {
				return nil
			}
			return err
		}
		result, reached, err := runPublicApplyHostFixture(t, f, peer, func() { seedApplyEscrowReadiness(t, f) })
		verifyPublicApplyStopped(t, f, result, reached, err, control.DeploymentHostSessionProgress{AdmissionDispatched: true, ClaimRecorded: true, Initialized: true, ProtectionReady: true, ProtectionCompleted: 0})
		operation := f.Options.Approval.Scope().OperationID
		for _, blocked := range []string{"escrow.pbm", "escrow.keyfile", "escrow.cakey", "escrow.seal", "storage"} {
			path := filepath.Join(f.Options.Directory.Path(), "host-admission-"+operation+".protection."+blocked+".intent.json")
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("disabled escrow version admitted a later command", blocked, err)
			}
		}
		journal := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-host-session-" + operation}
		if _, err := os.Stat(journal.path("escrow-versions")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("disabled version recorded verified", err)
		}
		if versionReads() < 2 {
			t.Fatal("independent escrow metadata read missing")
		}
	})
}

func TestEscrowWriteReadbackRequiresUnchangedDurableRecord(t *testing.T) {
	for _, journalKey := range []string{"escrow-step-root", "escrow-step-pbm", "escrow-versions"} {
		for _, fault := range []string{"valid", "unrecorded", "changed", "replaced", "digest"} {
			t.Run(journalKey+"/"+fault, func(t *testing.T) {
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
				info, err := os.Lstat(directory.Path())
				if err != nil {
					t.Fatal(err)
				}
				journal := &deploymentWriteJournalFiles{directory: directory, directoryInfo: info, prefix: "deployment-host-session-example", records: map[string]deploymentLockJournalFile{}}
				raw := []byte(`{"schema":"DeploymentHostEscrowReadbackV1"}`)
				observation := escrowWriteCheck{data: raw, digest: backupHash(raw)}
				if fault == "unrecorded" {
					if observation.retainKey(journal, journalKey) || observation.valid() {
						t.Fatal("unrecorded readback trusted")
					}
					return
				}
				if journal.write(journalKey, json.RawMessage(raw)) != nil || !observation.retainKey(journal, journalKey) {
					t.Fatal("durable readback")
				}
				path = journal.path(journalKey)
				switch fault {
				case "changed":
					changed := append([]byte(nil), raw...)
					changed[len(changed)-3] ^= 1
					if err := os.WriteFile(path, changed, 0600); err != nil {
						t.Fatal(err)
					}
				case "replaced":
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, raw, 0600); err != nil {
						t.Fatal(err)
					}
				case "digest":
					observation.digest = strings.Repeat("b", 64)
				}
				if observation.valid() != (fault == "valid") {
					t.Fatal("readback record tamper", fault)
				}
			})
		}
	}
}

func verifyApplyEscrowReadback(t *testing.T, f deploymentApplySDKFixture) {
	t.Helper()
	journal := &deploymentWriteJournalFiles{directory: f.Options.Directory, prefix: "deployment-host-session-" + f.Options.Approval.Scope().OperationID}
	raw, err := os.ReadFile(journal.path("escrow-versions"))
	var wrapper struct {
		Schema      string
		Sequence    json.RawMessage
		Observation json.RawMessage
	}
	var sequence struct {
		Schema string
		Steps  []struct{ Permit, Receipt, Readback json.RawMessage }
	}
	var record struct {
		Schema, ReceiptSHA256 string
		Parents               []json.RawMessage
		Versions              json.RawMessage
	}
	if err != nil || json.Unmarshal(raw, &wrapper) != nil || wrapper.Schema != "DeploymentHostEscrowSequenceReadbackV1" || json.Unmarshal(wrapper.Sequence, &sequence) != nil || sequence.Schema != "DeploymentHostEscrowSequenceV1" || len(sequence.Steps) != 5 || json.Unmarshal(wrapper.Observation, &record) != nil || record.Schema != "DeploymentHostEscrowReadbackV1" || len(record.Parents) != 4 || record.ReceiptSHA256 != backupHash(wrapper.Sequence) {
		t.Fatal("escrow metadata record", err)
	}
	raw, err = os.ReadFile(journal.path("outcome"))
	var outcome struct{ Verified map[string][]byte }
	if err != nil || json.Unmarshal(raw, &outcome) != nil {
		t.Fatal("escrow outcome", err)
	}
	var claims []hostoperation.EscrowVersionWrite
	previous := ""
	for i, step := range hostoperation.EscrowSteps() {
		entry := sequence.Steps[i]
		var receipt hostoperation.EscrowStepReceipt
		if !bytes.Equal(entry.Receipt, outcome.Verified["escrow."+step]) || json.Unmarshal(entry.Receipt, &receipt) != nil || receipt.PreviousReceiptSHA256 != previous || receipt.PermitSHA256 != backupHash(entry.Permit) || receipt.Step != step || !receipt.Complete {
			t.Fatal("escrow sequence binding", step)
		}
		previous = backupHash(entry.Receipt)
		if i < 4 {
			retained, err := os.ReadFile(journal.path("escrow-step-" + step))
			if err != nil || !bytes.Equal(retained, entry.Readback) || receipt.Version == nil {
				t.Fatal("escrow step readback", step, err)
			}
			claims = append(claims, *receipt.Version)
		} else if receipt.Version != nil {
			t.Fatal("seal wrote a version")
		}
	}
	var metadata struct {
		Schema                                 string
		Versions                               []escrowVersionMetadata
		HostValuesVerified, ProtectionVerified bool
	}
	if json.Unmarshal(record.Versions, &metadata) != nil || metadata.Schema != "EscrowVersionMetadataV1" || metadata.HostValuesVerified || metadata.ProtectionVerified || len(claims) != 4 || !escrowClaimsMetadataMatches(claims, metadata.Versions) {
		t.Fatal("escrow metadata overstated or mismatched")
	}
}

func TestEscrowReadbackSeparatesStepAndCompleteMetadata(t *testing.T) {
	for _, count := range []int{0, 1, 2, 4, 5} {
		for _, schema := range []string{"EscrowStepVersionMetadataV1", "EscrowVersionMetadataV1", "unknown"} {
			raw, err := json.Marshal(struct {
				Schema   string                  `json:"schema"`
				Versions []escrowVersionMetadata `json:"versions"`
			}{schema, make([]escrowVersionMetadata, count)})
			if err != nil {
				t.Fatal(err)
			}
			observation := EscrowVersionObservation{data: raw, digest: backupHash(raw)}
			_, err = escrowReadbackVersions(observation, true)
			if (err == nil) != (count == 1 && schema == "EscrowStepVersionMetadataV1") {
				t.Fatal("partial readback accepted wrong shape", schema, count)
			}
			if count == 1 {
				if _, err := escrowReadbackVersions(observation, false); err == nil {
					t.Fatal("partial metadata became complete escrow")
				}
			}
			observation.digest = strings.Repeat("a", 64)
			if _, err := escrowReadbackVersions(observation, true); err == nil {
				t.Fatal("tampered step metadata")
			}
		}
	}
}
