// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
	"golang.org/x/crypto/ssh"
)

func TestApplyApprovedDeploymentActivatedMonitoringRefusalThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		result, reached, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f) })
		verifyPublicApplyStopped(t, f, result, reached, err, control.DeploymentHostSessionProgress{AdmissionDispatched: true, ClaimRecorded: true, Initialized: true, ProtectionReady: true, ProtectionCompleted: 4, BackupObservations: 4, PITRBytesRecorded: true, Activated: true})
		verifyApplyActivationRecords(t, f)
	})
}

func applyActivatedPeer(sdk string) deploymentApplySessionPeer {
	return func(conn net.Conn, server *ssh.ServerConfig, enrollment hostoperation.SessionEnrollmentInput) error {
		next := func(channel io.ReadWriter, public ed25519.PublicKey, input hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string, sequence uint64, dispatch hostmongo.BackupDispatchReceipt) error {
			return continueApplyActivation(channel, public, input, request, claim, sequence, dispatch, sdk)
		}
		return serveProtectedHostSessionThen(conn, server, enrollment, 4, func(receipt hostoperation.AccessReceipt) error {
			return publishApplyAccessVersions(sdk, receipt)
		}, next, func(desired host.EscrowConfiguration, receipt hostoperation.EscrowWriteReceipt) error {
			return publishApplyEscrowVersions(sdk, desired, receipt, "")
		})
	}
}

// This peer reports synthetic MongoDB observations while the public controller
// independently reads the pinned object bytes through its ordinary SDK boundary.
func continueApplyActivation(channel io.ReadWriter, public ed25519.PublicKey, input hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string, sequence uint64, dispatch hostmongo.BackupDispatchReceipt, sdk string) error {
	write := func(kind string, value any) error {
		raw, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return writeTestControllerFrame(channel, hostoperation.ControllerFrame{Kind: kind, Document: raw})
	}
	if err := writeApplyBackupObservations(write, input, request, claim, dispatch, sdk); err != nil {
		return err
	}
	ready, err := applyActivationFiles(input, request, claim)
	if err != nil {
		return err
	}
	proposed, activated := false, false
	for {
		frame, err := readTestControllerFrame(channel)
		if err != nil {
			if activated && errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if !ed25519.Verify(public, frame.Document, frame.Signature) {
			return errors.New("unsigned completion command")
		}
		switch frame.Kind {
		case "ownership":
			sequence++
			var proof hostoperation.ControllerOwnershipProof
			if json.Unmarshal(frame.Document, &proof) != nil || proof.ClaimSHA256 != claim || proof.Sequence != sequence {
				return errors.New("completion ownership binding")
			}
			if err := write("ownership-recorded", hostoperation.ControllerOwnershipAcknowledgement{Schema: "HostControllerOwnershipRecordedV1", ClaimSHA256: claim, Sequence: sequence, ProofSHA256: backupHash(frame.Document)}); err != nil {
				return err
			}
			if !proposed {
				if err := write("activation-ready", ready); err != nil {
					return err
				}
				proposed = true
			}
		case "activate":
			if !proposed || activated {
				return errors.New("activation ordering")
			}
			if _, err := hostoperation.VerifyBootAuthorization(public, frame.Document, frame.Signature, time.Now().UTC()); err != nil {
				return err
			}
			var grant hostoperation.BootAuthorization
			if json.Unmarshal(frame.Document, &grant) != nil || grant.ClaimSHA256 != claim {
				return errors.New("activation grant")
			}
			c := grant.Configuration
			units, err := hostsystemd.RenderAutomation(c.StackDirectory, c.DataMount, c.BundleSHA256, backupHash(public), c.BackupSchedule)
			if err != nil {
				return err
			}
			automation := hostsystemd.AutomationReceipt{Schema: "HostAutomationUnitsV1", UnitsSHA256: units.SHA256(), Manager: ":1.7", Written: units.Names(), Changes: []hostsystemd.UnitFileChange{}, ReplyAccepted: true, Started: units.Timers(), Verified: true, ObservedAt: time.Now().UTC()}
			receipt := hostoperation.ActivationResult{Schema: "HostActivationResultV1", ClaimSHA256: claim, AuthorizationSHA256: backupHash(frame.Document), Automation: automation, RecordedAt: time.Now().UTC()}
			if err := write("activation-result", struct {
				Schema    string                         `json:"schema"`
				Receipt   hostoperation.ActivationResult `json:"receipt"`
				Succeeded bool                           `json:"succeeded"`
			}{"HostControllerActivationResultV1", receipt, true}); err != nil {
				return err
			}
			activated = true
		default:
			return fmt.Errorf("unexpected completion command %s", frame.Kind)
		}
	}
}

func applyActivationFiles(input hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string) (hostoperation.ActivationReady, error) {
	ready := hostoperation.ActivationReady{Schema: "HostActivationReadyV1", ClaimSHA256: claim}
	layout, err := hostlayout.New(input.StackDirectory(), input.DataMount())
	if err != nil {
		return ready, err
	}
	address, err := netip.ParseAddr(input.Configuration().PrivateAddress())
	if err != nil {
		return ready, err
	}
	stack, err := host.RenderStack(address, request.ReplicaSet, layout)
	if err != nil {
		return ready, err
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		return ready, err
	}
	for _, path := range []string{"config/mongod.json", "engine/containerd.toml", "engine/daemon.json", "secrets/mongod-keyfile", "secrets/pbm-agent.yaml", "tls/mongod/ca.pem", "tls/mongod/mongod.pem", "tls/pbm/ca.pem"} {
		digest := strings.Repeat("a", 64)
		switch path {
		case "config/mongod.json":
			digest = backupHash(stack.MongodJSON())
		case "engine/containerd.toml":
			digest = backupHash(engine.ContainerdTOML())
		case "engine/daemon.json":
			digest = backupHash(engine.DaemonJSON())
		case "tls/mongod/ca.pem", "tls/pbm/ca.pem":
			digest = request.CASHA256
		}
		ready.Files = append(ready.Files, hostoperation.BootFileDigest{Path: path, SHA256: digest})
	}
	return ready, nil
}

func writeApplyBackupObservations(write func(string, any) error, input hostoperation.ValidatedRunnerInput, request hostoperation.Request, claim string, dispatch hostmongo.BackupDispatchReceipt, sdk string) error {
	sequence := uint64(0)
	send := func(report hostoperation.BackupObservation) error {
		sequence++
		report.Schema, report.ClaimSHA256, report.Sequence = "HostControllerBackupObservationV1", claim, sequence
		if err := write("backup-observation", report); err != nil {
			return err
		}
		// Observation timestamps must strictly advance, including on fast hosts.
		time.Sleep(time.Millisecond)
		return nil
	}
	now := time.Now().UTC()
	progress := hostmongo.BackupProgress{Backup: dispatch.Intent.Backup, MetadataID: strings.Repeat("1", 24), Status: "done", Heartbeat: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, ObservedAt: now}
	if err := send(hostoperation.BackupObservation{Progress: &progress}); err != nil {
		return err
	}
	now = time.Now().UTC()
	completed := hostmongo.BackupSnapshot{MetadataID: progress.MetadataID, Name: dispatch.Intent.Backup.Name, OperationID: dispatch.Intent.Backup.OperationID, MetadataSHA256: strings.Repeat("b", 64), ConfigurationSHA256: dispatch.Intent.ConfigurationSHA256, FirstWrite: hostmongo.Timestamp{Seconds: uint32(dispatch.Intent.Timestamp), Increment: 1}, LastWrite: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 1}, Size: 1024, StartedAt: time.Unix(dispatch.Intent.Timestamp, 0).UTC(), CompletedAt: now.Truncate(time.Second), ObservedAt: now}
	if err := send(hostoperation.BackupObservation{Completion: &completed}); err != nil {
		return err
	}
	now = time.Now().UTC()
	bridge := hostmongo.PITRBridge{Backup: completed, Found: true, MetadataID: strings.Repeat("2", 24), MetadataSHA256: strings.Repeat("c", 64), Start: completed.LastWrite, End: hostmongo.Timestamp{Seconds: uint32(now.Unix()), Increment: 2}, Size: 128, ObservedAt: now}
	bridge.Backup.ObservedAt = now
	start, end := time.Unix(int64(bridge.Start.Seconds), 0).UTC(), time.Unix(int64(bridge.End.Seconds), 0).UTC()
	bridge.File = fmt.Sprintf("pbmPitr/%s/%s/%s-%d.%s-%d.oplog.s2", request.ReplicaSet, start.Format("20060102"), start.Format("20060102150405"), bridge.Start.Increment, end.Format("20060102150405"), bridge.End.Increment)
	if err := publishApplyPITRObject(sdk, input, bridge); err != nil {
		return err
	}
	if err := send(hostoperation.BackupObservation{PITR: &bridge}); err != nil {
		return err
	}
	now = time.Now().UTC()
	window := hostmongo.PITRWindow{Backup: completed, ReplicaSet: request.ReplicaSet, Chunks: 1, Bytes: bridge.Size, End: bridge.End, IndexSHA256: strings.Repeat("d", 64), ClusterTime: bridge.End, ObservedAt: now}
	window.Backup.ObservedAt = now
	return send(hostoperation.BackupObservation{Window: &window})
}

func publishApplyPITRObject(sdk string, input hostoperation.ValidatedRunnerInput, bridge hostmongo.PITRBridge) error {
	var manifest struct {
		Spec struct {
			PBM struct{ Bucket, Prefix string }
		}
	}
	if json.Unmarshal(input.Configuration().Manifest().JSON(), &manifest) != nil {
		return errors.New("PITR manifest")
	}
	name := manifest.Spec.PBM.Prefix + "/" + bridge.File
	bucket := manifest.Spec.PBM.Bucket
	if bucket == "" {
		return errors.New("PITR home bucket")
	}
	payload := pbmTestChunk([]byte(strings.Repeat("x", int(bridge.Size))))
	metadata, err := json.Marshal(map[string]any{"bucket": bucket, "name": name, "generation": "1234567890123456", "metageneration": "1", "size": fmt.Sprint(len(payload)), "crc32c": pitrTestCRC(payload), "timeCreated": bridge.ObservedAt, "updated": bridge.ObservedAt})
	if err != nil {
		return err
	}
	key := "gs:__" + strings.ReplaceAll(bucket+"/"+name, "/", "_")
	if err := os.WriteFile(filepath.Join(sdk, "responses", "storage_objects_describe_"+key), metadata, 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(sdk, "responses", "storage_cat_"+key+"#1234567890123456"), payload, 0600)
}

func verifyApplyActivationRecords(t *testing.T, f deploymentApplySDKFixture) {
	t.Helper()
	verifyApplyEscrowReadback(t, f)
	read := func(kind string, value any) []byte {
		t.Helper()
		path := filepath.Join(f.Options.Directory.Path(), "host-admission-"+f.Options.Approval.Scope().OperationID+"."+kind+".json")
		raw, err := os.ReadFile(path)
		if err != nil || json.Unmarshal(raw, value) != nil {
			t.Fatal("activation journal", kind, err)
		}
		return raw
	}
	var bytesRecord struct {
		Schema, ClaimSHA256 string
		Input               hostoperation.PITRVerificationInput
		Receipt             hostoperation.PITRByteVerification
	}
	bytesRaw := read("backup.pitr.bytes", &bytesRecord)
	payload := pbmTestChunk([]byte(strings.Repeat("x", 128)))
	if bytesRecord.Schema != "DeploymentHostPITRBytesV1" || !bytesRecord.Receipt.Matches(bytesRecord.Input, bytesRecord.Receipt.VerifiedAt) || bytesRecord.Receipt.Generation != "1234567890123456" || bytesRecord.Receipt.SHA256 != backupHash(payload) || bytesRecord.Receipt.CRC32C != pitrTestCRC(payload) || bytesRecord.Receipt.Size != int64(len(payload)) || bytesRecord.Receipt.DecodedSize != 128 {
		t.Fatal("missing pinned object verification")
	}
	var intent struct {
		Schema              string
		Document, Signature []byte
	}
	read("activation.intent", &intent)
	var grant hostoperation.BootAuthorization
	if intent.Schema != "DeploymentHostActivationIntentV1" || json.Unmarshal(intent.Document, &grant) != nil || grant.ClaimSHA256 != bytesRecord.ClaimSHA256 || grant.CompletionSHA256 != backupHash(bytesRaw) {
		t.Fatal("activation lost pinned-byte record")
	}
	var result struct {
		Schema string
		Frame  hostoperation.ControllerFrame
	}
	read("activation.result", &result)
	var event struct {
		Schema    string
		Receipt   hostoperation.ActivationResult
		Succeeded bool
	}
	if result.Schema != "DeploymentHostActivationResultV1" || result.Frame.Kind != "activation-result" || json.Unmarshal(result.Frame.Document, &event) != nil || event.Schema != "HostControllerActivationResultV1" || !event.Succeeded || event.Receipt.ClaimSHA256 != bytesRecord.ClaimSHA256 || event.Receipt.AuthorizationSHA256 != backupHash(intent.Document) || !event.Receipt.Automation.Verified {
		t.Fatal("activation result missing")
	}
}
