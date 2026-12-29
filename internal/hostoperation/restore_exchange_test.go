// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"go.mongodb.org/mongo-driver/v2/bson"
)

type restoreExchangeAuthority struct {
	*ownershipExchangeAuthority
	continuity *controllerContinuity
	fault      string
	backup     string
	oplog      uint32
	issued     []string
	results    []string
}

func (a *restoreExchangeAuthority) RecordOwnership(context.Context, ControllerOwnershipAcknowledgement) error {
	a.recorded++
	return nil
}
func (a *restoreExchangeAuthority) ObserveHostFrame(_ context.Context, f ControllerFrame) error {
	if f.Kind == "protection-result" {
		var p protectionResultEvent
		if json.Unmarshal(f.Document, &p) != nil {
			return errControllerChannel
		}
		a.results = append(a.results, p.Kind)
	}
	return nil
}
func (a *restoreExchangeAuthority) BeforeProtection(context.Context, string, []byte, []byte) error {
	return nil
}
func (a *restoreExchangeAuthority) IssueProtection(_ context.Context, kind string) ([]byte, []byte, error) {
	a.issued = append(a.issued, kind)
	c := a.continuity
	r := c.admission.Request
	now := time.Now().UTC()
	desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
	if err != nil {
		return nil, nil, err
	}
	request := PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ExpiresAt: r.ExpiresAt}
	var permit any = PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: request, ProtectionSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
	if kind == "storage" {
		permit = PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Protection: permit.(PBMStorageProtectionPermit), Step: c.storageChain.NextStep(), PreviousReceiptSHA256: c.storageChain.PreviousReceiptSHA256()}
	}
	if kind != "storage" {
		p := RestoreRehearsalPermit{Schema: "HostRestoreRehearsalPermitV1", Kind: kind, Request: request, BackupName: a.backup, SourceMember: "source.example.internal:27017", ObservedAt: now, ValidUntil: now.Add(20 * time.Second)}
		if kind == "restore-pitr" {
			p.OplogSeconds = a.oplog
			if a.fault == "pitr other backup" {
				p.BackupName = "ctrldb-" + bson.NewObjectID().Hex()
			}
		}
		permit = p
	}
	document, _ := json.Marshal(permit)
	return document, ed25519.Sign(a.key, document), nil
}

// restoreTargetReceipt renders what a target reports after a verified restore.
func restoreTargetReceipt(claim string, p RestoreRehearsalPermit, lastWrite uint32, now time.Time) RestoreRehearsalReceipt {
	dispatch := func(q hostmongo.RestoreRequest) hostmongo.RestoreDispatchReceipt {
		oid := bson.NewObjectID()
		raw, name, _ := hostmongo.RestoreCommandDocument(oid, now.Unix(), q)
		sum := sha256.Sum256(raw)
		return hostmongo.RestoreDispatchReceipt{Intent: hostmongo.RestoreCommandIntent{Kind: q.Kind, CommandID: oid.Hex(), Name: name, BackupName: q.BackupName, OplogSeconds: q.OplogSeconds, DocumentSHA256: hex.EncodeToString(sum[:]), Timestamp: now.Unix()}, Dispatched: true, Acknowledged: true, ReadbackVerified: true}
	}
	backup := hostmongo.BackupSnapshot{Name: p.BackupName, LastWrite: hostmongo.Timestamp{Seconds: lastWrite, Increment: 1}}
	r := RestoreRehearsalReceipt{Schema: "HostRestoreRehearsalV1", ClaimSHA256: claim, Kind: p.Kind, Backup: backup, DispatchedAt: now, CompletedAt: now.Add(42 * time.Second), RecoverySecs: 42, Verified: true}
	point := int64(lastWrite)
	r.Window = &hostmongo.PITRWindow{Backup: backup, End: hostmongo.Timestamp{Seconds: uint32(now.Unix() - 60), Increment: 1}}
	if p.Kind == "restore-base" {
		resync := dispatch(hostmongo.RestoreRequest{Kind: "resync"})
		r.Resync = &resync
	} else {
		point = int64(p.OplogSeconds)
	}
	r.Restore = dispatch(hostmongo.RestoreRequest{Kind: "restore", BackupName: p.BackupName, OplogSeconds: p.OplogSeconds})
	i := r.Restore.Intent
	r.Progress = hostmongo.RestoreProgress{Name: i.Name, CommandID: i.CommandID, Backup: p.BackupName, Status: "done", PITR: int64(p.OplogSeconds), Terminal: true, Found: true, ObservedAt: now}
	newest := time.Unix(point-60, 0).UTC()
	r.Canaries = hostmongo.CanaryObservation{Newest: newest.Format(time.RFC3339), NewestAt: newest, Count: 9, ObservedAt: now}
	return r
}

func restorePeer(server net.Conn, c *controllerContinuity, fault string, lastWrite uint32, commands chan<- string) {
	defer func() { _ = server.Close() }()
	_ = server.SetDeadline(time.Now().Add(8 * time.Second))
	initialized := false
	var storageReceipt PBMStorageStepReceipt
	for {
		frame, err := readControllerFrame(server)
		if err != nil {
			return
		}
		switch frame.Kind {
		case "ownership":
			var p ControllerOwnershipProof
			if json.Unmarshal(frame.Document, &p) != nil {
				return
			}
			sum := sha256.Sum256(frame.Document)
			if writeControllerFrame(server, "ownership-recorded", ControllerOwnershipAcknowledgement{"HostControllerOwnershipRecordedV1", c.claim, p.Sequence, hex.EncodeToString(sum[:])}) != nil {
				return
			}
			if !initialized {
				initialized = true
				now := time.Now().UTC()
				at := now.Add(-2 * time.Second)
				first := hostmongo.Snapshot{ReplicaSet: c.admission.Request.ReplicaSet, Node: c.admission.Request.MemberDNS + ":27017", RegistryID: strings.Repeat("1", 24), PBMVersion: "2.15.0", MongoVersion: "8.0.32", Heartbeat: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ClusterTime: hostmongo.Timestamp{Seconds: uint32(at.Unix()), Increment: 1}, ObservedAt: at}
				second := first
				second.ObservedAt = at.Add(time.Second)
				second.Heartbeat.Increment++
				second.ClusterTime = second.Heartbeat
				if writeControllerFrame(server, "initialized", initializationEvent{Schema: "HostControllerInitializationV1", Heartbeat: PBMHeartbeatReceipt{Schema: "HostPBMHeartbeatV1", ClaimSHA256: c.claim, ContainerID: strings.Repeat("a", 64), First: first, Second: second, VerifiedAt: now}}) != nil {
					return
				}
				if writeControllerFrame(server, "protection-ready", struct {
					Schema      string `json:"schema"`
					ClaimSHA256 string `json:"claimSHA256"`
				}{"HostControllerProtectionReadyV1", c.claim}) != nil {
					return
				}
			}
		case "storage":
			commands <- frame.Kind
			var permit PBMStorageStepProtectionPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			storageReceipt = testStorageStepReceipt(permit, frame.Document, storageReceipt, time.Now().UTC())
			receipt, _ := json.Marshal(storageReceipt)
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", "storage", receipt, true, false}) != nil {
				return
			}
		case "restore-base", "restore-pitr":
			commands <- frame.Kind
			var permit RestoreRehearsalPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			r := restoreTargetReceipt(c.claim, permit, lastWrite, time.Now().UTC())
			if fault == "base canary after point" && frame.Kind == "restore-base" {
				r.Canaries.NewestAt = time.Unix(int64(lastWrite)+60, 0).UTC()
				r.Canaries.Newest = r.Canaries.NewestAt.Format(time.RFC3339)
			}
			receipt, _ := json.Marshal(r)
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", frame.Kind, receipt, true, false}) != nil {
				return
			}
			if frame.Kind == "restore-pitr" {
				// Like the target, wait for the controller to close the stream.
				_, _ = readControllerFrame(server)
				return
			}
		default:
			return
		}
	}
}

func restoreInputFixture(t *testing.T) (ValidatedRunnerInput, RunnerInput, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	_, runner, public, key := protectionInputFixture(t)
	var manifest map[string]any
	if json.Unmarshal(runner.Manifest, &manifest) != nil {
		t.Fatal("manifest")
	}
	manifest["spec"].(map[string]any)["pbm"].(map[string]any)["pitr"].(map[string]any)["enabled"] = false
	raw, _ := json.Marshal(manifest)
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	runner.Manifest, runner.Request.ManifestSHA256 = doc.JSON(), configuration.Revision()
	runner.Mode = RestoreRehearsalMode
	encoded, _ := json.Marshal(runner)
	input, err := ParseRunnerInput(encoded, time.Now().UTC())
	if err != nil || !input.RestoreRehearsal() {
		t.Fatal("restore input", err)
	}
	return input, runner, public, key
}

func TestRunnerInputRestoreModeRequiresDisabledPITR(t *testing.T) {
	_, deployment, _, _ := protectionInputFixture(t)
	for _, mode := range []string{"", RestoreRehearsalMode, "repair"} {
		r := deployment
		r.Mode = mode
		raw, _ := json.Marshal(r)
		input, err := ParseRunnerInput(raw, time.Now().UTC())
		if (err == nil) != (mode == "") || (err == nil && input.RestoreRehearsal()) {
			t.Fatal("mode accepted with PITR enabled or unknown", mode, err)
		}
	}
	input, _, _, _ := restoreInputFixture(t)
	if !input.RestoreRehearsal() {
		t.Fatal("restore mode lost")
	}
}

func TestRestoreRehearsalExchangeCompletesOnlyOnVerifiedFinalRestore(t *testing.T) {
	input, runner, public, key := restoreInputFixture(t)
	lastWrite := uint32(time.Now().UTC().Add(-time.Hour).Unix())
	for _, fault := range []string{"valid", "pitr other backup", "base canary after point"} {
		t.Run(fault, func(t *testing.T) {
			server, client := net.Pipe()
			commands := make(chan string, 16)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			request := runner.Request
			request.CASHA256 = strings.Repeat("a", 64)
			now := time.Now().UTC()
			c := &controllerContinuity{stream: client, key: public, input: input, claim: strings.Repeat("d", 64), admission: InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: request, OwnershipSHA256: strings.Repeat("e", 64), ObservedAt: now.Add(-5 * time.Second), ValidUntil: now.Add(20 * time.Second)}}
			a := &restoreExchangeAuthority{ownershipExchangeAuthority: &ownershipExchangeAuthority{key: key, cancel: cancel}, continuity: c, fault: fault, backup: "ctrldb-" + bson.NewObjectID().Hex(), oplog: uint32(now.Add(-10 * time.Minute).Unix())}
			done := make(chan struct{})
			go func() { defer close(done); restorePeer(server, c, fault, lastWrite, commands) }()
			err := AdmissionExchangeOutcome{continuity: c}.MaintainOwnership(ctx, a)
			<-done
			close(commands)
			var sent []string
			for kind := range commands {
				sent = append(sent, kind)
			}
			switch fault {
			case "valid":
				if err != nil || !c.restoreComplete || !slices.Equal(sent, expandedStorageCommands(RestoreKinds())) || !slices.Equal(a.results, expandedStorageCommands(RestoreKinds())) || len(c.restoreReceipts) != 2 || c.activated {
					t.Fatal("verified rehearsal not completed", err, sent, a.results)
				}
			case "pitr other backup":
				if err == nil || c.restoreComplete || !slices.Equal(sent, expandedStorageCommands(RestoreKinds()[:2])) {
					t.Fatal("PITR permit for another backup dispatched", err, sent)
				}
			case "base canary after point":
				if err == nil || c.restoreComplete || len(c.restoreReceipts) != 0 || !slices.Equal(sent, expandedStorageCommands(RestoreKinds()[:2])) {
					t.Fatal("unverified base restore accepted", err, sent)
				}
			}
			for _, kind := range a.issued {
				if !slices.Contains(RestoreKinds(), kind) {
					t.Fatal("deployment command issued to a restore target", kind)
				}
			}
		})
	}
}
