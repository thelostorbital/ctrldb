// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostlock"
	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
)

type protectionExchangeAuthority struct {
	*ownershipExchangeAuthority
	continuity                        *controllerContinuity
	fault                             string
	issuedKinds, beforeKinds, results []string
	observations                      int
}

func (a *protectionExchangeAuthority) RecordOwnership(_ context.Context, _ ControllerOwnershipAcknowledgement) error {
	a.recorded++
	switch {
	case a.fault == "activation-before-pitr":
		// Stop only after the proposal was observed and a refresh passed.
		if a.continuity.activationReady != nil {
			a.cancel()
		}
	case strings.HasPrefix(a.fault, "activation"):
		// The exchange itself ends on the activation result.
	case len(a.results) == 14 && (a.fault != "observations" || a.observations == 7):
		a.cancel()
	}
	return nil
}
func (a *protectionExchangeAuthority) ObserveHostFrame(_ context.Context, f ControllerFrame) error {
	if f.Kind == "backup-observation" {
		a.observations++
	}
	if f.Kind == "protection-result" {
		var p protectionResultEvent
		if json.Unmarshal(f.Document, &p) != nil {
			return errControllerChannel
		}
		a.results = append(a.results, p.Kind)
	}
	f.Document[0] ^= 1 // controller must retain its own immutable event bytes
	return nil
}
func (a *protectionExchangeAuthority) IssueProtection(ctx context.Context, kind string) ([]byte, []byte, error) {
	a.issuedKinds = append(a.issuedKinds, kind)
	if a.fault == "pending-escrow" && kind == "escrow" && len(a.issuedKinds) <= 2 {
		return nil, nil, ErrProtectionPending
	}
	if a.fault == "stalled-issuer" {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	c := a.continuity
	r := c.admission.Request
	now := time.Now().UTC()
	until := now.Add(20 * time.Second)
	if r.ExpiresAt.Before(until) {
		until = r.ExpiresAt
	}
	if a.fault == "expired" {
		until = now.Add(-time.Second)
	}
	var permit any
	if kind == "escrow" {
		desired, err := host.RenderProvisionedEscrow(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		configHash := desired.SHA256()
		if a.fault == "wrong-config" {
			configHash = strings.Repeat("0", 64)
		}
		base := EscrowProtectionPermit{Schema: "HostEscrowProtectionV1", ClaimSHA256: c.claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: configHash, ProtectionSHA256: strings.Repeat("c", 64), ProjectNumber: "12345", ObservedAt: now, ValidUntil: until}
		step := EscrowStepProtectionPermit{Schema: "HostEscrowStepProtectionV1", Protection: base, Step: c.escrowChain.NextStep(), PreviousReceiptSHA256: c.escrowChain.PreviousReceiptSHA256()}
		for _, secret := range desired.Secrets() {
			if secret.Key == step.Step {
				step.Parent = secret.Name
			}
		}
		permit = step
	} else {
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		permit = PBMStorageProtectionPermit{Schema: "HostPBMStorageProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ExpiresAt: r.ExpiresAt}, ProtectionSHA256: strings.Repeat("c", 64), ObservedAt: now, ValidUntil: until}
	}
	if kind == "storage" && a.fault != "storage-legacy" {
		permit = PBMStorageStepProtectionPermit{Schema: "HostPBMStorageStepProtectionV1", Protection: permit.(PBMStorageProtectionPermit), Step: c.storageChain.NextStep(), PreviousReceiptSHA256: c.storageChain.PreviousReceiptSHA256()}
	}
	if kind == "storage" && a.fault == "storage-out-of-order" {
		p := permit.(PBMStorageStepProtectionPermit)
		p.Step, p.PreviousReceiptSHA256 = "seal", strings.Repeat("0", 64)
		permit = p
	}
	if kind == "access" {
		desired, err := host.RenderProvisionedAccess(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		permit = AccessProtectionPermit{Schema: "HostAccessProtectionV1", ClaimSHA256: c.claim, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), ProtectionSHA256: strings.Repeat("c", 64), ProjectNumber: "12345", ObservedAt: now, ValidUntil: until}
	}
	if kind == "backup" {
		desired, err := host.RenderProvisionedPBMStorage(c.input.configuration)
		if err != nil {
			return nil, nil, err
		}
		o := c.storageReceipt.Observed
		permit = PBMBackupPermit{Schema: "HostPBMBackupProtectionV1", Request: PBMStorageProtectionRequest{ClaimSHA256: c.claim, ContainerID: c.container, ManifestSHA256: r.ManifestSHA256, ConfigurationSHA256: desired.SHA256(), Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, ExpiresAt: r.ExpiresAt}, StorageConfigID: o.ConfigID, StorageDocumentSHA256: o.DocumentSHA256, StorageEpoch: o.Epoch, ProtectionSHA256: strings.Repeat("c", 64), BudgetSHA256: strings.Repeat("d", 64), ObservedAt: now, ValidUntil: until}
	}
	if kind == "backup" && a.fault == "backup-storage" {
		p := permit.(PBMBackupPermit)
		p.StorageConfigID = strings.Repeat("2", 24)
		permit = p
	}
	document, err := json.Marshal(permit)
	if err != nil {
		return nil, nil, err
	}
	signature := ed25519.Sign(a.key, document)
	if a.fault == "signature" {
		signature[0] ^= 1
	}
	return document, signature, nil
}
func (a *protectionExchangeAuthority) BeforeProtection(_ context.Context, kind string, document, signature []byte) error {
	a.beforeKinds = append(a.beforeKinds, kind)
	if a.fault == "intent-denied" {
		return errors.New("no durable protection intent")
	}
	document[0] ^= 1
	signature[0] ^= 1
	return nil
}
func protectionPeer(server net.Conn, c *controllerContinuity, fault string, commands chan<- string, timeout time.Duration) {
	defer func() { _ = server.Close() }()
	_ = server.SetDeadline(time.Now().Add(timeout))
	initialized, pending, readyPending := false, false, false
	var escrowReceipt json.RawMessage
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
			ack := ControllerOwnershipAcknowledgement{"HostControllerOwnershipRecordedV1", c.claim, p.Sequence, hex.EncodeToString(sum[:])}
			if writeControllerFrame(server, "ownership-recorded", ack) != nil {
				return
			}
			if readyPending {
				readyPending = false
				if writeControllerFrame(server, "activation-ready", ActivationReady{"HostActivationReadyV1", c.claim, activationDigests(c.input)}) != nil {
					return
				}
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
				event := initializationEvent{Schema: "HostControllerInitializationV1", Heartbeat: PBMHeartbeatReceipt{Schema: "HostPBMHeartbeatV1", ClaimSHA256: c.claim, ContainerID: strings.Repeat("a", 64), First: first, Second: second, VerifiedAt: now}}
				if writeControllerFrame(server, "initialized", event) != nil {
					return
				}
				if writeControllerFrame(server, "protection-ready", struct {
					Schema      string `json:"schema"`
					ClaimSHA256 string `json:"claimSHA256"`
				}{"HostControllerProtectionReadyV1", c.claim}) != nil {
					return
				}
			}
			if pending {
				pending = false
				kind := "escrow"
				if fault == "wrong-result" {
					kind = "storage"
				}
				result := protectionResultEvent{"HostControllerProtectionResultV1", kind, escrowReceipt, fault != "failed-result", false}
				if writeControllerFrame(server, "protection-result", result) != nil {
					return
				}
			}
		case "escrow":
			commands <- frame.Kind
			var permit EscrowStepProtectionPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			desired, err := host.RenderProvisionedEscrow(c.input.configuration)
			if err != nil {
				return
			}
			receipt := testEscrowStepReceipt(permit, desired, frame.Document, time.Now().UTC())
			if fault == "foreign-receipt" {
				receipt.ClaimSHA256 = strings.Repeat("0", 64)
			}
			if fault == "failed-result" {
				receipt.Complete = false
				receipt.CompletedAt = time.Time{}
			}
			escrowReceipt, _ = json.Marshal(receipt)
			pending = true
		case "storage":
			commands <- frame.Kind
			var permit PBMStorageStepProtectionPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			storageReceipt = testStorageStepReceipt(permit, frame.Document, storageReceipt, time.Now().UTC())
			succeeded := true
			if fault == "storage-foreign-receipt" {
				storageReceipt.ClaimSHA256 = strings.Repeat("0", 64)
			}
			if fault == "storage-failed-insert" && permit.Step == "insert" {
				succeeded = false
				storageReceipt.Complete, storageReceipt.CompletedAt, storageReceipt.FailureStage = false, time.Time{}, "database-insert"
			}
			receipt, _ := json.Marshal(storageReceipt)
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", "storage", receipt, succeeded, false}) != nil {
				return
			}
		case "access":
			commands <- frame.Kind
			var permit AccessProtectionPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			desired, err := host.RenderProvisionedAccess(c.input.configuration)
			if err != nil {
				return
			}
			access := testAccessReceipt(permit, desired, c.admission.Request.OperationID, time.Now().UTC())
			if fault == "access-foreign-owner" {
				access.Profiles[0].Identity.OperationID = "op-ffffffffffffffff"
			}
			if fault == "access-missing-identity" {
				access.Profiles[0].Identity = hostmongo.ApplicationUserState{}
			}
			if fault == "access-missing-standby" {
				access.Profiles[0].Standby = hostmongo.ApplicationUserState{}
			}
			if fault == "access-active-standby" {
				access.Profiles[0].Standby.State = "active"
			}
			receipt, _ := json.Marshal(access)
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", "access", receipt, true, false}) != nil {
				return
			}
		case "backup":
			commands <- frame.Kind
			var permit PBMBackupPermit
			if json.Unmarshal(frame.Document, &permit) != nil {
				return
			}
			r := testBackupReceipt(permit)
			if fault == "backup-partial" {
				r.Acknowledged = false
				r.ReadbackVerified = false
			}
			if fault == "backup-corrupt" {
				r.Intent.DocumentSHA256 = strings.Repeat("0", 64)
			}
			receipt, _ := json.Marshal(r)
			if writeControllerFrame(server, "protection-result", protectionResultEvent{"HostControllerProtectionResultV1", "backup", receipt, fault != "backup-partial", false}) != nil {
				return
			}
			if fault == "observations" || strings.HasPrefix(fault, "activation") {
				for i, status := range []string{"not-observed", "running", "done"} {
					report := backupProgressReport(c.claim, r, uint64(i+1), status, time.Now().UTC())
					if writeControllerFrame(server, "backup-observation", report) != nil {
						return
					}
				}
				report := backupCompleteReport(c.claim, r, 4, time.Now().UTC())
				if writeControllerFrame(server, "backup-observation", report) != nil {
					return
				}
				for i, found := range []bool{false, true} {
					bridge := backupBridgeReport(c.claim, *report.Completion, uint64(5+i), found, time.Now().UTC(), c.admission.Request.ReplicaSet)
					if writeControllerFrame(server, "backup-observation", bridge) != nil {
						return
					}
				}
				window := backupWindowReport(c.claim, *report.Completion, 7, time.Now().UTC(), c.admission.Request.ReplicaSet)
				if writeControllerFrame(server, "backup-observation", window) != nil {
					return
				}
				// Respect the controller's bounded frame queue: propose after the
				// next refresh rather than in the same burst as the observations.
				readyPending = strings.HasPrefix(fault, "activation")

			}
		case "activate":
			commands <- frame.Kind
			sum := sha256.Sum256(frame.Document)
			result := activationResultEvent{"HostControllerActivationResultV1", ActivationResult{"HostActivationResultV1", c.claim, hex.EncodeToString(sum[:]), automationFor(frame.Document, keyPin(c.key)), time.Now().UTC()}, fault != "activation-failed"}
			// A host claiming success without a verified boot guard and timers
			// would not survive a reboot; the controller must reject the report.
			result.Receipt.Automation.Verified = fault != "activation-unbooted"
			if writeControllerFrame(server, "activation-result", result) != nil {
				return
			}
		default:
			return
		}
	}
}

// activationDigests returns valid boot file digests for the runner input: the
// derivable entries are recomputed and every private file shares one CA digest.
func activationDigests(input ValidatedRunnerInput) []BootFileDigest {
	layout, _ := hostlayout.New(input.engine.StackDirectory(), input.engine.DataMount())
	stack, _ := host.RenderStack(input.address, input.input.Request.ReplicaSet, layout)
	var files []BootFileDigest
	for _, path := range bootFilePaths() {
		data := []byte(activationSecret)
		switch path {
		case "config/mongod.json":
			data = stack.MongodJSON()
		case "engine/containerd.toml":
			data = input.engine.ContainerdTOML()
		case "engine/daemon.json":
			data = input.engine.DaemonJSON()
		}
		sum := sha256.Sum256(data)
		files = append(files, BootFileDigest{path, hex.EncodeToString(sum[:])})
	}
	return files
}

func (a *protectionExchangeAuthority) IssueActivation(_ context.Context, ready ActivationReady) ([]byte, []byte, error) {
	a.issuedKinds = append(a.issuedKinds, "activate")
	c := a.continuity
	r := c.admission.Request
	in := c.input
	now := time.Now().UTC()
	grant := BootAuthorization{Schema: "HostBootAuthorizationV1", OperationID: r.OperationID, ClaimSHA256: c.claim, ProtectionSHA256: strings.Repeat("e", 64), CompletionSHA256: strings.Repeat("f", 64), IssuedAt: now, InstallBefore: now.Add(30 * time.Second)}
	g := &grant.Configuration
	g.Resources, g.RuntimeSHA256 = bootIdentityFixture(), hostruntime.CatalogSHA256()
	g.Control = hostlock.Target{Project: g.Resources.Project, ProjectNumber: g.Resources.ProjectNumber, Environment: in.configuration.Environment(), Bucket: "example-control", BucketGeneration: "123456789", BucketCreatedAt: now.Add(-time.Minute)}
	g.PrivateAddress, g.ReplicaSet, g.MemberDNS = in.address.String(), r.ReplicaSet, r.MemberDNS
	g.ManifestSHA256, g.BundleSHA256, g.EngineSHA256, g.FilesystemUUID = r.ManifestSHA256, r.BundleSHA256, r.EngineSHA256, r.FilesystemUUID
	g.StackDirectory, g.DataMount, g.Files = in.engine.StackDirectory(), in.engine.DataMount(), ready.Files
	g.BackupSchedule.Time, g.BackupSchedule.JitterMinutes = in.configuration.BackupSchedule()
	raw, err := json.Marshal(grant)
	if err != nil {
		return nil, nil, err
	}
	return raw, ed25519.Sign(a.key, raw), nil
}
func (a *protectionExchangeAuthority) BeforeActivation(_ context.Context, document, signature []byte) error {
	a.beforeKinds = append(a.beforeKinds, "activate")
	document[0] ^= 1
	signature[0] ^= 1
	return nil
}
func protectionInputFixture(t *testing.T) (ValidatedRunnerInput, RunnerInput, ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	_, raw, _, _, _ := enrollmentFixture(t)
	var outer SessionEnrollmentInput
	var runner RunnerInput
	if json.Unmarshal(raw, &outer) != nil || json.Unmarshal(outer.RunnerInput, &runner) != nil {
		t.Fatal("fixture")
	}
	var manifest map[string]any
	if json.Unmarshal(runner.Manifest, &manifest) != nil {
		t.Fatal("manifest fixture")
	}
	manifest["spec"].(map[string]any)["host"].(map[string]any)["secretsEscrow"].(map[string]any)["secretPrefix"] = "ctrldb-staging-escrow-"
	manifest["spec"].(map[string]any)["pbm"].(map[string]any)["backup"].(map[string]any)["parallelCollections"] = 1
	manifestBytes, _ := json.Marshal(manifest)
	doc, err := config.DecodeManifest(manifestBytes)
	if err != nil {
		t.Fatal(err)
	}
	configuration, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	runner.Manifest = doc.JSON()
	runner.Request.ManifestSHA256 = configuration.Revision()
	if _, err := host.RenderProvisionedEscrow(configuration); err != nil {
		t.Fatal(err)
	}
	if _, err := host.RenderProvisionedPBMStorage(configuration); err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	runner.Request.EscrowControllerKeySHA256 = pin
	runner.Request.PBMControllerKeySHA256 = pin
	raw, _ = json.Marshal(runner)
	input, err := ParseRunnerInput(raw, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return input, runner, public, key
}

func TestProtectionCommandsAreSerializedWhileOwnershipContinues(t *testing.T) {
	input, runner, public, key := protectionInputFixture(t)
	for _, fault := range []string{"storage-legacy", "storage-out-of-order", "storage-foreign-receipt", "storage-failed-insert", "valid", "access-foreign-owner", "access-missing-identity", "access-missing-standby", "access-active-standby", "pending-escrow", "observations", "activation", "activation-failed", "activation-unbooted", "activation-before-pitr", "wrong-config", "signature", "expired", "intent-denied", "stalled-issuer", "wrong-result", "failed-result", "foreign-receipt", "backup-storage", "backup-partial", "backup-corrupt"} {
		t.Run(fault, func(t *testing.T) {
			server, client := net.Pipe()
			commands := make(chan string, len(protectionKinds)+16)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			request := runner.Request
			request.CASHA256 = strings.Repeat("a", 64)
			now := time.Now().UTC()
			c := &controllerContinuity{stream: client, key: public, input: input, claim: strings.Repeat("d", 64), admission: InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: request, OwnershipSHA256: strings.Repeat("e", 64), ObservedAt: now.Add(-5 * time.Second), ValidUntil: now.Add(20 * time.Second)}}
			a := &protectionExchangeAuthority{ownershipExchangeAuthority: &ownershipExchangeAuthority{key: key, cancel: cancel}, continuity: c, fault: fault}
			done := make(chan struct{})
			go func() { defer close(done); protectionPeer(server, c, fault, commands, 8*time.Second) }()
			// The PITR byte verifier is exercised separately; activation faults
			// start from its durably recorded result unless testing its absence.
			c.pitrRecorded = fault == "activation" || fault == "activation-failed" || fault == "activation-unbooted"
			out := AdmissionExchangeOutcome{continuity: c}
			err := out.MaintainOwnership(ctx, a)
			if (err == nil) != (fault == "activation") {
				t.Fatal("completion reported without exactly one verified activation", err)
			}
			wantStage := map[string]string{
				"signature": "protection-command", "wrong-config": "protection-command",
				"expired": "protection-command", "intent-denied": "protection-intent",
				"storage-legacy": "protection-command", "storage-out-of-order": "protection-command",
			}[fault]
			if wantStage != "" && (OwnershipFailureStage(err) != wantStage || !errors.Is(err, errControllerOwnership) || err.Error() != errControllerOwnership.Error()) {
				t.Fatal("protection diagnostic lost at ownership boundary", OwnershipFailureStage(err), err)
			}
			<-done
			close(commands)
			var sent []string
			for kind := range commands {
				sent = append(sent, kind)
			}
			if fault == "pending-escrow" && (len(a.issuedKinds) < 3 || !slices.Equal(a.issuedKinds[:3], []string{"escrow", "escrow", "escrow"}) || a.recorded < 3) {
				t.Fatal("pending evidence was not retried on later refreshes", a.issuedKinds, a.recorded)
			}
			if strings.HasPrefix(fault, "activation") {
				want := expandedStorageCommands([]string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "access", "backup", "activate"})
				if fault == "activation-before-pitr" {
					want = want[:14]
				}
				if !slices.Equal(sent, want) || c.protectionCompleted != 4 || (fault == "activation") != c.activated {
					t.Fatal("activation dispatch", sent, c.activated, c.protectionCompleted)
				}
				return
			}
			if fault == "valid" || fault == "pending-escrow" || fault == "observations" {
				if fault == "observations" && (!c.backupState.Complete() || !c.backupState.BridgeObserved() || !c.backupState.WindowObserved() || a.observations != 7) {
					t.Fatal("backup observations not accepted", a.observations)
				}
				// Later commands also dispatch on result frames, so refreshes do not
				// scale with kinds: escrow's deferred receipt needs a second refresh
				// and completion is observed on a third, which proves continuity.
				if !slices.Equal(sent, expandedStorageCommands([]string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "access", "backup"})) || !slices.Equal(a.results, sent) || a.recorded < 3 || c.protectionCompleted != 4 {
					t.Fatalf("missing sequential dispatch or continued ownership: %v %v %d %d", sent, a.results, a.recorded, c.protectionCompleted)
				}
			} else if strings.HasPrefix(fault, "storage-") {
				want := []string{"escrow", "escrow", "escrow", "escrow", "escrow"}
				results := 5
				if fault == "storage-foreign-receipt" {
					want = append(want, "storage")
				}
				if fault == "storage-failed-insert" {
					want = append(want, "storage", "storage", "storage")
					results = 8
				}
				if !slices.Equal(sent, want) || len(a.results) != results || c.protectionCompleted != 1 || c.storageChain.Complete() || c.storageReceipt != (PBMStorageReceipt{}) {
					t.Fatal("storage failure advanced, retried or lost diagnostic evidence", sent, a.results, c.protectionCompleted)
				}
			} else if strings.HasPrefix(fault, "access-") {
				if !slices.Equal(sent, expandedStorageCommands([]string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "access"})) || c.protectionCompleted != 2 || !slices.Equal(a.results, expandedStorageCommands([]string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage"})) {
					t.Fatal("invalid application identity advanced or reached persistence", sent, c.protectionCompleted, a.results)
				}
			} else if strings.HasPrefix(fault, "backup-") {
				expected := expandedStorageCommands([]string{"escrow", "escrow", "escrow", "escrow", "escrow", "storage", "access", "backup"})
				if fault == "backup-storage" {
					expected = expected[:13]
				}
				if !slices.Equal(sent, expected) || c.protectionCompleted != 3 {
					t.Fatal("backup failure dispatched or advanced", sent, c.protectionCompleted)
				}
				resultCount := 13
				if fault == "backup-partial" {
					resultCount = 14
				}
				if len(a.results) != resultCount {
					t.Fatal("partial evidence lost or corrupt receipt persisted", a.results)
				}
			} else if fault == "wrong-result" || fault == "failed-result" || fault == "foreign-receipt" {
				if !slices.Equal(sent, []string{"escrow"}) || a.recorded < 2 {
					t.Fatal("failed escrow retried or ownership stalled", sent, a.recorded)
				}
				if fault == "foreign-receipt" && len(a.results) != 0 {
					t.Fatal("foreign receipt reached persistence")
				}
				if fault == "failed-result" && !slices.Equal(a.results, []string{"escrow"}) {
					t.Fatal("partial failure evidence lost")
				}
			} else if len(sent) != 0 {
				t.Fatal("invalid protection permit dispatched", sent)
			}
		})
	}
}

func TestProtectionResultRejectsUnknownPendingKind(t *testing.T) {
	c := &controllerContinuity{protectionPending: "unknown"}
	raw, err := json.Marshal(protectionResultEvent{"HostControllerProtectionResultV1", "unknown", json.RawMessage(`{}`), true, false})
	if err != nil {
		t.Fatal(err)
	}
	if c.reviewProtectionEvent(ControllerFrame{Kind: "protection-result", Document: raw}) != errControllerChannel {
		t.Fatal("unknown command result accepted")
	}
}

func testEscrowStepReceipt(p EscrowStepProtectionPermit, desired host.EscrowConfiguration, document []byte, now time.Time) EscrowStepReceipt {
	sum := sha256.Sum256(document)
	r := EscrowStepReceipt{Schema: "HostEscrowStepWriteV1", ClaimSHA256: p.Protection.ClaimSHA256, ConfigurationSHA256: p.Protection.ConfigurationSHA256, Step: p.Step, PermitSHA256: hex.EncodeToString(sum[:]), PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: p.Protection.ObservedAt, CompletedAt: now, Complete: true}
	if p.Step != "seal" {
		all := testEscrowReceipt(p.Protection, desired, now)
		for _, version := range all.Versions {
			if version.Key == p.Step {
				v := version
				r.Version = &v
			}
		}
	}
	return r
}

func expandedStorageCommands(kinds []string) []string {
	var result []string
	for _, kind := range kinds {
		if kind == "storage" {
			for range PBMStorageSteps() {
				result = append(result, kind)
			}
		} else {
			result = append(result, kind)
		}
	}
	return result
}

func testStorageStepReceipt(p PBMStorageStepProtectionPermit, document []byte, prior PBMStorageStepReceipt, now time.Time) PBMStorageStepReceipt {
	sum := sha256.Sum256(document)
	request := p.Protection.Request
	r := PBMStorageStepReceipt{Schema: "HostPBMStorageStepV1", Step: p.Step, ClaimSHA256: request.ClaimSHA256, ContainerID: request.ContainerID, ConfigurationSHA256: request.ConfigurationSHA256, PermitSHA256: hex.EncodeToString(sum[:]), PreviousReceiptSHA256: p.PreviousReceiptSHA256, StartedAt: now, CompletedAt: now, Complete: true, Progress: prior.Progress, Storage: prior.Storage}
	switch p.Step {
	case "intent":
		r.Progress.CompletedStep = "prepare"
		r.Progress.Intent = testStorageReceipt(p.Protection, now).Intent
	case "insert":
		r.Progress.CompletedStep = "insert"
		r.Progress.InsertDispatched, r.Progress.InsertAcknowledged = true, true
		r.Progress.InsertDispatchedAt, r.Progress.InsertAcknowledgedAt = now, now
	case "readback", "record":
		r.Progress.CompletedStep = p.Step
		o := testStorageReceipt(p.Protection, now).Observed
		o.Epoch = r.Progress.Intent.Epoch
		r.Progress.Observed = o
		if p.Step == "record" {
			r.Storage = PBMStorageReceipt{Schema: "HostPBMStorageV1", ClaimSHA256: r.ClaimSHA256, ContainerID: r.ContainerID, ProtectionSHA256: p.Protection.ProtectionSHA256, Intent: r.Progress.Intent, Observed: o}
		}
	case "verify":
		r.Progress.CompletedStep = "verify"
	}
	return r
}
