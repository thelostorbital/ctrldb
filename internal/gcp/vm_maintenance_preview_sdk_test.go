// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/vmmaintenance"
	"golang.org/x/crypto/ssh"
)

// The peer supplies only wire observations. The public preview performs real
// SDK discovery, price evaluation, SSH authentication, freshness and binding.
func serveMaintenancePreviewSDKHost(raw net.Conn, cfg *ssh.ServerConfig, b *diskGrowthBasis, completed int) error {
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	incoming, ok := <-channels
	if !ok || incoming.ChannelType() != "session" {
		return errors.New("maintenance inspection session")
	}
	ch, requests, err := incoming.Accept()
	if err != nil {
		return err
	}
	defer func() { _ = ch.Close() }()
	request, ok := <-requests
	var command struct{ Command string }
	expected := "/usr/bin/sudo -n -- " + b.source.inputs.StackDirectory + "/.release-" + b.source.inputs.Executor.BundleSHA256 +
		"/ctrldb-agent inspect-automation-quiescence --stack " + b.source.inputs.StackDirectory + " --session-key-sha256 " + b.boot.grant.SessionKeySHA256()
	if !ok || request.Type != "exec" || ssh.Unmarshal(request.Payload, &command) != nil {
		return errors.New("maintenance inspection command")
	}
	parts := strings.SplitN(command.Command, " && ", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "/usr/bin/sudo -n -- ") || !strings.Contains(parts[0], "/ctrldb-agent control-read --target ") || parts[1] != expected {
		return errors.New("maintenance inspection preflight")
	}
	encoded := parts[0][strings.LastIndex(parts[0], " ")+1:]
	rawTarget, err := base64.StdEncoding.DecodeString(encoded)
	var target hosttransport.ControlReadTarget
	config := b.boot.grant.Configuration()
	want := hosttransport.ControlReadTarget{Control: config.Control, InstanceID: b.source.host.Instance.ID,
		Instance: b.source.host.Instance.Name, Zone: b.source.host.Zone, ServiceAccount: config.Resources.ServiceAccount}
	if err != nil || json.Unmarshal(rawTarget, &target) != nil || target != want {
		return errors.New("maintenance attached identity")
	}
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	// The client closes command input after the exec acknowledgement. Keep the
	// peer alive until then, so fixture teardown cannot race command startup.
	if _, err := io.Copy(io.Discard, ch); err != nil {
		return err
	}
	at := time.Now().UTC()
	report := hostoperation.AutomationQuiescenceObservation{Schema: "HostAutomationQuiescenceV1",
		AuthorizationSHA256: b.boot.grant.SHA256(), Control: config.Control, Resources: config.Resources,
		StorageConfigurationSHA256: b.boot.storage.SHA256(), RecordsSHA256: strings.Repeat("a", 64),
		CompletedRuns: completed, ObservedAt: at, ValidUntil: at.Add(30 * time.Second)}
	body, err := json.Marshal(report)
	if err != nil {
		return err
	}
	if _, err := ch.Write(append(body, '\n')); err != nil {
		return err
	}
	_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
	return err
}

func installMaintenancePreviewRecoverySDK(t *testing.T, f growthReviewFixtureInputs, h *originalVMMaintenanceHistory, path string) {
	t.Helper()
	growthControllerRecoverySDK(t, f, path)
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("maintenance recovery state", err)
	}
	target, snapshot, metadata := maintenanceDRFixture(t, h, f.now)
	key := func(program string, target any) string {
		return backupHash([]byte(program)) + ":" + backupHash(growthSourceJSON(t, target))
	}
	state.GrowthReadReplies[key(sdkGrowthStorageProgram, target)] = growthSourceJSON(t, snapshot)
	for _, object := range snapshot.Objects {
		if object.Name != h.basis.recovery.review.Backup.MetadataObject {
			continue
		}
		request := restoreStorageTarget{Account: h.review.Account, Project: h.review.Project, Kind: "object",
			Bucket: target.Bucket, Prefix: target.Prefix, Name: object.Name, Generation: object.Generation}
		state.GrowthReadReplies[key(sdkRestoreStorageProgram, request)] = growthSourceJSON(t, restoreStorageReply{
			restoreStorageTarget: request, Schema: "RestoreStorageV1", Object: &object, Content: base64.StdEncoding.EncodeToString(metadata)})
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestOriginalVMMaintenancePublicPreviewThroughSDK(t *testing.T) {
	for _, completed := range []int{1, 0} {
		t.Run(map[int]string{1: "complete backup ledger", 0: "no completed backup"}[completed], func(t *testing.T) {
			runMaintenancePreviewSDK(t, completed, false)
		})
	}
}

func TestOriginalVMMaintenanceAcquiresOriginalStorageThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true)
}

func TestMaintenanceStorageRefusesUnprovenOriginalCustodyBeforeSDK(t *testing.T) {
	for _, fault := range []string{"changed apply approval", "missing creation", "missing completion", "expired maintenance"} {
		t.Run(fault, func(t *testing.T) {
			b, review, now := originalMaintenanceFixture(t)
			if fault == "changed apply approval" {
				review.ApplyApprovalSHA256 = strings.Repeat("f", 64)
			}
			digest, err := review.SHA256()
			if err != nil {
				t.Fatal(err)
			}
			approval, err := control.PrepareVMMaintenanceApproval(growthSourceJSON(t, review), review.OperationID, review.Account, digest, review.Environment, now)
			if err != nil {
				t.Fatal(err)
			}
			c, path := growthControllerStorageSDK(t, growthReviewFixtureInputs{basis: b, now: now})
			if fault == "missing creation" || fault == "missing completion" {
				suffix := ".creation.json"
				if fault == "missing completion" {
					suffix = ".deployment-terminal-result.json"
				}
				if err := os.Remove(filepath.Join(b.source.directory.Path(), "deployment-storage-admission-"+review.ApplyOperationID+suffix)); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "expired maintenance" {
				c.clock = func() time.Time { return approval.ValidUntil() }
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var state storageFactorySDKState
			if json.Unmarshal(before, &state) != nil {
				t.Fatal("provider fixture")
			}
			// Only calls made by the rejected open matter here.
			setup := len(commandLog(t, state.SDK))
			if storage, err := openReleasedDeploymentStorage(c, approval, b.source.directory); err == nil || storage != nil {
				t.Fatal("unproven original storage admitted")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("rejected storage changed synthetic provider", err)
			}
			if json.Unmarshal(after, &state) != nil || len(commandLog(t, state.SDK)) != setup {
				t.Fatal("rejected storage reached SDK")
			}
		})
	}
}

func runMaintenancePreviewSDK(t *testing.T, completed int, acquire bool, restartFault ...string) {
	t.Helper()
	credentialLifecycle := len(restartFault) != 0 && strings.HasPrefix(restartFault[0], "credentials-")
	if credentialLifecycle {
		restartFault = []string{strings.TrimPrefix(restartFault[0], "credentials-")}
	}
	lifecycle := len(restartFault) != 0 && strings.HasSuffix(restartFault[0], "-release")
	if lifecycle {
		restartFault = []string{strings.TrimSuffix(restartFault[0], "-release")}
	}
	failedCredential := credentialLifecycle && restartFault[0] == "maintenance-recovery-certificate-uncertain"
	uncertainRelease := lifecycle && restartFault[0] == "maintenance-release-uncertain"
	tamperedRelease := lifecycle && (restartFault[0] == "maintenance-release-tamper" || restartFault[0] == "maintenance-credential-tamper")
	fullRestart := len(restartFault) != 0 && (restartFault[0] == "none" || restartFault[0] == "corrupt-recovered-dr" || uncertainRelease || tamperedRelease || credentialLifecycle)
	corruptRecovery := len(restartFault) != 0 && restartFault[0] == "corrupt-recovered-dr"
	if liveEmulationLatencyNanos.Load() == 0 && livePITRSpanNanos.Load() == 0 {
		saved := maintenanceRecoveryProbeInterval
		maintenanceRecoveryProbeInterval = 5 * time.Second
		t.Cleanup(func() { maintenanceRecoveryProbeInterval = saved })
	}
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	b, original, now, controllerKey := originalMaintenanceFixtureWithKey(t)
	h, err := readOriginalVMMaintenanceHistory(b.source.directory, growthSourceJSON(t, original), now)
	if err != nil {
		t.Fatal(err)
	}
	f := growthReviewFixtureInputs{basis: b, now: now, month: original.Cost.Month}
	c, path := growthControllerStorageSDK(t, f)
	c.clock = maintenanceSDKDiagnosticClock(t)
	// The production client's evidence lifetime.
	c.evidenceTTL = observation.MaxEvidenceLifetime
	workload := growthControllerCostSDK(t, f, path)
	growthControllerProtectionSDK(t, f, path)
	growthControllerCapacitySDK(t, f, path)
	host := growthControllerCredentialSDK(t, f, path)
	installMaintenancePowerSDK(t, path, instancePowerExpectation{b.source.host, b.source.boot, b.source.data, original.MachineType})
	installMaintenancePreviewRecoverySDK(t, f, h, path)
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("maintenance provider state", err)
	}
	state.RealClock = true
	// The apply's DR transfer record names the job a restart's catch-up runs.
	transfer, ok := b.source.drTransfer()
	if !ok {
		job := "transferJobs/ctrldb-maintenance-sdk-dr"
		jobBody := json.RawMessage(`{"name":"` + job + `"}`)
		record := filepath.Join(b.source.directory.Path(), "deployment-storage-admission-"+b.source.completion.OperationID+".dr-transfer-created.json")
		if err := os.WriteFile(record, growthSourceJSON(t, DeploymentDRTransfer{Schema: "DeploymentDRTransferV2", Job: job,
			Agent: "project-1@storage-transfer-service.iam.gserviceaccount.com", JobSHA256: backupHash(jobBody), JobBody: jobBody, FirstRun: now}), 0600); err != nil {
			t.Fatal(err)
		}
		if transfer, ok = b.source.drTransfer(); !ok {
			t.Fatal("DR transfer record unreadable")
		}
	}
	state.MaintenanceDRJob = transfer.Job
	state.MaintenanceCredentials = credentialLifecycle
	if lifecycle {
		state.MaintenanceDirectory = b.source.directory.Path()
	}
	if len(restartFault) != 0 {
		state.Fault = restartFault[0]
	}
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if credentialLifecycle {
			raw, err := os.ReadFile(path)
			var current storageFactorySDKState
			if err != nil || json.Unmarshal(raw, &current) != nil {
				return nil, errors.New("credential state unreadable")
			}
			if slices.Contains(current.Events, "maintenance-initial-certificate") {
				cert, ok := key.(*ssh.Certificate)
				ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(current.GrowthCredential.CA))
				if !ok || err != nil {
					return nil, errors.New("issued certificate required")
				}
				want := "maintenance-initial"
				if slices.Contains(current.Events, "maintenance-start") {
					want = "maintenance-recovery"
				}
				checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.PublicKey().Marshal()) }}
				if cert.KeyId != want || !checker.IsUserAuthority(cert.SignatureKey) || checker.CheckCert(meta.User(), cert) != nil {
					return nil, errors.New("wrong phase certificate")
				}
				return nil, nil
			}
		}
		if meta.User() != "operator_example_invalid" || !bytes.Equal(key.Marshal(), signer.PublicKey().Marshal()) {
			return nil, errors.New("maintenance login refused")
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	if err := os.WriteFile(filepath.Join(state.SDK, "host-install-iap.json"),
		growthSourceJSON(t, hostInstallIAPFixture{listener.Addr().String(), b.source.host.Instance.Name}), 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	preparation := make(chan maintenanceSessionFixture, 1)
	go func() {
		peer := &maintenanceSDKRestartPeer{}
		if len(restartFault) != 0 {
			peer.fault = restartFault[0]
		}
		var sessionFixture maintenanceSessionFixture
		passes := 1
		if acquire {
			passes++
		}
		if len(restartFault) != 0 {
			passes++
		}
		if fullRestart {
			passes++
		}
		if failedCredential {
			passes--
		}
		for pass := 0; pass < passes; pass++ {
			conn, err := listener.Accept()
			if err == nil {
				switch pass {
				case 2:
					sessionFixture = <-preparation
					err = serveMaintenanceSDKHost(t, conn, cfg, sessionFixture, c, path, peer, false)
				case 3:
					err = serveMaintenanceSDKHost(t, conn, cfg, sessionFixture, c, path, peer, true)
				default:
					err = serveMaintenancePreviewSDKHost(conn, cfg, b, completed)
				}
				// Always logged: a host that stops serving is otherwise only
				// "stream not connected" to the controller.
				t.Logf("maintenance SDK host pass %d ended at %s: %v", pass, time.Now().UTC().Format(time.RFC3339Nano), err)
			}
			if err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case err := <-done:
			if err != nil && (!errors.Is(err, net.ErrClosed) || !t.Failed()) {
				t.Error("maintenance SSH peer", err)
			}
		case <-time.After(time.Second):
			t.Error("maintenance SSH peer stalled")
		}
	})
	grant := b.boot.grant.Configuration()
	access := hosttransport.Request{ControlRead: &hosttransport.ControlReadTarget{Control: grant.Control,
		InstanceID: b.source.host.Instance.ID, Instance: b.source.host.Instance.Name, Zone: b.source.host.Zone,
		ServiceAccount: grant.Resources.ServiceAccount}, User: "operator_example_invalid", Signer: signer, HostKey: host.PublicKey(),
		SessionKeySHA256: b.boot.grant.SessionKeySHA256(), Stack: b.source.inputs.StackDirectory,
		ReleaseSHA256: b.source.inputs.Executor.BundleSHA256, ExpiresAt: time.Now().UTC().Add(4 * time.Minute).Truncate(time.Second)}
	input := growthSourceJSON(t, vmMaintenanceWorkloadInput{"OriginalVMMaintenanceWorkloadInputV1", original.Account,
		original.Project, original.ApplyOperationID, f.month, workload})
	previewStarted := time.Now()
	preview, err := c.ReviewOriginalVMMaintenance(context.Background(), OriginalVMMaintenancePreviewOptions{
		Directory: b.source.directory, Account: original.Account, Project: original.Project, ApplyOperationID: original.ApplyOperationID,
		RecoveryOperationID: original.RecoveryOperationID, OperationID: original.OperationID, Action: "restart", WorkloadJSON: input,
		HostAccess: func(context.Context) (hosttransport.Request, error) {
			// Issued when the preview reaches its host reads, as production does.
			issued := access
			issued.ExpiresAt = time.Now().UTC().Add(4 * time.Minute).Truncate(time.Second)
			return issued, nil
		}})
	t.Log("maintenance preview elapsed:", time.Since(previewStarted))
	if completed == 0 {
		if err == nil || len(preview.JSON()) != 0 {
			t.Fatal("empty scheduled-backup ledger admitted")
		}
	} else {
		if err != nil {
			t.Fatal("public maintenance preview", err)
		}
		digest, err := preview.review.SHA256()
		if err != nil {
			t.Fatal(err)
		}
		approval, err := preview.PrepareApproval(original.OperationID, original.Account, digest, original.Environment, time.Now().UTC())
		if err != nil || approval.Scope().OperationID != original.OperationID || len(preview.RunningForecastJSON()) == 0 ||
			len(preview.RetainedForecastJSON()) == 0 || preview.review.Action != "restart" {
			t.Fatal("priced preview could not be approved", err)
		}
		if acquire {
			holder := control.BootstrapHolderV1{Account: approval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32),
				Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
			var owner *releasedDeploymentOwnership
			if !lifecycle {
				storage, err := openReleasedDeploymentStorage(c, approval, b.source.directory)
				if err != nil {
					t.Fatal("original maintenance storage", err)
				}
				acquisitionStarted := time.Now()
				owner, err = acquireReleasedDeploymentOwnership(context.Background(), storage, holder, "v0.0.0-test")
				t.Log("maintenance acquisition elapsed:", time.Since(acquisitionStarted))
				if err != nil {
					t.Fatal("original maintenance ownership", err)
				}
				if !owner.store.refreshes {
					t.Fatal("later operations must renew custody in the background")
				}
				defer func() { _ = owner.manager.Stop(context.Background()) }()
				if _, err := owner.binding.Observe(context.Background()); err != nil {
					t.Fatal("maintenance owner observation", err)
				}
			}
			admissionOptions := OriginalVMMaintenanceAdmissionOptions{
				Directory: b.source.directory, Approval: approval, RunningForecastJSON: preview.RunningForecastJSON(),
				RetainedForecastJSON: preview.RetainedForecastJSON(),
				HostAccess:           func(context.Context) (hosttransport.Request, error) { return access, nil }}
			if len(restartFault) != 0 {
				history, err := readOriginalVMMaintenanceHistory(b.source.directory, preview.JSON(), c.clock().UTC())
				if err != nil {
					t.Fatal(err)
				}
				// One credential serves the admission, session and recovery,
				// as in production; admission host access lives at most 5 min.
				sessionAccess := access
				var binding *control.DeploymentOwnership
				var manager *control.OwnershipManager
				if owner != nil {
					binding, manager = owner.binding, owner.manager
				}
				preparation <- maintenanceSessionFixture{history, approval, binding, manager, controllerKey, host, sessionAccess,
					func() time.Time { return c.clock().UTC() }}
				if liveEmulationLatencyNanos.Load() > 0 && owner == nil {
					// At live speed the restart also shares the project's real
					// Troubleshooter quota; the composite fake lifts it (live
					// attempt 184). No worker reads the pacer yet. A lookup
					// may wait a minute for it, so the client needs the
					// production call timeout, not the fixture's 30 s.
					c.commandTimeout = defaultSDKCallTimeout
					unpaced := sharedTroubleshooterPacer
					sharedTroubleshooterPacer = &troubleshooterPacer{window: troubleshooterWindow, limit: troubleshooterWindowLimit}
					defer func() { sharedTroubleshooterPacer = unpaced }()
				}
				restartStarted := time.Now()
				var result []byte
				if lifecycle {
					var completed OriginalVMRestartResult
					if credentialLifecycle {
						completed, err = c.RestartOriginalVMWithCredentials(context.Background(), OriginalVMRestartCredentialOptions{Directory: b.source.directory, Approval: approval, RunningForecastJSON: preview.RunningForecastJSON(), RetainedForecastJSON: preview.RetainedForecastJSON(), ControllerKey: controllerKey, Holder: holder, Version: "v0.0.0-test", MaxRecoveryBytes: 1 << 20})
					} else {
						completed, err = c.RestartOriginalVM(context.Background(), OriginalVMRestartLifecycleOptions{
							Admission: admissionOptions, SessionAccess: sessionAccess, ControllerKey: controllerKey,
							Holder: holder, Version: "v0.0.0-test", MaxRecoveryBytes: 1 << 20})
					}
					result = completed.Completion
					if (err == nil) != completed.Released {
						t.Fatal("restart lifecycle release disagrees with result", err)
					}
				} else {
					result, err = c.RestartOwnedOriginalVM(context.Background(), OriginalVMRestartOptions{
						Owned:         OriginalVMMaintenanceOwnedInspectionOptions{Admission: admissionOptions, Owner: owner.binding, ControllerKey: controllerKey},
						SessionAccess: sessionAccess, MaxRecoveryBytes: 1 << 20})
				}
				t.Log("public restart elapsed:", time.Since(restartStarted), "result:", err)
				// Under live timings the emulated chunk is ready at once, so a real
				// restart also needs the longest supported wait for it.
				if wait := (vmmaintenance.MaxRestartPITRSpanMinutes + 1) * time.Minute; liveEmulationLatencyNanos.Load() > 0 && err == nil &&
					time.Since(restartStarted)+wait > vmmaintenance.MaxRestartDuration {
					t.Fatal("restart at live timings leaves no room for the first new PITR chunk", time.Since(restartStarted))
				}
				if (!fullRestart || corruptRecovery || failedCredential) && (err == nil || len(result) != 0) {
					t.Fatal("failed restart claimed success")
				}
				prefix := "deployment-vm-maintenance-" + approval.Scope().OperationID + "-host."
				if tamperedRelease && err == nil {
					t.Fatal("changed resume journal admitted restart release")
				}
				if fullRestart && !corruptRecovery && !uncertainRelease && !tamperedRelease && !failedCredential {
					if err != nil || !json.Valid(result) {
						logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), prefix)
						logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), strings.TrimSuffix(prefix, ".")+"-resume.")
						t.Fatal("public original restart incomplete", err)
					}
					var completion struct{ Schema string }
					if json.Unmarshal(result, &completion) != nil || completion.Schema != "OriginalVMRestartCompletedV1" {
						t.Fatal("missing final restart completion")
					}
					raw, err := os.ReadFile(filepath.Join(b.source.directory.Path(), prefix+"restart-completed.json"))
					if err != nil || !bytes.Equal(result, raw) {
						t.Fatal("restart result lacks exact durable completion", err)
					}
					assertMaintenanceDRCatchUpBeforeBridge(t, b.source.directory.Path(), prefix)
					// The first chunk after the restart is copied to DR as well.
					var copied struct{ Succeeded bool }
					raw, err = os.ReadFile(filepath.Join(b.source.directory.Path(), strings.TrimSuffix(prefix, ".")+"-resume.dr-catch-up-outcome.json"))
					if err != nil || json.Unmarshal(raw, &copied) != nil || !copied.Succeeded {
						t.Fatal("restart lacks the DR copy of its first new chunk", err)
					}
				}
				if uncertainRelease {
					if err == nil || !json.Valid(result) {
						t.Fatal("uncertain release lost restart evidence or claimed success", err)
					}
					terminal := filepath.Join(b.source.directory.Path(), "deployment-operation-"+approval.Scope().OperationID)
					if raw, err := os.ReadFile(terminal + ".deployment-terminal-uncertain.json"); err != nil || !json.Valid(raw) {
						t.Fatal("missing uncertain release record", err)
					}
					if _, err := os.Lstat(terminal + ".deployment-terminal-result.json"); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("uncertain release claimed terminal success", err)
					}
				}
				if corruptRecovery {
					if _, err := os.Lstat(filepath.Join(b.source.directory.Path(), prefix+"restart-completed.json")); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("corrupt recovered DR claimed completion", err)
					}
					resumePrefix := strings.TrimSuffix(prefix, ".") + "-resume."
					records, err := os.ReadDir(b.source.directory.Path())
					if err != nil {
						t.Fatal(err)
					}
					recovered := false
					for _, record := range records {
						name := record.Name()
						if strings.HasPrefix(name, resumePrefix+"command-") && strings.HasSuffix(name, "-intent.json") {
							raw, err := os.ReadFile(filepath.Join(b.source.directory.Path(), name))
							var intent struct{ SignedCommand []byte }
							var envelope hostoperation.MaintenanceCommandEnvelope
							var command hostoperation.MaintenanceCommand
							if err != nil || json.Unmarshal(raw, &intent) != nil || json.Unmarshal(intent.SignedCommand, &envelope) != nil ||
								json.Unmarshal(envelope.Command, &command) != nil {
								t.Fatal("unreadable resume command intent", name, err)
							}
							if command.Kind == "resume-recovered-health" {
								recovered = true
							}
							if command.Kind == "resume-completion-health" || strings.HasPrefix(command.Kind, "resume-complete") {
								t.Fatal("corrupt recovered DR reached completion command", name)
							}
						}
					}
					if !recovered {
						logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), prefix)
						logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), resumePrefix)
						entries, _ := os.ReadDir(b.source.directory.Path())
						for _, entry := range entries {
							if strings.Contains(entry.Name(), approval.Scope().OperationID) {
								t.Log("incomplete lifecycle record:", entry.Name())
							}
						}
						t.Fatal("corrupt DR case did not reach recovered health")
					}
				}
				for _, suffix := range []string{"provider-stop-intent.json", "provider-stop-response.json", "provider-stop-outcome.json"} {
					raw, err := os.ReadFile(filepath.Join(b.source.directory.Path(), prefix+suffix))
					if err != nil || !json.Valid(raw) {
						logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), prefix)
						t.Fatal("missing ambiguous stop journal", suffix, err)
					}
				}
				if !fullRestart {
					for _, suffix := range []string{"provider-start-intent.json", "restart-completed.json"} {
						if _, err := os.Lstat(filepath.Join(b.source.directory.Path(), prefix+suffix)); !errors.Is(err, os.ErrNotExist) {
							t.Fatal("ambiguous stop continued or claimed completion", suffix, err)
						}
					}
				}
			} else {
				admission, err := c.InspectOriginalVMMaintenanceAdmission(context.Background(), admissionOptions)
				if err != nil || !json.Valid(admission) {
					t.Fatal("fresh maintenance admission under original owner", err)
				}
			}
			if owner != nil {
				if _, err := owner.binding.Observe(context.Background()); err != nil {
					t.Fatal("maintenance admission lost original owner", err)
				}
			}
		}
	}
	raw, err = os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &state) != nil || state.PricingReads == 0 {
		t.Fatal("preview mutated provider or omitted prices", err)
	}
	if corruptRecovery {
		log, err := os.ReadFile(filepath.Join(state.SDK, "commands.log"))
		if err != nil {
			t.Fatal(err)
		}
		dr, _, _ := maintenanceDRFixture(t, h, c.clock().UTC())
		readCorruptTail := false
		for _, raw := range state.GrowthReadReplies {
			var snapshot growthStorageSnapshot
			if json.Unmarshal(raw, &snapshot) != nil || snapshot.Schema != "GrowthRecoveryStorageV1" || snapshot.Bucket != dr.Bucket {
				continue
			}
			for _, object := range snapshot.Objects {
				if object.Generation == "124" && strings.Contains(string(log), objectURL(object.Bucket, object.Name)+"#124") {
					readCorruptTail = true
				}
			}
		}
		if !readCorruptTail {
			t.Fatal("corrupt DR case refused before reading the corrupted tail")
		}
	}
	stops, starts, releases := 0, 0, 0
	for _, event := range state.Events {
		if len(restartFault) != 0 && event == "maintenance-stop" {
			stops++
		} else if fullRestart && event == "maintenance-start" {
			starts++
		} else if lifecycle && event == "maintenance-release" {
			releases++
		} else if credentialLifecycle && (event == "maintenance-initial-certificate" || event == "maintenance-recovery-certificate") {
			// Individually asserted below, including ordering and distinct keys.
		} else if !acquire || event != "renew" {
			t.Fatal("unexpected provider mutation", event)
		}
	}
	if len(restartFault) != 0 && stops != 1 {
		t.Fatal("public restart did not reach exactly one provider stop", stops)
	}
	if fullRestart && starts != 1 {
		t.Fatal("public restart did not reach exactly one provider start", starts)
	}
	if credentialLifecycle {
		assertMaintenanceCredentialLifecycle(t, &state, b.source.directory.Path(), original.OperationID, failedCredential)
	}
	if lifecycle {
		want := 0
		if fullRestart && !corruptRecovery && !tamperedRelease && !failedCredential {
			want = 1
		}
		if releases != want {
			t.Fatal("unexpected maintenance releases", releases, want)
		}
		if tamperedRelease && !state.MaintenanceTampered {
			prefix := "deployment-vm-maintenance-" + original.OperationID + "-host"
			logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), prefix+".")
			logMaintenanceRestartSDKJournal(t, b.source.directory.Path(), prefix+"-resume.")
			t.Fatal("journal drift case did not reach its injection boundary")
		}
		bucket, _ := state.Lock["bucket"].(string)
		name, _ := state.Lock["name"].(string)
		generation, _ := state.Lock["generation"].(string)
		pinned := objectURL(bucket, name) + "#" + generation
		lockRaw, err := os.ReadFile(filepath.Join(state.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
		lock, parseErr := control.ParseLockRecordV2(lockRaw)
		if err != nil || parseErr != nil || (want == 0 && lock.State != control.LockStateHeld) ||
			(want == 1 && lock.State != control.LockStateReleased) {
			t.Fatal("maintenance lifecycle has wrong observed lock state", err, parseErr)
		}
	}
}
