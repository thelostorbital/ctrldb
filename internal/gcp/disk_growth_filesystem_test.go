// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func growthFilesystemConnection(t *testing.T, signer ssh.Signer, mode, fault string, expected hosttransport.VolumeGrowthRequest, interrupted func()) net.Conn {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan error, 1)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = raw.Close() }()
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		config := &ssh.ServerConfig{NoClientAuth: true}
		config.AddHostKey(signer)
		server, channels, requests, err := ssh.NewServerConn(raw, config)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = server.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok || incoming.ChannelType() != "session" {
			done <- errors.New("session")
			return
		}
		ch, reqs, err := incoming.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = ch.Close() }()
		exec, ok := <-reqs
		var command struct{ Command string }
		if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil || !strings.Contains(command.Command, " "+mode+" ") {
			done <- errors.New("mode")
			return
		}
		_ = exec.Reply(true, nil)
		rawRequest, err := bufio.NewReader(io.LimitReader(ch, 8193)).ReadBytes('\n')
		var request hosttransport.VolumeGrowthRequest
		if err != nil || json.Unmarshal(rawRequest, &request) != nil || request != expected {
			done <- errors.New("request")
			return
		}
		canonical, _ := json.Marshal(request)
		receipt := hosttransport.VolumeGrowthReceipt{Schema: "HostVolumeGrownV1", RequestSHA256: backupHash(canonical), FilesystemUUID: request.OriginalRequest.FilesystemUUID, Device: "8:16", MountID: "123", OldSizeBytes: request.OldSizeBytes, NewSizeBytes: request.NewSizeBytes, BlockSize: 4096, DataBlocks: request.NewSizeBytes / 4096}
		if mode == "verify" {
			grown, _ := json.Marshal(receipt)
			if !strings.HasSuffix(command.Command, " verify "+backupHash(grown)) {
				done <- errors.New("verification not bound to grown receipt")
				return
			}
			receipt.Schema = "HostVolumeGrowthVerifiedV1"
		} else if !strings.HasSuffix(command.Command, " grow -") {
			done <- errors.New("grow command")
			return
		}
		if interrupted != nil && mode == "grow" {
			interrupted()
			done <- nil
			return
		}
		if fault == "lost grow response" && mode == "grow" {
			done <- nil
			return
		}
		if fault == "wrong grow geometry" && mode == "grow" || fault == "wrong verify geometry" && mode == "verify" {
			receipt.DataBlocks--
		}
		encoded, _ := json.Marshal(receipt)
		_, err = ch.Write(append(encoded, '\n'))
		if err == nil {
			_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
		}
		done <- err
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Second):
			t.Error("server stalled")
		}
	})
	return conn
}

func TestDiskGrowthFilesystemRequiresConfirmedResizeAndVerifiesSeparately(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	// Each case gets its own review and approval: they are valid for one
	// minute of wall time, which a shared fixture would outlive across all
	// cases under a slower build (the race detector).
	approved := func(t *testing.T) (growthReviewFixtureInputs, control.DeploymentApproval) {
		t.Helper()
		// The fixture's time windows are anchored to this variable, so it
		// moves with the case, not with the start of the whole test.
		t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
		f := growthReviewFixture(t)
		f.capacity.attachment.validUntil = f.now.Add(time.Minute)
		f.available.ValidUntil = f.now.Add(time.Minute)
		f.protection.ValidUntil = f.now.Add(time.Minute)
		proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
		if err != nil {
			t.Fatal(err)
		}
		digest, _ := proposal.review.SHA256()
		a, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
		if err != nil {
			t.Fatal(err)
		}
		return f, a
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "missing resize", "credential tampered", "no owner", "cancel before", "login refused", "profile changed", "host key changed", "old capacity", "capacity after grow", "connect refused", "lost grow response", "wrong grow geometry", "wrong verify geometry", "dispatch collision", "outcome collision", "cancel during grow", "owner lost during grow", "closure cancel", "closure owner stopped", "closure collision"} {
		t.Run(fault, func(t *testing.T) {
			f, a := approved(t)
			b := *f.basis
			now := time.Now().UTC()
			// As production: at most five minutes, within the approval.
			until := maintenanceEarliestDeadline(now, a.ValidUntil(), now.Add(5*time.Minute)).Truncate(time.Second)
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
			credentialJournal, err := prepareDiskGrowthCredentialJournal(directory, &b, a, "filesystem", now, until)
			if err != nil {
				t.Fatal("credential fixture", err)
			}
			// Opaque provider capabilities below are synthetic for stage isolation.
			// The credential and resize journals have independent production-boundary tests.
			credentialJournal.consumed = true
			if err := credentialJournal.write("ready", struct {
				Schema, ResultSHA256    string
				CompletedAt, ValidUntil time.Time
			}{"DiskGrowthCredentialReadyV1", backupHash([]byte("synthetic result")), now, until}); err != nil {
				t.Fatal(err)
			}
			access := hosttransport.Request{User: "operator", Stack: b.source.inputs.StackDirectory, ReleaseSHA256: b.source.inputs.Executor.BundleSHA256, HostKey: signer.PublicKey(), Signer: signer, ExpiresAt: until}
			request, _, err := growthGuestRequest(&b, a, until, now)
			if err != nil {
				t.Fatal(err)
			}
			cloud := diskGrowthCloudAdmission{document: []byte(`{"schema":"SyntheticCloudAdmission"}`), approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: b.sourceSHA, recoveryRecordsSHA: b.recoveryRecordsSHA, observedAt: now, validUntil: until}
			gate := &diskGrowthExecutionGate{consumed: true, basis: &b, approval: a, credential: diskGrowthCredential{access: access, journal: credentialJournal}, cloud: cloud, guest: diskGrowthGuestInspection{request: request}, admission: []byte(`{"schema":"SyntheticExecutionAdmission"}`)}
			target := sdkDiskResizeTarget{Account: b.source.inputs.Account, Project: b.source.inputs.Project, Zone: b.source.host.Zone, DiskID: b.source.host.Data.ID, DiskName: b.source.host.Data.Name, OldSizeGiB: b.source.data.SizeGiB, NewSizeGiB: f.next, RequestID: "11111111-2222-4333-8444-555555555555"}
			resizedJournal, err := prepareDiskResizeJournal(directory, a, target, now, until)
			if err != nil {
				t.Fatal(err)
			}
			resizedJournal.consumed, resizedJournal.confirmationAttempted = true, true
			resizedJournal.growthGate = gate
			growthInspectionResizeRecords(t, resizedJournal, now, until)
			capacity := HostDiskCapacityBinding{attachment: HostDiskBinding{target: b.source.host, observedAt: now, validUntil: until}, boot: b.source.boot, data: HostDiskCapacity{f.next, b.source.data.Type}}
			resized := diskGrowthResizeConfirmation{resizedJournal, diskResizeObservation{operation: []byte(`{}`), capacity: capacity, observedAt: now, validUntil: until}}
			if fault == "missing resize" {
				resized = diskGrowthResizeConfirmation{}
			}
			if fault == "credential tampered" {
				if err := os.WriteFile(credentialJournal.path("ready"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			filesystemCredential := diskGrowthCredential{access: access, journal: credentialJournal}
			j, err := prepareDiskGrowthFilesystemJournal(directory, &b, a, resized, filesystemCredential, now)
			if fault == "missing resize" || fault == "credential tampered" {
				if err == nil {
					t.Fatal("unsafe filesystem preparation")
				}
				return
			}
			if err != nil {
				t.Fatal("prepare", err)
			}
			if _, err := prepareDiskGrowthFilesystemJournal(directory, &b, a, resized, filesystemCredential, now); err == nil {
				t.Fatal("reopened filesystem journal")
			}
			clock := func() time.Time { return time.Now().UTC() }
			store, err := control.NewEnvironmentLockStore(control.NewMemoryControlStoreWithClock(clock), a.Scope().Environment)
			if err != nil {
				t.Fatal(err)
			}
			holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
			manager, err := control.AcquireApprovedDeploymentOwnership(control.DeploymentAcquisitionOptions{Context: context.Background(), Approval: a, Holder: holder, Directory: directory, Store: store, Revalidator: &resizeAdmissionFixture{now: now}, CLIVersion: "v0.0.0-test", Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = manager.Stop(context.Background()) }()
			owner, err := control.BindDeploymentOwnership(context.Background(), manager, a.Scope())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "no owner" {
				owner = nil
			}
			if fault == "cancel before" {
				cancel()
			}
			if fault == "dispatch collision" || fault == "outcome collision" {
				kind := "dispatch"
				if fault == "outcome collision" {
					kind = "outcome"
				}
				if err := os.WriteFile(j.path(kind), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			connections, capacities := 0, 0
			calls := growthFilesystemCalls{
				login: func(context.Context) (diskGrowthLoginAdmission, error) {
					if fault == "login refused" {
						return diskGrowthLoginAdmission{}, errors.New("synthetic")
					}
					return diskGrowthLoginAdmission{document: []byte(`{"schema":"SyntheticLoginAdmission"}`), approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: b.sourceSHA, observedAt: clock(), validUntil: until}, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					user := "operator"
					if fault == "profile changed" {
						user = "foreign"
					}
					return OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: user, digest: strings.Repeat("a", 64), observedAt: clock(), validUntil: until}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					public := signer.PublicKey().Marshal()
					if fault == "host key changed" {
						public = []byte("bad")
					}
					return BootstrapHostKeyObservation{target: target, public: public, observedAt: clock(), validUntil: until}, nil
				},
				capacity: func(context.Context) (HostDiskCapacityBinding, error) {
					capacities++
					got := capacity
					got.attachment.observedAt = clock()
					if fault == "old capacity" || fault == "capacity after grow" && capacities == 2 {
						got.data.SizeGiB = b.source.data.SizeGiB
					}
					return got, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					connections++
					if fault == "connect refused" {
						return nil, errors.New("synthetic")
					}
					mode := "grow"
					if connections == 2 {
						mode = "verify"
					}
					var interrupted func()
					if fault == "cancel during grow" {
						interrupted = cancel
					}
					if fault == "owner lost during grow" {
						interrupted = func() { _ = manager.Stop(context.Background()) }
					}
					return growthFilesystemConnection(t, signer, mode, fault, request, interrupted), nil
				},
			}
			complete, err := j.execute(ctx, owner, clock, calls)
			wantConnections := 0
			switch fault {
			case "none", "wrong verify geometry", "closure cancel", "closure owner stopped", "closure collision":
				wantConnections = 2
			case "connect refused", "lost grow response", "wrong grow geometry", "capacity after grow", "cancel during grow", "owner lost during grow":
				wantConnections = 1
			}
			if connections != wantConnections {
				t.Fatalf("connections %d want %d", connections, wantConnections)
			}
			if fault == "none" || strings.HasPrefix(fault, "closure ") {
				if err != nil || complete.journal != j || complete.receipt.Schema != "HostVolumeGrowthVerifiedV1" || len(j.records["verified"].data) == 0 || capacities != 2 {
					t.Fatal("filesystem verification", err)
				}
				result, err := complete.result(a, clock())
				if err != nil || result.Released || result.DiskID != target.DiskID || result.OldSizeGiB != target.OldSizeGiB || result.NewSizeGiB != target.NewSizeGiB || result.ResizeSHA256 != backupHash(resizedJournal.records["verified"].data) || result.FilesystemSHA256 != backupHash(j.records["verified"].data) {
					t.Fatal("completion does not bind verified stages", err)
				}
				if _, err := complete.result(a, j.until); err == nil {
					t.Fatal("expired completion")
				}
				if _, err := complete.result(control.DeploymentApproval{}, clock()); err == nil {
					t.Fatal("foreign approval completion")
				}
				if _, err := complete.result(a, complete.verifiedAt.Add(-time.Nanosecond)); err == nil {
					t.Fatal("backdated completion")
				}
				closure := &deploymentWriteJournalFiles{directory: directory, directoryInfo: j.directoryInfo, prefix: "deployment-operation-" + a.Scope().OperationID, records: map[string]deploymentLockJournalFile{}}
				if fault == "closure cancel" {
					cancel()
				}
				if fault == "closure owner stopped" {
					_ = manager.Stop(context.Background())
				}
				if fault == "closure collision" {
					if err := os.WriteFile(closure.path("deployment-terminal-result"), []byte(`{}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				client := &ReadClient{clock: clock}
				closed, closeErr := client.finishDiskGrowth(ctx, a, closure, owner, manager, complete)
				if fault == "none" {
					if closeErr != nil || !closed.Released || len(closure.records["deployment-terminal-intent"].data) == 0 || len(closure.records["deployment-terminal-result"].data) == 0 {
						t.Fatal("verified closure failed", closeErr)
					}
					if _, err := owner.Observe(context.Background()); err == nil {
						t.Fatal("owner remained held after release")
					}
					checkGrowthOperationInspection(t, directory, a, clock())
				} else if closeErr == nil || closed.Released || len(closure.records["deployment-terminal-intent"].data) != 0 || len(closure.records["deployment-terminal-result"].data) != 0 {
					t.Fatal("unsafe closure", closeErr)
				}
				if err := os.WriteFile(j.path("readback"), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := complete.result(a, clock()); err == nil {
					t.Fatal("tampered completion")
				}
			} else if err == nil || complete.journal != nil || len(j.records["verified"].data) > 0 {
				t.Fatal("unsafe filesystem success")
			}
			if fault == "lost grow response" || fault == "wrong grow geometry" || fault == "wrong verify geometry" || fault == "capacity after grow" || fault == "cancel during grow" || fault == "owner lost during grow" {
				if len(j.records["dispatch"].data) == 0 || len(j.records["outcome"].data) == 0 {
					t.Fatal("lost dispatch evidence")
				}
			}
			if _, err := j.execute(context.Background(), owner, clock, calls); err == nil || connections != wantConnections {
				t.Fatal("filesystem redispatched")
			}
		})
	}
}
