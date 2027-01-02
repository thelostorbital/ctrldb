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
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"golang.org/x/crypto/ssh"
)

func growthInspectionConnection(t *testing.T, key ssh.Signer, native ...func(string) []byte) net.Conn {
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
		config.AddHostKey(key)
		server, channels, requests, err := ssh.NewServerConn(raw, config)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = server.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok || incoming.ChannelType() != "session" {
			done <- errors.New("missing session")
			return
		}
		channel, reqs, err := incoming.Accept()
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = channel.Close() }()
		exec, ok := <-reqs
		var command struct{ Command string }
		if !ok || exec.Type != "exec" || ssh.Unmarshal(exec.Payload, &command) != nil || (len(native) == 0 && !strings.HasSuffix(command.Command, " inspect -")) {
			done <- errors.New("not read-only inspection")
			return
		}
		_ = exec.Reply(true, nil)
		var response []byte
		if len(native) != 0 {
			if input, e := io.ReadAll(io.LimitReader(channel, 8193)); e != nil || len(input) != 0 {
				done <- errors.New("native command received stdin")
				return
			}
			response = native[0](command.Command)
		} else {
			rawRequest, err := bufio.NewReader(io.LimitReader(channel, 8193)).ReadBytes('\n')
			var r hosttransport.VolumeGrowthRequest
			if err != nil || json.Unmarshal(rawRequest, &r) != nil {
				done <- errors.New("request")
				return
			}
			canonical, _ := json.Marshal(r)
			receipt := hosttransport.VolumeGrowthReceipt{Schema: "HostVolumeGrowthInspectedV1", RequestSHA256: backupHash(canonical), FilesystemUUID: r.OriginalRequest.FilesystemUUID, Device: "8:16", MountID: "123", OldSizeBytes: r.OldSizeBytes, NewSizeBytes: r.NewSizeBytes, BlockSize: 4096, DataBlocks: r.OldSizeBytes / 4096}
			response, _ = json.Marshal(receipt)
		}
		_, err = channel.Write(append(response, '\n'))
		if err == nil {
			_, err = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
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
			t.Error("inspection server stalled")
		}
	})
	return conn
}

func TestDiskGrowthGuestInspectionBindsOriginalVolumeAndFreshHost(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Add(-24*time.Hour).Truncate(time.Second).Format(time.RFC3339Nano))
	f := growthReviewFixture(t)
	f.capacity.attachment.validUntil = f.now.Add(time.Minute)
	f.available.ValidUntil = f.now.Add(time.Minute)
	f.protection.ValidUntil = f.now.Add(time.Minute)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(proposal.review)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proposal.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDiskGrowthApproval(raw, f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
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
	access := hosttransport.Request{User: "operator", Stack: f.basis.source.inputs.StackDirectory, ReleaseSHA256: f.basis.source.inputs.Executor.BundleSHA256, HostKey: signer.PublicKey(), Signer: signer, ExpiresAt: f.now.Add(50 * time.Second).Truncate(time.Second)}
	_, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPrivate)
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"none", "identity after", "identity before", "profile error", "wrong user", "stale profile", "old profile", "pin error", "wrong pin", "old pin", "stale pin", "connect error", "cancel before", "cancel during", "clock reversal", "expiry", "source digest", "wrong stack", "wrong release", "wrong host key"} {
		t.Run(fault, func(t *testing.T) {
			b := *f.basis
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, connections := 0, 0
			at := time.Now().UTC()
			clock := func() time.Time { return at }
			// Transport timestamps use the real clock. Keep completion monotonic while
			// injecting faults only at provider boundaries.
			if fault == "none" || fault == "identity after" {
				clock = func() time.Time { return time.Now().UTC() }
			}
			candidate := access
			if fault == "wrong stack" {
				candidate.Stack = "/opt/foreign"
			}
			if fault == "wrong release" {
				candidate.ReleaseSHA256 = strings.Repeat("f", 64)
			}
			if fault == "wrong host key" {
				candidate.HostKey = otherSigner.PublicKey()
			}
			result, err := observeGrowthGuest(ctx, &b, a, candidate, clock, growthGuestReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return b.source.number, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					if fault == "profile error" {
						return OSLoginIdentity{}, errors.New("synthetic")
					}
					start := clock()
					p := OSLoginIdentity{account: b.source.inputs.Account, project: b.source.inputs.Project, username: access.User, digest: strings.Repeat("a", 64), observedAt: start, validUntil: access.ExpiresAt.Add(-5 * time.Second)}
					if fault == "wrong user" {
						p.username = "foreign"
					}
					if fault == "stale profile" {
						p.validUntil = start
					}
					if fault == "old profile" {
						p.observedAt = start.Add(-time.Hour)
					}
					return p, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					if fault == "pin error" {
						return BootstrapHostKeyObservation{}, errors.New("synthetic")
					}
					start := clock()
					p := BootstrapHostKeyObservation{target: target, public: signer.PublicKey().Marshal(), observedAt: start, validUntil: access.ExpiresAt.Add(-10 * time.Second)}
					if fault == "wrong pin" {
						p.target.InstanceID = "999"
					}
					if fault == "old pin" {
						p.observedAt = start.Add(-time.Hour)
					}
					if fault == "stale pin" {
						p.validUntil = start
					}
					if fault == "cancel during" {
						cancel()
					}
					if fault == "clock reversal" {
						at = start.Add(-time.Second)
					}
					if fault == "expiry" {
						at = access.ExpiresAt
					}
					if fault == "source digest" {
						b.sourceSHA = ""
					}
					return p, nil
				},
				connect: func(context.Context) (net.Conn, error) {
					connections++
					if fault == "connect error" {
						return nil, errors.New("synthetic")
					}
					return growthInspectionConnection(t, signer), nil
				},
			})
			if fault == "none" {
				request, target, e := growthGuestRequest(&b, a, access.ExpiresAt, time.Now().UTC())
				if err != nil || e != nil || !result.matches(&b, a, time.Now().UTC()) || result.request != request || request.OriginalRequest != b.source.volume || request.OriginalReceipt != b.source.receipt || request.OldSizeBytes != b.source.data.SizeGiB<<30 || request.NewSizeBytes != f.next<<30 || target.InstanceID != b.source.host.Instance.ID || identities != 2 || connections != 1 {
					t.Fatal("bound live inspection", err, e)
				}
				if result.validUntil != access.ExpiresAt.Add(-10*time.Second) {
					t.Fatal("inspection renewed pin lifetime")
				}
				receipt := result.JSON()
				receipt[0] = '!'
				if result.JSON()[0] != '{' {
					t.Fatal("guest receipt alias")
				}
				testGrowthExecutionAdmission(t, &b, a, result, growthQuiescenceFixture(t, &b, a, access, signer))

			} else {
				if err == nil {
					t.Fatal("unsafe inspection accepted", fault)
				}
				if fault != "identity after" && fault != "connect error" && connections != 0 {
					t.Fatal("connected before provider admission")
				}
			}
		})
	}
	for _, expires := range []time.Time{f.now, a.ValidUntil().Add(time.Second), f.now.Add(6 * time.Minute), access.ExpiresAt.Add(time.Nanosecond)} {
		if _, _, err := growthGuestRequest(f.basis, a, expires, f.now); err == nil {
			t.Fatal("unapproved guest deadline")
		}
	}
}

// Composition uses a real SSH inspection above. The cloud receipt here is a
// synthetic opaque value; cloud observation itself has separate boundary tests.
func testGrowthExecutionAdmission(t *testing.T, b *diskGrowthBasis, a control.DeploymentApproval, inspection diskGrowthGuestInspection, quiescence diskGrowthQuiescenceInspection) {
	t.Helper()
	start := inspection.observedAt
	for _, fault := range []string{"none", "live size", "oversize", "cloud error", "cloud empty", "cloud stale", "cloud wrong approval", "credential error", "guest error", "guest empty", "guest wrong approval", "clock reversal", "canceled", "source digest", "quiescence error", "quiescence empty", "quiescence stale", "quiescence wrong approval", "quiescence clock reversal"} {
		t.Run("execution "+fault, func(t *testing.T) {
			basis := *b
			at := start
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			guestReads := 0
			raw, until, err := observeDiskGrowthExecutionAdmission(ctx, &basis, a, func() time.Time { return at }, time.Minute, growthExecutionReads{
				cloud: func(context.Context) (diskGrowthCloudAdmission, error) {
					v := diskGrowthCloudAdmission{document: []byte(`{"schema":"SyntheticCloudAdmission"}`), approvalSHA: a.Scope().EnvelopeSHA256, sourceSHA: b.sourceSHA, recoveryRecordsSHA: b.recoveryRecordsSHA, observedAt: start, validUntil: inspection.validUntil.Add(time.Second)}
					switch fault {
					case "live size": // the cost evidence of live attempt 186
						v.document = []byte(`{"cost":"` + strings.Repeat("x", 200<<10) + `"}`)
					case "oversize":
						v.document = []byte(`{"cost":"` + strings.Repeat("x", maxDiskGrowthAdmissionBytes) + `"}`)
					case "cloud error":
						return v, errors.New("synthetic")
					case "cloud empty":
						v = diskGrowthCloudAdmission{}
					case "cloud stale":
						v.validUntil = start
					case "cloud wrong approval":
						v.approvalSHA = ""
					}
					return v, nil
				},
				credential: func(context.Context, diskGrowthCloudAdmission) error {
					if fault == "credential error" {
						return errors.New("synthetic")
					}
					return nil
				},
				guest: func(context.Context) (diskGrowthGuestInspection, error) {
					guestReads++
					at = time.Now().UTC()
					v := inspection
					switch fault {
					case "guest error":
						return v, errors.New("synthetic")
					case "guest empty":
						v = diskGrowthGuestInspection{}
					case "guest wrong approval":
						v.approvalSHA = ""
					case "clock reversal":
						at = start.Add(-time.Second)
					case "canceled":
						cancel()
					case "source digest":
						basis.sourceSHA = ""
					}
					return v, nil
				},
				quiescence: func(context.Context) (diskGrowthQuiescenceInspection, error) {
					at = time.Now().UTC()
					v := quiescence
					switch fault {
					case "quiescence error":
						return v, errors.New("synthetic")
					case "quiescence empty":
						v = diskGrowthQuiescenceInspection{}
					case "quiescence stale":
						at = v.validUntil
					case "quiescence wrong approval":
						v.approvalSHA = ""
					case "quiescence clock reversal":
						at = start.Add(-time.Second)
					}
					return v, nil
				},
			})
			if fault == "none" || fault == "live size" {
				expectedUntil := quiescence.validUntil
				if inspection.validUntil.Before(expectedUntil) {
					expectedUntil = inspection.validUntil
				}
				if err != nil || !json.Valid(raw) || until != expectedUntil || guestReads != 1 {
					t.Fatal("combined admission", err)
				}
			} else if err == nil || raw != nil || !until.IsZero() {
				t.Fatal("invalid composition accepted")
			}
			if (strings.HasPrefix(fault, "cloud ") || fault == "credential error") && guestReads != 0 {
				t.Fatal("guest reached after cloud or credential refusal")
			}
		})
	}
	gate := &diskGrowthExecutionGate{approval: a}
	if _, _, err := gate.revalidateDiskGrowth(context.Background(), control.DeploymentApproval{}); err == nil {
		t.Fatal("wrong scope accepted")
	}
	if _, _, err := gate.revalidateDiskGrowth(context.Background(), a); err == nil {
		t.Fatal("consumed gate replayed")
	}
}
