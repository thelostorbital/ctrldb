// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// Build historical custody once, but load every case from its own files through
// the production reader. A case that corrupts custody cannot affect another case.
func rotationCollectionHistories(t *testing.T) func(*testing.T) (*ApplicationHistory, ed25519.PrivateKey) {
	t.Helper()
	directory, operation, _, key := applicationHistoryFixture(t)
	entries, err := os.ReadDir(directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			t.Fatal("unexpected nonregular history fixture entry", entry.Name())
		}
		raw, err := os.ReadFile(filepath.Join(directory.Path(), entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = raw
	}
	return func(t *testing.T) (*ApplicationHistory, ed25519.PrivateKey) {
		t.Helper()
		path, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
		copy, err := control.NewStateDirectory(path)
		if err != nil {
			t.Fatal(err)
		}
		for name, raw := range files {
			if err := os.WriteFile(filepath.Join(path, name), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
		history, err := ReadApplicationHistory(copy, operation, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return history, append(ed25519.PrivateKey(nil), key...)
	}
}

func TestApplicationRotationCollectUsesOnlyRetainedCurrentRecovery(t *testing.T) {
	histories := rotationCollectionHistories(t)
	for _, fault := range []string{"none", "lifecycle", "revalidate", "no-recovery", "malformed-recovery", "foreign-recovery", "early-recovery", "long-recovery", "refresh", "refresh-old-secret", "refresh-fresh-secret", "provider-bound", "project-before", "project-after", "reader-error", "foreign-bytes", "clock-backward", "expired-during-read", "history-drift", "cancel", "close", "byte-cap"} {
		t.Run(fault, func(t *testing.T) {
			history, key := histories(t)
			f := rotationDraftForHistory(t, history, key, func(r *hostoperation.ApplicationRotationReview) {
				if fault == "lifecycle" {
					rotationLifecycleReviewFixture(r)
				}
			})
			h := f.history
			conn, access, peer := rotationHostSSHFixture(t, h.grant, f.key, "", func(command hostoperation.ApplicationRotationCommand, request hostoperation.ApplicationRotationRequest) []byte {
				r := f.recovery
				r.RequestSHA256 = command.RequestSHA256
				r.ObservedAt = time.Now().UTC()
				r.ValidUntil = r.ObservedAt.Add(20 * time.Second)
				if request.ValidUntil.Before(r.ValidUntil) {
					r.ValidUntil = request.ValidUntil
				}
				switch fault {
				case "malformed-recovery":
					return []byte(`{"unknown":true}`)
				case "foreign-recovery":
					r.RequestSHA256 = strings.Repeat("f", 64)
				case "early-recovery":
					r.ObservedAt = command.IssuedAt.Add(-time.Nanosecond)
				case "long-recovery":
					r.ValidUntil = request.ValidUntil.Add(time.Second)
				}
				raw, _ := json.Marshal(r)
				return raw
			})
			var override time.Time
			clock := func() time.Time {
				if !override.IsZero() {
					return override
				}
				return time.Now().UTC()
			}
			collecting, identityReads, byteReads := false, 0, 0
			reads := growthGuestReads{
				identity: func(context.Context) (string, error) {
					if collecting {
						identityReads++
						if fault == "project-before" && identityReads == 1 || fault == "project-after" && identityReads == 2 {
							return "999", nil
						}
					}
					return h.source.number, nil
				},
				profile: func(context.Context) (OSLoginIdentity, error) {
					return OSLoginIdentity{account: h.source.inputs.Account, project: h.source.inputs.Project, username: access.User, digest: backupHash([]byte("profile")), observedAt: clock(), validUntil: access.ExpiresAt}, nil
				},
				pin: func(_ context.Context, target BootstrapHostKeyTarget) (BootstrapHostKeyObservation, error) {
					until := access.ExpiresAt
					if fault == "provider-bound" {
						until = clock().Add(10 * time.Second)
					}
					return BootstrapHostKeyObservation{target: target, public: access.HostKey.Marshal(), observedAt: clock(), validUntil: until}, nil
				},
				connect: func(context.Context) (net.Conn, error) { return conn, nil },
			}
			session, err := openOriginalApplicationRotation(context.Background(), h, access, f.key.Public().(ed25519.PublicKey), f.signed, clock, reads)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			until := f.request.ValidUntil
			if session.state.until.Before(until) {
				until = session.state.until
			}
			exchange := func(kind string, payload []byte) error {
				command, err := session.DraftCommand(kind, payload, until)
				if err != nil {
					return err
				}
				_, err = session.Exchange(context.Background(), signRotationHostCommand(t, f.key, command), func(_ context.Context, result hostoperation.ApplicationRotationCommandResult) error {
					if kind == "recovery" {
						var r hostoperation.ApplicationRotationRecoveryObservation
						if !canonicalGrowthRecord(result.Receipt, &r) {
							return errApplicationHistory
						}
						// Deliberately overwrite the caller's detached bytes. The
						// retained typed report and transport chain must survive.
						result.Receipt[0] = 'x'
						return nil
					}
					return validateRotationHostFixture(context.Background(), result)
				})
				return err
			}
			if err := exchange("begin", nil); err != nil {
				t.Fatal(err)
			}
			if fault != "no-recovery" {
				err := exchange("recovery", nil)
				if strings.HasSuffix(fault, "-recovery") {
					if err == nil || session.state.recovery != nil || !session.state.closed {
						t.Fatal("invalid report retained", err)
					}
					return
				}
				if err != nil || session.state.recovery == nil {
					t.Fatal("recovery", err)
				}
			}
			if fault == "revalidate" {
				before := session.state.recovery.SHA256()
				if err := exchange("revalidate", nil); err != nil || session.state.recovery == nil || session.state.recovery.SHA256() != before {
					t.Fatal("revalidation lost recovery", err)
				}
			}
			if strings.HasPrefix(fault, "refresh") {
				next := f.request
				next.IssuedAt = clock()
				next.ValidUntil = next.ValidUntil.Add(time.Second)
				if err := exchange("refresh", signRotationHostRequest(t, f.key, next)); err != nil || session.state.recovery != nil {
					t.Fatal("refresh did not invalidate recovery", err)
				}
				if fault == "refresh-old-secret" || fault == "refresh-fresh-secret" {
					if err := exchange("recovery", nil); err != nil {
						t.Fatal(err)
					}
				}
				if fault == "refresh-fresh-secret" {
					f.secret.observedAt = clock()
					f.secret.metadata.observedAt = f.secret.observedAt
					f.secret.validUntil = f.secret.observedAt.Add(time.Minute)
					f.secret.metadata.validUntil = f.secret.validUntil
				}
			}
			caller, cancel := context.WithCancel(context.Background())
			defer cancel()
			entered, done := make(chan struct{}), make(chan struct{})
			if fault == "cancel" || fault == "close" {
				go func() {
					defer close(done)
					select {
					case <-entered:
					case <-caller.Done():
						return
					}
					if fault == "close" {
						copy := *session
						_ = copy.Close()
					} else {
						cancel()
					}
				}()
			}
			read := func(ctx context.Context, got *ApplicationHistory, r hostoperation.ApplicationRotationRecoveryObservation, cap int64) (hostoperation.PITRWindowEndByteVerification, error) {
				byteReads++
				if got != h || cap != 10 || session.state.recovery == nil || r != *session.state.recovery {
					t.Fatal("reader received unretained target")
				}
				if deadline, ok := ctx.Deadline(); !ok || deadline.After(r.ValidUntil) || deadline.After(session.state.until) {
					t.Fatal("reader deadline extended")
				}
				p := f.proof
				p.ObservedAt, p.VerifiedAt = clock(), clock()
				switch fault {
				case "reader-error":
					return hostoperation.PITRWindowEndByteVerification{}, errApplicationHistory
				case "foreign-bytes":
					p.Object = "foreign/" + r.WindowEnd.Chunk.File
				case "clock-backward":
					override = f.now.Add(-time.Second)
				case "expired-during-read":
					override = r.ValidUntil
				case "history-drift":
					name := "host-admission-" + h.source.approval.Scope().OperationID + ".protection.access.verified.json"
					if err := os.WriteFile(filepath.Join(h.source.directory.Path(), name), []byte("{}"), 0600); err != nil {
						t.Fatal(err)
					}
				case "cancel", "close":
					close(entered)
					<-ctx.Done()
					return hostoperation.PITRWindowEndByteVerification{}, ctx.Err()
				}
				return p, nil
			}
			cap := int64(10)
			if fault == "byte-cap" {
				cap = 1
			}
			collecting = true
			value, err := collectApplicationRotationEvidence(caller, session, f.secret, cap, read)
			if fault == "cancel" || fault == "close" {
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("cancellation blocked")
				}
			}
			success := fault == "none" || fault == "lifecycle" || fault == "revalidate" || fault == "provider-bound" || fault == "refresh-fresh-secret"
			if (err == nil) != success {
				t.Fatal("collection decision", fault, err)
			}
			if success {
				if byteReads != 1 || identityReads != 2 || value.RecoverySHA256 != session.state.recovery.SHA256() || value.RequestSHA256 != session.state.recovery.RequestSHA256 || value.ValidUntil.After(session.state.until) {
					t.Fatal("lost brackets or evidence binding")
				}
				if fault == "refresh-fresh-secret" && value.RequestSHA256 == f.parsed.SHA256() {
					t.Fatal("used original challenge request after refresh")
				}
				return
			}
			if value != (hostoperation.ApplicationRotationControllerEvidence{}) || !session.state.closed || session.state.recovery != nil {
				t.Fatal("failed collection retained evidence")
			}
			if fault == "no-recovery" || fault == "refresh" || fault == "refresh-old-secret" || fault == "project-before" || fault == "byte-cap" {
				if byteReads != 0 {
					t.Fatal("invalid precondition read object bytes")
				}
			}
			before := peer.calls.Load()
			copy := *session
			if _, err := copy.Challenge(); err == nil || peer.calls.Load() != before {
				t.Fatal("failed session revived")
			}
		})
	}
}

func TestApplicationRotationCollectPublicEntryRefusesMissingCustody(t *testing.T) {
	var c *ReadClient
	for _, session := range []*ApplicationRotationHost{nil, {}} {
		v, err := c.CollectOriginalApplicationRotationEvidence(context.Background(), session, ApplicationSecretAccessObservation{}, 10)
		if err == nil || v != (hostoperation.ApplicationRotationControllerEvidence{}) {
			t.Fatal("missing custody accepted")
		}
	}
}

func TestApplicationRotationBackupSourceDoesNotMutateSharedHistory(t *testing.T) {
	dir, approval, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, approval.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthRecoveryProtection(t, source)
	before, _ := json.Marshal(source.files)
	detached, got, err := applicationRotationBackupSource(&ApplicationHistory{source: source})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(source.files)
	if string(before) != string(after) || !sameGrowthRecord(want, got) || len(detached.files) <= len(source.files) {
		t.Fatal("shared history changed or backup custody omitted")
	}
	// Newly loaded custody must remain checked for the entire byte read, even
	// though it was deliberately not attached to the shared history object.
	for name := range detached.files {
		if _, shared := source.files[name]; shared {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir.Path(), name), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		if detached.unchanged() || !source.unchanged() {
			t.Fatal("detached custody not independently rechecked")
		}
		return
	}
	t.Fatal("fixture did not load additional custody")
}
