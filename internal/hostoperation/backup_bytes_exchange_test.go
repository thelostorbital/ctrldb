// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type slowPITRVerifier struct {
	started, allow, joined chan struct{}
	calls                  int
	canceled               bool
	fault                  string
	input                  PITRVerificationInput
}

func (v *slowPITRVerifier) VerifyPITRBytes(ctx context.Context, in PITRVerificationInput) (PITRByteVerification, error) {
	v.calls++
	v.input = in
	close(v.started)
	defer close(v.joined)
	select {
	case <-ctx.Done():
		v.canceled = true
		return PITRByteVerification{}, ctx.Err()
	case <-v.allow:
	}
	if v.fault == "provider-error" {
		return PITRByteVerification{}, errors.New("verification failed")
	}
	now := time.Now().UTC()
	proof := PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: in.SHA256(), Bucket: "example-backups", BucketDescriptorSHA256: strings.Repeat("a", 64), BucketSettingsSHA256: strings.Repeat("b", 64), Object: "prefix/" + in.Bridge.File, Generation: "123", Metageneration: "1", Size: in.Bridge.Size, DecodedSize: in.Bridge.Size, CRC32C: "AAAAAA==", SHA256: strings.Repeat("c", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	if v.fault == "wrong-input" {
		proof.InputSHA256 = strings.Repeat("0", 64)
	}
	return proof, nil
}

type byteExchangeAuthority struct {
	*protectionExchangeAuthority
	verifier                *slowPITRVerifier
	afterStart, byteRecords int
	lastUntil               time.Time
	fault                   string
}

func (a *byteExchangeAuthority) RecordOwnership(_ context.Context, _ ControllerOwnershipAcknowledgement) error {
	a.recorded++
	if a.byteRecords > 0 {
		a.cancel()
		return nil
	}
	select {
	case <-a.verifier.started:
		a.afterStart++
		if a.afterStart == 2 {
			if a.fault == "cancel" {
				a.cancel()
			} else if a.fault != "lost-owner" {
				close(a.verifier.allow)
			}
		}
	default:
	}
	return nil
}
func (a *byteExchangeAuthority) IssueOwnership(ctx context.Context, claim, origin string, seq uint64) ([]byte, []byte, error) {
	if a.fault == "lost-owner" && a.afterStart == 1 {
		return nil, nil, errors.New("original owner lost")
	}
	document, signature, err := a.ownershipExchangeAuthority.IssueOwnership(ctx, claim, origin, seq)
	var proof ControllerOwnershipProof
	if err == nil && json.Unmarshal(document, &proof) == nil {
		// This full protocol fixture includes three protection exchanges and
		// a download spanning two refreshes. Leave race-instrumented setup
		// enough time; production validation still enforces its own deadlines.
		proof.ValidUntil = proof.ObservedAt.Add(4 * time.Second)
		document, err = json.Marshal(proof)
		if err == nil {
			signature = ed25519.Sign(a.key, document)
		}
		a.lastUntil = proof.ValidUntil
	}
	return document, signature, err
}
func (a *byteExchangeAuthority) RecordPITRBytes(_ context.Context, in PITRVerificationInput, proof PITRByteVerification) error {
	a.byteRecords++
	if in != a.verifier.input || !proof.Matches(in, time.Now().UTC()) {
		return errors.New("invalid input")
	}
	if a.fault == "record-failed" {
		return errors.New("durable receipt failed")
	}
	return nil
}
func TestPITRByteVerificationKeepsOwnershipRefreshingAndJoins(t *testing.T) {
	for _, fault := range []string{"valid", "provider-error", "wrong-input", "cancel", "lost-owner", "record-failed"} {
		t.Run(fault, func(t *testing.T) {
			input, runner, public, key := protectionInputFixture(t)
			server, client := net.Pipe()
			commands := make(chan string, len(protectionKinds)+4)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			request := runner.Request
			request.CASHA256 = strings.Repeat("a", 64)
			now := time.Now().UTC()
			c := &controllerContinuity{stream: client, key: public, input: input, claim: strings.Repeat("d", 64), admission: InitializationAdmission{Schema: "HostInitializationAdmissionV1", Request: request, OwnershipSHA256: strings.Repeat("e", 64), ObservedAt: now.Add(-5 * time.Second), ValidUntil: now.Add(20 * time.Second)}}
			verifier := &slowPITRVerifier{started: make(chan struct{}), allow: make(chan struct{}), joined: make(chan struct{}), fault: fault}
			base := &protectionExchangeAuthority{ownershipExchangeAuthority: &ownershipExchangeAuthority{key: key, cancel: cancel}, continuity: c, fault: "observations"}
			a := &byteExchangeAuthority{protectionExchangeAuthority: base, verifier: verifier, fault: fault}
			peerDone := make(chan struct{})
			go func() { defer close(peerDone); protectionPeer(server, c, "observations", commands, 20*time.Second) }()
			// Escrow and storage protection are multi-step exchanges; drain every
			// command so the peer never blocks on this test's unused log.
			drained := make(chan struct{})
			go func() {
				defer close(drained)
				for {
					select {
					case <-commands:
					case <-peerDone:
						return
					}
				}
			}()
			defer func() { <-drained }()
			out := AdmissionExchangeOutcome{continuity: c}
			if out.MaintainOwnershipWithPITRBytes(ctx, a, verifier) == nil {
				t.Fatal("claimed terminal protection")
			}
			<-peerDone
			select {
			case <-verifier.joined:
			default:
				t.Fatalf("verifier not joined: calls=%d phases=%d frames=%d sequence=%d issued=%d recorded=%d ownershipExpired=%t", verifier.calls, c.protectionCompleted, a.observations, c.backupState.Sequence(), a.issued, a.recorded, !time.Now().UTC().Before(a.lastUntil))
			}
			if verifier.calls != 1 || !c.backupState.WindowObserved() {
				t.Fatal("verification not bound to one completed host window")
			}
			expected := 0
			if fault == "valid" || fault == "record-failed" {
				expected = 1
			}
			if a.byteRecords != expected {
				t.Fatal("invalid result reached recorder", a.byteRecords)
			}
			if fault == "cancel" || fault == "lost-owner" {
				if !verifier.canceled {
					t.Fatal("lost session left verifier active")
				}
			} else if a.afterStart < 2 {
				t.Fatal("download blocked ownership refresh")
			}
			if out.MaintainOwnershipWithPITRBytes(context.Background(), a, verifier) == nil || verifier.calls != 1 {
				t.Fatal("verification retried original session")
			}
		})
	}
}

func TestPITRByteReceiptRefusesUnboundOrStaleEvidence(t *testing.T) {
	now := time.Now().UTC()
	in := PITRVerificationInput{}
	in.Bridge.Found = true
	in.Bridge.Size = 128
	in.Window.Chunks = 1
	in.Window.ObservedAt = now.Add(-time.Second)
	original := PITRByteVerification{Schema: "PITRByteVerificationV1", InputSHA256: in.SHA256(), Bucket: "example-backups", BucketDescriptorSHA256: strings.Repeat("a", 64), BucketSettingsSHA256: strings.Repeat("b", 64), Object: "prefix/chunk.s2", Generation: "123", Metageneration: "1", Size: 128, DecodedSize: 128, CRC32C: "AAAAAA==", SHA256: strings.Repeat("c", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	if !original.Matches(in, now) {
		t.Fatal("valid receipt shape rejected")
	}
	faults := map[string]func(*PITRByteVerification){
		"schema":           func(p *PITRByteVerification) { p.Schema = "unknown" },
		"input":            func(p *PITRByteVerification) { p.InputSHA256 = strings.Repeat("0", 64) },
		"generation":       func(p *PITRByteVerification) { p.Generation = "0123" },
		"metageneration":   func(p *PITRByteVerification) { p.Metageneration = "0" },
		"size":             func(p *PITRByteVerification) { p.Size = 0 },
		"decoded-size":     func(p *PITRByteVerification) { p.DecodedSize++ },
		"checksum":         func(p *PITRByteVerification) { p.CRC32C = "AA==" },
		"digest":           func(p *PITRByteVerification) { p.SHA256 = "invalid" },
		"bucket-binding":   func(p *PITRByteVerification) { p.BucketDescriptorSHA256 = "" },
		"settings":         func(p *PITRByteVerification) { p.BucketSettingsSHA256 = "" },
		"future":           func(p *PITRByteVerification) { p.VerifiedAt = now.Add(time.Second) },
		"before-window":    func(p *PITRByteVerification) { p.ObservedAt = in.Window.ObservedAt.Add(-time.Nanosecond) },
		"clock-regression": func(p *PITRByteVerification) { p.VerifiedAt = p.ObservedAt.Add(-time.Nanosecond) },
		"expired":          func(p *PITRByteVerification) { p.ValidUntil = now },
		"extended": func(p *PITRByteVerification) {
			p.ValidUntil = p.ObservedAt.Add(MaxPITRByteProofLifetime + time.Nanosecond)
		},
	}
	for name, change := range faults {
		t.Run(name, func(t *testing.T) {
			p := original
			change(&p)
			if p.Matches(in, now) {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}

func TestPITRByteVerificationMissingDependencyClosesAdmittedStream(t *testing.T) {
	for _, fault := range []string{"verifier", "recorder"} {
		t.Run(fault, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = server.Close() }()
			_ = server.SetReadDeadline(time.Now().Add(time.Second))
			c := &controllerContinuity{stream: client}
			out := AdmissionExchangeOutcome{continuity: c}
			var authority OwnershipExchangeAuthority = &ownershipExchangeAuthority{}
			var verifier PITRByteVerifier = &slowPITRVerifier{}
			if fault == "verifier" {
				authority = &byteExchangeAuthority{}
				verifier = nil
			}
			if out.MaintainOwnershipWithPITRBytes(context.Background(), authority, verifier) == nil || !c.used {
				t.Fatal("invalid dependencies retained admitted handle")
			}
			if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatal("admitted stream not closed", err)
			}
		})
	}
}
func TestPITRByteReceiptRejectsUnserializableSource(t *testing.T) {
	now := time.Now().UTC()
	in := PITRVerificationInput{}
	in.Completed.StartedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	in.Bridge.Found = true
	in.Bridge.Size = 1
	in.Window.Chunks = 1
	in.Window.ObservedAt = now
	if in.SHA256() != "" {
		t.Fatal("invalid source serialized")
	}
	proof := PITRByteVerification{Schema: "PITRByteVerificationV1", Bucket: "example-backups", BucketDescriptorSHA256: strings.Repeat("a", 64), BucketSettingsSHA256: strings.Repeat("b", 64), Object: "prefix/chunk.s2", Generation: "123", Metageneration: "1", Size: 1, DecodedSize: 1, CRC32C: "AAAAAA==", SHA256: strings.Repeat("c", 64), ObservedAt: now, VerifiedAt: now, ValidUntil: now.Add(time.Minute)}
	if proof.Matches(in, now) {
		t.Fatal("empty source hash accepted")
	}
}
