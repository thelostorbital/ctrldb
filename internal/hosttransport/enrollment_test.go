// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"golang.org/x/crypto/ssh"
)

type enrollmentJournal struct {
	before, results    int
	refuse, loseResult bool
	hook               func()
	review             EnrollmentReview
	deadline           time.Time
}

func (j *enrollmentJournal) BeforeEnrollment(ctx context.Context, r EnrollmentReview) error {
	j.before++
	j.review = r
	j.deadline, _ = ctx.Deadline()
	if j.hook != nil {
		j.hook()
	}
	if j.refuse {
		return errors.New("no durable intent")
	}
	return nil
}
func (j *enrollmentJournal) RecordEnrollmentResult(_ context.Context, r EnrollmentReview, _ hostoperation.SessionEnrollmentReceipt) error {
	j.results++
	if r != j.review || j.loseResult {
		return errors.New("no durable result")
	}
	return nil
}
func enrollmentPayloadFixture(t *testing.T, r *EnrollmentRequest) []byte {
	t.Helper()
	raw, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(doc.JSON(), &wire) != nil {
		t.Fatal("manifest fixture")
	}
	spec := wire["spec"].(map[string]any)
	spec["host"].(map[string]any)["bootDisk"].(map[string]any)["imageFamily"] = "ubuntu-2204-lts"
	spec["host"].(map[string]any)["stackDir"] = r.SSH.Stack
	spec["gcp"].(map[string]any)["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	spec["topology"].(map[string]any)["target"] = "single-member"
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	spec["pbm"].(map[string]any)["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := hostlayout.New(r.SSH.Stack, "/var/lib/mongodb")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.SSH.SessionKeySHA256 = bootstrapDigest(public)
	q := hostoperation.Request{OperationID: r.OperationID, Project: r.Project, Zone: r.Zone, InstanceID: r.InstanceID, FilesystemUUID: "11111111-2222-3333-4444-555555555555", BootDevice: cfg.Instance() + "-boot", DataDevice: "mongodb-data", ManifestSHA256: cfg.Revision(), PlanSHA256: strings.Repeat("b", 64), BundleSHA256: r.SSH.ReleaseSHA256, EngineSHA256: engine.SHA256(), ReplicaSet: spec["mongodb"].(map[string]any)["replicaSet"].(string), MemberDNS: "mongodb.example.invalid", Scripts: []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}, ExpiresAt: r.SSH.ExpiresAt, EscrowControllerKeySHA256: r.SSH.SessionKeySHA256, PBMControllerKeySHA256: r.SSH.SessionKeySHA256}
	input, err := json.Marshal(hostoperation.RunnerInput{Schema: "HostRunnerInputV1", Request: q, Manifest: doc.JSON(), RuntimeDirectory: "/opt/ctrldb-runtime"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(hostoperation.SessionEnrollmentInput{Schema: "HostSessionEnrollmentV1", PublicKey: public, RunnerInput: input})
	if err != nil {
		t.Fatal(err)
	}
	if VerifyEnrollmentPayload(context.Background(), *r, raw) != nil {
		t.Fatal("invalid enrollment fixture")
	}
	return raw
}
func enrollmentSSHReply(ch ssh.Channel, conn *ssh.ServerConn, data []byte, mode string) {
	var input hostoperation.SessionEnrollmentInput
	var runner hostoperation.RunnerInput
	if json.Unmarshal(data, &input) != nil || json.Unmarshal(input.RunnerInput, &runner) != nil {
		return
	}
	q := runner.Request
	receipt := hostoperation.SessionEnrollmentReceipt{Schema: "HostSessionEnrollmentResultV1", OperationID: q.OperationID, SessionKeySHA256: bootstrapDigest(input.PublicKey), InputSHA256: bootstrapDigest(input.RunnerInput), BundleSHA256: q.BundleSHA256, RecordedAt: time.Now().UTC(), ExpiresAt: q.ExpiresAt}
	switch mode {
	case "enroll-wrong-operation":
		receipt.OperationID = "op-ffffffffffffffff"
	case "enroll-wrong-key":
		receipt.SessionKeySHA256 = strings.Repeat("f", 64)
	case "enroll-wrong-input":
		receipt.InputSHA256 = strings.Repeat("f", 64)
	case "enroll-future":
		receipt.RecordedAt = time.Now().UTC().Add(time.Hour)
	case "enroll-stall":
		_ = conn.Wait()
		return
	}
	raw, _ := json.Marshal(receipt)
	raw = append(raw, '\n')
	if mode == "enroll-duplicate" {
		raw = append([]byte(`{"schema":"HostSessionEnrollmentResultV1",`), raw[1:]...)
	}
	if mode == "enroll-overflow" {
		raw = bytes.Repeat([]byte("x"), 9000)
	}
	_, _ = ch.Write(raw)
	code := uint32(0)
	if mode == "enroll-failed-exit" {
		code = 1
	}
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
}
func TestEnrollmentTransportBindsExactPayloadAndRecordsAcknowledgement(t *testing.T) {
	conn, b, received, commands := bootstrapSSH(t, strings.Repeat("a", 64), "enroll-valid")
	r := EnrollmentRequest{b.SSH, b.OperationID, b.Project, b.Zone, b.InstanceID}
	raw := enrollmentPayloadFixture(t, &r)
	original := bytes.Clone(raw)
	journal := &enrollmentJournal{hook: func() { raw[0] = '!' }}
	outcome, err := EnrollControllerSession(context.Background(), dialed(t, conn), r, raw, journal)
	if err != nil || !outcome.DispatchAttempted || outcome.Receipt == nil || journal.before != 1 || journal.results != 1 {
		t.Fatalf("enrollment outcome: %#v %v", outcome, err)
	}
	if !bytes.Equal(<-received, original) || journal.review.PayloadSHA256 != bootstrapDigest(original) {
		t.Fatal("payload changed after durable intent")
	}
	want := "/usr/bin/sudo -n -- " + r.SSH.Stack + "/.release-" + r.SSH.ReleaseSHA256 + "/ctrldb-agent enroll-session --stack " + r.SSH.Stack + " --session-key-sha256 " + r.SSH.SessionKeySHA256
	if <-commands != want {
		t.Fatal("unexpected remote command")
	}
	if journal.review.HostKeySHA256 != bootstrapDigest(r.SSH.HostKey.Marshal()) || journal.review.InstanceID != r.InstanceID || journal.review.InputSHA256 != outcome.Receipt.InputSHA256 {
		t.Fatal("review lost original identity")
	}
	// Provider revalidation in the recorder must not consume the fixed command
	// budget; it remains bounded by the session expiry and the caller's context.
	if !journal.deadline.Equal(r.SSH.ExpiresAt) {
		t.Fatal("intent recorder bounded by the command budget instead of the session expiry", journal.deadline, r.SSH.ExpiresAt)
	}
}
func TestEnrollmentTransportRefusesBeforeDispatch(t *testing.T) {
	for _, mode := range []string{"key", "instance", "stack", "expiry", "unknown input", "oversized input", "intent denied", "canceled during intent"} {
		t.Run(mode, func(t *testing.T) {
			conn, b, _, commands := bootstrapSSH(t, strings.Repeat("a", 64), "enroll-valid")
			r := EnrollmentRequest{b.SSH, b.OperationID, b.Project, b.Zone, b.InstanceID}
			raw := enrollmentPayloadFixture(t, &r)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			journal := &enrollmentJournal{}
			switch mode {
			case "key":
				r.SSH.SessionKeySHA256 = strings.Repeat("f", 64)
			case "instance":
				r.InstanceID = "23456"
			case "stack":
				r.SSH.Stack = "/opt/another"
			case "expiry":
				r.SSH.ExpiresAt = r.SSH.ExpiresAt.Add(time.Second)
			case "unknown input":
				raw = append([]byte(`{"unknown":true,`), raw[1:]...)
			case "oversized input":
				raw = make([]byte, (3<<20)+1)
			case "intent denied":
				journal.refuse = true
			case "canceled during intent":
				journal.hook = cancel
			}
			outcome, err := EnrollControllerSession(ctx, dialed(t, conn), r, raw, journal)
			if err == nil || outcome.DispatchAttempted || outcome.Receipt != nil || journal.results != 0 {
				t.Fatal("invalid enrollment dispatched")
			}
			wantIntent := mode == "intent denied" || mode == "canceled during intent"
			if (journal.before == 1) != wantIntent {
				t.Fatal("invalid payload reached the intent recorder")
			}
			select {
			case <-commands:
				t.Fatal("remote exec before admission")
			default:
			}
		})
	}
}
func TestEnrollmentTransportPreservesUncertainDispatchWithoutRetry(t *testing.T) {
	for _, mode := range []string{"wrong-operation", "wrong-key", "wrong-input", "future", "duplicate", "overflow", "failed-exit", "lost-result", "wrong-host", "stall"} {
		t.Run(mode, func(t *testing.T) {
			conn, b, _, _ := bootstrapSSH(t, strings.Repeat("a", 64), "enroll-"+mode)
			r := EnrollmentRequest{b.SSH, b.OperationID, b.Project, b.Zone, b.InstanceID}
			raw := enrollmentPayloadFixture(t, &r)
			journal := &enrollmentJournal{loseResult: mode == "lost-result"}
			if mode == "wrong-host" {
				r.SSH.HostKey = signer(t).PublicKey()
			}
			ctx := context.Background()
			if mode == "stall" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 500*time.Millisecond)
				defer cancel()
			}
			outcome, err := EnrollControllerSession(ctx, dialed(t, conn), r, raw, journal)
			if err == nil || !outcome.DispatchAttempted || journal.before != 1 {
				t.Fatal("uncertainty lost or enrollment retried")
			}
			wantReceipt := mode == "failed-exit" || mode == "lost-result"
			if (outcome.Receipt != nil) != wantReceipt || (journal.results == 1) != wantReceipt {
				t.Fatal("untrusted receipt accepted or scoped acknowledgement lost")
			}
		})
	}
}
