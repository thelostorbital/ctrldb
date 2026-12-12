// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
	"golang.org/x/crypto/ssh"
)

var errEnrollment = errors.New("controller enrollment refused or incomplete; preserve intent and investigate before retry")

type EnrollmentRequest struct {
	SSH                                    Request
	OperationID, Project, Zone, InstanceID string
}

// EnrollmentReview is public binding data, never approval. BeforeEnrollment
// must persist it and revalidate original VM custody, installed release,
// approval, current credentials and continuous ownership before returning.
type EnrollmentReview struct {
	Schema           string    `json:"schema"`
	OperationID      string    `json:"operationId"`
	Project          string    `json:"project"`
	Zone             string    `json:"zone"`
	InstanceID       string    `json:"instanceId"`
	Stack            string    `json:"stack"`
	User             string    `json:"user"`
	HostKeySHA256    string    `json:"hostKeySHA256"`
	SessionKeySHA256 string    `json:"sessionKeySHA256"`
	BundleSHA256     string    `json:"bundleSHA256"`
	ManifestSHA256   string    `json:"manifestSHA256"`
	PlanSHA256       string    `json:"planSHA256"`
	InputSHA256      string    `json:"inputSHA256"`
	PayloadSHA256    string    `json:"payloadSHA256"`
	ExpiresAt        time.Time `json:"expiresAt"`
}

type EnrollmentRecorder interface {
	BeforeEnrollment(context.Context, EnrollmentReview) error
	RecordEnrollmentResult(context.Context, EnrollmentReview, hostoperation.SessionEnrollmentReceipt) error
}

type EnrollmentOutcome struct {
	// True means enrollment may have written files, even if the response was lost.
	DispatchAttempted bool
	// A scoped remote acknowledgement is not independent readback, admission,
	// database readiness or proof that the environment lock can be released.
	Receipt *hostoperation.SessionEnrollmentReceipt
}

// VerifyEnrollmentPayload rejects invalid input before provider login or SSH.
// The session public key pin must come from the approved controller session,
// independently of raw. Validation grants no execution or enrollment authority.
func VerifyEnrollmentPayload(ctx context.Context, r EnrollmentRequest, raw []byte) error {
	_, _, err := enrollmentPayload(ctx, r, raw, time.Now().UTC())
	return err
}

func enrollmentPayload(ctx context.Context, r EnrollmentRequest, raw []byte, now time.Time) (hostoperation.SessionEnrollmentInput, hostoperation.RunnerInput, error) {
	var enrollment hostoperation.SessionEnrollmentInput
	var runner hostoperation.RunnerInput
	fail := func() (hostoperation.SessionEnrollmentInput, hostoperation.RunnerInput, error) {
		return hostoperation.SessionEnrollmentInput{}, hostoperation.RunnerInput{}, errEnrollment
	}
	if ctx == nil || ctx.Err() != nil || len(raw) == 0 || len(raw) > 3<<20 || !validBootstrapSSH(r.SSH, now) || !digestPattern.MatchString(r.SSH.SessionKeySHA256) || r.SSH.ExpiresAt.Location() != time.UTC || r.SSH.ExpiresAt.Sub(now) > hostsession.MaxDuration || json.Unmarshal(raw, &enrollment) != nil {
		return fail()
	}
	canonical, err := json.Marshal(enrollment)
	if err != nil || !bytes.Equal(canonical, raw) || enrollment.Schema != "HostSessionEnrollmentV1" || len(enrollment.PublicKey) != ed25519.PublicKeySize || bootstrapDigest(enrollment.PublicKey) != r.SSH.SessionKeySHA256 {
		return fail()
	}
	checked, err := hostoperation.ParseRunnerInput(enrollment.RunnerInput, now)
	if err != nil || json.Unmarshal(enrollment.RunnerInput, &runner) != nil || checked.StackDirectory() != r.SSH.Stack || checked.BundleSHA256() != r.SSH.ReleaseSHA256 {
		return fail()
	}
	q := runner.Request
	if q.OperationID != r.OperationID || q.Project != r.Project || q.Zone != r.Zone || q.InstanceID != r.InstanceID || q.ExpiresAt != r.SSH.ExpiresAt || q.EscrowControllerKeySHA256 != r.SSH.SessionKeySHA256 || q.PBMControllerKeySHA256 != r.SSH.SessionKeySHA256 || !slices.Equal(q.Scripts, []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}) {
		return fail()
	}
	return enrollment, runner, nil
}

// EnrollControllerSession owns conn and sends one fixed agent command over
// pinned SSH. The host independently checks its identity and installed release
// before create-only enrollment. No claim or host initialization is authorized;
// later signed admission and independent enrollment verification are required.
// Failure never triggers retry, rollback, file removal or lock release.
func EnrollControllerSession(ctx context.Context, dial Dial, r EnrollmentRequest, raw []byte, recorder EnrollmentRecorder) (outcome EnrollmentOutcome, err error) {
	if dial == nil {
		return outcome, errEnrollment
	}
	if len(raw) == 0 || len(raw) > 3<<20 {
		return outcome, errEnrollment
	}
	raw = bytes.Clone(raw)
	started := time.Now().UTC()
	enrollment, runner, err := enrollmentPayload(ctx, r, raw, started)
	if err != nil || recorder == nil {
		return outcome, errEnrollment
	}
	pinned, err := ssh.ParsePublicKey(bytes.Clone(r.SSH.HostKey.Marshal()))
	if err != nil {
		return outcome, errEnrollment
	}
	r.SSH.HostKey = pinned
	review := EnrollmentReview{"HostControllerEnrollmentDispatchV1", r.OperationID, r.Project, r.Zone, r.InstanceID, r.SSH.Stack, r.SSH.User, bootstrapDigest(pinned.Marshal()), r.SSH.SessionKeySHA256, r.SSH.ReleaseSHA256, runner.Request.ManifestSHA256, runner.Request.PlanSHA256, bootstrapDigest(enrollment.RunnerInput), bootstrapDigest(raw), r.SSH.ExpiresAt}
	ctx, cancel := context.WithDeadline(ctx, r.SSH.ExpiresAt)
	defer cancel()
	// Provider revalidation is bounded by the caller's stage deadline; the fixed
	// command budget starts only after it, so revalidation latency cannot leave
	// a recorded dispatch with too little time to receive its receipt.
	if recorder.BeforeEnrollment(ctx, review) != nil || ctx.Err() != nil || !time.Now().Before(r.SSH.ExpiresAt) {
		return outcome, errEnrollment
	}
	// The connection (with its own provider checks and IAP start) is opened
	// under the stage deadline too, before the fixed command budget starts.
	outcome.DispatchAttempted = true
	conn, err := dialHost(ctx, dial, errEnrollment)
	if err != nil {
		return outcome, err
	}
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	command := "/usr/bin/sudo -n -- " + r.SSH.Stack + "/.release-" + r.SSH.ReleaseSHA256 + "/ctrldb-agent enroll-session --stack " + r.SSH.Stack + " --session-key-sha256 " + r.SSH.SessionKeySHA256
	session, err := openCommand(ctx, conn, r.SSH, command)
	if err != nil {
		return outcome, errEnrollment
	}
	defer func() { _ = session.Close() }()
	sent := make(chan error, 1)
	go func() {
		_, sendErr := io.Copy(session, bytes.NewReader(raw))
		if closeErr := session.input.Close(); sendErr == nil {
			sendErr = closeErr
		}
		sent <- sendErr
	}()
	response, readErr := io.ReadAll(io.LimitReader(session, 8193))
	if readErr != nil || len(response) > 8192 {
		_ = session.Close()
	}
	sendErr := <-sent
	waitErr := session.Wait()
	if readErr != nil || len(response) > 8192 {
		return outcome, errEnrollment
	}
	var receipt hostoperation.SessionEnrollmentReceipt
	if json.Unmarshal(response, &receipt) != nil {
		return outcome, errEnrollment
	}
	canonical, err := json.Marshal(receipt)
	now := time.Now().UTC()
	expected := hostoperation.SessionEnrollmentReceipt{Schema: "HostSessionEnrollmentResultV1", OperationID: r.OperationID, SessionKeySHA256: r.SSH.SessionKeySHA256, InputSHA256: review.InputSHA256, BundleSHA256: r.SSH.ReleaseSHA256, RecordedAt: receipt.RecordedAt, ExpiresAt: r.SSH.ExpiresAt}
	if err != nil || !bytes.Equal(response, append(canonical, '\n')) || receipt != expected || receipt.RecordedAt.Location() != time.UTC || receipt.RecordedAt.Before(started.Add(-5*time.Second)) || receipt.RecordedAt.After(now.Add(5*time.Second)) || !receipt.RecordedAt.Before(receipt.ExpiresAt) {
		return outcome, errEnrollment
	}
	outcome.Receipt = &receipt
	if recorder.RecordEnrollmentResult(ctx, review, receipt) != nil || sendErr != nil || waitErr != nil || ctx.Err() != nil || !now.Before(r.SSH.ExpiresAt) {
		return outcome, errEnrollment
	}
	return outcome, nil
}
