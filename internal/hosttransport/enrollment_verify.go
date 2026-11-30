// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// EnrollmentVerification is a read-only observation, not initialization
// admission, original VM custody, release verification or quiescence evidence.
type EnrollmentVerification = hostoperation.EnrollmentVerification

// VerifyControllerEnrollment owns a fresh pinned SSH connection to the original
// VM. Caller must independently preserve VM custody and continuous ownership.
// It checks fixed enrollment files against the approved input and original
// acknowledgement. It neither retries enrollment nor grants execution authority.
func VerifyControllerEnrollment(ctx context.Context, conn net.Conn, r EnrollmentRequest, raw []byte, receipt hostoperation.SessionEnrollmentReceipt) (EnrollmentVerification, error) {
	fail := func() (EnrollmentVerification, error) { return EnrollmentVerification{}, errEnrollment }
	if conn == nil {
		return fail()
	}
	defer func() { _ = conn.Close() }()
	enrollment, _, err := enrollmentPayload(ctx, r, raw, time.Now().UTC())
	if err != nil {
		return fail()
	}
	checked, err := hostoperation.ParseRunnerInput(enrollment.RunnerInput, time.Now().UTC())
	if err != nil {
		return fail()
	}
	result, err := json.Marshal(receipt)
	if err != nil {
		return fail()
	}
	// Validate the acknowledgement locally before opening SSH. This synthetic
	// intent is only for validation; the actual intent is independently read below.
	intent := receipt
	intent.Schema = "HostSessionEnrollmentIntentV1"
	encodedIntent, err := json.Marshal(intent)
	if err != nil || checked.VerifyEnrollment(encodedIntent, result, r.SSH.SessionKeySHA256, time.Now().UTC()) != nil {
		return fail()
	}
	ctx, cancel := context.WithDeadline(ctx, r.SSH.ExpiresAt)
	defer cancel()
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	command := "/usr/bin/sudo -n -- " + installedAgent(r.SSH) + " verify-enrollment --stack " + r.SSH.Stack + " --session-key-sha256 " + r.SSH.SessionKeySHA256 + " --input-sha256 " + bootstrapDigest(enrollment.RunnerInput) + " --result-sha256 " + bootstrapDigest(result)
	session, err := openCommand(ctx, conn, r.SSH, command)
	if err != nil {
		return fail()
	}
	defer func() { _ = session.Close() }()
	if session.input.Close() != nil {
		return fail()
	}
	response, err := io.ReadAll(io.LimitReader(session, 16385))
	if err != nil || len(response) > 16384 {
		return fail()
	}
	if session.Wait() != nil || ctx.Err() != nil {
		return fail()
	}
	var v EnrollmentVerification
	if json.Unmarshal(response, &v) != nil {
		return fail()
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(response, append(canonical, '\n')) || v.Schema != "HostEnrollmentVerificationV1" || v.SessionKeySHA256 != r.SSH.SessionKeySHA256 || v.InputSHA256 != bootstrapDigest(enrollment.RunnerInput) || !bytes.Equal(v.Result, result) || checked.VerifyEnrollment(v.Intent, v.Result, r.SSH.SessionKeySHA256, time.Now().UTC()) != nil {
		return fail()
	}
	return v, nil
}
