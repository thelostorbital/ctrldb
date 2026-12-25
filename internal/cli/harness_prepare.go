// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

const applyIntegrationBlocker = "live apply remains disabled pending the execution entry point and terminal recovery/release integration"
const automaticDeletionBlocker = "automatic wipe and teardown remain blocked until provider-side incarnation preconditions or exclusivity prevent same-name replacement"

type preparationFlags struct {
	input, output, account, project, approved string
}

func (run *invocation) preparationArgs(args []string, confirm bool) (preparationFlags, bool) {
	command, input, output, approval := "prepare-apply", "plan", "envelope-out", "approve-plan"
	if confirm {
		command, input, output, approval = "confirm-apply", "envelope", "confirmation-out", "approve-envelope"
	}
	set := newFlagSet("test-harness "+command, run.stderr)
	var flags preparationFlags
	set.StringVar(&flags.input, input, "", "exact canonical input file")
	set.StringVar(&flags.output, output, "", "local output file (create-only, mode 0600)")
	set.StringVar(&flags.account, "account", "", "explicit approving human account")
	set.StringVar(&flags.project, "project", "", "explicit project matching the saved artifact")
	set.StringVar(&flags.approved, approval, "", "complete SHA-256 of the reviewed document; a plan ID is not sufficient")
	if err := set.Parse(args); err != nil || set.NArg() != 0 {
		return flags, false
	}
	if flags.input == "" || flags.output == "" || flags.account == "" || flags.project == "" || flags.approved == "" {
		run.errorf("--%s, --%s, --account, --project, and --%s are required", input, output, approval)
		return flags, false
	}
	return flags, true
}

func (run *invocation) prepareApply(args []string) int {
	flags, ok := run.preparationArgs(args, false)
	if !ok {
		return ExitUsage
	}
	encoded, err := readLocalArtifact(flags.input, control.MaxBootstrapEnvelopeV2Bytes)
	if err != nil {
		run.errorf("read saved plan: %v", err)
		return ExitError
	}
	plan, err := bootstrap.ParseCompiledPlan(encoded)
	if err != nil {
		run.errorf("saved plan rejected: %v", err)
		return ExitStalePlan
	}
	now, err := run.sampleTime(time.Time{})
	if err != nil {
		run.errorf("preparation clock: %v", err)
		return ExitPreconditionFailed
	}
	var randomID [8]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		run.errorf("generate operation ID: %v", err)
		return ExitError
	}
	envelope, err := control.PrepareBootstrapEnvelopeV2(plan, "op-"+hex.EncodeToString(randomID[:]), flags.account, flags.project, flags.approved, now)
	if err != nil {
		run.errorf("preparation rejected: %v", err)
		return ExitPreconditionFailed
	}
	writeAt, err := run.sampleTime(now)
	if err == nil {
		err = control.ValidateBootstrapPreparationV2(envelope, writeAt)
	}
	if err != nil {
		run.errorf("preparation expired before write: %v", err)
		return ExitStalePlan
	}
	if err := writeLocalRecord(flags.output, envelope); err != nil {
		run.errorf("write local envelope: %v", err)
		return ExitError
	}
	run.outputf("prepared operation %s; envelope sha256 %s; review with test-harness show-apply", envelope.OperationID, envelope.EnvelopeSHA256)
	run.outputf("local preparation only; %s", LiveApplyRefusal)
	return ExitOK
}

func (run *invocation) confirmApply(args []string) int {
	flags, ok := run.preparationArgs(args, true)
	if !ok {
		return ExitUsage
	}
	envelope, err := readPreparedEnvelope(flags.input)
	if err != nil {
		run.errorf("prepared envelope rejected: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(time.Time{})
	if err != nil {
		run.errorf("confirmation clock: %v", err)
		return ExitPreconditionFailed
	}
	confirmation, err := control.NewBootstrapConfirmationV1(envelope, flags.account, flags.project, flags.approved, now)
	if err != nil {
		run.errorf("confirmation rejected: %v", err)
		return ExitApprovalRequired
	}
	writeAt, err := run.sampleTime(now)
	if err == nil {
		err = control.ValidateBootstrapConfirmationV1(confirmation, envelope, writeAt)
	}
	if err != nil {
		run.errorf("confirmation expired before write: %v", err)
		return ExitStalePlan
	}
	if err := writeLocalRecord(flags.output, confirmation); err != nil {
		run.errorf("write local confirmation: %v", err)
		return ExitError
	}
	run.outputf("recorded local confirmation %s for envelope %s", confirmation.RecordSHA256, envelope.EnvelopeSHA256)
	run.outputf("confirmation does not enable cloud execution; %s", LiveApplyRefusal)
	return ExitOK
}

// PreparedPacket is a review rendering, never an execution artifact. All
// executable content remains in the canonical envelope referenced by its hash.
type PreparedPacket struct {
	Schema      string    `json:"schema"`
	OperationID string    `json:"operationId"`
	SealedAt    time.Time `json:"sealedAt"`
	ValidUntil  time.Time `json:"validUntil"`
	Packet      Packet    `json:"packet"`
}

func (run *invocation) showApply(args []string) int {
	set := newFlagSet("test-harness show-apply", run.stderr)
	asJSON := set.Bool("json", false, "emit WFTestPreparedPacketV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 1 {
		return ExitUsage
	}
	envelope, err := readPreparedEnvelope(set.Arg(0))
	if err != nil {
		run.errorf("prepared envelope rejected: %v", err)
		return ExitStalePlan
	}
	now, err := run.sampleTime(time.Time{})
	if err != nil {
		run.errorf("review clock: %v", err)
		return ExitPreconditionFailed
	}
	plan, err := bootstrap.ParseCompiledPlan(envelope.Plan)
	if err != nil {
		run.errorf("embedded plan rejected: %v", err)
		return ExitStalePlan
	}
	packet := BuildPacket(plan, now)
	packet.Hashes.EnvelopeHash = envelope.EnvelopeSHA256
	packet.Blockers = []string{automaticDeletionBlocker, applyIntegrationBlocker}
	if err := control.ValidateBootstrapPreparationV2(envelope, now); err != nil {
		packet.Blockers = append(packet.Blockers, "prepared envelope is expired or the review clock precedes its evidence; create a fresh plan")
	}
	prepared := PreparedPacket{
		Schema: "WFTestPreparedPacketV1", OperationID: envelope.OperationID,
		SealedAt: envelope.SealedAt, ValidUntil: envelope.Approval.ValidUntil, Packet: packet,
	}
	if *asJSON {
		return run.emitJSON(prepared)
	}
	lines := []string{fmt.Sprintf("prepared operation %s · sealed %s · confirmation deadline %s", prepared.OperationID, prepared.SealedAt.Format(time.RFC3339), prepared.ValidUntil.Format(time.RFC3339))}
	lines = append(lines, RenderPacket(packet)...)
	for _, line := range lines {
		if _, err := fmt.Fprintln(run.stdout, redact.Sanitize(line).String()); err != nil {
			return ExitError
		}
	}
	return ExitOK
}

func readPreparedEnvelope(path string) (control.BootstrapEnvelopeV2, error) {
	encoded, err := readLocalArtifact(path, control.MaxBootstrapEnvelopeV2Bytes)
	if err != nil {
		return control.BootstrapEnvelopeV2{}, err
	}
	return control.ParseBootstrapEnvelopeV2(encoded)
}

func readLocalArtifact(path string, maximum int) (_ []byte, returnErr error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > int64(maximum) {
		return nil, errors.New("artifact must be a bounded regular file")
	}
	encoded, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil {
		return nil, err
	}
	if len(encoded) > maximum {
		return nil, errors.New("artifact exceeds its size limit")
	}
	return encoded, nil
}

func writeLocalRecord(path string, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeExclusive(path, encoded)
}
