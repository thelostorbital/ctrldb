// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

// unsupportedTunnelSDKInfo is a `gcloud info` answer from a release CtrlDB
// does not support (561.0.0 sits between the supported 560 and 565).
const unsupportedTunnelSDKInfo = `{"basic":{"python_location":"/nonexistent/python","version":"561.0.0"},"installation":{"sdk_root":"/nonexistent"}}`

// requireOnlyTunnelPinCommands proves the flow reached its entry pin check and
// ran no other gcloud command and sent no official-client API request.
func requireOnlyTunnelPinCommands(t *testing.T, c *ReadClient, sdk string) {
	t.Helper()
	log := commandLog(t, sdk)
	if len(log) == 0 {
		t.Fatal("flow stopped before its local gcloud check")
	}
	for _, line := range log {
		if !strings.HasPrefix(line, "info ") {
			t.Fatal("flow ran a gcloud command after a failed local gcloud check", line)
		}
	}
	if sent := c.googleIdentity.base.(*gcloudEmulation).sent(); len(sent) != 0 {
		t.Fatal("flow sent a provider request after a failed local gcloud check", len(sent))
	}
}

// The deployment's host installation, enrollment and session open IAP
// tunnels. An unsupported local gcloud stops apply at its entry: no stage
// starts, so no control storage, lock, host-session intent journal or
// certificate exists, and no provider request is sent.
func TestDeploymentApplyRefusesUnsupportedGcloudBeforeAnyEffect(t *testing.T) {
	client, sdk := testReadClient(t, "unsupported-version", 5*time.Second)
	local, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(local, 0o700) != nil {
		t.Fatal("state directory")
	}
	directory, err := control.NewStateDirectory(local)
	if err != nil {
		t.Fatal(err)
	}
	signer, pin := enrollmentSignerFixture(t)
	var stages []string
	result, err := client.ApplyApprovedDeployment(context.Background(), DeploymentApplyOptions{Runtime: runtimeFixturePayload{}, Executable: []byte("x"), Archive: []byte("x"), Key: []byte("x"), Version: "test", Directory: directory, ControllerKey: signer, ControllerKeySHA256: pin, Progress: func(stage string) { stages = append(stages, stage) }})
	if !errors.Is(err, errDeploymentApply) || !strings.Contains(err.Error(), "local gcloud") || len(stages) != 0 || len(result.Completed) != 0 {
		t.Fatal("unsupported gcloud did not stop apply at its entry", err, stages, result.Completed)
	}
	requireOnlyTunnelPinCommands(t, client, sdk)
	entries, err := os.ReadDir(local)
	if err != nil || len(entries) != 0 {
		t.Fatal("refused apply wrote a record", err, len(entries))
	}
}

// Disk growth's guest checks and filesystem growth open IAP tunnels. An
// unsupported local gcloud stops growth after its local input checks and
// before the lock, the credential journal, the certificate or any provider
// request; the state directory is unchanged.
func TestDeploymentDiskGrowthRefusesUnsupportedGcloudBeforeAnyEffect(t *testing.T) {
	f := growthReviewFixture(t)
	proposal, err := assembleDiskGrowthReview(f.basis, f.operation, f.next, f.capacity, f.available, f.protection, f.monthly, f.now)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proposal.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	approval, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, f.basis.source.inputs.Account, digest, proposal.review.Environment, f.now)
	if err != nil {
		t.Fatal(err)
	}
	c, sdk, _ := hostDiskReadFixture(t)
	c.clock = func() time.Time { return f.now }
	scriptResponse(t, sdk, "info", unsupportedTunnelSDKInfo, 0)
	directory := f.basis.source.directory
	before, err := os.ReadDir(directory.Path())
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: approval.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	var stages []string
	result, err := c.GrowDeploymentDisk(context.Background(), DeploymentDiskGrowthOptions{Approval: approval, Directory: directory, CurrentForecast: proposal.cost.CurrentJSON(), IncrementForecast: proposal.cost.IncrementJSON(), Holder: holder, Version: "test", Progress: func(stage string) { stages = append(stages, stage) }})
	if !errors.Is(err, errDiskResize) || !strings.Contains(err.Error(), "local gcloud") || len(stages) != 0 || result.Released || result.OperationID != "" {
		t.Fatal("unsupported gcloud did not stop growth at its entry", err, stages)
	}
	requireOnlyTunnelPinCommands(t, c, sdk)
	after, err := os.ReadDir(directory.Path())
	if err != nil || len(after) != len(before) {
		t.Fatal("refused growth changed the state directory", err)
	}
	for index := range before {
		if after[index].Name() != before[index].Name() {
			t.Fatal("refused growth changed the state directory", after[index].Name())
		}
	}
}
