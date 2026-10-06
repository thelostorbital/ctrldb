// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/provision"
)

// liveApply is stamped only into builds whose live cloud mutation was
// separately approved (-ldflags "-X .../internal/cli.liveApply=enabled").
var liveApply string

// applyFlagNames are consumed here; every other flag is the exact
// `provision cost` input set that produced the approved forecast.
var applyFlagNames = map[string]bool{"state-dir": true, "host-runtime": true, "confirm-operation": true, "host-bootstrap": true, "host-bootstrap-sha256": true, "host-release": true, "host-release-key": true, "host-release-key-sha256": true}

var workstationFile = regexp.MustCompile(`^ws-[0-9a-f]{32}$`)

// splitApplyArguments separates apply-only flags from the cost flags without
// interpreting either; both sets are parsed strictly afterwards.
func splitApplyArguments(args []string) (apply, cost []string, ok bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			cost = append(cost, arg)
			continue
		}
		name, _, inline := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		if !applyFlagNames[name] {
			cost = append(cost, arg)
			continue
		}
		apply = append(apply, arg)
		if !inline {
			if i+1 >= len(args) {
				return nil, nil, false
			}
			i++
			apply = append(apply, args[i])
		}
	}
	return apply, cost, true
}

// provisioningApply creates one approved deployment. It requires the plan,
// cost-bound approval and the same forecast inputs used for the approval,
// freshly re-priced, plus the reviewed host release and runtime tree. It never
// retries or resumes; a stopped apply keeps the environment lock held.
func (run *invocation) provisioningApply(args []string) int {
	if liveApply != "enabled" {
		run.errorf("%s", LiveApplyRefusal)
		return ExitApprovalRequired
	}
	applyArgs, costArgs, ok := splitApplyArguments(args)
	if !ok {
		return ExitUsage
	}
	set := newFlagSet("provision apply", run.stderr)
	stateDir := set.String("state-dir", "", "absolute private directory for this operation's durable records")
	runtimeDir := set.String("host-runtime", "", "reviewed local host runtime tree matching the compiled catalog")
	confirm := set.String("confirm-operation", "", "operation ID from the approval, typed to confirm creation")
	var executorFlags hostExecutorFlags
	executorFlags.register(set)
	if err := set.Parse(applyArgs); err != nil || set.NArg() != 0 || *stateDir == "" || *runtimeDir == "" || *confirm == "" || executorFlags.bootstrap == "" {
		run.errorf("apply requires --state-dir, --host-runtime, --confirm-operation, the five host release flags and the approved cost inputs including --approval")
		return ExitUsage
	}
	hasApproval := false
	for _, arg := range costArgs {
		hasApproval = hasApproval || arg == "--approval" || strings.HasPrefix(arg, "--approval=")
	}
	if !hasApproval {
		run.errorf("apply requires --approval for the exact plan")
		return ExitApprovalRequired
	}
	return run.provisioningCostWith(costArgs, func(_ context.Context, client *gcp.ReadClient, plan provision.Plan, approval control.DeploymentApproval, components gcp.DeploymentCostComponents, seconds int64) int {
		scope := approval.Scope()
		if *confirm != scope.OperationID {
			run.errorf("typed operation does not match the approval")
			return ExitApprovalRequired
		}
		ctx := run.environment.Context
		directory, err := control.NewStateDirectory(*stateDir)
		if err != nil {
			run.errorf("state directory rejected: %v", err)
			return ExitPreconditionFailed
		}
		review, err := executorFlags.review(ctx)
		if err != nil || review == nil {
			run.errorf("host release rejected: %v", err)
			return ExitPreconditionFailed
		}
		executable, archive, key, err := executorFlags.read()
		if err != nil {
			run.errorf("host release unreadable: %v", err)
			return ExitPreconditionFailed
		}
		payload, err := hostruntime.ReviewPayload(ctx, *runtimeDir)
		if err != nil {
			run.errorf("host runtime tree rejected: %v", err)
			return ExitPreconditionFailed
		}
		holder, err := run.operatorHolder(scope.Account)
		if err != nil {
			run.errorf("operator session identity unavailable: %v", err)
			return ExitPreconditionFailed
		}
		run.outputf("Applying operation %s to project %s; every stage revalidates approval, ownership, permissions and cost.", scope.OperationID, scope.Project)
		result, err := client.ApplyApprovedDeployment(ctx, gcp.DeploymentApplyOptions{
			Approval: approval, Cost: components, Seconds: seconds, Directory: directory, Holder: holder, Version: Version,
			Executable: executable, Archive: archive, Key: key, Runtime: payload,
			Progress: func(stage string) { run.outputf("stage: %s", stage) },
		})
		for _, stage := range result.Completed {
			run.outputf("completed: %s", stage)
		}
		if err != nil {
			run.errorf("%v", err)
			run.errorf("records are in %s; follow the incident procedure before any new operation", *stateDir)
			return ExitPartial
		}
		run.outputf("Deployment complete; environment lock released (%s).", result.Completion.ReleasedSHA256)
		return ExitOK
	})
}

func (f hostExecutorFlags) read() (executable, archive, key []byte, err error) {
	if executable, err = readHostExecutorFile(f.bootstrap, 128<<20); err != nil {
		return nil, nil, nil, err
	}
	if archive, err = readHostExecutorFile(f.archive, 129<<20); err != nil {
		return nil, nil, nil, err
	}
	if key, err = readHostExecutorFile(f.key, 4096); err != nil {
		return nil, nil, nil, err
	}
	return executable, archive, key, nil
}

// operatorHolder identifies this workstation session in the environment lock.
// The workstation ID is created once, privately, under the user config home.
func (run *invocation) operatorHolder(account string) (control.BootstrapHolderV1, error) {
	home, err := run.environment.HomeDir()
	if err != nil || home == "" || !filepath.IsAbs(home) {
		return control.BootstrapHolderV1{}, errors.New("home directory unavailable")
	}
	dir := filepath.Join(home, ".config", "ctrldb")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return control.BootstrapHolderV1{}, errors.New("workstation identity directory unavailable")
	}
	path := filepath.Join(dir, "workstation-id")
	workstation, err := readWorkstationID(path)
	if errors.Is(err, os.ErrNotExist) {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return control.BootstrapHolderV1{}, err
		}
		if writeExclusive(path, []byte("ws-"+hex.EncodeToString(raw[:])+"\n")) != nil {
			return control.BootstrapHolderV1{}, errors.New("workstation identity not persisted")
		}
		workstation, err = readWorkstationID(path)
	}
	if err != nil {
		return control.BootstrapHolderV1{}, err
	}
	host, err := os.Hostname()
	if err != nil {
		return control.BootstrapHolderV1{}, errors.New("hostname unavailable")
	}
	var session [16]byte
	if _, err := rand.Read(session[:]); err != nil {
		return control.BootstrapHolderV1{}, err
	}
	return control.BootstrapHolderV1{Account: account, WorkstationID: workstation, Hostname: strings.ToLower(host), PID: int64(os.Getpid()), SessionID: hex.EncodeToString(session[:])}, nil
}

func readWorkstationID(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("workstation identity file must be private")
	}
	raw, err := io.ReadAll(io.LimitReader(file, 64))
	value := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !workstationFile.MatchString(value) {
		return "", errors.New("workstation identity file rejected")
	}
	return value, nil
}
