// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/controllerkey"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

// liveApply is stamped only into builds whose live cloud mutation was
// separately approved (-ldflags "-X .../internal/cli.liveApply=enabled").
var liveApply string

// applyFlagNames are consumed here; every other flag is the exact
// `provision cost` input set that produced the approved forecast.
var applyFlagNames = map[string]bool{"controller-public-key": true, "controller-agent-socket": true, "state-dir": true, "host-runtime": true, "confirm-operation": true, "host-bootstrap": true, "host-bootstrap-sha256": true, "host-release": true, "host-release-key": true, "host-release-key-sha256": true}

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
	controllerPublic := set.String("controller-public-key", "", "Ed25519 public-key file selecting the retained enrollment signing key")
	controllerSocket := set.String("controller-agent-socket", "", "absolute Unix socket of the SSH agent holding the selected key")
	var executorFlags hostExecutorFlags
	executorFlags.register(set)
	if err := set.Parse(applyArgs); err != nil || set.NArg() != 0 || *stateDir == "" || *runtimeDir == "" || *confirm == "" || executorFlags.bootstrap == "" || *controllerPublic == "" || *controllerSocket == "" {
		run.errorf("apply requires --state-dir, --host-runtime, --confirm-operation, --controller-public-key, --controller-agent-socket, the five host release flags and the approved cost inputs including --approval")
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
		controllerPin, err := readControllerPublicPin(*controllerPublic)
		if err != nil {
			run.errorf("controller public key rejected: %v", err)
			return ExitPreconditionFailed
		}
		controllerSigner, err := controllerkey.OpenAgent(ctx, *controllerSocket, controllerPin)
		if err != nil {
			run.errorf("selected controller signing key is unavailable in the supplied agent")
			return ExitPreconditionFailed
		}
		defer func() { _ = controllerSigner.Close() }()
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
			Executable: executable, Archive: archive, Key: key, Runtime: payload, ControllerKey: controllerSigner, ControllerKeySHA256: controllerPin,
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

// Only public material is read. Pin the raw Ed25519 public key, matching the
// enrolled host protocol rather than the OpenSSH wire-format fingerprint.
func readControllerPublicPin(path string) (string, error) {
	fail := errors.New("expected one Ed25519 public-key line")
	raw, err := readHostExecutorFile(path, 4096)
	if err != nil {
		return "", fail
	}
	raw = bytes.TrimSpace(raw)
	fields := bytes.Fields(raw)
	if len(fields) < 2 || string(fields[0]) != "ssh-ed25519" || bytes.ContainsAny(raw, "\r\n") {
		return "", fail
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey(raw)
	if err != nil || len(options) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", fail
	}
	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return "", fail
	}
	public, ok := cryptoKey.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return "", fail
	}
	digest := sha256.Sum256(public)
	return hex.EncodeToString(digest[:]), nil
}
