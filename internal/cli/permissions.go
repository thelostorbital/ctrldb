// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// permissions exercises complete or explicitly staged planning proof without
// pricing. It never constructs a mutation adapter or lock.
func (run *invocation) permissions(args []string) int {
	set := newFlagSet("test-harness permissions", run.stderr)
	path := set.String("manifest", "", "disposable environment manifest")
	account := set.String("account", "", "explicit authenticated account")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit permission evidence JSON")
	initial := set.Bool("initial-permissions", false, "verify project permissions and report deferred resource checks")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" || *account == "" {
		return ExitUsage
	}
	document, err := readManifest(*path)
	if err != nil {
		run.errorf("manifest rejected: %v", err)
		return ExitPreconditionFailed
	}
	configuration, err := config.HarnessConfigurationFromManifest(document)
	if err != nil {
		run.errorf("disposable harness configuration required: %v", err)
		return ExitPreconditionFailed
	}
	reader, err := run.observer(*executable)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	preflight, err := reader.ObserveHarness(ctx, gcp.HarnessReadRequest{
		Account: *account, Configuration: configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		run.errorf("read-only preflight failed: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(preflight.ObservedAt())
	if err != nil || ctx.Err() != nil || !preflight.FreshAt(now) || preflight.Account() != *account ||
		preflight.Project() != configuration.Project() || preflight.Region() != configuration.Region() || preflight.Zone() != configuration.Zone() {
		run.errorf("preflight evidence is stale or does not match the requested identity")
		return ExitPreconditionFailed
	}
	request := PermissionRequest{Account: *account, Project: configuration.Project(), Configuration: configuration, Preflight: preflight, Now: now, InitialOnly: *initial}
	var evidence bootstrap.PermissionEvidence
	if run.providers.Permissions != nil {
		evidence, err = run.providers.Permissions.Prove(ctx, request)
	} else {
		evidence, err = run.proveBootstrapPermissions(ctx, *executable, request)
	}
	if err != nil {
		run.errorf("read-only permission proof failed: %v", err)
		return ExitPreconditionFailed
	}
	verifiedAt, clockErr := run.sampleTime(now)
	validationErr := bootstrap.ValidateConfigurationPermissionEvidence(configuration, *account, evidence, verifiedAt)
	if *initial {
		validationErr = bootstrap.ValidateInitialPermissionEvidence(configuration, *account, evidence, verifiedAt)
	}
	if clockErr != nil || ctx.Err() != nil || !preflight.FreshAt(verifiedAt) || validationErr != nil {
		run.errorf("permission evidence is incomplete, stale, or does not match the requested identity")
		return ExitPreconditionFailed
	}
	if *initial && !*asJSON {
		run.outputf("verified %d project permission tuples; %d resource checks deferred until targets exist; valid until %s; this planning evidence does not authorize apply", len(evidence.Grants), len(evidence.Deferred), evidence.ValidUntil.Format(time.RFC3339))
		return ExitOK
	}
	if *asJSON {
		return run.writeJSON(evidence)
	}
	run.outputf("verified %d required permission tuples in %s; valid until %s; this proof does not authorize apply", len(evidence.Grants), evidence.Project, evidence.ValidUntil.Format(time.RFC3339))
	return ExitOK
}
