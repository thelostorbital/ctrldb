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

type bootstrapActivityObserver interface {
	ObserveBootstrapActivity(context.Context, gcp.HarnessReadRequest) (gcp.BootstrapProviderActivity, error)
}

func (run *invocation) activity(args []string) int {
	set := newFlagSet("test-harness activity", run.stderr)
	path := set.String("manifest", "", "disposable environment manifest")
	account := set.String("account", "", "explicit authenticated account")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit BootstrapProviderActivityV1 JSON")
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
	observer, err := run.observer(*executable)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	reader, ok := observer.(bootstrapActivityObserver)
	if !ok {
		run.errorf("provider activity observation is unavailable")
		return ExitPreconditionFailed
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	observed, err := reader.ObserveBootstrapActivity(ctx, gcp.HarnessReadRequest{
		Account: *account, Configuration: configuration, RequiredAPIs: bootstrap.RequiredAPIs(),
	})
	if err != nil {
		run.errorf("read-only provider activity failed: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(observed.ObservedAt)
	if err != nil || ctx.Err() != nil || !observed.Sealed() || now.Before(observed.ObservedAt) || !now.Before(observed.ValidUntil) ||
		observed.Account != *account || observed.Project != configuration.Project() || observed.Region != configuration.Region() ||
		observed.Zone != configuration.Zone() || observed.Job != configuration.WipeRunJob() {
		run.errorf("provider activity evidence is stale or does not match the requested identity")
		return ExitPreconditionFailed
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema         string    `json:"schema"`
			Project        string    `json:"project"`
			Region         string    `json:"region"`
			Zone           string    `json:"zone"`
			Job            string    `json:"job"`
			ObservedAt     time.Time `json:"observedAt"`
			ValidUntil     time.Time `json:"validUntil"`
			Quiescent      bool      `json:"quiescent"`
			Revision       string    `json:"revision"`
			EvidenceSHA256 string    `json:"evidenceSha256"`
		}{"BootstrapProviderActivityV1", observed.Project, observed.Region, observed.Zone, observed.Job,
			observed.ObservedAt, observed.ValidUntil, observed.Quiescent, observed.Revision, observed.EvidenceSHA256})
	}
	run.outputf("provider activity in %s (%s, %s): quiescent=%t; valid until %s; this observation does not authorize lock release", observed.Project, observed.Region, observed.Zone, observed.Quiescent, observed.ValidUntil.Format(time.RFC3339))
	return ExitOK
}
