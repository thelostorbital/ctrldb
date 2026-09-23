// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

type EscrowReadersEvidence interface {
	SHA256() string
	Matches(string, host.EscrowConfiguration, time.Time) bool
	NoReaderGrants(string, host.EscrowConfiguration, time.Time) bool
	BlockingRoles(string, host.EscrowConfiguration, time.Time) []string
}

type EscrowReadersObserver interface {
	ObserveEscrowReaders(context.Context, string, config.ProvisioningConfiguration) (EscrowReadersEvidence, error)
}

type escrowReadersClient struct{ client *gcp.ReadClient }

func (r escrowReadersClient) ObserveEscrowReaders(ctx context.Context, account string, c config.ProvisioningConfiguration) (EscrowReadersEvidence, error) {
	return r.client.ObserveEscrowInheritance(ctx, account, c)
}

func (run *invocation) escrowReaders(args []string) int {
	set := newFlagSet("provision escrow-readers", run.stderr)
	path := set.String("manifest", "", "single-node deployment manifest")
	account := set.String("account", "", "explicit authenticated account")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit inherited-reader diagnostic")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *path == "" || *account == "" {
		return ExitUsage
	}
	document, err := readManifest(*path)
	if err != nil {
		run.errorf("manifest rejected: %v", err)
		return ExitPreconditionFailed
	}
	c, err := config.ProvisioningConfigurationFromManifest(document)
	if err != nil {
		run.errorf("provisioning inputs rejected: %v", err)
		return ExitPreconditionFailed
	}
	desired, err := host.RenderProvisionedEscrow(c)
	if err != nil {
		run.errorf("escrow configuration rejected: %v", err)
		return ExitPreconditionFailed
	}
	reader := run.providers.EscrowReaders
	if reader == nil {
		client, err := run.readClient(*executable)
		if err != nil {
			run.errorf("%v", err)
			return ExitPreconditionFailed
		}
		reader = escrowReadersClient{client}
	}
	started := run.environment.Now().UTC()
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	evidence, err := reader.ObserveEscrowReaders(ctx, *account, c)
	if err != nil {
		run.errorf("inherited escrow reader observation failed: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(started)
	if err != nil || ctx.Err() != nil || evidence == nil || !evidence.Matches(*account, desired, now) {
		run.errorf("inherited escrow reader evidence is stale or belongs to another target")
		return ExitStalePlan
	}
	clear := evidence.NoReaderGrants(*account, desired, now)
	blockingRoles := evidence.BlockingRoles(*account, desired, now)
	if clear != (len(blockingRoles) == 0) {
		run.errorf("inherited escrow reader evidence is inconsistent")
		return ExitPreconditionFailed
	}
	if *asJSON {
		code := run.writeJSON(struct {
			Schema                  string   `json:"schema"`
			Project                 string   `json:"project"`
			ManifestSHA256          string   `json:"manifestSha256"`
			EvidenceSHA256          string   `json:"evidenceSha256"`
			NoInheritedReaderGrants bool     `json:"noInheritedReaderGrants"`
			EffectiveDenialVerified bool     `json:"effectiveDenialVerified"`
			MutationAuthorized      bool     `json:"mutationAuthorized"`
			BlockingRoles           []string `json:"blockingRoles,omitempty"`
		}{"EscrowReaderDiagnosticV1", c.Project(), c.Revision(), evidence.SHA256(), clear, false, false, blockingRoles})
		if code != ExitOK {
			return code
		}
	} else if clear {
		run.outputf("no inherited secret-reader grants observed; direct IAM, effective denial and escrow readiness remain unverified")
	} else {
		run.outputf("inherited secret-reader grants found in roles %s; escrow readiness is blocked; no IAM changes made", strings.Join(blockingRoles, ", "))
	}
	if !clear {
		return ExitPreconditionFailed
	}
	return ExitOK
}
