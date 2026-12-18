// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// EscrowAuditEvidence is a fresh, configuration-bound observation. It makes no
// claim about log delivery, retention or permission to write secret payloads.
type EscrowAuditEvidence interface {
	SHA256() string
	Matches(string, host.EscrowConfiguration, time.Time) bool
}

type EscrowAuditObserver interface {
	ObserveEscrowAudit(context.Context, string, config.ProvisioningConfiguration) (EscrowAuditEvidence, error)
}

type escrowAuditClient struct{ client *gcp.ReadClient }

func (r escrowAuditClient) ObserveEscrowAudit(ctx context.Context, account string, c config.ProvisioningConfiguration) (EscrowAuditEvidence, error) {
	return r.client.ObserveEscrowAudit(ctx, account, c)
}

func (run *invocation) escrowAudit(args []string) int {
	set := newFlagSet("provision escrow-audit", run.stderr)
	path := set.String("manifest", "", "single-node deployment manifest")
	account := set.String("account", "", "explicit authenticated account")
	executable := set.String("gcloud", "", "absolute gcloud executable path")
	asJSON := set.Bool("json", false, "emit audit-configuration diagnostic")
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
	reader := run.providers.EscrowAudit
	if reader == nil {
		client, err := run.readClient(*executable)
		if err != nil {
			run.errorf("%v", err)
			return ExitPreconditionFailed
		}
		reader = escrowAuditClient{client}
	}
	started := run.environment.Now().UTC()
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	evidence, err := reader.ObserveEscrowAudit(ctx, *account, c)
	if err != nil {
		run.errorf("escrow audit observation failed: %v", err)
		return ExitPreconditionFailed
	}
	now, err := run.sampleTime(started)
	if err != nil || ctx.Err() != nil || evidence == nil || !evidence.Matches(*account, desired, now) {
		run.errorf("escrow audit evidence is stale or belongs to another target")
		return ExitStalePlan
	}
	if *asJSON {
		return run.writeJSON(struct {
			Schema                    string `json:"schema"`
			Project                   string `json:"project"`
			ManifestSHA256            string `json:"manifestSha256"`
			EvidenceSHA256            string `json:"evidenceSha256"`
			AuditConfigurationCovered bool   `json:"auditConfigurationCovered"`
			DeliveryVerified          bool   `json:"deliveryVerified"`
			RetentionVerified         bool   `json:"retentionVerified"`
			MutationAuthorized        bool   `json:"mutationAuthorized"`
		}{"EscrowAuditDiagnosticV1", c.Project(), c.Revision(), evidence.SHA256(), true, false, false, false})
	}
	run.outputf("Secret Manager read and write audit configuration verified; log delivery, retention and escrow readiness remain unverified")
	return ExitOK
}
