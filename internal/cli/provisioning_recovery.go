// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"path/filepath"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

// provisioningRecoveryReview reviews what a new deployment can restore from
// the second-region storage of a lost environment. It needs no record of that
// environment, only reads, and authorizes nothing: the plan carries the result
// and the normal plan, cost and approval steps bind it.
func (run *invocation) provisioningRecoveryReview(args []string) int {
	set := newFlagSet("provision recovery-review", run.stderr)
	account := set.String("account", "", "explicit authenticated account")
	project := set.String("project", "", "project that holds the lost environment's DR bucket")
	bucket := set.String("dr-bucket", "", "the lost environment's second-region backup bucket")
	prefix := set.String("prefix", "", "the backup prefix in that bucket (pbm.prefix of its manifest)")
	replica := set.String("replica-set", "", "the lost environment's replica set name")
	gcloud := set.String("gcloud", "", "absolute gcloud executable path")
	output := set.String("output", "", "absolute path for the new recovery source file (created exclusively)")
	if err := set.Parse(args); err != nil || set.NArg() != 0 || *account == "" || *project == "" || *bucket == "" || *prefix == "" || *replica == "" || *gcloud == "" || *output == "" || !filepath.IsAbs(*output) {
		run.errorf("recovery-review requires --account, --project, --dr-bucket, --prefix, --replica-set, --gcloud and an absolute --output")
		return ExitUsage
	}
	client, err := run.readClient(*gcloud)
	if err != nil {
		run.errorf("%v", err)
		return ExitPreconditionFailed
	}
	ctx, cancel := context.WithTimeout(run.environment.Context, observation.MaxEvidenceLifetime)
	defer cancel()
	source, encoded, err := client.ReviewRecoverySource(ctx, gcp.RecoverySourceOptions{Account: *account, Project: *project, Bucket: *bucket, Prefix: *prefix, ReplicaSet: *replica})
	if err != nil {
		run.errorf("recovery review refused: %v", err)
		return ExitPreconditionFailed
	}
	if writeExclusive(*output, encoded) != nil {
		run.errorf("recovery source not written; %s must not already exist", *output)
		return ExitPreconditionFailed
	}
	run.outputf("Recovery source in gs://%s/%s for a new deployment in project %s.", source.Bucket, source.Prefix, source.Project)
	run.outputf("  base backup:     %s of %s (MongoDB %s, PBM %s)", source.Backup.Name, source.Member, source.MongoVersion, source.PBMVersion)
	run.outputf("  recovery point:  %s", source.RecoveryPoint().Format(time.RFC3339))
	if source.OplogSeconds == 0 {
		run.outputf("  oplog:           none follows the backup without a gap; only the backup itself can be restored")
	} else {
		run.outputf("  oplog:           copied without a gap to the recovery point")
	}
	run.outputf("  copy:            %d objects, %d bytes", source.CopyObjects, source.CopyBytes)
	run.outputf("Anything written after the recovery point is not in this storage and cannot be recovered from it.")
	run.outputf("The lost environment is only read. Valid until %s.", source.ValidUntil.Format(time.RFC3339))
	run.outputf("Next: ctrldb provision plan --recovery-source %s with the manifest of the new environment.", *output)
	return ExitOK
}
