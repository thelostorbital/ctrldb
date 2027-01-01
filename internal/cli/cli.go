// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Package cli implements the stdlib-flag command surface.
// Discovery uses sealed read-only GCP clients. Live mutations require an
// explicitly enabled build and reviewed authorization.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/thelostorbital/ctrldb/internal/app"
	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/isolation/bootstrap"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/redact"
)

// Version is the build version string reported by `ctrldb version`.
const Version = "0.1.1"

// Exit codes are UX.md §10 command-mode parity.
const (
	ExitOK                 = 0
	ExitError              = 1
	ExitUsage              = 2
	ExitPreconditionFailed = 3
	ExitApprovalRequired   = 4
	ExitLockHeld           = 5
	ExitStalePlan          = 6
	ExitVerificationFailed = 7
	ExitPartial            = 8
	ExitDocumentationError = 9
)

// Environment is the process environment the CLI may consult. Nothing in it
// selects a project, account, or resource; those are explicit flags.
type Environment struct {
	Context context.Context
	Getenv  func(string) string
	HomeDir func() (string, error)
	Now     func() time.Time
}

// PricingProvider supplies fresh pricing evidence. The command-mode default
// reads an explicit, bounded V2 table supplied with --price-table.
type PricingProvider interface {
	Price(ctx context.Context, request PricingRequest) (bootstrap.PricingEvidence, error)
}

// PricingRequest names the exact selection pricing must cover.
type PricingRequest struct {
	Configuration config.HarnessConfiguration
	Preflight     observation.HarnessPreflight
	Now           time.Time
}

// PermissionProvider supplies fresh permission evidence. The command-mode
// default uses the sealed IAM client for read-only Policy Troubleshooter calls.
type PermissionProvider interface {
	Prove(ctx context.Context, request PermissionRequest) (bootstrap.PermissionEvidence, error)
}

// PermissionRequest names the account and project evidence must cover.
type PermissionRequest struct {
	InitialOnly   bool
	Account       string
	Project       string
	Configuration config.HarnessConfiguration
	Preflight     observation.HarnessPreflight
	Now           time.Time
}

// HarnessObserver is the sealed read-only observation surface. The default
// is gcp.NewReadClient; tests inject fakes.
type HarnessObserver interface {
	ObserveHarness(ctx context.Context, request gcp.HarnessReadRequest) (observation.HarnessPreflight, error)
}

// Providers are optional test or embedding overrides. Command mode resolves
// nil entries to sealed read-only production providers and never defaults a
// project, account, executable, or price table.
type Providers struct {
	Retention            RetentionReader
	DeploymentStatus     DeploymentStatusReader
	NotificationChannels NotificationChannelsReader
	DiskReadiness        DiskReadinessObserver
	NetworkReadiness     NetworkReadinessObserver
	EscrowReaders        EscrowReadersObserver
	EscrowAudit          EscrowAuditObserver
	BootImage            BootImageObserver
	BootMetadata         BootMetadataObserver
	Pricing              PricingProvider
	Permissions          PermissionProvider
	Observer             HarnessObserver
	Provisioning         ProvisioningObserver
}

type invocation struct {
	stdout, stderr io.Writer
	environment    Environment
	providers      Providers
}

// Run dispatches one command line and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer, environment Environment, providers Providers) int {
	if environment.Getenv == nil || environment.HomeDir == nil || environment.Now == nil {
		_, _ = fmt.Fprintln(stderr, "ctrldb: incomplete environment")
		return ExitError
	}
	if environment.Context == nil {
		environment.Context = context.Background()
	}
	run := &invocation{stdout: stdout, stderr: stderr, environment: environment, providers: providers}
	if len(args) == 0 {
		run.usage()
		return ExitUsage
	}
	switch args[0] {
	case "user":
		if len(args) < 3 || args[1] != "rotate" {
			return ExitUsage
		}
		switch args[2] {
		case "inspection-review":
			return run.applicationRotationInspectionReview(args[3:])
		case "inspection-approve":
			return run.applicationRotationInspectionApprove(args[3:])
		case "review-prepare":
			return run.applicationRotationReviewPrepare(args[3:])
		case "show":
			return run.applicationRotationShow(args[3:])
		case "approve":
			return run.applicationRotationApprove(args[3:])
		default:
			return ExitUsage
		}
	case "version":
		return run.version(args[1:])
	case "validate":
		return run.validateManifest(args[1:])
	case "provision":
		return run.provisioning(args[1:])
	case "inventory":
		return run.provisioning(append([]string{"inventory"}, args[1:]...))
	case "status":
		return run.status(args[1:])
	case "operation":
		if len(args) < 2 || args[1] != "inspect" {
			run.errorf("operation requires inspect")
			return ExitUsage
		}
		return run.operationInspect(args[2:])
	case "retention":
		if len(args) < 2 || args[1] != "preview" {
			run.errorf("retention requires preview")
			return ExitUsage
		}
		return run.retentionPreview(args[2:])
	case "test-harness":
		return run.testHarness(args[1:])
	case "help", "-h", "--help":
		run.usage()
		return ExitOK
	default:
		run.errorf("unknown command %q", args[0])
		run.usage()
		return ExitUsage
	}
}

func (run *invocation) usage() {
	const message = "usage:\n" +
		"  ctrldb user rotate inspection-review --state-dir <dir> --apply-operation <id> --operation <id> --account <account> --project <project> --gcloud <path> --output <path>\n" +
		"  ctrldb user rotate inspection-approve --review <path> --account <account> --project <project> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id> --accept-admin-certificate --approval-out <path>\n" +
		"  ctrldb user rotate review-prepare --inspection-approval <path> --state-dir <dir> --operation <id> --logical <profile> --policy <path> --account <account> --project <project> --gcloud <path> --output <path>\n" +
		"  ctrldb user rotate show --review <path> [--json]\n" +
		"  ctrldb user rotate approve --review <path> --logical <profile> --account <account> --project <project> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id> --confirm-retirement <after-grace|lock-now> --accept-manual-restart [--accept-idle] --approval-out <path>\n" +
		"  ctrldb version [--json]\n" +
		"  ctrldb validate --manifest <path> [--provisioning] [--json]\n" +
		"  ctrldb inventory --manifest <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb status --state-dir <dir> --apply-operation <id> --gcloud <path> [--json]\n" +
		"  ctrldb operation inspect --state-dir <dir> --operation <id> [--json]\n" +
		"  ctrldb retention preview --state-dir <dir> --apply-operation <id> --gcloud <path> --forecast-seconds <seconds> --new-bytes-per-bucket <bytes> [--json]\n" +
		"  ctrldb provision plan --manifest <path> --account <account> --gcloud <path> --plan-out <path>\n" +
		"    [--host-bootstrap <path> --host-bootstrap-sha256 <sha256> --host-release <tar> --host-release-key <path> --host-release-key-sha256 <sha256>]\n" +
		"  ctrldb provision notification-channels --project <project> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb provision show --plan <path> [--json]\n" +
		"  ctrldb provision approve --plan <path> --approve-plan <sha256> --account <account> --project <project> --approval-out <path> [--json]\n" +
		"  ctrldb provision cost --plan <path> --account <account> --gcloud <path> --seconds <duration> [--json]\n" +
		"  ctrldb provision apply --state-dir <dir> --host-runtime <dir> --confirm-operation <id> <host release flags> <approved cost flags> --approval <path>\n" +
		"  ctrldb provision verify --state-dir <dir> --apply-operation <id> --gcloud <path>\n" +
		"  ctrldb provision close-failed-review --state-dir <dir> --apply-operation <id> --gcloud <path> --output <path>\n" +
		"  ctrldb provision close-failed --state-dir <dir> --review <path> --gcloud <path> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id>\n" +
		"  ctrldb provision teardown-review --state-dir <dir> --apply-operation <id> --gcloud <path> --output <path>\n" +
		"  ctrldb provision teardown --state-dir <dir> --review <path> --gcloud <path> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id>\n" +
		"  ctrldb provision recovery-review --account <email> --project <id> --dr-bucket <name> --prefix <prefix> --replica-set <name> --gcloud <path> --output <path>\n" +
		"  ctrldb provision restore-review --state-dir <dir> --apply-operation <id> --gcloud <path> --output <path>\n" +
		"  ctrldb provision restore --state-dir <dir> --review <path> --gcloud <path> --host-runtime <dir> <host release flags> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id>\n" +
		"  ctrldb provision grow-review --state-dir <dir> --apply-operation <id> --recovery-operation <id> --account <account> --project <project> --new-size-gib <n> --workload <path> --gcloud <path> --output <path>\n" +
		"  ctrldb provision grow-approve --review <path> --current-forecast <path> --increment-forecast <path> --account <account> --project <project> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id> --accept-irreversible --accept-recurring-charge --approval-out <path>\n" +
		"  ctrldb provision grow-execute --approval <path> --current-forecast <path> --increment-forecast <path> --state-dir <path> --account <account> --project <project> --gcloud <path>\n" +
		"  ctrldb provision vm-inspection-review --state-dir <path> --apply-operation <id> --operation <id> --account <account> --project <project> --gcloud <path> --output <path>\n" +
		"  ctrldb provision vm-inspection-approve --review <path> --account <account> --project <project> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id> --accept-admin-certificate --approval-out <path>\n" +
		"  ctrldb provision vm-review-prepare --inspection-approval <path> --state-dir <path> --recovery-operation <id> --operation <id> --action <stop|restart> --workload <path> --account <account> --project <project> --gcloud <path> --output <path>\n" +
		"  ctrldb provision vm-restart --approval <path> --running-forecast <path> --retained-forecast <path> --state-dir <path> --account <account> --project <project> --gcloud <path> --controller-public-key <path> --controller-agent-socket <path> --max-recovery-bytes <bytes>\n" +
		"  ctrldb provision vm-approve --review <path> --running-forecast <path> --retained-forecast <path> --account <account> --project <project> --confirm-review <sha256> --confirm-environment <name> --confirm-operation <id> --confirm-action <stop|start|restart> --accept-admin-certificate --accept-downtime [--accept-pitr-gap] --accept-recurring-charge --accept-manual-recovery --approval-out <path>\n" +
		"  ctrldb provision check-network --plan <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb provision check-disks --plan <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb provision escrow-readers --manifest <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb provision escrow-audit --manifest <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb provision preflight --manifest <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb test-harness activity --manifest <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb test-harness permissions --manifest <path> --account <account> --gcloud <path> [--initial-permissions] [--json]\n" +
		"  ctrldb test-harness preflight --manifest <path> --account <account> --gcloud <path> [--json]\n" +
		"  ctrldb test-harness plan --manifest <path> --account <account> --gcloud <path> --price-table <path> --plan-out <path>\n" +
		"  ctrldb test-harness show-plan <path> [--json]\n" +
		"  ctrldb test-harness prepare-apply --plan <path> --approve-plan <document-sha256> --account <account> --project <project> --envelope-out <path>\n" +
		"  ctrldb test-harness show-apply [--json] <envelope-path>\n" +
		"  ctrldb test-harness confirm-apply --envelope <path> --approve-envelope <sha256> --account <account> --project <project> --confirmation-out <path>\n" +
		"  ctrldb test-harness apply <plan-id> --approve <plan-id>\n" +
		"exit codes: 0 ok, 1 error, 2 usage, 3 precondition or plan blocked, 4 approval required,\n" +
		"5 lock held, 6 stale plan, 7 verification failed, 8 partial or pending (inspect before further action), 9 documentation error\n"
	_, _ = fmt.Fprint(run.stderr, message)
}

func (run *invocation) testHarness(args []string) int {
	if len(args) == 0 {
		run.usage()
		return ExitUsage
	}
	switch args[0] {
	case "activity":
		return run.activity(args[1:])
	case "permissions":
		return run.permissions(args[1:])
	case "preflight":
		return run.preflight(args[1:])
	case "plan":
		return run.plan(args[1:])
	case "show-plan":
		return run.showPlan(args[1:])
	case "prepare-apply":
		return run.prepareApply(args[1:])
	case "show-apply":
		return run.showApply(args[1:])
	case "confirm-apply":
		return run.confirmApply(args[1:])
	case "apply":
		return run.apply(args[1:])
	default:
		run.errorf("unknown test-harness command %q", args[0])
		run.usage()
		return ExitUsage
	}
}

// errorf writes one redacted line to stderr. Every operator-facing string
// passes through the redaction boundary.
func (run *invocation) errorf(format string, values ...any) {
	_, _ = fmt.Fprintln(run.stderr, redact.Sanitize("ctrldb: "+fmt.Sprintf(format, values...)).String())
}

func (run *invocation) outputf(format string, values ...any) {
	_, _ = fmt.Fprintln(run.stdout, redact.Sanitize(fmt.Sprintf(format, values...)).String())
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(redactingWriter{destination: stderr})
	return set
}

// redactingWriter closes flag.FlagSet's otherwise-unredacted diagnostic path.
// The flag package may echo a hostile argument in an unknown-flag error.
type redactingWriter struct{ destination io.Writer }

func (writer redactingWriter) Write(raw []byte) (int, error) {
	if writer.destination == nil {
		return 0, io.ErrClosedPipe
	}
	if _, err := io.WriteString(writer.destination, redact.Sanitize(string(raw)).String()); err != nil {
		return 0, err
	}
	return len(raw), nil
}

// ExitCodeFor maps engine outcomes to UX §10 exit codes. It is exported so
// the M1-09b apply wiring uses one mapping.
func ExitCodeFor(err error) int {
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, app.ErrLockHeld):
		return ExitLockHeld
	case errors.Is(err, app.ErrPlanExpired), errors.Is(err, app.ErrDrift), errors.Is(err, app.ErrObservationStale):
		return ExitStalePlan
	case errors.Is(err, app.ErrApprovalInvalid):
		return ExitApprovalRequired
	case errors.Is(err, app.ErrOperationPaused), errors.Is(err, app.ErrOperationCancelled):
		return ExitPartial
	case errors.Is(err, app.ErrOperationFailed):
		return ExitVerificationFailed
	case errors.Is(err, app.ErrAuthorizationDenied), errors.Is(err, app.ErrLockLost),
		errors.Is(err, app.ErrIdentityMismatch), errors.Is(err, app.ErrPermissionRevalidation):
		return ExitPreconditionFailed
	default:
		return ExitError
	}
}

func (run *invocation) version(args []string) int {
	set := newFlagSet("version", run.stderr)
	asJSON := set.Bool("json", false, "emit VersionV1 JSON")
	if err := set.Parse(args); err != nil || set.NArg() != 0 {
		return ExitUsage
	}
	if *asJSON {
		if _, err := fmt.Fprintf(run.stdout, "{\"schema\":\"VersionV1\",\"version\":%q,\"liveApply\":%t}\n", Version, liveApply == "enabled"); err != nil {
			return ExitError
		}
		return ExitOK
	}
	note := LiveApplyRefusal
	if liveApply == "enabled" {
		note = "live apply authorized in this build"
	}
	if _, err := fmt.Fprintf(run.stdout, "ctrldb %s (%s)\n", Version, note); err != nil {
		return ExitError
	}
	return ExitOK
}
