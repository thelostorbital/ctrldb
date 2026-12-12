// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

// bootstrapLoader is the fixed pre-installation receiver. A stock image has no
// CtrlDB program before installation, so this POSIX sh loader (dash and GNU
// coreutils, absolute paths, no interpolation) only moves the pinned
// ctrldb-bootstrap executable from stdin into a private, already unlinked
// file, checks its SHA-256, and executes it with the remaining arguments. The
// archive stays on stdin for the executable. All guest identity, control-object
// and expiry checks run in that Go executable before it reads the archive. The
// loader digest is recorded as BootstrapReview.ReceiverSHA256. It contains no
// single quote, so the dispatch can quote it verbatim.
const bootstrapLoader = `set -eu
umask 077
case $1 in ""|0*|*[!0-9]*) exit 1;; esac
case $2 in *[!0-9a-f]*) exit 1;; esac
[ ${#1} -le 9 ] && [ ${#2} -eq 64 ] && [ "$1" -ge 64 ] && [ "$1" -le 134217728 ] || exit 1
d=$(/usr/bin/mktemp -d /tmp/ctrldb-bootstrap.XXXXXXXXXX)
trap "/usr/bin/rm -rf -- \"\$d\"" EXIT
trap "exit 1" HUP INT TERM
/usr/bin/timeout -s KILL 1800 /usr/bin/head -c "$1" >"$d/x"
[ "$(/usr/bin/stat -c %s -- "$d/x")" = "$1" ]
/usr/bin/chmod 0500 -- "$d/x"
exec 3<"$d/x"
/usr/bin/rm -rf -- "$d"
trap - EXIT HUP INT TERM
[ "$(/usr/bin/sha256sum <&3)" = "$2  -" ]
shift 2
exec /proc/self/fd/3 "$@"
`

var errBootstrap = errors.New("host bootstrap refused or incomplete; preserve intent and investigate before retry")
var bootstrapOperation = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
var bootstrapProject = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
var bootstrapZone = regexp.MustCompile(`^[a-z]+(?:-[a-z0-9]+)+[0-9]-[a-z]$`)

// BootstrapRequest identifies already approved installer bytes and the original
// VM. HostKey must come from original-VM custody, not from this upload. This
// adapter does not grant approval or acquire environment ownership.
type BootstrapRequest struct {
	SSH                                                     Request
	OperationID, Project, Zone, InstanceID, BootstrapSHA256 string
}

// BootstrapReview contains no credential or secret. A production recorder must
// durably preserve this exact intent under continuous ownership before returning
// from BeforeBootstrap; it must not infer authorization from these self-hashes.
type BootstrapReview struct {
	Schema          string    `json:"schema"`
	OperationID     string    `json:"operationId"`
	Project         string    `json:"project"`
	Zone            string    `json:"zone"`
	InstanceID      string    `json:"instanceId"`
	Stack           string    `json:"stack"`
	BootstrapSHA256 string    `json:"bootstrapSha256"`
	BundleSHA256    string    `json:"bundleSha256"`
	ArchiveSHA256   string    `json:"archiveSha256"`
	ReceiverSHA256  string    `json:"receiverSha256"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

type BootstrapRecorder interface {
	BeforeBootstrap(context.Context, BootstrapReview) error
	RecordBootstrapResult(context.Context, BootstrapReview, BootstrapReceipt) error
}

// BootstrapReceipt is the exact bounded result from the pinned installer.
// It is not proof of database readiness, provider quiescence or lock release.
type BootstrapReceipt struct {
	Schema             string    `json:"schema"`
	State              string    `json:"state"`
	Operation          string    `json:"operation"`
	Stack              string    `json:"stack"`
	Digest             string    `json:"digest"`
	Created            bool      `json:"stackCreated"`
	ActivationPossible bool      `json:"activationPossible"`
	Activated          bool      `json:"activated"`
	RecordedAt         time.Time `json:"recordedAt"`
	ExpiresAt          time.Time `json:"expiresAt"`
}

// BootstrapRefusal reports a known remote rejection before installation writes.
// It proves neither prior installation success nor permission to retry or clean up.
type BootstrapRefusal struct {
	Schema     string    `json:"schema"`
	Reason     string    `json:"reason"`
	Operation  string    `json:"operation"`
	Stack      string    `json:"stack"`
	Digest     string    `json:"digest"`
	RecordedAt time.Time `json:"recordedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

type BootstrapOutcome struct {
	Refusal *BootstrapRefusal
	// True means dispatch was attempted and installation may have occurred,
	// including when an SSH response or durable-result write was lost.
	DispatchAttempted bool
	Receipt           *BootstrapReceipt
}

func bootstrapDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// VerifyBootstrapPayload checks installation artifacts locally, before a caller
// obtains a login certificate or opens a provider connection. Pins and the
// release key must have independent trusted provenance. Success grants no
// dispatch authority; InstallBootstrap rechecks the actual bytes it sends.
func VerifyBootstrapPayload(ctx context.Context, executable, archive, trustedReleaseKey []byte, executableSHA256, bundleSHA256 string) error {
	if ctx == nil || ctx.Err() != nil || !digestPattern.MatchString(executableSHA256) || !digestPattern.MatchString(bundleSHA256) || len(executable) < 64 || len(executable) > 128<<20 || len(archive) == 0 || len(archive) > 129<<20 {
		return errBootstrap
	}
	if !bytes.HasPrefix(executable, []byte{0x7f, 'E', 'L', 'F', 2, 1}) || bootstrapDigest(executable) != executableSHA256 {
		return errBootstrap
	}
	bundle, err := hostinstall.ReadArchive(ctx, trustedReleaseKey, bytes.NewReader(archive))
	if err != nil || bundle.Digest() != bundleSHA256 || ctx.Err() != nil {
		return errBootstrap
	}
	return nil
}

// InstallBootstrap verifies all payloads locally, persists intent through
// recorder, then dials the host and sends one fixed command over pinned SSH. It never retries. The caller must retain original VM custody and the
// continuous environment lock through result recording and investigation.
// The release public key and bootstrap digest require independent trusted
// provenance; reading either from an untrusted archive is not acceptance.
func InstallBootstrap(ctx context.Context, dial Dial, r BootstrapRequest, executable, archive, trustedReleaseKey []byte, recorder BootstrapRecorder) (outcome BootstrapOutcome, err error) {
	if dial == nil {
		return outcome, errBootstrap
	}
	now := time.Now().UTC()
	id, idErr := strconv.ParseUint(r.InstanceID, 10, 64)
	if ctx == nil || ctx.Err() != nil || recorder == nil || !bootstrapOperation.MatchString(r.OperationID) || !bootstrapProject.MatchString(r.Project) || !bootstrapZone.MatchString(r.Zone) || idErr != nil || id == 0 || strconv.FormatUint(id, 10) != r.InstanceID || !digestPattern.MatchString(r.BootstrapSHA256) || r.SSH.ExpiresAt.Nanosecond() != 0 || r.SSH.ExpiresAt.Location() != time.UTC || !now.Before(r.SSH.ExpiresAt) || r.SSH.ExpiresAt.Sub(now) > 30*time.Minute || len(executable) < 64 || len(executable) > 128<<20 || len(archive) == 0 || len(archive) > 129<<20 {
		return outcome, errBootstrap
	}
	// Snapshot before validation so the bytes sent are the bytes verified.
	executable, archive = bytes.Clone(executable), bytes.Clone(archive)
	if VerifyBootstrapPayload(ctx, executable, archive, trustedReleaseKey, r.BootstrapSHA256, r.SSH.ReleaseSHA256) != nil {
		return outcome, errBootstrap
	}
	// The receiver pin occupies the key-pin field of the shared SSH validation;
	// it is not a controller enrollment key and cannot authorize run-session.
	r.SSH.SessionKeySHA256 = r.BootstrapSHA256
	if !validBootstrapSSH(r.SSH, now) {
		return outcome, errBootstrap
	}
	command, access, err := bootstrapCommand(r, len(executable))
	if err != nil {
		return outcome, errBootstrap
	}
	review := BootstrapReview{"HostBootstrapDispatchV1", r.OperationID, r.Project, r.Zone, r.InstanceID, r.SSH.Stack, r.BootstrapSHA256, r.SSH.ReleaseSHA256, bootstrapDigest(archive), bootstrapDigest([]byte(bootstrapLoader)), r.SSH.ExpiresAt}
	ctx, cancel := context.WithDeadline(ctx, r.SSH.ExpiresAt)
	defer cancel()
	if ctx.Err() != nil || recorder.BeforeBootstrap(ctx, review) != nil || ctx.Err() != nil {
		return outcome, errBootstrap
	}
	outcome.DispatchAttempted = true
	conn, err := dialHost(ctx, dial, errBootstrap)
	if err != nil {
		return outcome, err
	}
	session, err := openCommand(ctx, conn, access, command)
	if err != nil {
		return outcome, errors.Join(errBootstrap, err)
	}
	defer func() { _ = session.Close() }()
	sent := make(chan error, 1)
	go func() {
		// The loader reads exactly len(executable) bytes; the archive stays on
		// stdin for the pinned executable's bounded, signature-verified reader.
		_, sendErr := io.Copy(session, io.MultiReader(bytes.NewReader(executable), bytes.NewReader(archive)))
		if closeErr := session.input.Close(); sendErr == nil {
			sendErr = closeErr
		}
		sent <- sendErr
	}()
	raw, readErr := io.ReadAll(io.LimitReader(session, 8193))
	if readErr != nil || len(raw) > 8192 {
		_ = session.Close()
	}
	sendErr := <-sent
	waitErr := session.Wait()
	if readErr != nil || len(raw) > 8192 {
		return outcome, errBootstrap
	}
	// Preserve a canonical scoped refusal separately from successful results.
	// Missing output or transport failure alone is never proof of replay refusal.
	if refusal := parseBootstrapRefusal(raw, r, now, time.Now().UTC()); refusal != nil {
		outcome.Refusal = refusal
		return outcome, errBootstrap
	}
	var receipt BootstrapReceipt
	if json.Unmarshal(raw, &receipt) != nil {
		return outcome, errBootstrap
	}
	canonical, encodeErr := json.Marshal(receipt)
	observed := time.Now().UTC()
	if encodeErr != nil || !bytes.Equal(raw, append(canonical, '\n')) || receipt.Schema != "BootstrapResultV1" || (receipt.State != "installed" && receipt.State != "blocked") || receipt.Operation != r.OperationID || receipt.Stack != filepath.Base(r.SSH.Stack) || receipt.Digest != r.SSH.ReleaseSHA256 || receipt.ExpiresAt != r.SSH.ExpiresAt || receipt.RecordedAt.Location() != time.UTC || receipt.RecordedAt.Before(now.Add(-5*time.Second)) || receipt.RecordedAt.After(observed.Add(5*time.Second)) {
		return outcome, errBootstrap
	}
	if (!receipt.Created && (receipt.ActivationPossible || receipt.Activated)) || (receipt.Activated && !receipt.ActivationPossible) || (receipt.State == "installed" && (!receipt.Created || !receipt.ActivationPossible || !receipt.Activated || !receipt.RecordedAt.Before(receipt.ExpiresAt))) {
		return outcome, errBootstrap
	}
	// A validated remote report remains evidence even when exit status or the
	// local durable write fails. Preserve it without converting ambiguity into
	// completion, and never retry the installation.
	outcome.Receipt = &receipt
	if recorder.RecordBootstrapResult(ctx, review, receipt) != nil || sendErr != nil || waitErr != nil || ctx.Err() != nil || receipt.State != "installed" || !time.Now().Before(r.SSH.ExpiresAt) {
		return outcome, errBootstrap
	}
	return outcome, nil
}

func validBootstrapSSH(r Request, now time.Time) bool {
	return userPattern.MatchString(r.User) && filepath.Dir(r.Stack) == "/opt" && filepath.Clean(r.Stack) == r.Stack && hostlayout.ValidStackName(filepath.Base(r.Stack)) && digestPattern.MatchString(r.ReleaseSHA256) && r.HostKey != nil && r.Signer != nil && now.Before(r.ExpiresAt)
}

func parseBootstrapRefusal(raw []byte, r BootstrapRequest, started, observed time.Time) *BootstrapRefusal {
	var v BootstrapRefusal
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) || v.Schema != "BootstrapRefusalV1" || v.Reason != "existing-stack" || v.Operation != r.OperationID || v.Stack != filepath.Base(r.SSH.Stack) || v.Digest != r.SSH.ReleaseSHA256 || v.ExpiresAt != r.SSH.ExpiresAt || v.RecordedAt.Location() != time.UTC || v.RecordedAt.Before(started.Add(-5*time.Second)) || v.RecordedAt.After(observed.Add(5*time.Second)) {
		return nil
	}
	return &v
}

// bootstrapCommand builds the single fixed installation dispatch. Every
// argument is pattern-validated or canonical base64 and contains no shell
// metacharacter. Before installation no CtrlDB agent exists, so the reviewed
// control-object read is performed by the pinned ctrldb-bootstrap itself
// rather than by an installed-agent prefix; the returned access therefore
// carries no ControlRead.
func bootstrapCommand(r BootstrapRequest, executableSize int) (string, Request, error) {
	args := []string{"install", "--approved-digest", r.SSH.ReleaseSHA256, "--stack-name", filepath.Base(r.SSH.Stack), "--operation-id", r.OperationID, "--expires-at", r.SSH.ExpiresAt.Format(time.RFC3339), "--project", r.Project, "--zone", r.Zone, "--instance-id", r.InstanceID}
	access := r.SSH
	if access.ControlRead != nil {
		target := *access.ControlRead
		encoded, err := hostoperation.EncodeControlReadTarget(target)
		if err != nil || target.Control.Project != r.Project || target.Zone != r.Zone || target.InstanceID != r.InstanceID {
			return "", Request{}, errBootstrap
		}
		args = append(args, "--control-read", encoded)
		access.ControlRead = nil
	}
	if executableSize < 64 || executableSize > 128<<20 || !digestPattern.MatchString(r.BootstrapSHA256) {
		return "", Request{}, errBootstrap
	}
	return "/usr/bin/sudo -n -- /bin/sh -c '" + bootstrapLoader + "' ctrldb-bootstrap-loader " + strconv.Itoa(executableSize) + " " + r.BootstrapSHA256 + " " + strings.Join(args, " "), access, nil
}
