// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

// Command ctrldb-bootstrap enrolls a new host from a verified release bundle.
// Release builds must embed a public key and version; an unstamped build refuses
// both verification and installation. The outer CLI remains responsible for
// approval, environment ownership, and first-install trust in this executable.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

var releaseKeyBase64 string
var releaseVersion string
var operationPattern = regexp.MustCompile(`^op-[0-9a-f]{16}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

type environment struct {
	key, version, parent, goos, arch string
	uid                              int
	now                              func() time.Time
}
type result struct {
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

// refusal reports a known pre-mutation rejection, never installation success.
// It is separate from the durable result of an earlier operation.
type refusal struct {
	Schema     string    `json:"schema"`
	Reason     string    `json:"reason"`
	Operation  string    `json:"operation"`
	Stack      string    `json:"stack"`
	Digest     string    `json:"digest"`
	RecordedAt time.Time `json:"recordedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

func main() { os.Exit(entry()) }
func entry() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = os.Stdin.Close()
		case <-done:
		}
	}()
	return run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, environment{releaseKeyBase64, releaseVersion, "/opt", runtime.GOOS, runtime.GOARCH, os.Geteuid(), time.Now})
}
func run(ctx context.Context, args []string, input io.Reader, output, diagnostics io.Writer, env environment) int {
	fail := func(message string) int { _, _ = io.WriteString(diagnostics, message+"\n"); return 1 }
	if len(args) == 0 || (args[0] != "verify" && args[0] != "install") {
		return fail("expected verify or install")
	}
	if len(args) != 9 || args[1] != "--approved-digest" || args[3] != "--stack-name" || args[5] != "--operation-id" || args[7] != "--expires-at" {
		return fail("invalid bootstrap arguments")
	}
	digest, stack, operation := &args[2], &args[4], &args[6]
	if !digestPattern.MatchString(*digest) || !hostlayout.ValidStackName(*stack) || !operationPattern.MatchString(*operation) {
		return fail("invalid bootstrap arguments")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(env.key)
	if err != nil || len(key) == 0 || env.version == "" || env.now == nil {
		return fail("bootstrap release trust is not configured")
	}
	if ctx == nil || ctx.Err() != nil {
		return fail("bootstrap interrupted before verification")
	}
	expiry, err := time.Parse(time.RFC3339, args[8])
	if err != nil || expiry.UTC().Format(time.RFC3339) != args[8] {
		return fail("invalid bootstrap approval expiry")
	}
	remaining := expiry.Sub(env.now())
	if remaining <= 0 || remaining > 30*time.Minute {
		return fail("bootstrap approval expired or exceeds its maximum lifetime")
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	// A timeout must also unblock a pipe read, not merely be observed after the
	// sender eventually provides another byte. The production source is stdin.
	if closer, ok := input.(io.Closer); ok {
		finished := make(chan struct{})
		defer close(finished)
		go func() {
			select {
			case <-ctx.Done():
				_ = closer.Close()
			case <-finished:
			}
		}()
	}
	bundle, err := hostinstall.ReadArchive(ctx, key, input)
	if err != nil {
		return fail("bootstrap bundle verification failed")
	}
	if bundle.Digest() != *digest || bundle.Version() != env.version || !env.now().Before(expiry) || ctx.Err() != nil {
		return fail("bootstrap bundle does not match approved release")
	}
	report := result{Schema: "BootstrapResultV1", State: "verified", Operation: *operation, Stack: *stack, Digest: *digest, RecordedAt: env.now().UTC(), ExpiresAt: expiry}
	if args[0] == "verify" {
		if err := json.NewEncoder(output).Encode(report); err != nil {
			return fail("bootstrap result output failed")
		}
		return 0
	}
	if env.uid != 0 || env.goos != "linux" || env.arch != "amd64" {
		return fail("installation requires root on Linux AMD64")
	}
	parent, err := os.OpenRoot(env.parent)
	if err != nil {
		return fail("bootstrap installation parent unavailable")
	}
	defer func() { _ = parent.Close() }()
	parentInfo, err := parent.Stat(".")
	if err != nil || !parentInfo.IsDir() || parentInfo.Mode().Perm()&0022 != 0 || !hostfs.RootOwnedByCurrentUser(parent) {
		return fail("unsafe bootstrap installation parent")
	}

	if _, err := parent.Lstat(*stack); err == nil {
		report := refusal{"BootstrapRefusalV1", "existing-stack", *operation, *stack, *digest, env.now().UTC(), expiry}
		if json.NewEncoder(output).Encode(report) != nil {
			return fail("bootstrap refusal output failed")
		}
		return fail("bootstrap refuses an existing stack entry")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail("bootstrap refuses an uninspectable stack directory")
	}
	if ctx.Err() != nil || !env.now().Before(expiry) {
		return fail("bootstrap interrupted or expired before installation")
	}
	// Persist the exact operation intent before creating the stack directory.
	report.State = "intent"
	if err := writeRecord(parent, ".ctrldb-"+*operation+".intent.json", report); err != nil {
		return fail("bootstrap intent unavailable; investigate before retry")
	}
	report.State = "blocked"
	creationErr := ctx.Err()
	if creationErr == nil && env.now().Before(expiry) {
		creationErr = parent.Mkdir(*stack, 0700)
	} else if creationErr == nil {
		creationErr = errors.New("approval expired")
	}
	if creationErr == nil {
		report.Created = true
		if err := syncRoot(parent); err == nil {
			root, err := parent.OpenRoot(*stack)
			if err == nil {
				installed, installErr := hostinstall.InstallFirst(ctx, root, bundle)
				report.ActivationPossible = installed.ActivationPossible
				report.Activated = installed.Activated
				closeErr := root.Close()
				if installErr == nil && closeErr == nil {
					report.State = "installed"
				}
			}
		}
	}
	report.RecordedAt = env.now().UTC()
	if err := writeRecord(parent, ".ctrldb-"+*operation+".result.json", report); err != nil {
		return fail("bootstrap outcome could not be recorded; inspect intent and installed state")
	}
	if err := json.NewEncoder(output).Encode(report); err != nil {
		return fail("bootstrap result output failed; inspect durable result")
	}
	if report.State != "installed" {
		return fail("bootstrap incomplete; preserve and inspect recorded state")
	}
	return 0
}
func writeRecord(root *os.Root, name string, report result) error {
	data, err := json.Marshal(report)
	if err != nil {
		return errors.New("record encoding failed")
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("record creation failed")
	}
	defer func() { _ = file.Close() }()
	n, err := file.Write(data)
	if err != nil || n != len(data) {
		return errors.New("record write failed")
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return syncRoot(root)
}
func syncRoot(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
