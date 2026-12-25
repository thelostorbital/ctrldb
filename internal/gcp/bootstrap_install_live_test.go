// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
)

// This opt-in mutates ONLY the explicitly prepared disposable VM. Before
// setting the flag, the operator must establish original creation custody,
// current permissions, spending bounds, a ledger and proven cleanup. It is
// adapter acceptance, not production workflow authorization or CLI apply.
func TestLiveHostBootstrapIAP(t *testing.T) { runLiveOSLoginCertificateIAP(t, true) }

func liveBootstrapSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type liveBootstrapRecorder struct {
	prefix   string
	write    func(string, any)
	expected hosttransport.BootstrapRequest
}

func (r liveBootstrapRecorder) BeforeBootstrap(ctx context.Context, review hosttransport.BootstrapReview) error {
	if ctx.Err() != nil || review.OperationID != r.expected.OperationID || review.Project != r.expected.Project || review.Zone != r.expected.Zone || review.InstanceID != r.expected.InstanceID || review.Stack != r.expected.SSH.Stack || review.BootstrapSHA256 != r.expected.BootstrapSHA256 || review.BundleSHA256 != r.expected.SSH.ReleaseSHA256 {
		return errors.New("live bootstrap scope changed")
	}
	r.write(r.prefix+"installer-dispatch.intent.json", review)
	return nil
}
func (r liveBootstrapRecorder) RecordBootstrapResult(_ context.Context, review hosttransport.BootstrapReview, receipt hosttransport.BootstrapReceipt) error {
	r.write(r.prefix+"installer-dispatch.result.json", struct {
		Review  hosttransport.BootstrapReview
		Receipt hosttransport.BootstrapReceipt
	}{review, receipt})
	return nil
}
func readLiveBootstrapFile(t *testing.T, root, name string, limit int64) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join(root, name))
	if err != nil {
		t.Fatal("development artifact unavailable")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		t.Fatal("invalid development artifact")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		t.Fatal("artifact read failed")
	}
	return data
}

type liveBootstrapBuild struct {
	Schema          string `json:"schema"`
	Classification  string `json:"classification"`
	BundleSHA256    string `json:"bundleSha256"`
	ArchiveSHA256   string `json:"archiveSha256"`
	BootstrapSHA256 string `json:"bootstrapSha256"`
	ArchiveBytes    int    `json:"archiveBytes"`
	Files           int    `json:"files"`
	PublicKeySHA256 string `json:"publicKeySha256"`
	Version         string `json:"version"`
}

type liveBootstrapArtifacts struct {
	build                    liveBootstrapBuild
	executable, archive, key []byte
	signatureSHA             string
}

func prepareLiveBootstrapInstall(t *testing.T, ctx context.Context) liveBootstrapArtifacts {
	t.Helper()
	artifacts := os.Getenv("CTRLDB_LIVE_BOOTSTRAP_ARTIFACTS")
	if !filepath.IsAbs(artifacts) {
		t.Fatal("explicit absolute development artifact directory required")
	}
	var build liveBootstrapBuild
	if decodeVersionJSON(readLiveBootstrapFile(t, artifacts, "build-receipt.json", 8192), &build) != nil || build.Schema != "DisposableHostBuildV1" || build.Classification != "development-only; no release candidate" || build.Version != "0.1.1-dev" {
		t.Fatal("development artifact receipt rejected")
	}
	executable := readLiveBootstrapFile(t, artifacts, "ctrldb-bootstrap", 128<<20)
	archive := readLiveBootstrapFile(t, artifacts, "host-release.tar", 129<<20)
	key := readLiveBootstrapFile(t, artifacts, "development-public.pem", 4096)
	if liveBootstrapSHA(executable) != build.BootstrapSHA256 || liveBootstrapSHA(archive) != build.ArchiveSHA256 || liveBootstrapSHA(key) != build.PublicKeySHA256 || len(archive) != build.ArchiveBytes {
		t.Fatal("development artifacts changed")
	}
	signatureSHA := ""
	reader := tar.NewReader(bytes.NewReader(archive))
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal("archive metadata unavailable")
		}
		if header.Name == "release-manifest.sig" {
			raw, err := io.ReadAll(io.LimitReader(reader, 257))
			if err != nil || len(raw) > 256 {
				t.Fatal("signature metadata bound")
			}
			signatureSHA = liveBootstrapSHA(raw)
		}
	}
	if signatureSHA == "" {
		t.Fatal("signature metadata absent")
	}
	if hosttransport.VerifyBootstrapPayload(ctx, executable, archive, key, build.BootstrapSHA256, build.BundleSHA256) != nil {
		t.Fatal("development installation payload rejected before provider access")
	}
	return liveBootstrapArtifacts{build, executable, archive, key, signatureSHA}
}

func runLiveBootstrapInstall(t *testing.T, ctx context.Context, stream net.Conn, connect func() (net.Conn, error), request hosttransport.BootstrapRequest, artifacts liveBootstrapArtifacts, write func(string, any)) {
	t.Helper()
	build, executable, archive, key := artifacts.build, artifacts.executable, artifacts.archive, artifacts.key
	request.BootstrapSHA256 = build.BootstrapSHA256
	request.SSH.ReleaseSHA256 = build.BundleSHA256
	recorder := liveBootstrapRecorder{write: write, expected: request}
	outcome, err := hosttransport.InstallBootstrap(ctx, func(context.Context) (net.Conn, error) { return stream, nil }, request, executable, archive, key, recorder)
	write("installer-outcome.json", struct {
		DispatchAttempted bool
		Receipt           *hosttransport.BootstrapReceipt
		Refusal           *hosttransport.BootstrapRefusal
		Succeeded         bool
	}{outcome.DispatchAttempted, outcome.Receipt, outcome.Refusal, err == nil})
	if err != nil || outcome.Receipt == nil {
		t.Fatal("live installer refused or incomplete; investigate original attempt, never retry blindly")
	}
	before := verifyLiveBootstrapInstallation(t, ctx, connect, request, artifacts, outcome.Receipt)
	write("independent-installation.json", before)
	// This is a deliberate rejection test only AFTER independently verified
	// success. Never reach it after an ambiguous first attempt or failed check.
	replay, err := connect()
	if err != nil {
		t.Fatal("original VM unavailable for replay rejection test")
	}
	replayRecorder := liveBootstrapRecorder{write: write, expected: request, prefix: "replay-"}
	repeated, replayErr := hosttransport.InstallBootstrap(ctx, func(context.Context) (net.Conn, error) { return replay, nil }, request, executable, archive, key, replayRecorder)
	write("replay-outcome.json", struct {
		Outcome hosttransport.BootstrapOutcome
		Failed  bool
	}{repeated, replayErr != nil})
	if replayErr == nil || !repeated.DispatchAttempted || repeated.Refusal == nil || repeated.Receipt != nil {
		t.Fatal("replay did not produce a verified existing-stack refusal; preserve evidence")
	}
	after := verifyLiveBootstrapInstallation(t, ctx, connect, request, artifacts, outcome.Receipt)
	write("independent-after-replay.json", after)
	if after != before {
		t.Fatal("installation or original records changed during replay")
	}
	write("result.json", map[string]any{"at": time.Now().UTC(), "certificateAuthenticated": true, "iap": true, "pinnedHost": true, "nativeReceiverExecuted": true, "signedDevelopmentBundleInstalled": true, "independentFileVerification": true, "replayRefused": true, "originalInstallationUnchanged": true, "productionControllerVerified": false, "databaseReadinessVerified": false})
	t.Log("Native installer and replay refusal independently verified through pinned IAP; production workflow and database acceptance remain unverified")
}

type liveInstallationSnapshot = hosttransport.BootstrapVerification

func verifyLiveBootstrapInstallation(t *testing.T, ctx context.Context, connect func() (net.Conn, error), request hosttransport.BootstrapRequest, artifacts liveBootstrapArtifacts, receipt *hosttransport.BootstrapReceipt) liveInstallationSnapshot {
	t.Helper()
	current, err := connect()
	if err != nil {
		t.Fatal("original VM unavailable for independent installation check")
	}
	if receipt == nil {
		_ = current.Close()
		t.Fatal("installation receipt unavailable")
	}
	verified, err := hosttransport.VerifyBootstrapInstallation(ctx, current, request, *receipt, artifacts.build.PublicKeySHA256, artifacts.signatureSHA, artifacts.build.Files)
	if err != nil {
		t.Fatal("independent installed-file verification failed")
	}
	return verified
}

// This optional check is local-only: it never discovers credentials, requests a
// certificate, opens IAP, or installs anything on a host.
func TestBootstrapArtifactPreflightFromDisk(t *testing.T) {
	if os.Getenv("CTRLDB_LIVE_BOOTSTRAP_ARTIFACTS") == "" {
		t.Skip("explicit local development artifact directory not supplied")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	artifacts := prepareLiveBootstrapInstall(t, ctx)
	if len(artifacts.executable) == 0 || len(artifacts.archive) == 0 || artifacts.signatureSHA == "" {
		t.Fatal("payload not retained")
	}
	t.Log("development payload hashes, archive signature and release pin verified locally; no provider calls")
}
