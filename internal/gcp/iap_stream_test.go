// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func runIAPStreamHelper() {
	if runHostInstallIAPFixture() {
		return
	}
	if len(os.Args) != 11 {
		os.Exit(11)
	}
	mode := os.Args[3]
	want := []string{"compute", "start-iap-tunnel", mode, "22", "--listen-on-stdin", "--account=operator@example.invalid", "--project=example-project", "--zone=us-central1-a", "--quiet", "--verbosity=error"}
	if !slices.Equal(os.Args[1:], want) || os.Getenv("CTRLDB_IAP_AMBIENT") != "" {
		os.Exit(12)
	}
	switch mode {
	case "ctrldb-test-fail":
		_, _ = os.Stderr.WriteString("token=SYNTHETIC_SECRET")
		os.Exit(7)
	case "ctrldb-test-stderr":
		_, _ = os.Stderr.Write(bytes.Repeat([]byte("x"), 65<<10))
		time.Sleep(time.Minute)
	default:
		_, _ = os.Stdout.WriteString("ready")
		b := make([]byte, 4)
		if _, err := io.ReadFull(os.Stdin, b); err != nil {
			return
		}
		_, _ = os.Stdout.Write(b)
	}
}

// iapFixture gives the helper gcloud its own SDK config, so the tunnel's
// local `gcloud info` pin check sees a supported installation whose root and
// interpreter belong to the resolved executable.
func iapFixture(t *testing.T, mode string) (*processBoundary, iapTarget) {
	t.Helper()
	boundary, _ := iapFixtureWithConfig(t)
	return boundary, iapTarget{"operator@example.invalid", "example-project", "us-central1-a", "ctrldb-test-" + mode}
}

func iapFixtureWithConfig(t *testing.T) (*processBoundary, string) {
	t.Helper()
	config := t.TempDir()
	if err := os.Mkdir(filepath.Join(config, "responses"), 0o700); err != nil {
		t.Fatal(err)
	}
	environment := validProcessEnvironment()
	for index := range environment {
		if environment[index].Name == "CLOUDSDK_CONFIG" {
			environment[index].Value = config
		}
	}
	boundary, err := newProcessBoundary(helperExecutable(t), environment)
	if err != nil {
		t.Fatal(err)
	}
	return boundary, config
}

// The tunnel is the only gcloud command: it pins and version-checks the
// installation immediately before starting, and an unsupported or failing
// installation never starts the tunnel process.
func TestIAPStreamPinsSupportedSDKBeforeStart(t *testing.T) {
	for _, fault := range []string{"unsupported version", "info failure", "foreign root", "old python", "python 2", "no python version"} {
		t.Run(fault, func(t *testing.T) {
			boundary, config := iapFixtureWithConfig(t)
			root := filepath.Dir(filepath.Dir(boundary.resolvedExecutable))
			version, python := "561.0.0", "3.13.5 (main)"
			switch fault {
			case "old python", "python 2", "no python version":
				version = observation.SupportedGcloudVersion
				python = map[string]string{"old python": "3.9.6 (default, Apr 30 2025, 02:07:17) \n[Clang 17.0.0]", "python 2": "2.17.0"}[fault]
			case "info failure":
				version = observation.SupportedGcloudVersion
				scriptResponse(t, config, "info", "SYNTHETIC_SECRET", 1)
			case "foreign root":
				version = observation.SupportedGcloudVersion
				root = t.TempDir()
			}
			if fault != "info failure" {
				raw, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": boundary.resolvedExecutable, "python_version": python, "version": version}, "installation": map[string]string{"sdk_root": root}})
				scriptResponse(t, config, "info", string(raw), 0)
			}
			target := iapTarget{"operator@example.invalid", "example-project", "us-central1-a", "ctrldb-test-echo"}
			if s, err := boundary.startIAP(context.Background(), target, time.Now().UTC().Add(time.Minute)); err == nil || s != nil {
				t.Fatal("tunnel started without a verified supported installation")
			}
			if err := boundary.pinTunnelAtEntry(context.Background()); err == nil || errors.Is(err, errTunnelPython) != strings.Contains(fault, "python") {
				t.Fatal("the entry check does not name the cause", err)
			}
			log, _ := os.ReadFile(filepath.Join(config, "commands.log"))
			if strings.Contains(string(log), "start-iap-tunnel") || !strings.Contains("\n"+string(log), "\ninfo ") {
				t.Fatal("tunnel pin check order changed")
			}
		})
	}
}
func waitIAP(t *testing.T, s *iapStream, wantError bool) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case err := <-done:
		if (err != nil) != wantError {
			t.Fatal("unexpected tunnel outcome", err)
		}
		if err != nil && strings.Contains(err.Error(), "SYNTHETIC") {
			t.Fatal("diagnostics leaked")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel was not reaped")
	}
}
func TestIAPStreamExactArgumentsEchoAndPipeDeadlines(t *testing.T) {
	t.Setenv("CTRLDB_IAP_AMBIENT", "must-not-leak")
	boundary, target := iapFixture(t, "echo")
	s, err := boundary.startIAP(context.Background(), target, time.Now().UTC().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err = s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 5)
	if _, err = io.ReadFull(s, b); err != nil || string(b) != "ready" {
		t.Fatal("helper startup", err)
	}
	if err = s.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Read(b); err == nil {
		t.Fatal("pipe read deadline ignored")
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("wrong deadline error", err)
	}
	if err = s.SetDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(s, b[:4]); err != nil || string(b[:4]) != "ping" {
		t.Fatal("tunnel bytes", err)
	}
	waitIAP(t, s, false)
	if got := s.exitSummary(); !strings.HasPrefix(got, "exited code=0 stderr-bytes=0 at=") {
		t.Fatal("clean tunnel exit summary", got)
	}
	if s.LocalAddr().Network() != "iap" || s.RemoteAddr().String() != "example-project/us-central1-a/ctrldb-test-echo:22" {
		t.Fatal("wrong scoped address")
	}
}
func TestIAPStreamCancellationExpiryFailureAndOverflow(t *testing.T) {
	for _, mode := range []string{"cancel", "close", "expire", "fail", "stderr"} {
		t.Run(mode, func(t *testing.T) {
			boundary, target := iapFixture(t, mode)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			expiry := time.Now().UTC().Add(time.Minute)
			if mode == "expire" {
				expiry = time.Now().UTC().Add(2 * time.Second)
			}
			s, err := boundary.startIAP(ctx, target, expiry)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = s.Close() }()
			if mode == "cancel" || mode == "close" {
				if err = s.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, 5)
				if _, err = io.ReadFull(s, b); err != nil {
					t.Fatal(err)
				}
				if mode == "cancel" {
					cancel()
				} else if err = s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			waitIAP(t, s, true)
			// How the tunnel ended is recorded without its diagnostic bytes. After
			// CtrlDB cancels, the helper may exit on stdin EOF before the kill,
			// so only "stopped" is fixed there, not the exit code. Expiry stops
			// the helper the same way (GitHub macOS run on 3c24532 saw code=0).
			want := map[string]string{"cancel": "stopped code=", "close": "stopped code=", "expire": "stopped code=", "fail": "exited code=7 stderr-bytes=22 ", "stderr": "stopped code=-1 stderr-bytes="}[mode]
			got := s.exitSummary()
			if !strings.HasPrefix(got, want) || strings.Contains(got, "SYNTHETIC") || mode == "expire" && !strings.Contains(got, " stderr-bytes=0 ") {
				t.Fatalf("exit summary %q want prefix %q", got, want)
			}
		})
	}
}
func TestIAPStreamRejectsScopeLifetimeAndExecutableDrift(t *testing.T) {
	for _, fault := range []string{"account", "project", "zone", "instance", "expired", "long", "canceled", "executable"} {
		t.Run(fault, func(t *testing.T) {
			boundary, target := iapFixture(t, "echo")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			expires := time.Now().UTC().Add(time.Minute)
			switch fault {
			case "account":
				target.account = "--account=other"
			case "project":
				target.project = "other/project"
			case "zone":
				target.zone = "--zone=x"
			case "instance":
				target.instance = "host;id"
			case "expired":
				expires = time.Now().UTC().Add(-time.Second)
			case "long":
				expires = time.Now().UTC().Add(hosttransport.MaxConnectionLifetime + time.Minute)
			case "canceled":
				cancel()
			case "executable":
				if err := os.Remove(boundary.configuredExecutable); err != nil {
					t.Fatal(err)
				}
			}
			if s, err := boundary.startIAP(ctx, target, expires); err == nil || s != nil {
				t.Fatal("invalid tunnel admitted")
			}
		})
	}
}
