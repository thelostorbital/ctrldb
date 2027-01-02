// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestSDKRuntimeDiscoveryRejectsUnboundRuntime(t *testing.T) {
	for _, mode := range []string{"valid", "stable version", "installed version", "version", "foreign root", "relative interpreter", "missing interpreter", "nonexecutable", "duplicate", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			bin := filepath.Join(root, "bin")
			if err := os.Mkdir(bin, 0700); err != nil {
				t.Fatal(err)
			}
			python := filepath.Join(bin, "python")
			if err := os.WriteFile(python, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			basic := map[string]string{"version": observation.SupportedGcloudVersion, "python_location": python, "python_version": "3.13.5 (main)"}
			install := map[string]string{"sdk_root": root}
			switch mode {
			case "stable version":
				basic["version"] = "586.0.0"
			case "installed version":
				basic["version"] = "565.0.0"
			case "version":
				basic["version"] = "0.0.0"
			case "foreign root":
				install["sdk_root"] = t.TempDir()
			case "relative interpreter":
				basic["python_location"] = "python"
			case "missing interpreter":
				basic["python_location"] += "-missing"
			case "nonexecutable":
				if err := os.Chmod(python, 0600); err != nil {
					t.Fatal(err)
				}
			case "unknown":
				basic["unknown"] = "value"
			}
			raw, _ := json.Marshal(map[string]any{"basic": basic, "installation": install})
			if mode == "duplicate" {
				raw = []byte(`{"basic":{},"basic":{},"installation":{}}`)
			}
			script := "#!/bin/sh\n[ \"$1\" = info ] || exit 10\nprintf '%s' '" + strings.ReplaceAll(string(raw), "'", "'\"'\"'") + "'\n"
			executable := filepath.Join(bin, "gcloud")
			if err := os.WriteFile(executable, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			boundary := mustProcessBoundary(t, executable)
			runtime, err := discoverSDKRuntime(context.Background(), boundary, validProcessRequest(executable))
			if mode != "valid" && mode != "stable version" && mode != "installed version" {
				if err == nil {
					t.Fatal("unbound runtime accepted")
				}
				return
			}
			if err != nil {
				t.Fatal("valid runtime rejected", err)
			}
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := discoverSDKRuntime(canceled, boundary, validProcessRequest(executable)); err == nil {
				t.Fatal("canceled discovery accepted")
			}
			if err := os.Remove(python); err != nil {
				t.Fatal(err)
			}
			if runtime.matches(boundary) {
				t.Fatal("missing interpreter accepted")
			}
		})
	}
}

// Local SDK discovery only: no credential load or provider request.
func TestSDKRuntimeInstalled(t *testing.T) {
	executable := os.Getenv("CTRLDB_VERIFY_SDK_PATH")
	if executable == "" {
		t.Skip("set CTRLDB_VERIFY_SDK_PATH for local installed SDK verification")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	// The CLI's credentials path; discovery never reads the file.
	config := filepath.Join(home, ".config", "gcloud")
	c, err := NewReadClient(ReadClientOptions{GoogleCredentialsFile: filepath.Join(config, "application_default_credentials.json"), GcloudPath: executable, SearchPath: os.Getenv("PATH"), Home: home, CloudSDKConfig: config, Locale: "en_US.UTF-8", CommandTimeout: 30 * time.Second, EvidenceTTL: time.Minute, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	request := validProcessRequest(executable)
	request.Environment = c.environment
	request.Timeout = 30 * time.Second
	request.StdoutLimitBytes = 64 << 10
	if _, err := discoverSDKRuntime(context.Background(), c.boundary, request); err != nil {
		t.Fatal("installed SDK discovery failed", err)
	}
}
