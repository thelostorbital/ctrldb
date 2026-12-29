// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/gcp"
	"github.com/thelostorbital/ctrldb/internal/observation"
)

func TestValidateManifestUsesFullLocalBoundary(t *testing.T) {
	observer := &fakeObserver{t: t}
	result := runCLI(t, Providers{Observer: observer}, fixedNow, "validate", "--manifest", "testdata/manifest-disposable.json", "--json")
	var output map[string]any
	if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &output) != nil || output["schema"] != "ManifestValidationV1" || output["valid"] != true || observer.calls != 0 {
		t.Fatalf("result=%+v calls=%d", result, observer.calls)
	}
}

func TestManifestReadRejectsUnsafeInputsBeforeProvider(t *testing.T) {
	original, err := os.ReadFile("testdata/manifest-disposable.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"duplicate": []byte(strings.Replace(string(original), `"kind": "MongoEnvironment",`, `"kind": "MongoEnvironment", "kind": "MongoEnvironment",`, 1)),
		"unknown":   []byte(strings.Replace(string(original), `"spec": {`, `"spec": {"unknownField": true,`, 1)),
		"trailing":  append(append([]byte(nil), original...), []byte("\n---\n{}")...),
		"oversized": make([]byte, maximumManifestBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			observer := &fakeObserver{t: t}
			for _, args := range [][]string{{"validate", "--manifest", path}, {"test-harness", "preflight", "--manifest", path, "--account", fixtureAccount}} {
				result := runCLI(t, Providers{Observer: observer}, fixedNow, args...)
				if result.code != ExitPreconditionFailed || result.stdout != "" || observer.calls != 0 {
					t.Fatalf("result=%+v calls=%d", result, observer.calls)
				}
			}
		})
	}
	if _, err := readManifest(t.TempDir()); err == nil {
		t.Fatal("accepted directory")
	}
}

func TestPreflightRequiresFreshProviderEvidence(t *testing.T) {
	for _, test := range []struct {
		name string
		now  time.Time
		err  error
		want int
	}{
		{"valid", fixedNow, nil, ExitOK},
		{"expired", fixedNow.Add(4 * time.Minute), nil, ExitPreconditionFailed},
		{"regressed", fixedNow.Add(-2 * time.Minute), nil, ExitPreconditionFailed},
		{"permission denied", fixedNow, errors.New("permission denied"), ExitPreconditionFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			observer := &fakeObserver{t: t, err: test.err}
			result := runCLI(t, Providers{Observer: observer}, test.now, "test-harness", "preflight", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--json")
			if result.code != test.want || observer.calls != 1 {
				t.Fatalf("result=%+v calls=%d", result, observer.calls)
			}
			if test.want != ExitOK && result.stdout != "" {
				t.Fatal("failure emitted successful inventory")
			}
			if test.want == ExitOK {
				var output map[string]any
				if json.Unmarshal([]byte(result.stdout), &output) != nil || output["schema"] != "HarnessPreflightV1" || output["project"] != fixtureProject {
					t.Fatalf("output=%s", result.stdout)
				}
			}
		})
	}
}

type cancellingObserver struct{ started chan struct{} }

func (observer cancellingObserver) ObserveHarness(ctx context.Context, _ gcp.HarnessReadRequest) (observation.HarnessPreflight, error) {
	close(observer.started)
	select {
	case <-ctx.Done():
		return observation.HarnessPreflight{}, ctx.Err()
	case <-time.After(5 * time.Second):
		return observation.HarnessPreflight{}, errors.New("cancellation was not propagated")
	}
}

func TestPreflightPropagatesOperatorCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	observer := cancellingObserver{started: make(chan struct{})}
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- Run([]string{"test-harness", "preflight", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount}, &stdout, &stderr, Environment{Context: ctx, Getenv: func(string) string { return "" }, HomeDir: func() (string, error) { return "", nil }, Now: func() time.Time { return fixedNow }}, Providers{Observer: observer})
	}()
	select {
	case <-observer.started:
	case <-time.After(10 * time.Second):
		t.Fatal("preflight did not start")
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitPreconditionFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), "context canceled") {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("preflight ignored operator cancellation")
	}
}

func TestValidateProvisioningInputsWithoutProvider(t *testing.T) {
	original, err := os.ReadFile("testdata/manifest-disposable.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, fault := range []string{"valid", "missing network", "HA", "reserved address"} {
		t.Run(fault, func(t *testing.T) {
			var manifest map[string]any
			if err := json.Unmarshal(original, &manifest); err != nil {
				t.Fatal(err)
			}
			spec := manifest["spec"].(map[string]any)
			gcp := spec["gcp"].(map[string]any)
			gcp["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-test-example-router", "nat": "ctrldb-test-example-nat"}
			gcp["network"] = "ctrldb-test-deployment-network"
			gcp["subnet"] = "ctrldb-test-deployment-subnet"
			spec["pbm"].(map[string]any)["verification"].(map[string]any)["network"].(map[string]any)["vpc"] = "ctrldb-test-deployment-network"
			host := spec["host"].(map[string]any)
			host["serviceAccount"] = "ctrldb-test-host@example-project.iam.gserviceaccount.com"
			host["members"].([]any)[0].(map[string]any)["name"] = "ctrldb-test-deployment-1"
			host["dataDisk"].(map[string]any)["name"] = "ctrldb-test-deployment-data"
			host["privateAddress"].(map[string]any)["name"] = "ctrldb-test-deployment-address"
			spec["topology"].(map[string]any)["target"] = "single-member"
			switch fault {
			case "missing network":
				delete(gcp, "networkProvisioning")
			case "HA":
				spec["topology"].(map[string]any)["target"] = "three-member"
			case "reserved address":
				spec["host"].(map[string]any)["privateAddress"].(map[string]any)["ip"] = "10.20.0.1"
			}
			encoded, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "manifest.json")
			if err := os.WriteFile(path, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			observer := &fakeObserver{t: t}
			result := runCLI(t, Providers{Observer: observer}, fixedNow, "validate", "--manifest", path, "--provisioning", "--json")
			if observer.calls != 0 {
				t.Fatal("local validation called provider")
			}
			if fault != "valid" {
				if result.code != ExitPreconditionFailed || result.stdout != "" {
					t.Fatal("unsafe inputs accepted", result)
				}
				return
			}
			var output map[string]any
			if result.code != ExitOK || json.Unmarshal([]byte(result.stdout), &output) != nil || output["schema"] != "ProvisioningValidationV1" || output["providerVerified"] != false {
				t.Fatalf("result=%+v", result)
			}
		})
	}
}
