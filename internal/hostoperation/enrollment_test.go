// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func enrollmentFixture(t *testing.T) (*os.Root, []byte, []byte, string, *http.Client) {
	t.Helper()
	root, request, release, now := fixture(t)
	raw, err := os.ReadFile("../config/testdata/manifest-v1alpha1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if json.Unmarshal(doc.JSON(), &wire) != nil {
		t.Fatal("manifest fixture")
	}
	spec := wire["spec"].(map[string]any)
	spec["host"].(map[string]any)["bootDisk"].(map[string]any)["imageFamily"] = "ubuntu-2204-lts"
	spec["gcp"].(map[string]any)["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	spec["topology"].(map[string]any)["target"] = "single-member"
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	spec["pbm"].(map[string]any)["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	raw, err = json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	doc, err = config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	layout, _ := hostlayout.New("/opt/ctrldb", "/var/lib/mongodb")
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	request.CASHA256 = ""
	request.EngineSHA256 = engine.SHA256()
	request.ManifestSHA256 = cfg.Revision()
	request.BootDevice = cfg.Instance() + "-boot"
	request.DataDevice = "mongodb-data"
	request.ReplicaSet = spec["mongodb"].(map[string]any)["replicaSet"].(string)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	request.EscrowControllerKeySHA256 = pin
	request.PBMControllerKeySHA256 = pin
	input, err := json.Marshal(RunnerInput{"HostRunnerInputV1", request, doc.JSON(), "/opt/ctrldb-runtime", ""})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRunnerInput(input, now); err != nil {
		t.Fatal("fixture input invalid", err)
	}
	data, err := json.Marshal(SessionEnrollmentInput{"HostSessionEnrollmentV1", public, input})
	if err != nil {
		t.Fatal(err)
	}
	values := fixtureMetadataValues()
	values["/computeMetadata/v1/instance/disks/"] = strings.ReplaceAll(strings.ReplaceAll(values["/computeMetadata/v1/instance/disks/"], "example-boot", request.BootDevice), "example-data", request.DataDevice)
	client := &http.Client{Transport: identityTransport(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader(values[r.URL.Path]))}, nil
	})}
	return root, data, release, pin, client
}
func TestSessionEnrollmentCreatesExactInputsAndNeverOverwrites(t *testing.T) {
	root, data, release, pin, client := enrollmentFixture(t)
	receipt, err := enrollSession(context.Background(), root, data, release, "0.1.1-dev", pin, client)
	if err != nil || receipt.Schema != "HostSessionEnrollmentResultV1" {
		t.Fatal("enrollment failed", err)
	}
	var input SessionEnrollmentInput
	if json.Unmarshal(data, &input) != nil {
		t.Fatal("fixture")
	}
	for name, expected := range map[string][]byte{"controller-session.pub": input.PublicKey, "operation-input.json": input.RunnerInput} {
		file, err := root.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		info, err := file.Stat()
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("input not private", err)
		}
		actual, err := io.ReadAll(file)
		_ = file.Close()
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatal("input bytes differ", err)
		}
	}
	if _, err := enrollSession(context.Background(), root, data, release, "0.1.1-dev", pin, client); err == nil {
		t.Fatal("enrollment replay accepted")
	}
	if _, err := root.Stat(claimName); !os.IsNotExist(err) {
		t.Fatal("enrollment created execution claim", err)
	}
}
func TestSessionEnrollmentRefusesWrongPinsAndPartialState(t *testing.T) {
	for _, fault := range []string{"key pin", "version", "metadata", "wrong instance", "canceled", "prior intent", "prior key", "prior input", "prior result", "prior claim", "unknown field"} {
		t.Run(fault, func(t *testing.T) {
			root, data, release, pin, client := enrollmentFixture(t)
			version := "0.1.1-dev"
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "key pin":
				pin = strings.Repeat("0", 64)
			case "version":
				version = "0.1.2-dev"
			case "metadata":
				client = &http.Client{Transport: identityTransport(func(*http.Request) (*http.Response, error) {
					return &http.Response{StatusCode: 403, Body: io.NopCloser(strings.NewReader("denied"))}, nil
				})}
			case "wrong instance":
				original := client.Transport
				client = &http.Client{Transport: identityTransport(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path == "/computeMetadata/v1/instance/id" {
						return &http.Response{StatusCode: 200, Header: http.Header{"Metadata-Flavor": {"Google"}}, Body: io.NopCloser(strings.NewReader("999999999"))}, nil
					}
					return original.RoundTrip(r)
				})}
			case "canceled":
				cancel()
			case "prior intent", "prior key", "prior input", "prior result", "prior claim":
				name := map[string]string{"prior intent": "controller-enrollment.intent.json", "prior key": "controller-session.pub", "prior claim": claimName, "prior input": "operation-input.json", "prior result": "controller-enrollment.result.json"}[fault]
				if err := writeEnrollmentFile(root, name, []byte("original")); err != nil {
					t.Fatal(err)
				}
			case "unknown field":
				data = append([]byte(`{"unknown":true,`), data[1:]...)
			}
			before, err := os.ReadDir(root.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := enrollSession(ctx, root, data, release, version, pin, client); err == nil {
				t.Fatal("invalid enrollment accepted")
			}
			after, err := os.ReadDir(root.Name())
			if err != nil || len(before) != len(after) {
				t.Fatal("rejected enrollment changed files", err)
			}
		})
	}
}
func TestRunnerInputRejectsTamperedBindings(t *testing.T) {
	_, data, _, _, _ := enrollmentFixture(t)
	var outer SessionEnrollmentInput
	if json.Unmarshal(data, &outer) != nil {
		t.Fatal("fixture")
	}
	for _, fault := range []string{"engine", "manifest", "CA", "expiry", "runtime", "unknown"} {
		var input RunnerInput
		if json.Unmarshal(outer.RunnerInput, &input) != nil {
			t.Fatal("fixture")
		}
		switch fault {
		case "engine":
			input.Request.EngineSHA256 = strings.Repeat("a", 64)
		case "manifest":
			input.Request.ManifestSHA256 = strings.Repeat("a", 64)
		case "CA":
			input.Request.CASHA256 = strings.Repeat("a", 64)
		case "expiry":
			input.Request.ExpiresAt = time.Now().UTC().Add(-time.Minute)
		case "runtime":
			input.RuntimeDirectory = "relative"
		}
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		if fault == "unknown" {
			raw = append([]byte(`{"unknown":true,`), raw[1:]...)
		}
		if _, err := ParseRunnerInput(raw, time.Now().UTC()); err == nil {
			t.Fatal("tampered runner input accepted", fault)
		}
	}
}

func TestSessionEnrollmentConcurrentCreateHasOneWinner(t *testing.T) {
	root, data, release, pin, client := enrollmentFixture(t)
	start := make(chan struct{})
	results := make(chan error, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Go(func() {
			<-start
			_, err := enrollSession(context.Background(), root, data, release, "0.1.1-dev", pin, client)
			results <- err
		})
	}
	close(start)
	workers.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		}
	}
	if winners != 1 {
		t.Fatalf("got %d successful concurrent enrollments", winners)
	}
	if _, err := root.Stat("controller-enrollment.result.json"); err != nil {
		t.Fatal(err)
	}
	if _, err := root.Stat(claimName); !os.IsNotExist(err) {
		t.Fatal("enrollment authorized execution", err)
	}
}

func TestSessionEnrollmentCompletionBindsBothRecords(t *testing.T) {
	root, data, release, pin, client := enrollmentFixture(t)
	if _, err := enrollSession(context.Background(), root, data, release, "0.1.1-dev", pin, client); err != nil {
		t.Fatal(err)
	}
	var outer SessionEnrollmentInput
	if err := json.Unmarshal(data, &outer); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	input, err := ParseRunnerInput(outer.RunnerInput, now)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := os.ReadFile(root.Name() + "/controller-enrollment.intent.json")
	if err != nil {
		t.Fatal(err)
	}
	result, err := os.ReadFile(root.Name() + "/controller-enrollment.result.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := input.VerifyEnrollment(intent, result, pin, now); err != nil {
		t.Fatal("complete enrollment refused", err)
	}
	for _, fault := range []string{"missing intent", "missing result", "wrong key", "expired", "future", "reversed", "operation", "input", "bundle", "expiry", "schema", "unknown", "duplicate", "whitespace"} {
		t.Run(fault, func(t *testing.T) {
			a, b, key, clock := bytes.Clone(intent), bytes.Clone(result), pin, now
			var record, first SessionEnrollmentReceipt
			if json.Unmarshal(b, &record) != nil || json.Unmarshal(a, &first) != nil {
				t.Fatal("receipt fixture")
			}
			switch fault {
			case "wrong key":
				key = strings.Repeat("0", 64)
			case "expired":
				clock = input.input.Request.ExpiresAt
			case "future":
				record.RecordedAt = now.Add(time.Second)
			case "reversed":
				record.RecordedAt = first.RecordedAt.Add(-time.Nanosecond)
			case "operation":
				record.OperationID += "-other"
			case "input":
				record.InputSHA256 = strings.Repeat("0", 64)
			case "bundle":
				record.BundleSHA256 = strings.Repeat("0", 64)
			case "expiry":
				record.ExpiresAt = record.ExpiresAt.Add(time.Second)
			case "schema":
				record.Schema = first.Schema
			}
			b, err = json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "missing intent":
				a = nil
			case "missing result":
				b = nil
			case "unknown":
				b = append([]byte(`{"unknown":true,`), b[1:]...)
			case "duplicate":
				b = append([]byte(`{"schema":"HostSessionEnrollmentResultV1",`), b[1:]...)
			case "whitespace":
				b = append(b, '\n')
			}
			if err := input.VerifyEnrollment(a, b, key, clock); err == nil {
				t.Fatal("invalid completion accepted")
			}
			// The intent is independently bound, not merely checked for presence.
			if fault == "operation" || fault == "input" || fault == "bundle" || fault == "expiry" {
				record.Schema = first.Schema
				record.RecordedAt = first.RecordedAt
				a, err = json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				if err := input.VerifyEnrollment(a, result, pin, now); err == nil {
					t.Fatal("foreign intent accepted")
				}
			}
		})
	}
	if err := (ValidatedRunnerInput{}).VerifyEnrollment(intent, result, pin, now); err == nil {
		t.Fatal("zero input accepted")
	}
}
