// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostcatalog"
	"github.com/thelostorbital/ctrldb/internal/hostinstall"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

func fixture(t *testing.T) (*os.Root, Request, []byte, time.Time) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	directory, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.Chmod(0700); err != nil {
		t.Fatal(err)
	}
	if err := directory.Close(); err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})
	payload := map[string][]byte{"ctrldb-agent": []byte("synthetic agent"), "ctrldb-run": []byte("synthetic runner")}
	ids := []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}
	for _, id := range ids {
		script, err := hostcatalog.Lookup(id)
		if err != nil {
			t.Fatal(err)
		}
		payload["scripts/"+id+".js"] = script.Bytes()
	}
	names := make([]string, 0, len(payload))
	for name := range payload {
		names = append(names, name)
	}
	sort.Strings(names)
	var catalog strings.Builder
	for _, name := range names {
		sum := sha256.Sum256(payload[name])
		_, _ = fmt.Fprintf(&catalog, "%x  %s\n", sum, name)
	}
	payload["AGENT-CHECKSUMS.txt"] = []byte(catalog.String())
	names = append(names, "AGENT-CHECKSUMS.txt")
	sort.Strings(names)
	manifest := hostinstall.Manifest{Schema: "HostReleaseV1", Version: "0.1.1-dev", Platform: "linux/amd64"}
	for _, name := range names {
		sum := sha256.Sum256(payload[name])
		mode := uint32(0640)
		if name == "ctrldb-agent" || name == "ctrldb-run" {
			mode = 0750
		}
		manifest.Files = append(manifest.Files, hostinstall.File{Name: name, SHA256: hex.EncodeToString(sum[:]), Mode: mode})
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	signature, err := ecdsa.SignASN1(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := hostinstall.Verify(pemKey, data, signature, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostinstall.InstallFirst(context.Background(), root, bundle); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	request := Request{FilesystemUUID: "12345678-1234-4567-89ab-123456789abc", OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "1234567890123456789", BootDevice: "example-boot", DataDevice: "example-data", ManifestSHA256: strings.Repeat("a", 64), PlanSHA256: strings.Repeat("b", 64), BundleSHA256: bundle.Digest(), CASHA256: strings.Repeat("c", 64), EngineSHA256: strings.Repeat("d", 64), ReplicaSet: "exampleRS", MemberDNS: "db.example.internal", Scripts: ids, ExpiresAt: now.Add(5 * time.Minute)}
	return root, request, pemKey, now
}
func acquire(t *testing.T, root *os.Root, request Request, key []byte, now time.Time) *Claim {
	t.Helper()
	claim, err := acquireOnHost(context.Background(), root, request, key, now, fixtureMetadataClient())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = claim.Close() })
	return claim
}
func TestClaimSurvivesClosureAndExpiry(t *testing.T) {
	root, request, key, now := fixture(t)
	claim := acquire(t, root, request, key, now)
	if len(claim.Digest()) != 64 {
		t.Fatal("missing durable claim identity")
	}
	if err := claim.Close(); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	request.ExpiresAt = later.Add(5 * time.Minute)
	request.OperationID = "op-fedcba9876543210"
	if _, err := acquireOnHost(context.Background(), root, request, key, later, fixtureMetadataClient()); err == nil {
		t.Fatal("closed or expired claim was taken over")
	}
	if _, err := root.Lstat(claimName); err != nil {
		t.Fatal("durable fence removed")
	}
}
func TestConcurrentClaimsAndCopiedAttemptsHaveOneWinner(t *testing.T) {
	root, request, key, now := fixture(t)
	var wg sync.WaitGroup
	claims := make(chan *Claim, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := acquireOnHost(context.Background(), root, request, key, now, fixtureMetadataClient())
			if err == nil {
				claims <- c
			}
		}()
	}
	wg.Wait()
	close(claims)
	var claim *Claim
	count := 0
	for c := range claims {
		claim = c
		count++
	}
	if count != 1 {
		t.Fatal("multiple or missing claim winners")
	}
	defer func() { _ = claim.Close() }()
	attempt, err := claim.StartStep(context.Background(), "mdb-rs-init", now)
	if err != nil {
		t.Fatal(err)
	}
	successes := make(chan bool, 2)
	for range 2 {
		wg.Add(1)
		go func(a Attempt) {
			defer wg.Done()
			_, err := a.BeginDispatch(context.Background(), now)
			successes <- err == nil
		}(attempt)
	}
	wg.Wait()
	close(successes)
	count = 0
	for success := range successes {
		if success {
			count++
		}
	}
	if count != 1 {
		t.Fatal("copied attempt dispatched more than once")
	}
	if _, err := claim.StartStep(context.Background(), "mdb-root-init", now); err == nil {
		t.Fatal("unreconciled step permitted another mutation")
	}
}
func TestInvalidRequestsCannotCreateClaim(t *testing.T) {
	for _, fault := range []string{"expired", "long expiry", "wrong bundle", "unknown script", "duplicate script", "instance overflow", "missing uuid", "zero uuid", "invalid uuid", "missing boot", "missing data", "same devices", "device path", "device too long", "missing engine", "invalid engine", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "expired":
				request.ExpiresAt = now
			case "long expiry":
				request.ExpiresAt = now.Add(hostsession.MaxDuration + time.Second)
			case "wrong bundle":
				request.BundleSHA256 = strings.Repeat("0", 64)
			case "unknown script":
				request.Scripts = []string{"mdb-user-delete"}
			case "duplicate script":
				request.Scripts = []string{"mdb-rs-init", "mdb-rs-init"}
			case "instance overflow":
				request.InstanceID = "18446744073709551616"
			case "missing uuid":
				request.FilesystemUUID = ""
			case "zero uuid":
				request.FilesystemUUID = "00000000-0000-0000-0000-000000000000"
			case "invalid uuid":
				request.FilesystemUUID = "12345678-1234-4567-89AB-123456789ABC"
			case "missing boot":
				request.BootDevice = ""
			case "missing data":
				request.DataDevice = ""
			case "same devices":
				request.DataDevice = request.BootDevice
			case "device path":
				request.DataDevice = "../example-data"
			case "device too long":
				request.DataDevice = strings.Repeat("a", 64)
			case "missing engine":
				request.EngineSHA256 = ""
			case "invalid engine":
				request.EngineSHA256 = strings.Repeat("D", 64)
			case "canceled":
				cancel()
			}
			if _, err := acquireOnHost(ctx, root, request, key, now, fixtureMetadataClient()); err == nil {
				t.Fatal("invalid request accepted")
			}
			if _, err := root.Lstat(claimName); !os.IsNotExist(err) {
				t.Fatal("invalid request wrote claim")
			}
		})
	}
}
func TestClaimAndReleaseTamperingPreventDispatch(t *testing.T) {
	for _, fault := range []string{"claim bytes", "claim inode", "script", "other binary"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			claim := acquire(t, root, request, key, now)
			attempt, err := claim.StartStep(context.Background(), "mdb-rs-init", now)
			if err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "claim bytes":
				err = root.WriteFile(claimName, []byte("tampered"), 0600)
			case "claim inode":
				data, readErr := root.ReadFile(claimName)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if err = root.Remove(claimName); err == nil {
					err = root.WriteFile(claimName, data, 0600)
				}
			case "script":
				err = root.WriteFile("bin/scripts/mdb-rs-init.js", []byte("tampered"), 0640)
			case "other binary":
				err = root.WriteFile("bin/ctrldb-agent", []byte("tampered"), 0750)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := attempt.BeginDispatch(context.Background(), now); err == nil {
				t.Fatal("tampered state dispatched")
			}
		})
	}
}
func TestScriptSuccessDoesNotReleaseOrAdvanceClaim(t *testing.T) {
	root, request, key, now := fixture(t)
	claim := acquire(t, root, request, key, now)
	attempt, err := claim.StartStep(context.Background(), "mdb-rs-init", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attempt.BeginDispatch(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"schema":"HostScriptResultV1","script":"mdb-rs-init","ok":true,"mutationAttempted":true,"outcome":"verified"}`)
	// Durable evidence remains writable after approval expiry; dispatch does not.
	if err := attempt.RecordResult(context.Background(), data, 0, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := attempt.RecordResult(context.Background(), data, 0, now.Add(time.Hour)); err == nil {
		t.Fatal("result overwritten")
	}
	if _, err := claim.StartStep(context.Background(), "mdb-root-init", now); err == nil {
		t.Fatal("script success treated as provider quiescence")
	}
	if _, err := root.Lstat(claimName); err != nil {
		t.Fatal("claim released without provider quiescence")
	}
}
func TestResultParserRejectsContradictoryOrSensitiveOutput(t *testing.T) {
	for _, raw := range []string{
		`{"schema":"HostScriptResultV1","script":"mdb-rs-init","ok":true,"mutationAttempted":true,"outcome":"verified","extra":"untrusted"}`,
		`{"schema":"HostScriptResultV1","script":"mdb-rs-init","ok":true,"ok":true,"mutationAttempted":true,"outcome":"verified"}`,
		`{"schema":"HostScriptResultV1","script":"mdb-rs-init","ok":false,"mutationAttempted":false,"outcome":"refused","reason":"password=sentinel"}`,
		`{"schema":"HostScriptResultV1","script":"mdb-root-init","ok":true,"mutationAttempted":true,"outcome":"verified"}`,
	} {
		if _, err := parseResult([]byte(raw), "mdb-rs-init", 0); err == nil {
			t.Fatal("unsafe script result accepted")
		}
	}
}

func TestExpiredOrCanceledAttemptCannotDispatchOrBeReused(t *testing.T) {
	for _, fault := range []string{"expired", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			root, request, key, now := fixture(t)
			claim := acquire(t, root, request, key, now)
			attempt, err := claim.StartStep(context.Background(), "mdb-rs-init", now)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			at := now
			if fault == "expired" {
				at = request.ExpiresAt
			} else {
				cancel()
			}
			if _, err := attempt.BeginDispatch(ctx, at); err == nil {
				t.Fatal("invalid authorization dispatched")
			}
			if _, err := attempt.BeginDispatch(context.Background(), now); err == nil {
				t.Fatal("failed dispatch attempt reused")
			}
		})
	}
}
func TestResultValidationRequiresConsistentFailureCode(t *testing.T) {
	data := []byte(`{"schema":"HostScriptResultV1","script":"mdb-rs-init","ok":false,"mutationAttempted":true,"outcome":"requires_investigation","reason":"primary_timeout"}`)
	if _, err := parseResult(data, "mdb-rs-init", 11); err != nil {
		t.Fatal(err)
	}
	if _, err := parseResult(data, "mdb-rs-init", 10); err == nil {
		t.Fatal("wrong failure code accepted")
	}
}

func TestResultReasonsMatchEmbeddedScripts(t *testing.T) {
	pattern := regexp.MustCompile(`new Refusal\(([0-9]+), "([a-z_]+)"\)`)
	for _, id := range []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"} {
		script, err := hostcatalog.Lookup(id)
		if err != nil {
			t.Fatal(err)
		}
		matches := pattern.FindAllSubmatch(script.Bytes(), -1)
		if len(matches) == 0 {
			t.Fatal("script reason catalog missing")
		}
		for _, match := range matches {
			code, err := strconv.Atoi(string(match[1]))
			if err != nil || reasonCodes[string(match[2])] != code {
				t.Fatal("script and result-reader failure contracts differ")
			}
		}
	}
}

func TestDurableAttemptAndObservationDeclareTheirScope(t *testing.T) {
	root, request, key, now := fixture(t)
	claim := acquire(t, root, request, key, now)
	attempt, err := claim.StartStep(context.Background(), "mdb-rs-init", now)
	if err != nil {
		t.Fatal(err)
	}
	data, err := root.ReadFile(attempt.RecordName())
	if err != nil {
		t.Fatal(err)
	}
	var intent map[string]any
	if err := json.Unmarshal(data, &intent); err != nil {
		t.Fatal(err)
	}
	if intent["schema"] != "HostStepAttemptV1" || intent["claimSHA256"] != claim.Digest() || intent["scriptId"] != "mdb-rs-init" {
		t.Fatal("durable attempt lacks exact operation binding")
	}
	if _, err := attempt.BeginDispatch(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	result := []byte(`{"schema":"HostScriptResultV1","script":"mdb-rs-init","ok":true,"mutationAttempted":true,"outcome":"verified"}`)
	if err := attempt.RecordResult(context.Background(), result, 0, now); err != nil {
		t.Fatal(err)
	}
	data, err = root.ReadFile("operation-" + request.OperationID + "-mdb-rs-init.result.json")
	if err != nil {
		t.Fatal(err)
	}
	var observation map[string]any
	if err := json.Unmarshal(data, &observation); err != nil {
		t.Fatal(err)
	}
	if observation["schema"] != "HostScriptObservationV1" || observation["providerQuiescenceVerified"] != false {
		t.Fatal("script result falsely implies provider quiescence")
	}
}
