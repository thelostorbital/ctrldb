// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/control"
	"github.com/thelostorbital/ctrldb/internal/hosttransport"
	"github.com/thelostorbital/ctrldb/internal/observation"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"golang.org/x/crypto/ssh"
)

// A completed apply through the composite, then the public restore review and
// the approved rehearsal on an isolated target: creation, host preparation,
// both verified restores, deletion of every temporary resource and the lock
// release. Each stage reached is logged, so a refusal names where it stopped.
func TestRestoreRehearsalAfterCompletedApplyThroughSDK(t *testing.T) {
	t.Setenv("CTRLDB_TEST_FIXTURE_TIME", time.Now().UTC().Format(time.RFC3339Nano))
	runApprovedStorageFactoryWithApply(t, deploymentHostArtifacts(t), []string{"network-instance-access-install-volume-enroll"}, func(t *testing.T, f deploymentApplySDKFixture) {
		result, _, err := runPublicApplyHostFixture(t, f, applyActivatedPeer(f.State.SDK), func() { seedApplyEscrowReadiness(t, f); seedApplyCompletion(t, f) })
		if err != nil || result.Completion == nil {
			t.Fatal("completed apply", err)
		}
		ctx := context.Background()
		c := f.Client
		// Provider inventory reads the completed-apply composite does not model
		// are answered by the SDK fixture's scripted inventory.
		value, ok := compositeFakes.Load(f.Path)
		if !ok {
			t.Fatal("composite fake")
		}
		inventory := &gcloudEmulation{t: t, config: f.State.SDK}
		inventory.register()
		c.googleIdentity.base = &restoreInventoryRouter{composite: value.(*compositeGoogleFake), inventory: inventory, base: c.googleIdentity.base}
		// The host's backups in the home bucket, in front of the composite.
		source, err := readRestoreSource(f.Options.Directory, result.Completion.OperationID)
		if err != nil {
			t.Fatal("restore source", err)
		}
		backups := &restoreReviewProvider{next: c.googleIdentity.base, bucket: source.source.Bucket, prefix: source.source.Prefix + "/", content: map[string][]byte{}}
		_, baseLastWrite, _ := addRestoreReviewBackups(backups, source.source.Prefix, c.clock().UTC())
		c.googleIdentity.base = backups
		operation := "op-" + strings.Repeat("7", 16)
		// The review's provider inventory for the derived isolated target.
		var wire struct {
			Manifest     json.RawMessage
			PricingShape observation.MachineType
		}
		var manifest struct {
			Spec struct {
				GCP struct {
					Subnet              string `json:"subnet"`
					NetworkProvisioning struct {
						CIDR string `json:"cidr"`
					} `json:"networkProvisioning"`
				} `json:"gcp"`
				PBM struct {
					Verification struct {
						Network struct {
							Subnet string `json:"subnet"`
							CIDR   string `json:"cidr"`
						} `json:"network"`
					} `json:"verification"`
				} `json:"pbm"`
			} `json:"spec"`
		}
		if json.Unmarshal(f.Plan.JSON(), &wire) != nil || json.Unmarshal(wire.Manifest, &manifest) != nil {
			t.Fatal("plan manifest")
		}
		document, err := config.DecodeManifest(wire.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		configuration, err := config.ProvisioningConfigurationFromManifest(document)
		if err != nil {
			t.Fatal(err)
		}
		target, err := provision.DeriveRestoreTarget(configuration, operation)
		if err != nil {
			t.Fatal(err)
		}
		// The isolated target's own resources, in front of the backups.
		targetProvider := &restoreTargetProvider{t: t, next: backups, state: f.Path, project: configuration.Project(), home: backups, bucket: target.Bucket, account: f.Options.Approval.Scope().Account, sdk: f.State.SDK, loginCA: f.State.Installation.LoginCA}
		// Apply's network and subnets, which the target names by ID.
		resources, _, err := readTeardownRecords(f.Options.Directory, result.Completion.OperationID, false)
		if err != nil {
			t.Fatal("apply inventory", err)
		}
		targetProvider.names = map[string]string{}
		for _, r := range resources {
			switch r.Kind {
			case "compute-network":
				targetProvider.names["networks/"+r.ID] = r.Name
			case "compute-subnetwork":
				targetProvider.names["subnetworks/"+r.ID] = r.Name
			}
		}
		c.googleIdentity.base = targetProvider
		t.Log("restore target address", target.Configuration.PrivateAddress(), "subnet", target.Subnet, target.Configuration.Subnet())
		// The prerequisite identities (application and backup policy) exist
		// before planning: the operator provides them, so the provider lists
		// them beside apply's own.
		applications, err := provision.PrerequisiteServiceAccounts(configuration)
		if err != nil {
			t.Fatal(err)
		}
		unlock, err := lockStorageFactoryState(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		state, err := readStorageFactoryState(f.Path)
		if err != nil {
			unlock()
			t.Fatal(err)
		}
		for i, email := range applications {
			listed := false
			for _, identity := range state.Identities {
				listed = listed || identity.Email == email
			}
			if !listed {
				state.Identities["application-"+email] = provisionedIdentityWire{IAMServiceAccountObservation: IAMServiceAccountObservation{Email: email, Name: "projects/" + configuration.Project() + "/serviceAccounts/" + email, ProjectID: configuration.Project(), UniqueID: fmt.Sprintf("2%020d", i), Etag: "MDEwMjE5MjA="}}
			}
		}
		raw, err := json.Marshal(state)
		if err != nil || os.WriteFile(f.Path, raw, 0600) != nil {
			unlock()
			t.Fatal("provider state", err)
		}
		unlock()
		g, v := manifest.Spec.GCP, manifest.Spec.PBM.Verification.Network
		scriptRestoreReviewInventory(t, f.State.SDK, target.Configuration, wire.PricingShape, g.Subnet, g.NetworkProvisioning.CIDR, v.Subnet, v.CIDR)
		encoded, summary, err := c.ReviewRestoreRehearsal(ctx, RestoreReviewOptions{Directory: f.Options.Directory, ApplyOperationID: result.Completion.OperationID, OperationID: operation})
		if err != nil {
			t.Fatal("restore review", err)
		}
		review, err := provision.ParseRestoreReview(encoded)
		if err != nil {
			t.Fatal("restore review", err)
		}
		// The reviewed boot image, as Compute Engine records it on the disk.
		_, reviewedPlan, err := review.Target()
		if err != nil {
			t.Fatal(err)
		}
		requests, err := restoreTargetRequests(reviewedPlan, review.CreatedAt)
		if err != nil || requests.boot.ExpectedImage == nil {
			t.Fatal("reviewed boot image", err)
		}
		var bootBody struct {
			SourceImage string `json:"sourceImage"`
		}
		if json.Unmarshal(requests.boot.Body, &bootBody) != nil || bootBody.SourceImage == "" {
			t.Fatal("reviewed boot source image")
		}
		targetProvider.images = map[string]string{bootBody.SourceImage: requests.boot.ExpectedImage.ID}
		approval, err := control.PrepareRestoreApproval(encoded, operation, review.Account, summary.ReviewSHA256, review.Environment, c.clock().UTC())
		if err != nil {
			t.Fatal("restore approval", err)
		}
		// The lock fixture admits the rehearsal's release of its own lock.
		unlockRelease, err := lockStorageFactoryState(f.Path)
		if err != nil {
			t.Fatal(err)
		}
		releaseState, err := readStorageFactoryState(f.Path)
		if err == nil {
			releaseState.RestoreRelease = &teardownSDKFixture{Operation: operation}
			raw, marshalErr := json.Marshal(releaseState)
			if marshalErr != nil || os.WriteFile(f.Path, raw, 0600) != nil {
				err = errors.New("provider state write")
			}
		}
		unlockRelease()
		if err != nil {
			t.Fatal(err)
		}
		// Each provider request of the rehearsal, with its answer status.
		t.Setenv("CTRLDB_COMPOSITE_FAKE_LOG", "1")
		// The target VM's host, served once the rehearsal prepares it.
		inputs, err := reviewedPlan.HostBootstrap(review.CreatedAt)
		if err != nil {
			t.Fatal(err)
		}
		var waitHost func() error
		started := time.Now()
		rehearsal, err := c.RehearseRestore(ctx, RestoreRehearsalOptions{
			Approval: approval, Directory: f.Options.Directory, Holder: f.Options.Holder, Version: f.Options.Version,
			Executable: f.Options.Executable, Archive: f.Options.Archive, Key: f.Options.Key, Runtime: f.Options.Runtime,
			Progress: func(stage string) {
				t.Log("restore stage:", stage, time.Since(started).Round(time.Second))
				if stage == "target host installation" && waitHost == nil {
					vm := targetProvider.vmNamed(inputs.Instance)
					if vm == nil {
						t.Fatal("restore target VM missing")
					}
					waitHost = startRestoreTargetHost(t, f, targetProvider, inputs, vm, restoreHostPeer(baseLastWrite))
				}
			},
		})
		for _, r := range rehearsal.Restores {
			t.Log("restored", r.Kind, r.Backup.Name, r.Canaries.Count, r.RecoverySecs)
		}
		for _, o := range rehearsal.Cleanup {
			t.Log("cleanup", o.State, o.Kind, o.Name)
		}
		t.Log("restore target changes:", targetProvider.changes)
		if waitHost != nil {
			t.Log("restore target host:", waitHost())
		}
		if err != nil || !rehearsal.Released || len(rehearsal.Restores) != 2 {
			t.Fatal("restore rehearsal", err, "released:", rehearsal.Released, "restores:", len(rehearsal.Restores))
		}
	})
}

// restoreInventoryRouter sends a read that the completed-apply composite does
// not model, and the gcloud emulation does, to the emulation's scripted
// answers; everything else goes to the composite.
type restoreInventoryRouter struct {
	composite *compositeGoogleFake
	inventory *gcloudEmulation
	base      http.RoundTripper
}

func (p *restoreInventoryRouter) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodGet && !p.composite.handles(r) && p.inventory.handles(r) {
		return p.inventory.RoundTrip(r)
	}
	return p.base.RoundTrip(r)
}

// handles reports whether the composite models r's method, host and path.
func (f *compositeGoogleFake) handles(r *http.Request) bool {
	for _, h := range f.handlers {
		if h.method == r.Method && h.host.MatchString(r.URL.Host) && h.path.MatchString(r.URL.Path) {
			return true
		}
	}
	return false
}

// handles reports whether the emulation has a route for r.
func (e *gcloudEmulation) handles(r *http.Request) bool {
	for _, route := range e.routes {
		if route.method == r.Method && route.host.MatchString(r.URL.Host) && route.path.MatchString(r.URL.Path) {
			return true
		}
	}
	return false
}

// startRestoreTargetHost serves the isolated target VM's host: it publishes
// the VM's first-boot host key as the provider would, points the IAP fixture
// at a loopback SSH server for that VM, and serves installation, volume,
// runtime and enrollment before handing the session to peer. It returns a
// wait for the host's end.
func startRestoreTargetHost(t *testing.T, f deploymentApplySDKFixture, provider *restoreTargetProvider, inputs provision.HostBootstrapInputs, vm map[string]any, peer deploymentApplySessionPeer) func() error {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(f.State.Installation.LoginCA))
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{PublicKeyCallback: func(metadata ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		cert, ok := key.(*ssh.Certificate)
		if !ok || metadata.User() != "operator_example_invalid" || !bytes.Equal(cert.SignatureKey.Marshal(), ca.PublicKey().Marshal()) {
			return nil, errors.New("fixture rejected login")
		}
		checker := ssh.CertChecker{}
		if err := checker.CheckCert(metadata.User(), cert); err != nil {
			return nil, err
		}
		// The target reads no control object.
		return &ssh.Permissions{Extensions: map[string]string{"control-read": "none"}}, nil
	}}
	server.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	iap, _ := json.Marshal(hostInstallIAPFixture{listener.Addr().String(), inputs.Instance})
	if err := os.WriteFile(filepath.Join(f.State.SDK, "host-install-iap.json"), iap, 0600); err != nil {
		t.Fatal(err)
	}
	id, created := fmt.Sprint(vm["id"]), fmt.Sprint(vm["creationTimestamp"])
	record, _ := json.Marshal(struct {
		Schema     string `json:"schema"`
		InstanceID string `json:"instanceId"`
		Nonce      string `json:"nonce"`
		PublicKey  string `json:"publicKey"`
	}{"BootstrapHostKeyV1", id, inputs.Nonce, string(ssh.MarshalAuthorizedKey(host.PublicKey()))})
	contents := string(record) + "\n"
	serial, _ := json.Marshal(bootstrapSerialWire{contents, "0", strconv.Itoa(len(contents))})
	scriptResponse(t, f.State.SDK, "compute_instances_get-serial-port-output_"+id, string(serial), 0)
	provider.publishSerial(id, contents)
	instance, _ := json.Marshal(bootstrapInstanceWire{id, inputs.Instance, created, "RUNNING"})
	scriptResponse(t, f.State.SDK, "compute_instances_describe_"+id+"."+backupHash([]byte("--format=json(id,name,creationTimestamp,status)")), string(instance), 0)
	nic, _ := vm["networkInterfaces"].([]any)[0].(map[string]any)
	guest := hosttransport.GuestIdentity{Schema: "HostGuestIdentityV1", Project: inputs.Project, Zone: "projects/12345/zones/" + inputs.Zone, InstanceID: id, Instance: inputs.Instance,
		Hostname: inputs.Instance + "." + inputs.Zone + ".c." + inputs.Project + ".internal", PrivateAddress: fmt.Sprint(nic["networkIP"])}
	state, err := readStorageFactoryState(f.Path)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- servePublicApplyHost(listener, server, state.Installation, guest, peer) }()
	return func() error {
		_ = listener.Close()
		select {
		case err := <-served:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("restore target host did not finish")
		}
	}
}

// vmNamed returns the target VM this provider created with the given name.
func (p *restoreTargetProvider) vmNamed(name string) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	for path, resource := range p.compute {
		if strings.Contains(path, "/instances/") && resource["name"] == name {
			return resource
		}
	}
	return nil
}

// restoreReleaseCheck admits a restore rehearsal's release only once and only
// as the exact released record of its own held lock.
func restoreReleaseCheck(t *testing.T, s *storageFactorySDKState, r sdkDeploymentLockInsertTarget, record control.LockRecordV2) {
	t.Helper()
	if slices.Contains(s.Events, "restore-release") {
		t.Fatal("repeated restore release")
	}
	pinned := objectURL(r.Bucket, r.Object) + "#" + strconv.FormatUint(r.ExpectedGeneration, 10)
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld || held.OperationID != s.RestoreRelease.Operation {
		t.Fatal("restore released something other than its own held lock")
	}
	expected, err := control.ReleasedLockRecordV2(held, record.CLIVersion)
	if err != nil || expected.RecordSHA256 != record.RecordSHA256 {
		t.Fatal("foreign restore release")
	}
}
