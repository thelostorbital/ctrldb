// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package control

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

type hostAdmissionGate struct {
	calls    int
	deny     bool
	hook     func()
	deadline *time.Time
}

func (g *hostAdmissionGate) RevalidateHostAdmission(_ context.Context, p []byte, e OwnershipEvidence) (time.Time, error) {
	g.calls++
	if len(p) == 0 || e.SHA256() == "" {
		return time.Time{}, errors.New("missing evidence")
	}
	if g.hook != nil {
		g.hook()
	}
	if g.deny {
		return time.Time{}, errors.New("current authority denied")
	}
	p[0] ^= 1 // caller must retain an independent copy
	if g.deadline != nil {
		return *g.deadline, nil
	}
	return e.ObservedAt().Add(time.Minute), nil
}
func deploymentAdmissionFixture(t *testing.T, factories ...func(ed25519.PrivateKey) crypto.Signer) (*deploymentHostAdmission, []byte, ed25519.PrivateKey, *hostAdmissionGate, *coordinatorClock) {
	t.Helper()
	return hostAdmissionFixtureMode(t, "", factories...)
}

// hostAdmissionFixtureMode builds the admission of a deployment ("") or of an
// isolated restore target (hostoperation.RestoreRehearsalMode, PITR disabled).
func hostAdmissionFixtureMode(t *testing.T, mode string, factories ...func(ed25519.PrivateKey) crypto.Signer) (*deploymentHostAdmission, []byte, ed25519.PrivateKey, *hostAdmissionGate, *coordinatorClock) {
	t.Helper()
	o, _, clock := deploymentOptions(t)
	manager, err := acquireDeploymentOwnership(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stopDeploymentManager(t, manager) })
	owner, err := bindDeploymentOwnership(context.Background(), manager, deploymentScope(o.Record), clock.Now)
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("fixture")
	}
	spec := wire["spec"].(map[string]any)
	wire["metadata"].(map[string]any)["name"] = o.Record.Environment
	spec["gcp"].(map[string]any)["project"] = o.Record.Project
	spec["gcp"].(map[string]any)["networkProvisioning"] = map[string]any{"cidr": "10.20.0.0/24", "router": "ctrldb-staging-router", "nat": "ctrldb-staging-nat"}
	spec["host"].(map[string]any)["bootDisk"].(map[string]any)["imageFamily"] = "ubuntu-2204-lts"
	spec["topology"].(map[string]any)["target"] = "single-member"
	spec["mongodb"].(map[string]any)["imageDigest"] = strings.SplitN(host.MongoImage, "@", 2)[1]
	spec["pbm"].(map[string]any)["imageDigest"] = strings.SplitN(host.PBMImage, "@", 2)[1]
	spec["host"].(map[string]any)["secretsEscrow"].(map[string]any)["secretPrefix"] = "ctrldb-" + o.Record.Environment + "-escrow-"
	spec["pbm"].(map[string]any)["backup"].(map[string]any)["parallelCollections"] = 1
	if mode == hostoperation.RestoreRehearsalMode {
		spec["pbm"].(map[string]any)["pitr"].(map[string]any)["enabled"] = false
	}
	raw, _ = json.Marshal(wire)
	doc, err = config.DecodeManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(doc)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := hostlayout.New("/opt/ctrldb", "/var/lib/mongodb")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := host.RenderEngine(layout)
	if err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(public)
	pin := hex.EncodeToString(sum[:])
	request := hostoperation.Request{OperationID: o.Record.OperationID, Project: o.Record.Project, Zone: cfg.Zone(), InstanceID: "12345", FilesystemUUID: "11111111-2222-3333-4444-555555555555", BootDevice: cfg.Instance() + "-boot", DataDevice: "mongodb-data", ManifestSHA256: cfg.Revision(), PlanSHA256: o.Record.PlanDocumentSHA256, BundleSHA256: strings.Repeat("a", 64), EngineSHA256: engine.SHA256(), ReplicaSet: spec["mongodb"].(map[string]any)["replicaSet"].(string), MemberDNS: "mongodb.example.invalid", Scripts: []string{"mdb-rs-init", "mdb-root-init", "mdb-pbm-init"}, ExpiresAt: clock.Now().Add(time.Minute).Truncate(time.Second), EscrowControllerKeySHA256: pin, PBMControllerKeySHA256: pin}
	raw, _ = json.Marshal(hostoperation.RunnerInput{Schema: "HostRunnerInputV1", Mode: mode, Request: request, Manifest: doc.JSON(), RuntimeDirectory: "/opt/ctrldb-runtime"})
	if _, err := hostoperation.ParseRunnerInput(raw, clock.Now()); err != nil {
		t.Fatalf("runner fixture invalid: %v", err)
	}
	gate := &hostAdmissionGate{}
	var signer crypto.Signer = &hostAdmissionSigner{public: public, sign: func(message []byte) ([]byte, error) { return ed25519.Sign(key, message), nil }}
	if len(factories) == 1 {
		signer = factories[0](key)
	}
	authority, err := newDeploymentHostAdmission(owner, raw, signer, fixtureStateDirectory(t), gate, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := authority.input.Prepare(context.Background(), clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = prepared.Close() }()
	finalRequest, _ := prepared.Request()
	ca, _ := prepared.CertificatePEM()
	document, _ := json.Marshal(hostoperation.PreparedPublicInitialization{Schema: "HostPreparedInitializationV1", Request: finalRequest, CertificatePEM: ca})
	clock.Advance(time.Second)
	return authority, document, key, gate, clock
}
func TestDeploymentHostAdmissionBindsActualOwnerAndPersistsExactDispatch(t *testing.T) {
	a, prepared, key, gate, clock := deploymentAdmissionFixture(t)
	document, signature, err := a.IssueAdmission(context.Background(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostoperation.VerifyAdmission(key.Public().(ed25519.PublicKey), document, signature, clock.Now()); err != nil {
		t.Fatal(err)
	}
	var admission hostoperation.InitializationAdmission
	if json.Unmarshal(document, &admission) != nil || admission.OwnershipSHA256 != a.issuedEvidence.SHA256() {
		t.Fatal("ownership evidence not signed")
	}
	clock.Advance(time.Second)
	if err := a.BeforeDispatch(context.Background(), prepared, document, signature); err != nil {
		t.Fatal(err)
	}
	ack := hostoperation.ControllerClaimAcknowledgement{Schema: "HostControllerClaimV1", ClaimSHA256: strings.Repeat("d", 64)}
	if err := a.RecordClaim(context.Background(), ack); err != nil {
		t.Fatal(err)
	}
	if gate.calls != 2 || len(a.records) != 2 {
		t.Fatal("missing fresh authority checks or records")
	}
	for name, r := range a.records {
		raw, err := readPrivateFile(filepath.Join(a.directory.path, name), 128<<10)
		if err != nil || !bytes.Equal(raw, r.data) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key))) {
			t.Fatal("invalid durable record or private key persisted")
		}
	}
	if a.RecordClaim(context.Background(), ack) == nil {
		t.Fatal("result replay accepted")
	}
}
func TestDeploymentHostAdmissionRefusesBeforeDispatchAndNeverRetries(t *testing.T) {
	for _, fault := range []string{"denied", "changed-preparation", "changed-signature", "revoked", "expired", "canceled", "existing-intent", "directory-replaced", "intent-replaced"} {
		t.Run(fault, func(t *testing.T) {
			a, p, _, gate, clock := deploymentAdmissionFixture(t)
			if fault == "denied" {
				gate.deny = true
			}
			if fault == "changed-preparation" {
				p = append(p, ' ')
			}
			document, signature, err := a.IssueAdmission(context.Background(), p)
			if fault == "denied" || fault == "changed-preparation" {
				if err == nil || document != nil || signature != nil || len(a.records) != 0 {
					t.Fatal("invalid issuer accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock.Advance(time.Second)
			switch fault {
			case "changed-signature":
				signature[0] ^= 1
			case "revoked":
				gate.deny = true
			case "expired":
				clock.Advance(OwnershipEvidenceValidity)
			case "canceled":
				cancel()
			case "existing-intent":
				if err := os.WriteFile(filepath.Join(a.directory.path, "host-admission-"+a.operation+".intent.json"), []byte("existing"), 0600); err != nil {
					t.Fatal(err)
				}
			case "directory-replaced":
				old := a.directory.path + "-old"
				if err := os.Rename(a.directory.path, old); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(old) })
				if err := os.Mkdir(a.directory.path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			err = a.BeforeDispatch(ctx, p, document, signature)
			if fault == "intent-replaced" {
				if err != nil {
					t.Fatal(err)
				}
				name := "host-admission-" + a.operation + ".intent.json"
				path := filepath.Join(a.directory.path, name)
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, a.records[name].data, 0600); err != nil {
					t.Fatal(err)
				}
				err = a.RecordClaim(ctx, hostoperation.ControllerClaimAcknowledgement{Schema: "HostControllerClaimV1", ClaimSHA256: strings.Repeat("d", 64)})
			}
			if err == nil {
				t.Fatal("invalid dispatch/result accepted")
			}
			calls := gate.calls
			if a.BeforeDispatch(context.Background(), p, document, signature) == nil || gate.calls != calls {
				t.Fatal("failed admission retried")
			}
		})
	}
}

// The provisioning authority receives no private-key bytes from this signer.
type hostAdmissionSigner struct {
	public ed25519.PublicKey
	sign   func([]byte) ([]byte, error)
}

func (s *hostAdmissionSigner) Public() crypto.PublicKey {
	return append(ed25519.PublicKey(nil), s.public...)
}
func (s *hostAdmissionSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, errors.New("unexpected signing mode")
	}
	return s.sign(message)
}

func TestHostAdmissionExternalSignerCannotOutliveAuthority(t *testing.T) {
	for _, fault := range []string{"none", "signing error", "wrong signature", "expired", "rollback", "canceled", "owner lost", "owner stopped"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var a *deploymentHostAdmission
			var clock *coordinatorClock
			calls := 0
			factory := func(key ed25519.PrivateKey) crypto.Signer {
				return &hostAdmissionSigner{public: key.Public().(ed25519.PublicKey), sign: func(message []byte) ([]byte, error) {
					calls++
					switch fault {
					case "signing error":
						return nil, errors.New("private backend diagnostic")
					case "wrong signature":
						return make([]byte, ed25519.SignatureSize), nil
					case "expired":
						clock.Advance(time.Minute)
					case "rollback":
						clock.Advance(-time.Minute)
					case "canceled":
						cancel()
					case "owner lost":
						a.owner.mu.Lock()
						a.owner.lost = true
						a.owner.mu.Unlock()
					case "owner stopped":
						if err := a.owner.manager.Stop(context.Background()); err != nil {
							return nil, err
						}
					}
					return ed25519.Sign(key, message), nil
				}}
			}
			var prepared []byte
			a, prepared, _, _, clock = deploymentAdmissionFixture(t, factory)
			document, signature, err := a.IssueAdmission(ctx, prepared)
			if calls != 1 {
				t.Fatalf("sign calls=%d", calls)
			}
			if fault == "none" {
				if err != nil || len(signature) != ed25519.SignatureSize {
					t.Fatal("external signer refused", err)
				}
				if err := a.BeforeDispatch(ctx, prepared, document, signature); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || document != nil || signature != nil || !a.lost || a.dispatched || len(a.records) != 0 || strings.Contains(err.Error(), "private backend") {
				t.Fatal("failed signing retained admission authority or leaked details")
			}
			if _, _, err := a.IssueAdmission(ctx, prepared); err == nil || calls != 1 {
				t.Fatal("failed signer retried")
			}
		})
	}
}
