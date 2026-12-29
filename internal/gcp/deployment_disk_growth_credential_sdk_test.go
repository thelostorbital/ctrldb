// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"golang.org/x/crypto/ssh"
)

type growthCredentialSDKFixture struct {
	Target osloginCertificateTarget
	CA     []byte
}

func growthControllerCertificateReply(t *testing.T, state *storageFactorySDKState, payload []byte) any {
	t.Helper()
	var target osloginCertificateTarget
	// One certificate admits the resize; the filesystem step gets its own
	// only after the resize (owner decision 2026-12-06).
	event := "growth-certificate"
	if slices.Contains(state.Events, "growth-certificate") {
		event = "growth-filesystem-certificate"
		if !slices.Contains(state.Events, "growth-resize") {
			t.Fatal("second growth certificate before the resize")
		}
	}
	if json.Unmarshal(payload, &target) != nil || !target.valid() || state.GrowthCredential == nil || slices.Contains(state.Events, event) {
		t.Fatal("invalid or repeated growth certificate request")
	}
	want := state.GrowthCredential.Target
	want.PublicKey = target.PublicKey
	if target != want {
		t.Fatal("foreign growth certificate target")
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(state.GrowthCredential.CA))
	if err != nil {
		t.Fatal(err)
	}
	now := state.now()
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "synthetic-growth", ValidPrincipals: []string{"operator_example_invalid"}, ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(now.Add(4 * time.Minute).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	state.Events = append(state.Events, event)
	return map[string]string{"signedSshPublicKey": string(ssh.MarshalAuthorizedKey(cert))}
}

func growthControllerCredentialSDK(t *testing.T, f growthReviewFixtureInputs, path string) ssh.Signer {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	_, ca, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	s := f.basis.source
	state.GrowthCredential = &growthCredentialSDKFixture{Target: osloginCertificateTarget{Account: s.inputs.Account, Project: s.inputs.Project, Region: s.inputs.Region, Zone: s.host.Zone, InstanceID: s.host.Instance.ID, ServiceAccount: s.inputs.ServiceAccount}, CA: ca}
	record := growthSourceJSON(t, struct {
		Schema     string `json:"schema"`
		InstanceID string `json:"instanceId"`
		Nonce      string `json:"nonce"`
		PublicKey  string `json:"publicKey"`
	}{"BootstrapHostKeyV1", s.host.Instance.ID, s.inputs.Nonce, string(ssh.MarshalAuthorizedKey(host.PublicKey()))})
	contents := string(record) + "\n"
	scriptResponse(t, state.SDK, "compute_instances_get-serial-port-output_"+s.host.Instance.ID, string(growthSourceJSON(t, bootstrapSerialWire{contents, "0", strconv.Itoa(len(contents))})), 0)
	projection := "--format=json(id,name,creationTimestamp,status)"
	scriptResponse(t, state.SDK, "compute_instances_describe_"+s.host.Instance.ID+"."+backupHash([]byte(projection)), string(growthSourceJSON(t, bootstrapInstanceWire{s.host.Instance.ID, s.host.Instance.Name, s.host.Instance.CreatedAt.Format(time.RFC3339Nano), "RUNNING"})), 0)
	if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
		t.Fatal(err)
	}
	return host
}

func TestDeploymentDiskGrowthCredentialThroughSDK(t *testing.T) {
	for _, fault := range []string{"none", "growth-certificate-uncertain"} {
		t.Run(fault, func(t *testing.T) { runGrowthCredentialSDK(t, fault) })
	}
}

func runGrowthCredentialSDK(t *testing.T, fault string) {
	t.Helper()
	f := growthReviewFixture(t)
	c, path := growthControllerStorageSDK(t, f)
	u := growthControllerCostSDK(t, f, path)
	growthControllerRecoverySDK(t, f, path)
	growthControllerProtectionSDK(t, f, path)
	growthControllerCapacitySDK(t, f, path)
	host := growthControllerCredentialSDK(t, f, path)
	if fault != "none" {
		raw, err := os.ReadFile(path)
		var state storageFactorySDKState
		if err != nil || json.Unmarshal(raw, &state) != nil {
			t.Fatal("provider state", err)
		}
		state.Fault = fault
		if err := os.WriteFile(path, growthSourceJSON(t, state), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := f.basis.source
	workload := growthSourceJSON(t, growthWorkloadInput{"DiskGrowthWorkloadInputV1", s.inputs.Account, s.inputs.Project, s.approval.Scope().OperationID, f.month, u})
	proposal, err := c.ReviewDiskGrowth(context.Background(), DiskGrowthPreviewOptions{Directory: s.directory, Account: s.inputs.Account, Project: s.inputs.Project, ApplyOperationID: s.approval.Scope().OperationID, RecoveryOperationID: f.basis.recovery.review.OperationID, OperationID: f.operation, NewSizeGiB: f.next, WorkloadJSON: workload})
	if err != nil {
		diagnoseGrowthPreview(t, c, f, u)
		t.Fatal("review", err)
	}
	digest, err := proposal.value.review.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	a, err := control.PrepareDiskGrowthApproval(proposal.JSON(), f.operation, s.inputs.Account, digest, proposal.value.review.Environment, c.clock().UTC())
	if err != nil {
		t.Fatal(err)
	}
	storage, err := openReleasedDeploymentStorage(c, a, s.directory)
	if err != nil {
		t.Fatal(err)
	}
	holder := control.BootstrapHolderV1{Account: a.Scope().Account, WorkstationID: "ws-" + strings.Repeat("3", 32), Hostname: "worker.example.invalid", PID: 4242, SessionID: strings.Repeat("1", 32)}
	owner, err := acquireReleasedDeploymentOwnership(context.Background(), storage, holder, "v0.0.0-test")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.manager.Stop(context.Background()) }()
	at := c.clock().UTC()
	until := at.Add(5 * time.Minute)
	if a.ValidUntil().Before(until) {
		until = a.ValidUntil()
	}
	j, err := prepareDiskGrowthCredentialJournal(s.directory, f.basis, a, "", at, until.Truncate(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	// The execution gate reads the cloud admission immediately before issuing.
	cloud, err := c.readDiskGrowthCloudAdmission(context.Background(), f.basis, a, proposal.CurrentForecastJSON(), proposal.IncrementForecastJSON())
	if err != nil {
		t.Fatal("cloud admission", err)
	}
	credential, err := c.issueDiskGrowthCredential(context.Background(), j, owner.binding, cloud)
	if fault == "none" && err != nil {
		t.Fatal("credential", err)
	}
	if fault == "none" && (credential.access.User != "operator_example_invalid" || !slices.Equal(credential.access.HostKey.Marshal(), host.PublicKey().Marshal()) || credential.access.Signer == nil) {
		t.Fatal("unbound credential")
	}
	for _, kind := range []string{"intent", "admission", "dispatch", "result"} {
		if len(j.records[kind].data) == 0 {
			t.Fatal("missing durable credential record", kind)
		}
	}
	var result struct{ TransportSucceeded bool }
	if json.Unmarshal(j.records["result"].data, &result) != nil {
		t.Fatal("invalid credential result")
	}
	if fault == "none" {
		if !result.TransportSucceeded || len(j.records["ready"].data) == 0 {
			t.Fatal("successful credential not ready")
		}
	} else if err == nil || credential.access.Signer != nil || result.TransportSucceeded || len(j.records["ready"].data) != 0 {
		t.Fatal("uncertain certificate admitted")
	}
	if _, err := c.issueDiskGrowthCredential(context.Background(), j, owner.binding, cloud); err == nil {
		t.Fatal("credential replay accepted")
	}
	raw, err := os.ReadFile(path)
	var state storageFactorySDKState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatal("provider state", err)
	}
	certificates := 0
	for _, event := range state.Events {
		switch event {
		case "growth-certificate":
			certificates++
		case "renew":
		default:
			t.Fatal("unexpected mutation", event)
		}
	}
	if certificates != 1 {
		t.Fatal("certificate dispatch count", certificates)
	}
}
