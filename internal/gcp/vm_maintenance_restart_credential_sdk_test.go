// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
	"golang.org/x/crypto/ssh"
)

func TestOriginalVMRestartWithFreshCredentialsThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "credentials-none-release")
}

func TestOriginalVMRestartRetainsOwnerOnUncertainRecoveryCredentialThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "credentials-maintenance-recovery-certificate-uncertain-release")
}

func TestOriginalVMRestartRetainsOwnerOnCredentialJournalDriftThroughSDK(t *testing.T) {
	runMaintenancePreviewSDK(t, 1, true, "credentials-maintenance-credential-tamper-release")
}

func tamperMaintenanceCredentialJournal(t *testing.T, directory string) bool {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "-host.restart-completed.json") {
			continue
		}
		path := filepath.Join(directory, strings.TrimSuffix(entry.Name(), "-host.restart-completed.json")+"-recovery-credential.ready.json")
		raw, err := os.ReadFile(path)
		if err != nil || os.WriteFile(path, append(raw, '\n'), 0600) != nil {
			t.Fatal("could not inject credential journal drift", err)
		}
		return true
	}
	return false
}

func TestOriginalVMRestartCredentialLifecycleRejectsMissingAuthority(t *testing.T) {
	for _, c := range []*ReadClient{nil, {}, {clock: time.Now, boundary: &processBoundary{}}} {
		if result, err := c.RestartOriginalVMWithCredentials(context.Background(), OriginalVMRestartCredentialOptions{}); err == nil || result.Released || len(result.Completion) != 0 {
			t.Fatal("missing credential lifecycle authority admitted")
		}
	}
}

func maintenanceCertificateSDKReply(t *testing.T, s *storageFactorySDKState, payload []byte) any {
	t.Helper()
	var target osloginCertificateTarget
	if json.Unmarshal(payload, &target) != nil || !target.valid() || s.GrowthCredential == nil {
		t.Fatal("invalid maintenance certificate request")
	}
	want := s.GrowthCredential.Target
	want.PublicKey = target.PublicKey
	if target != want {
		t.Fatal("foreign certificate target")
	}
	bucket, _ := s.Lock["bucket"].(string)
	object, _ := s.Lock["name"].(string)
	generation, _ := s.Lock["generation"].(string)
	pinned := objectURL(bucket, object) + "#" + generation
	raw, err := os.ReadFile(filepath.Join(s.SDK, "responses", "storage_cat_"+strings.ReplaceAll(pinned, "/", "_")))
	held, parseErr := control.ParseLockRecordV2(raw)
	if err != nil || parseErr != nil || held.State != control.LockStateHeld {
		t.Fatal("certificate without original live owner", err, parseErr)
	}
	recovery := slices.Contains(s.Events, "maintenance-initial-certificate")
	phase, prefix := "maintenance-initial", "-credential"
	if recovery {
		if !slices.Contains(s.Events, "maintenance-start") || slices.Contains(s.Events, "maintenance-recovery-certificate") {
			t.Fatal("recovery certificate reordered or repeated")
		}
		phase, prefix = "maintenance-recovery", "-recovery-credential"
	} else if slices.Contains(s.Events, "maintenance-stop") {
		t.Fatal("initial credential after stop")
	}
	journal := filepath.Join(s.MaintenanceDirectory, "deployment-vm-maintenance-"+held.OperationID+prefix)
	for _, kind := range []string{"intent", "admission", "dispatch"} {
		raw, err := os.ReadFile(journal + "." + kind + ".json")
		if err != nil || !json.Valid(raw) {
			t.Fatal("certificate lacks durable admission", kind, err)
		}
	}
	if recovery {
		raw, err := os.ReadFile(filepath.Join(s.MaintenanceDirectory, "deployment-vm-maintenance-"+held.OperationID+"-host.recovery-phase.json"))
		if err != nil || !json.Valid(raw) {
			t.Fatal("recovery issuance before verified handoff", err)
		}
	}
	digest := backupHash([]byte(target.PublicKey))
	if slices.Contains(s.MaintenanceCertificateKeys, digest) {
		t.Fatal("reused credential key")
	}
	s.MaintenanceCertificateKeys = append(s.MaintenanceCertificateKeys, digest)
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(target.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(ed25519.PrivateKey(s.GrowthCredential.CA))
	if err != nil {
		t.Fatal(err)
	}
	now := s.now()
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: phase, ValidPrincipals: []string{"operator_example_invalid"}, ValidAfter: uint64(now.Add(-time.Second).Unix()), ValidBefore: uint64(now.Add(4 * time.Minute).Unix())}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	s.Events = append(s.Events, phase+"-certificate")
	return map[string]string{"signedSshPublicKey": string(ssh.MarshalAuthorizedKey(cert))}
}

func assertMaintenanceCredentialLifecycle(t *testing.T, s *storageFactorySDKState, directory, operation string, uncertain bool) {
	t.Helper()
	events := []string{"maintenance-initial-certificate", "maintenance-stop", "maintenance-start", "maintenance-recovery-certificate"}
	last := -1
	for _, event := range events {
		index := slices.Index(s.Events, event)
		count := 0
		for _, actual := range s.Events {
			if actual == event {
				count++
			}
		}
		if count != 1 || index <= last {
			t.Fatal("credential/power effect order", event, count, index, last)
		}
		last = index
	}
	if len(s.MaintenanceCertificateKeys) != 2 || s.MaintenanceCertificateKeys[0] == s.MaintenanceCertificateKeys[1] {
		t.Fatal("credentials did not rotate")
	}
	for index, prefix := range []string{"-credential", "-recovery-credential"} {
		base := filepath.Join(directory, "deployment-vm-maintenance-"+operation+prefix)
		raw, err := os.ReadFile(base + ".result.json")
		var result struct{ TransportSucceeded bool }
		if err != nil || json.Unmarshal(raw, &result) != nil || result.TransportSucceeded == (uncertain && index == 1) {
			t.Fatal("credential result evidence", index, err)
		}
		if uncertain && index == 1 {
			if _, err := os.Lstat(base + ".ready.json"); !os.IsNotExist(err) {
				t.Fatal("uncertain credential marked ready")
			}
		} else {
			raw, err := os.ReadFile(base + ".ready.json")
			var ready struct{ CompletedAt, ValidUntil time.Time }
			if err != nil || json.Unmarshal(raw, &ready) != nil || ready.ValidUntil.Sub(ready.CompletedAt) > 5*time.Minute {
				t.Fatal("invalid credential ready evidence", err)
			}
		}
	}
	if uncertain {
		prefix := filepath.Join(directory, "deployment-vm-maintenance-"+operation+"-host-resume.intent.json")
		if _, err := os.Lstat(prefix); !os.IsNotExist(err) {
			t.Fatal("uncertain credential reached resume transport")
		}
	} else {
		for _, phase := range []string{"-host", "-host-resume"} {
			raw, err := os.ReadFile(filepath.Join(directory, "deployment-vm-maintenance-"+operation+phase+".credential-admission.json"))
			var record struct{ Schema, JournalSHA256 string }
			if err != nil || json.Unmarshal(raw, &record) != nil || !maintenanceNonzeroHash(record.JournalSHA256) {
				t.Fatal("transport lacks credential journal binding", phase, err)
			}
		}
	}
}
