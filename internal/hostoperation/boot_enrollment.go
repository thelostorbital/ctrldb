// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"time"

	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// InspectEnrolledBoot is an operator-invoked read-only diagnostic. The key pin
// must be supplied independently through authenticated enrollment history. It
// does not install a grant, authorize startup, clear a claim, or resume work.
func InspectEnrolledBoot(ctx context.Context, root *os.Root, releaseKey []byte, version, pin string) (BootHostObservation, error) {
	fail := func() (BootHostObservation, error) { return BootHostObservation{}, errBootAuthorization }
	if ctx == nil || ctx.Err() != nil || root == nil || runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() != 0 || os.Getegid() != 0 {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	proof, records, activation, err := loadActivatedBoot(root, pin, walltime.Now())
	if err != nil || root.Name() != proof.grant.Configuration.StackDirectory || !noMaintenanceFence(root, proof.SHA256()) {
		return fail()
	}
	observed, err := proof.InspectHost(ctx, root, releaseKey, version)
	if err != nil || revalidateBootEnrollment(root, records) != nil || activation.revalidate(root) != nil || !noMaintenanceFence(root, proof.SHA256()) || ctx.Err() != nil {
		return fail()
	}
	now := walltime.Now()
	if now.Before(observed.ObservedAt) || !now.Before(observed.ValidUntil) {
		return fail()
	}
	return observed, nil
}

// Historical enrollment and admission are checked only for provenance at their
// recorded times. No historical authorization handle escapes this loader.
func loadEnrolledBoot(root *os.Root, pin string, now time.Time) (*SignedBootAuthorization, map[string]enrollmentFileRecord, error) {
	fail := func() (*SignedBootAuthorization, map[string]enrollmentFileRecord, error) {
		return nil, nil, errBootAuthorization
	}
	if root == nil || !hashPattern.MatchString(pin) || now.IsZero() || now.Location() != time.UTC || verifyVisibleBootRoot(root) != nil {
		return fail()
	}
	records := map[string]enrollmentFileRecord{}
	for _, file := range []struct {
		name  string
		limit int64
	}{
		{"controller-session.pub", 32}, {"operation-input.json", 2 << 20},
		{"controller-enrollment.intent.json", 4096}, {"controller-enrollment.result.json", 4096},
		{claimName, 64 << 10}, {"host.boot.authorization.json", 16 << 10}, {"host.boot.authorization.sig", 64},
	} {
		info, err := root.Lstat(file.name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, file.name, file.limit)
		if err != nil {
			return fail()
		}
		after, err := root.Lstat(file.name)
		if err != nil || !os.SameFile(info, after) {
			return fail()
		}
		records[file.name] = enrollmentFileRecord{raw, info}
	}
	get := func(name string) []byte { return records[name].data }
	key := get("controller-session.pub")
	sum := sha256.Sum256(key)
	if len(key) != 32 || hex.EncodeToString(sum[:]) != pin {
		return fail()
	}
	proof, err := VerifyBootAuthorization(key, get("host.boot.authorization.json"), get("host.boot.authorization.sig"), now)
	if err != nil {
		return fail()
	}
	var completed SessionEnrollmentReceipt
	if json.Unmarshal(get("controller-enrollment.result.json"), &completed) != nil || completed.RecordedAt.IsZero() || completed.RecordedAt.After(proof.grant.IssuedAt) {
		return fail()
	}
	input, err := ParseRunnerInput(get("operation-input.json"), completed.RecordedAt)
	if err != nil || input.VerifyEnrollment(get("controller-enrollment.intent.json"), get("controller-enrollment.result.json"), pin, completed.RecordedAt) != nil {
		return fail()
	}
	var claimed record
	claimBytes := get(claimName)
	if json.Unmarshal(claimBytes, &claimed) != nil {
		return fail()
	}
	canonical, err := json.Marshal(claimed)
	claimSum := sha256.Sum256(claimBytes)
	nonce, nonceErr := hex.DecodeString(claimed.Nonce)
	if err != nil || !bytes.Equal(canonical, claimBytes) || claimed.Schema != "HostOperationClaimV1" || hex.EncodeToString(claimSum[:]) != proof.grant.ClaimSHA256 || nonceErr != nil || len(nonce) != 16 || hex.EncodeToString(nonce) != claimed.Nonce || claimed.CreatedAt.Location() != time.UTC || claimed.CreatedAt.Before(completed.RecordedAt) || claimed.CreatedAt.After(proof.grant.IssuedAt) || !validRequest(claimed.Request, claimed.CreatedAt) {
		return fail()
	}
	var admission struct {
		Schema    string `json:"schema"`
		PublicKey []byte `json:"publicKey"`
		Document  []byte `json:"document"`
		Signature []byte `json:"signature"`
	}
	if json.Unmarshal(claimed.Admission, &admission) != nil || admission.Schema != "HostInitializationAdmissionEvidenceV1" || !bytes.Equal(admission.PublicKey, key) {
		return fail()
	}
	admissionBytes, err := json.Marshal(admission)
	if err != nil || !bytes.Equal(admissionBytes, claimed.Admission) {
		return fail()
	}
	original, err := VerifyAdmission(key, admission.Document, admission.Signature, claimed.CreatedAt)
	if err != nil || !original.matches(claimed.Request, claimed.CreatedAt) {
		return fail()
	}
	request := claimed.Request
	request.CASHA256 = ""
	requestBytes, err := json.Marshal(request)
	expected, expectedErr := json.Marshal(input.input.Request)
	if err != nil || expectedErr != nil || !bytes.Equal(requestBytes, expected) {
		return fail()
	}
	c, r := proof.grant.Configuration, claimed.Request
	if c.Control.Environment != input.configuration.Environment() || c.Control.Project != input.configuration.Project() {
		return fail()
	}
	if proof.grant.OperationID != r.OperationID || c.ManifestSHA256 != r.ManifestSHA256 || c.BundleSHA256 != r.BundleSHA256 || c.EngineSHA256 != r.EngineSHA256 || c.FilesystemUUID != r.FilesystemUUID || c.ReplicaSet != r.ReplicaSet || c.MemberDNS != r.MemberDNS || c.Files[5].SHA256 != r.CASHA256 || c.Resources.Project != r.Project || c.Resources.Zone != r.Zone || c.Resources.InstanceID != r.InstanceID || c.Resources.BootDisk.DeviceName != r.BootDevice || c.Resources.DataDisk.DeviceName != r.DataDevice || c.PrivateAddress != input.address.String() || c.StackDirectory != input.engine.StackDirectory() || c.DataMount != input.engine.DataMount() || c.Resources.InstanceName != input.configuration.Instance() || c.Resources.BootDisk.Name != input.configuration.Instance()+"-boot" || c.Resources.DataDisk.Name != input.configuration.DataDisk() || c.Resources.ServiceAccount != input.configuration.HostServiceAccount() || !sameBackupSchedule(c.BackupSchedule, input.configuration) {
		return fail()
	}
	if revalidateBootEnrollment(root, records) != nil {
		return fail()
	}
	return proof, records, nil
}

func revalidateBootEnrollment(root *os.Root, records map[string]enrollmentFileRecord) error {
	if root == nil || len(records) != 7 || verifyVisibleBootRoot(root) != nil {
		return errBootAuthorization
	}
	for name, saved := range records {
		current, err := root.Lstat(name)
		if err != nil || !os.SameFile(saved.identity, current) {
			return errBootAuthorization
		}
		raw, err := readEnrollmentFile(root, name, int64(len(saved.data)))
		after, statErr := root.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(saved.identity, after) || !bytes.Equal(raw, saved.data) {
			return errBootAuthorization
		}
	}
	return nil
}
