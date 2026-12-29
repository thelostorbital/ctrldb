// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

var errReadback = errors.New("installed host release readback refused")

// InstallationVerification is a read-only observation of the original
// installation. It does not establish provider custody, database readiness,
// quiescence, approval or permission to retry installation. Field names and
// order are the controller's wire format.
type InstallationVerification struct {
	Schema          string
	ManifestSHA256  string
	PublicKeySHA256 string
	SignatureSHA256 string
	ResultSHA256    string
	Files           int
	SnapshotSHA256  string
}

// ReadInstallation checks the installed release, activation link and the
// original bootstrap intent/result below parent (the stack's parent, /opt in
// production). Digests and the trusted key come from independently verified
// release artifacts; installed files are compared, never adopted as trust.
func ReadInstallation(ctx context.Context, parent *os.Root, stack, bundleSHA256, keySHA256, signatureSHA256, resultSHA256, operation string, trustedKey []byte) (InstallationVerification, error) {
	fail := func() (InstallationVerification, error) { return InstallationVerification{}, errReadback }
	if ctx == nil || ctx.Err() != nil || parent == nil || !hostlayout.ValidStackName(stack) || !hashPattern.MatchString(bundleSHA256) || !hashPattern.MatchString(keySHA256) || !hashPattern.MatchString(signatureSHA256) || !hashPattern.MatchString(resultSHA256) || !readbackOperation(operation) || readbackDigest(trustedKey) != keySHA256 {
		return fail()
	}
	if !safeRevalidationRoot(parent) {
		return fail()
	}
	before, err := parent.Lstat(stack)
	if err != nil || !before.IsDir() || !exactPermissions(before.Mode(), 0700) {
		return fail()
	}
	root, err := parent.OpenRoot(stack)
	if err != nil {
		return fail()
	}
	defer func() { _ = root.Close() }()
	stackStatus, ok := readbackDirectory(root)
	if opened, err := root.Stat("."); !ok || err != nil || !os.SameFile(before, opened) {
		return fail()
	}
	bundle, err := Inspect(ctx, root, trustedKey)
	if err != nil || bundle.Digest() != bundleSHA256 {
		return fail()
	}
	signature, files := bundle.VerificationMetadata()
	if signature != signatureSHA256 {
		return fail()
	}
	release, err := root.OpenRoot(".release-" + bundleSHA256)
	if err != nil {
		return fail()
	}
	defer func() { _ = release.Close() }()
	releaseStatus, ok := readbackDirectory(release)
	if !ok {
		return fail()
	}
	expected, err := json.Marshal(struct{ Schema, Digest string }{"HostInstallationV1", bundleSHA256})
	installation, readErr := readRegular(release, "INSTALLATION.json", 1024, 0640)
	if err != nil || readErr != nil || !bytes.Equal(installation, expected) {
		return fail()
	}
	scripts, err := release.Lstat("scripts")
	if err != nil || !scripts.IsDir() || !exactPermissions(scripts.Mode(), 0700) {
		return fail()
	}
	result, err := readRegular(parent, ".ctrldb-"+operation+".result.json", 8192, 0600)
	if err != nil || readbackDigest(result) != resultSHA256 {
		return fail()
	}
	rawIntent, err := readRegular(parent, ".ctrldb-"+operation+".intent.json", 8192, 0600)
	var intent struct {
		State     string `json:"state"`
		Operation string `json:"operation"`
		Stack     string `json:"stack"`
		Digest    string `json:"digest"`
		Created   bool   `json:"stackCreated"`
	}
	if err != nil || json.Unmarshal(rawIntent, &intent) != nil || intent.State != "intent" || intent.Operation != operation || intent.Digest != bundleSHA256 || intent.Stack != stack || intent.Created {
		return fail()
	}
	after, err := parent.Lstat(stack)
	finalStatus, finalOK := readbackDirectory(root)
	if err != nil || !os.SameFile(before, after) || !finalOK || finalStatus != stackStatus || ctx.Err() != nil {
		return fail()
	}
	// The snapshot digest binds the observed directory identities and payload
	// hashes. It is evidence of this observation, not an atomic filesystem copy.
	type entry struct {
		Name   string
		SHA256 string
	}
	snapshot := struct {
		Stack, Release   hostfs.Status
		Manifest, Result string
		Intent           string
		Payload          []entry
	}{stackStatus, releaseStatus, bundleSHA256, resultSHA256, readbackDigest(rawIntent), nil}
	for _, name := range bundle.names() {
		digest, err := bundle.PayloadSHA256(name)
		if err != nil {
			return fail()
		}
		snapshot.Payload = append(snapshot.Payload, entry{name, digest})
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		return fail()
	}
	return InstallationVerification{"HostInstallationVerificationV1", bundleSHA256, keySHA256, signatureSHA256, resultSHA256, files, readbackDigest(encoded)}, nil
}

func readbackDirectory(root *os.Root) (hostfs.Status, bool) {
	directory, err := root.Open(".")
	if err != nil {
		return hostfs.Status{}, false
	}
	defer func() { _ = directory.Close() }()
	info, err := directory.Stat()
	status, statusErr := hostfs.Observe(directory)
	if err != nil || statusErr != nil || !info.IsDir() || !exactPermissions(info.Mode(), 0700) || status.UID != uint32(os.Geteuid()) {
		return hostfs.Status{}, false
	}
	return status, true
}

func readbackOperation(operation string) bool {
	if len(operation) != 19 || operation[:3] != "op-" {
		return false
	}
	for _, c := range operation[3:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func readbackDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
