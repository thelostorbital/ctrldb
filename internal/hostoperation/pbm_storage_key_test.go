// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestStoragePermitRequiresOriginalPinnedControllerKey(t *testing.T) {
	pub, key, permit, now := storagePermitFixture(t)
	raw, signature := signStoragePermit(t, key, permit)
	verifier, err := VerifyPBMStoragePermit(pub, raw, signature, now)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	pin := hex.EncodeToString(sum[:])
	if !verifier.matchesControllerKey(pin) {
		t.Fatal("verified original key rejected")
	}
	for _, candidate := range []string{"", "bad", strings.Repeat("f", 64), strings.ToUpper(pin)} {
		if verifier.matchesControllerKey(candidate) {
			t.Fatal("different or absent controller key accepted")
		}
	}
	if (&SignedPBMStorageProtection{}).matchesControllerKey(pin) {
		t.Fatal("unverified permit accepted")
	}
	var empty *SignedPBMStorageProtection
	if empty.matchesControllerKey(pin) {
		t.Fatal("nil permit accepted")
	}
}

func TestClaimPersistsControllerKeyAndRejectsItsReplacement(t *testing.T) {
	root, request, key, now := fixture(t)
	request.PBMControllerKeySHA256 = strings.Repeat("e", 64)
	if !validRequest(request, now) {
		t.Fatal("valid pin refused")
	}
	for _, invalid := range []string{"key", strings.Repeat("E", 64), strings.Repeat("a", 63)} {
		candidate := request
		candidate.PBMControllerKeySHA256 = invalid
		if validRequest(candidate, now) {
			t.Fatal("malformed controller pin admitted")
		}
	}
	claim := acquire(t, root, request, key, now)
	raw, err := root.ReadFile(claimName)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"pbmControllerKeySHA256":"`+request.PBMControllerKeySHA256+`"`)) {
		t.Fatal("pin omitted from durable claim")
	}
	changed := bytes.Replace(raw, []byte(request.PBMControllerKeySHA256), []byte(strings.Repeat("f", 64)), 1)
	if err := root.WriteFile(claimName, changed, os.FileMode(0600)); err != nil {
		t.Fatal(err)
	}
	if claim.checkOwnership(context.Background()) == nil {
		t.Fatal("controller key changed beneath original claim")
	}
}
