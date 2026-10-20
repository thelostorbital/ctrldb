// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package controllerkey

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"strings"
	"testing"
)

type substitutedSigner struct {
	public ed25519.PublicKey
	key    ed25519.PrivateKey
	change bool
	panics bool
	calls  int
}

func (s *substitutedSigner) Public() crypto.PublicKey { return s.public }
func (s *substitutedSigner) Sign(_ io.Reader, message []byte, _ crypto.SignerOpts) ([]byte, error) {
	s.calls++
	if s.panics {
		panic("defective test signer")
	}
	if s.change {
		message[0] ^= 1
	}
	return ed25519.Sign(s.key, message), nil
}

func TestPinnedSignaturesRejectSubstitution(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	pin, err := Pin(key)
	if err != nil {
		t.Fatal(err)
	}
	message := []byte("controller-domain\x00canonical reviewed request")
	sig, err := Sign(key, pin, message)
	if err != nil || !ed25519.Verify(public, message, sig) {
		t.Fatal("valid pinned signature refused", err)
	}
	copyKey, _ := PublicKey(key)
	copyKey[0] ^= 1
	if got, _ := Pin(key); got != pin {
		t.Fatal("public key escaped by reference")
	}
	for _, signer := range []*substitutedSigner{
		{public: public, key: other},
		{public: public, key: key, change: true},
		{public: public, key: key, panics: true},
	} {
		before := bytes.Clone(message)
		if sig, err := Sign(signer, pin, message); err == nil || len(sig) != 0 || !bytes.Equal(message, before) {
			t.Fatal("substituted signature accepted or caller message changed")
		}
	}
	counted := &substitutedSigner{public: public, key: key}
	for _, bad := range []string{"", "A" + pin[1:], strings.Repeat("0", 64), strings.Repeat("1", 64)} {
		if _, err := Sign(counted, bad, message); err == nil || counted.calls != 0 {
			t.Fatal("unapproved key reached signing")
		}
	}
}

func TestMalformedControllerKeysRefuseWithoutPanic(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	corrupt := bytes.Clone(key)
	corrupt[63] ^= 1
	var absent *substitutedSigner
	for _, signer := range []crypto.Signer{nil, absent, ed25519.PrivateKey(nil), ed25519.PrivateKey{1},
		ed25519.PrivateKey(corrupt), &AgentSigner{}} {
		if _, err := PublicKey(signer); err == nil {
			t.Fatal("malformed controller key accepted")
		}
	}
	if _, err := (&AgentSigner{}).Sign(nil, []byte("x"), crypto.Hash(0)); err == nil {
		t.Fatal("zero agent signer admitted")
	}
}
