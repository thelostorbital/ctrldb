// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
// Package controllerkey verifies signatures from pinned Ed25519 controller
// signers without requiring callers to obtain their private keys.
package controllerkey

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

var ErrSigner = errors.New("pinned controller signer unavailable or signature rejected")

// Leave room for the SSH-agent protocol fields within its 16 MiB message limit.
const maxMessageBytes = (16 << 20) - (1 << 10)

func PublicKey(signer crypto.Signer) (public ed25519.PublicKey, err error) {
	// A typed nil or a defective external signer must not escape the
	// controller's ordinary refusal path.
	defer func() {
		if recover() != nil {
			public, err = nil, ErrSigner
		}
	}()
	if signer == nil {
		return nil, ErrSigner
	}
	if key, ok := signer.(ed25519.PrivateKey); ok {
		if len(key) != ed25519.PrivateKeySize || !bytes.Equal(key, ed25519.NewKeyFromSeed(key.Seed())) {
			return nil, ErrSigner
		}
	}
	public, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return nil, ErrSigner
	}
	return bytes.Clone(public), nil
}

func Pin(signer crypto.Signer) (string, error) {
	public, err := PublicKey(signer)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:]), nil
}

func validPin(pin string) bool {
	raw, err := hex.DecodeString(pin)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == pin && !bytes.Equal(raw, make([]byte, sha256.Size))
}

// Sign checks the independently supplied pin and verifies the returned raw
// Ed25519 signature. Signers cannot substitute an SSH signature wrapper, a
// prehashed signature, another key, or another message.
func Sign(signer crypto.Signer, expectedPin string, message []byte) (signature []byte, err error) {
	defer func() {
		if recover() != nil {
			signature, err = nil, ErrSigner
		}
	}()
	public, err := PublicKey(signer)
	if err != nil || !validPin(expectedPin) || len(message) == 0 || len(message) > maxMessageBytes {
		return nil, ErrSigner
	}
	sum := sha256.Sum256(public)
	if hex.EncodeToString(sum[:]) != expectedPin {
		return nil, ErrSigner
	}
	message = bytes.Clone(message)
	signature, err = signer.Sign(rand.Reader, bytes.Clone(message), crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(public, message, signature) {
		return nil, ErrSigner
	}
	return bytes.Clone(signature), nil
}
