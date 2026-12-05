// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package controllerkey

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const agentCallTimeout = 5 * time.Second

// AgentSigner retains a connection to one explicitly pinned, existing agent
// key. It neither generates nor imports keys, and Close does not remove them.
type AgentSigner struct {
	mu     sync.Mutex
	once   sync.Once
	ctx    context.Context
	conn   net.Conn
	signer ssh.Signer
	public ed25519.PublicKey
	closed chan struct{}
}

// OpenAgent never chooses an implicit socket or the agent's first key. The
// caller supplies an absolute local socket and the reviewed public-key hash.
func OpenAgent(ctx context.Context, socket, expectedPin string) (*AgentSigner, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(socket) || filepath.Clean(socket) != socket ||
		strings.ContainsAny(socket, "\x00\r\n") || !validPin(expectedPin) {
		return nil, ErrSigner
	}
	conn, err := (&net.Dialer{Timeout: agentCallTimeout}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, ErrSigner
	}
	s := &AgentSigner{ctx: ctx, conn: conn, closed: make(chan struct{})}
	go func() {
		select {
		case <-ctx.Done():
			_ = s.Close()
		case <-s.closed:
		}
	}()
	fail := func() (*AgentSigner, error) {
		_ = s.Close()
		return nil, ErrSigner
	}
	if s.deadline() != nil {
		return fail()
	}
	// AgentSigner serializes calls and owns connection cancellation. Expose
	// only Read/Write so the agent client uses synchronous responses rather
	// than an idle background reader that consumes a completed call's deadline.
	// Each subsequent call still sets its own bounded transport deadline.
	signers, err := agent.NewClient(struct{ io.ReadWriter }{conn}).Signers()
	if err != nil {
		return fail()
	}
	for _, signer := range signers {
		if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
			continue
		}
		parsed, err := ssh.ParsePublicKey(signer.PublicKey().Marshal())
		if err != nil || parsed.Type() != ssh.KeyAlgoED25519 {
			return fail()
		}
		key, ok := parsed.(ssh.CryptoPublicKey)
		if !ok {
			return fail()
		}
		public, ok := key.CryptoPublicKey().(ed25519.PublicKey)
		if !ok || len(public) != ed25519.PublicKeySize {
			return fail()
		}
		sum := sha256.Sum256(public)
		if hex.EncodeToString(sum[:]) != expectedPin {
			continue
		}
		if s.signer != nil {
			return fail()
		}
		s.signer, s.public = signer, bytes.Clone(public)
	}
	if s.signer == nil || ctx.Err() != nil {
		return fail()
	}
	return s, nil
}

func (s *AgentSigner) Public() crypto.PublicKey {
	if s == nil {
		return ed25519.PublicKey(nil)
	}
	return ed25519.PublicKey(bytes.Clone(s.public))
}

func (s *AgentSigner) deadline() error {
	if s == nil || s.closed == nil || s.ctx == nil || s.conn == nil {
		return ErrSigner
	}
	select {
	case <-s.closed:
		return ErrSigner
	default:
	}
	if s.ctx.Err() != nil {
		return ErrSigner
	}
	until := time.Now().Add(agentCallTimeout)
	if deadline, ok := s.ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	return s.conn.SetDeadline(until)
}

func (s *AgentSigner) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	pure := false
	switch value := opts.(type) {
	case crypto.Hash:
		pure = value == crypto.Hash(0)
	case *ed25519.Options:
		pure = value != nil && value.Hash == crypto.Hash(0) && value.Context == ""
	}
	if s == nil || !pure || len(message) == 0 || len(message) > maxMessageBytes {
		return nil, ErrSigner
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	fail := func() ([]byte, error) {
		_ = s.Close()
		return nil, ErrSigner
	}
	if s.signer == nil || s.deadline() != nil {
		return fail()
	}
	message = bytes.Clone(message)
	signature, err := s.signer.Sign(nil, bytes.Clone(message))
	if err != nil || signature == nil || signature.Format != ssh.KeyAlgoED25519 || len(signature.Rest) != 0 ||
		len(signature.Blob) != ed25519.SignatureSize || !ed25519.Verify(s.public, message, signature.Blob) ||
		s.ctx.Err() != nil {
		return fail()
	}
	select {
	case <-s.closed:
		return fail()
	default:
	}
	return bytes.Clone(signature.Blob), nil
}

func (s *AgentSigner) Close() error {
	if s == nil || s.closed == nil || s.conn == nil {
		return nil
	}
	s.once.Do(func() {
		close(s.closed)
		_ = s.conn.Close()
	})
	return nil
}
