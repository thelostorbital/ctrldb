// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package controllerkey

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// The test agent stores generated keys only in memory. No user agent is read.
func serveTestAgent(t *testing.T, backend agent.Agent) string {
	t.Helper()
	directory, err := os.MkdirTemp("/tmp", "ctrldb-controller-agent-")
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		_ = os.RemoveAll(directory)
		t.Fatal(err)
	}
	var mu sync.Mutex
	var connections []net.Conn
	var workers sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			connections = append(connections, conn)
			mu.Unlock()
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { _ = conn.Close() }()
				_ = agent.ServeAgent(backend, conn)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		mu.Lock()
		for _, conn := range connections {
			_ = conn.Close()
		}
		mu.Unlock()
		workers.Wait()
		_ = os.RemoveAll(directory)
	})
	return socket
}

func TestAgentCustodySurvivesSeparateClientSessions(t *testing.T) {
	keyring := agent.NewKeyring()
	var selected ed25519.PrivateKey
	for range 2 {
		_, key, _ := ed25519.GenerateKey(rand.Reader)
		if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
			t.Fatal(err)
		}
		selected = key
	}
	pin, _ := Pin(selected)
	socket := serveTestAgent(t, keyring)
	message := []byte("controller-domain\x00reviewed request")
	for range 2 {
		signer, err := OpenAgent(context.Background(), socket, pin)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(signer, pin, message)
		if err != nil || !ed25519.Verify(selected.Public().(ed25519.PublicKey), message, sig) {
			t.Fatal("agent selected wrong key", err)
		}
		_ = signer.Close()
		if _, err := Sign(signer, pin, message); err == nil {
			t.Fatal("closed connection reused")
		}
	}
	if signer, err := OpenAgent(context.Background(), socket, strings.Repeat("1", 64)); err == nil || signer != nil {
		t.Fatal("missing pinned key fell back to another agent key")
	}
	keys, err := keyring.List()
	if err != nil || len(keys) != 2 {
		t.Fatal("client changed retained agent keys", err)
	}
}

func TestAgentSignsAfterIdleBeyondCallDeadline(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	pin, _ := Pin(key)
	signer, err := OpenAgent(context.Background(), serveTestAgent(t, keyring), pin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Close() }()
	for range 2 {
		// Provisioning and later protection checks can leave the signer idle
		// beyond an individual agent call's timeout.
		time.Sleep(agentCallTimeout + 100*time.Millisecond)
		message := []byte("local idle-signing regression challenge")
		sig, err := Sign(signer, pin, message)
		if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), message, sig) {
			t.Fatal("idle time consumed the agent connection", err)
		}
	}
}

type hostileAgent struct {
	agent.Agent
	calls   atomic.Int32
	started chan struct{}
	unblock chan struct{}
	extra   bool
}

func (a *hostileAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	a.calls.Add(1)
	if a.started != nil {
		close(a.started)
		<-a.unblock
	}
	if a.extra {
		signature, err := a.Agent.Sign(key, data)
		if err != nil {
			return nil, err
		}
		signature.Rest = []byte{1}
		return signature, nil
	}
	return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: make([]byte, ed25519.SignatureSize)}, nil
}

func TestAgentRejectsTrailingSignatureData(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	keyring := agent.NewKeyring()
	_ = keyring.Add(agent.AddedKey{PrivateKey: key})
	socket := serveTestAgent(t, &hostileAgent{Agent: keyring, extra: true})
	pin, _ := Pin(key)
	signer, err := OpenAgent(context.Background(), socket, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Close() }()
	if _, err := Sign(signer, pin, []byte("request")); err == nil {
		t.Fatal("signature with trailing data accepted")
	}
}

func TestAgentRejectsBadRepliesAndConsumesConnection(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	keyring := agent.NewKeyring()
	_ = keyring.Add(agent.AddedKey{PrivateKey: key})
	backend := &hostileAgent{Agent: keyring}
	socket := serveTestAgent(t, backend)
	pin, _ := Pin(key)
	signer, err := OpenAgent(context.Background(), socket, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Close() }()
	for _, opts := range []crypto.SignerOpts{nil, crypto.SHA512, &ed25519.Options{Context: "other domain"}} {
		if _, err := signer.Sign(nil, []byte("request"), opts); err == nil || backend.calls.Load() != 0 {
			t.Fatal("unsupported signing mode reached agent")
		}
	}
	for range 2 {
		if _, err := Sign(signer, pin, []byte("request")); err == nil {
			t.Fatal("invalid agent signature accepted")
		}
	}
	if backend.calls.Load() != 1 {
		t.Fatal("failed signing request retried", backend.calls.Load())
	}
}

func TestAgentCancellationInterruptsPendingSignature(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	keyring := agent.NewKeyring()
	_ = keyring.Add(agent.AddedKey{PrivateKey: key})
	backend := &hostileAgent{Agent: keyring, started: make(chan struct{}), unblock: make(chan struct{})}
	socket := serveTestAgent(t, backend)
	defer close(backend.unblock)
	pin, _ := Pin(key)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signer, err := OpenAgent(ctx, socket, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Close() }()
	result := make(chan error, 1)
	go func() { _, err := Sign(signer, pin, []byte("request")); result <- err }()
	select {
	case <-backend.started:
	case <-time.After(2 * time.Second):
		t.Fatal("agent did not receive signature request")
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("cancelled signing succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation left signature blocked")
	}
}

func TestAgentCallTimeoutRevokesBlockedSigner(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	keyring := agent.NewKeyring()
	_ = keyring.Add(agent.AddedKey{PrivateKey: key})
	backend := &hostileAgent{Agent: keyring, started: make(chan struct{}), unblock: make(chan struct{})}
	socket := serveTestAgent(t, backend)
	defer close(backend.unblock)
	pin, _ := Pin(key)
	signer, err := OpenAgent(context.Background(), socket, pin)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = signer.Close() }()
	result := make(chan error, 1)
	go func() { _, err := Sign(signer, pin, []byte("request")); result <- err }()
	select {
	case err := <-result:
		if err == nil || backend.calls.Load() != 1 {
			t.Fatal("blocked signing did not reach its bounded agent call", err)
		}
	case <-time.After(agentCallTimeout + 2*time.Second):
		t.Fatal("agent call exceeded its transport deadline")
	}
	if _, err := Sign(signer, pin, []byte("request")); err == nil || backend.calls.Load() != 1 {
		t.Fatal("timed-out signer retried")
	}
}

type listedAgent struct {
	agent.Agent
	keys []*agent.Key
}

func (a *listedAgent) List() ([]*agent.Key, error) { return a.keys, nil }

func TestAgentRejectsAmbiguousOrMalformedKeyListings(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	keyring := agent.NewKeyring()
	_ = keyring.Add(agent.AddedKey{PrivateKey: key})
	keys, _ := keyring.List()
	pin, _ := Pin(key)
	for _, listing := range [][]*agent.Key{
		{keys[0], keys[0]},
		{{Format: ssh.KeyAlgoED25519, Blob: []byte("malformed")}},
	} {
		socket := serveTestAgent(t, &listedAgent{Agent: keyring, keys: listing})
		if signer, err := OpenAgent(context.Background(), socket, pin); err == nil || signer != nil {
			t.Fatal("untrusted key listing accepted")
		}
	}
}
