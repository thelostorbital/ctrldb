// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostoperation"
	"github.com/thelostorbital/ctrldb/internal/hostruntime"
	"golang.org/x/crypto/ssh"
)

// runtimePayloadFixture streams zero bytes of the exact compiled catalog size.
// The guest, not this fixture, owns per-file hash verification.
type runtimePayloadFixture struct {
	size     int64
	digest   string
	stale    bool
	revalids int
	stall    bool
}

func (p *runtimePayloadFixture) SHA256() string { return p.digest }
func (p *runtimePayloadFixture) Size() int64    { return p.size }
func (p *runtimePayloadFixture) Revalidate(ctx context.Context) error {
	p.revalids++
	if p.stale || ctx.Err() != nil {
		return errors.New("local runtime tree changed")
	}
	return nil
}
func (p *runtimePayloadFixture) WriteTo(ctx context.Context, w io.Writer) error {
	chunk := make([]byte, 1<<20)
	for remaining := p.size; remaining > 0; {
		if p.stall {
			<-ctx.Done()
			return ctx.Err()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		n := min(remaining, int64(len(chunk)))
		if _, err := w.Write(chunk[:n]); err != nil {
			return err
		}
		remaining -= n
	}
	return nil
}

type runtimeJournal struct {
	before, results int
	refuse, lose    bool
	review          RuntimeReview
}

func (j *runtimeJournal) BeforeRuntime(_ context.Context, r RuntimeReview) error {
	j.before++
	j.review = r
	if j.refuse {
		return errors.New("no durable intent")
	}
	return nil
}
func (j *runtimeJournal) RecordRuntimeResult(_ context.Context, r RuntimeReview, _ hostoperation.RuntimeTransferReceipt) error {
	j.results++
	if r != j.review || j.lose {
		return errors.New("no durable result")
	}
	return nil
}

type runtimeExchange struct {
	command  string
	header   []byte
	received int64
}

// runtimeSSH serves one exec request. mode selects the guest response after it
// has consumed the request header and, unless stated otherwise, the full body.
func runtimeSSH(t *testing.T, mode string) (net.Conn, Request, hostoperation.RuntimeTransferRequest, <-chan runtimeExchange) {
	t.Helper()
	host, user := signer(t), signer(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	expires := time.Now().UTC().Add(2 * time.Minute).Truncate(time.Second)
	access := Request{User: "operator", Stack: "/opt/ctrldb-test", ReleaseSHA256: strings.Repeat("a", 64), HostKey: host.PublicKey(), Signer: user, ExpiresAt: expires}
	r := hostoperation.RuntimeTransferRequest{Schema: "HostRuntimeTransferV1", OperationID: "op-0123456789abcdef", Project: "example-project", Zone: "us-central1-a", InstanceID: "12345", BootDevice: "example-boot", DataDevice: "mongodb-data", Stack: access.Stack, BundleSHA256: access.ReleaseSHA256, CatalogSHA256: hostruntime.CatalogSHA256(), ExpiresAt: expires}
	exchanges := make(chan runtimeExchange, 1)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if !bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, errSession
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = raw.Close() }()
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		go ssh.DiscardRequests(requests)
		incoming, ok := <-channels
		if !ok {
			return
		}
		ch, reqs, err := incoming.Accept()
		if err != nil {
			return
		}
		defer func() { _ = ch.Close() }()
		req, ok := <-reqs
		if !ok || req.Type != "exec" {
			return
		}
		var command struct{ Command string }
		if ssh.Unmarshal(req.Payload, &command) != nil {
			return
		}
		_ = req.Reply(true, nil)
		exchange := runtimeExchange{command: command.Command}
		defer func() { exchanges <- exchange }()
		reader := bufio.NewReader(ch)
		exchange.header, _ = reader.ReadSlice('\n')
		exchange.header = bytes.Clone(exchange.header)
		if mode == "stall" {
			_ = conn.Wait()
			return
		}
		schema := "HostRuntimeStagedV1"
		if strings.Contains(command.Command, " verify-runtime ") {
			schema = "HostRuntimeVerifiedV1"
			line, _ := reader.ReadSlice('\n')
			line = bytes.Clone(line)
			// The real agent answers after the client closed its input; an
			// earlier answer could end the channel under the client's close.
			_, _ = io.Copy(io.Discard, reader)
			var staged hostoperation.RuntimeTransferReceipt
			if json.Unmarshal(line, &staged) != nil {
				return
			}
			staged.Schema = schema
			if mode == "verify-wrong-source" {
				staged.SourceDirectory = "/opt/ctrldb-test/.runtime-other"
			}
			encoded, _ := json.Marshal(staged)
			_, _ = ch.Write(append(encoded, '\n'))
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
			return
		}
		if mode != "early-exit" {
			exchange.received, _ = io.Copy(io.Discard, reader)
		}
		source, _ := hostruntime.SourceDirectory(r.Stack)
		var header hostoperation.RuntimeTransferRequest
		_ = json.Unmarshal(exchange.header, &header)
		receipt := hostoperation.RuntimeTransferReceipt{Schema: schema, RequestSHA256: header.SHA256(), CatalogSHA256: header.CatalogSHA256, SourceDirectory: source, RecordedAt: time.Now().UTC()}
		code := uint32(0)
		switch mode {
		case "wrong-request":
			receipt.RequestSHA256 = strings.Repeat("f", 64)
		case "wrong-source":
			receipt.SourceDirectory = "/opt/ctrldb-test/.runtime-other"
		case "future":
			receipt.RecordedAt = time.Now().UTC().Add(time.Hour)
		case "failed-exit", "early-exit":
			code = 1
		}
		encoded, _ := json.Marshal(receipt)
		encoded = append(encoded, '\n')
		switch mode {
		case "duplicate":
			encoded = append([]byte(`{"schema":"HostRuntimeStagedV1",`), encoded[1:]...)
		case "trailing":
			encoded = append(encoded, encoded...)
		case "overflow":
			encoded = bytes.Repeat([]byte("x"), 9000)
		}
		if mode == "early-exit" {
			encoded = nil
		}
		_, _ = ch.Write(encoded)
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
	}()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return conn, access, r, exchanges
}

func runtimeFixturePayload() *runtimePayloadFixture {
	return &runtimePayloadFixture{size: hostruntime.TransferSize(), digest: hostruntime.CatalogSHA256()}
}

func TestRuntimeTransferStreamsExactCatalogAndVerifiesReadback(t *testing.T) {
	conn, access, r, exchanges := runtimeSSH(t, "valid")
	payload, journal := runtimeFixturePayload(), &runtimeJournal{}
	if payload.size <= 0 {
		t.Fatal("compiled catalog has no transfer size")
	}
	out, err := StageRuntime(context.Background(), dialed(t, conn), access, r, payload, journal)
	if err != nil || !out.DispatchAttempted || out.Receipt == nil || journal.before != 1 || journal.results != 1 {
		t.Fatalf("runtime outcome %#v %v", out, err)
	}
	exchange := <-exchanges
	header, _ := json.Marshal(r)
	if exchange.received != payload.size || !bytes.Equal(exchange.header, append(header, '\n')) {
		t.Fatal("guest did not receive exact header and catalog-sized body", exchange.received, payload.size)
	}
	want := "/usr/bin/sudo -n -- /opt/ctrldb-test/.release-" + access.ReleaseSHA256 + "/ctrldb-agent stage-runtime --stack /opt/ctrldb-test --request-sha256 " + r.SHA256()
	if exchange.command != want || journal.review.Request != r || journal.review.Bytes != payload.size || journal.review.HostKeySHA256 != bootstrapDigest(access.HostKey.Marshal()) || payload.revalids < 2 {
		t.Fatal("dispatch not bound to reviewed request, host and local payload revalidation")
	}
	// Readback uses a fresh fixture connection; its request has its own expiry,
	// so the original receipt is rebound to that request before verification.
	conn, access2, r2, exchanges2 := runtimeSSH(t, "valid")
	staged, _ := json.Marshal(hostoperation.RuntimeTransferReceipt{Schema: "HostRuntimeStagedV1", RequestSHA256: r2.SHA256(), CatalogSHA256: r2.CatalogSHA256, SourceDirectory: out.Receipt.SourceDirectory, RecordedAt: out.Receipt.RecordedAt})
	var original hostoperation.RuntimeTransferReceipt
	_ = json.Unmarshal(staged, &original)
	got, err := VerifyRuntime(context.Background(), conn, access2, r2, original)
	if err != nil || got.Schema != "HostRuntimeVerifiedV1" || got.RequestSHA256 != r2.SHA256() || !got.RecordedAt.Equal(original.RecordedAt) {
		t.Fatal("readback", got, err)
	}
	exchange = <-exchanges2
	if !strings.HasSuffix(exchange.command, " verify-runtime --stack /opt/ctrldb-test --request-sha256 "+r2.SHA256()+" --receipt-sha256 "+bootstrapDigest(staged)) {
		t.Fatal("readback not pinned to original receipt", exchange.command)
	}
}

func TestRuntimeTransferRefusesBeforeDispatch(t *testing.T) {
	for _, mode := range []string{"stack", "bundle", "expiry", "expired", "catalog", "size", "stale payload", "intent denied", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, r, exchanges := runtimeSSH(t, "valid")
			payload, journal := runtimeFixturePayload(), &runtimeJournal{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "stack":
				access.Stack = "/opt/another"
			case "bundle":
				access.ReleaseSHA256 = strings.Repeat("b", 64)
			case "expiry":
				access.ExpiresAt = access.ExpiresAt.Add(time.Second)
			case "expired":
				access.ExpiresAt = time.Now().UTC().Add(-time.Second).Truncate(time.Second)
				r.ExpiresAt = access.ExpiresAt
			case "catalog":
				payload.digest = strings.Repeat("c", 64)
			case "size":
				payload.size--
			case "stale payload":
				payload.stale = true
			case "intent denied":
				journal.refuse = true
			case "canceled":
				cancel()
			}
			out, err := StageRuntime(ctx, dialed(t, conn), access, r, payload, journal)
			if err == nil || out.DispatchAttempted || out.Receipt != nil || journal.results != 0 {
				t.Fatal("refused runtime transfer dispatched")
			}
			if (journal.before == 1) != (mode == "intent denied") {
				t.Fatal("invalid transfer reached the intent recorder")
			}
			select {
			case <-exchanges:
				t.Fatal("remote exec before admission")
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}

func TestRuntimeTransferPreservesUncertainDispatchWithoutRetry(t *testing.T) {
	for _, mode := range []string{"wrong-request", "wrong-source", "future", "duplicate", "trailing", "overflow", "failed-exit", "early-exit", "lost-result", "stall"} {
		t.Run(mode, func(t *testing.T) {
			serverMode := mode
			if mode == "lost-result" {
				serverMode = "valid"
			}
			conn, access, r, exchanges := runtimeSSH(t, serverMode)
			payload, journal := runtimeFixturePayload(), &runtimeJournal{lose: mode == "lost-result"}
			ctx := context.Background()
			if mode == "stall" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				payload.stall = true
			}
			out, err := StageRuntime(ctx, dialed(t, conn), access, r, payload, journal)
			if err == nil || !out.DispatchAttempted || journal.before != 1 {
				t.Fatal("uncertainty lost or transfer retried")
			}
			wantReceipt := mode == "failed-exit" || mode == "lost-result"
			if (out.Receipt != nil) != wantReceipt || (journal.results == 1) != wantReceipt {
				t.Fatal("untrusted receipt accepted or scoped acknowledgement lost", out.Receipt, journal.results)
			}
			select {
			case <-exchanges:
			case <-time.After(10 * time.Second):
				t.Fatal("guest exchange did not terminate after interruption")
			}
		})
	}
}

func TestRuntimeReadbackRejectsMismatchedReceipt(t *testing.T) {
	for _, mode := range []string{"verify-wrong-source", "tampered", "stall"} {
		t.Run(mode, func(t *testing.T) {
			conn, access, r, _ := runtimeSSH(t, mode)
			source, _ := hostruntime.SourceDirectory(r.Stack)
			receipt := hostoperation.RuntimeTransferReceipt{Schema: "HostRuntimeStagedV1", RequestSHA256: r.SHA256(), CatalogSHA256: r.CatalogSHA256, SourceDirectory: source, RecordedAt: time.Now().UTC().Truncate(time.Millisecond)}
			if mode == "tampered" {
				receipt.CatalogSHA256 = strings.Repeat("d", 64)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if got, err := VerifyRuntime(ctx, conn, access, r, receipt); err == nil || got != (hostoperation.RuntimeTransferReceipt{}) {
				t.Fatal("mismatched readback accepted", got)
			}
		})
	}
}
