// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hosttransport

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestProbeHostNeedsTheServersOwnVersionLine(t *testing.T) {
	dial := func(reply string) Dial {
		return func(context.Context) (net.Conn, error) {
			client, server := net.Pipe()
			go func() {
				_, _ = server.Write([]byte(reply))
				_ = server.Close()
			}()
			return client, nil
		}
	}
	if err := ProbeHost(t.Context(), dial("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.18\r\n")); err != nil {
		t.Fatal("a reachable host was refused", err)
	}
	for name, reply := range map[string]string{
		"dropped before the host": "",
		"dropped in the line":     "SSH-2.0-Open",
		"another service":         "HTTP/1.1 400 Bad Request\r\n",
		"an old protocol":         "SSH-1.5-server\r\n",
		"an endless line":         "SSH-2.0-" + strings.Repeat("x", 300) + "\r\n",
	} {
		if ProbeHost(t.Context(), dial(reply)) == nil {
			t.Fatal(name, "accepted")
		}
	}
	if ProbeHost(t.Context(), func(context.Context) (net.Conn, error) { return nil, errors.New("refused") }) == nil {
		t.Fatal("a failed tunnel was accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	silent := func(context.Context) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { _ = server.Close() })
		cancel()
		return client, nil
	}
	if ProbeHost(ctx, silent) == nil {
		t.Fatal("a cancelled probe succeeded")
	}
}
