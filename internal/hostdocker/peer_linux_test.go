// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostdocker

import (
	"context"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
)

func TestNativeKernelAuthenticatedEngineConnection(t *testing.T) {
	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Skip("requires native Linux root")
	}
	var requests atomic.Int32
	handler := engineHandler(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	socket, _ := socketServer(t, func(w http.ResponseWriter, r *http.Request) { requests.Add(1); handler(w, r) })
	client, err := Open(context.Background(), socket, uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if client.PeerPID() != uint32(os.Getpid()) || requests.Load() != 2 {
		t.Fatal("native peer or discovery mismatch")
	}
	before := requests.Load()
	if wrong, err := Open(context.Background(), socket, uint32(os.Getpid()+1)); err == nil || wrong != nil {
		t.Fatal("wrong native process admitted")
	}
	if requests.Load() != before {
		t.Fatal("wrong native process received HTTP")
	}
}
