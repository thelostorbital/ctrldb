// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hosttransport

import (
	"context"
	"net"
	"testing"
)

// dialed hands a connected fixture to a dispatch's dial step. It closes the
// connection at cleanup, since a dispatch that refuses before dialing never
// takes it.
func dialed(t *testing.T, conn net.Conn) Dial {
	t.Helper()
	t.Cleanup(func() { _ = conn.Close() })
	return func(context.Context) (net.Conn, error) { return conn, nil }
}
