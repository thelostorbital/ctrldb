// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostpeer"
	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

func socketFixture(t *testing.T) (installFixture, *InstalledEngine, string, []hostsystemd.StartReceipt) {
	t.Helper()
	f := newInstallFixture(t)
	base, err := os.MkdirTemp("/tmp", "ctrldb-s-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	f.run = filepath.Join(base, "run")
	if err := os.Mkdir(f.run, 0700); err != nil {
		t.Fatal(err)
	}
	installed, err := f.install(context.Background(), emptyNamespace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(installed.Close)
	f.claim.active = engineStartStep
	dir := filepath.Join(f.run, filepath.Base(f.staged.files.RuntimeDirectory()))
	for _, name := range []string{"containerd.sock", "containerd.ttrpc", "engine.sock"} {
		socketListen(t, filepath.Join(dir, name))
	}
	receipts := []hostsystemd.StartReceipt{{Unit: f.staged.files.ContainerdUnitName(), MainPID: 42}, {Unit: f.staged.files.UnitName(), MainPID: 43}}
	return f, installed, dir, receipts
}
func socketListen(t *testing.T, path string) {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	t.Cleanup(func() { _ = listener.Close() })
	if err := os.Chmod(path, 0660); err != nil {
		t.Fatal(err)
	}
}
func socketReader(conn *net.UnixConn) (hostpeer.Credentials, error) {
	pid := uint32(42)
	if filepath.Base(conn.RemoteAddr().String()) == "engine.sock" {
		pid = 43
	}
	return hostpeer.Credentials{PID: pid}, nil
}
func TestEngineSocketsRejectCustodyDrift(t *testing.T) {
	for _, fault := range []string{"", "replacement", "link", "directory mode", "socket mode", "peer", "active step", "expired", "file", "replacement during probe"} {
		t.Run(fault, func(t *testing.T) {
			f, installed, dir, receipts := socketFixture(t)
			sockets, err := installed.observeSocketsLocked(context.Background(), receipts, socketReader)
			if err != nil {
				t.Fatal(err)
			}
			read := socketReader
			switch fault {
			case "replacement", "link", "file":
				original := filepath.Join(dir, "engine.sock")
				if err := os.Rename(original, original+".original"); err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "replacement":
					socketListen(t, original)
				case "link":
					if err := os.Symlink(original+".original", original); err != nil {
						t.Fatal(err)
					}
				case "file":
					if err := os.WriteFile(original, []byte("not a socket"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			case "directory mode":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			case "socket mode":
				if err := os.Chmod(filepath.Join(dir, "engine.sock"), 0666); err != nil {
					t.Fatal(err)
				}
			case "replacement during probe":
				read = func(conn *net.UnixConn) (hostpeer.Credentials, error) {
					if filepath.Base(conn.RemoteAddr().String()) == "engine.sock" {
						original := filepath.Join(dir, "engine.sock")
						if err := os.Rename(original, original+".original"); err != nil {
							t.Fatal(err)
						}
						socketListen(t, original)
					}
					return socketReader(conn)
				}
			case "peer":
				read = func(*net.UnixConn) (hostpeer.Credentials, error) { return hostpeer.Credentials{PID: 42, UID: 1}, nil }
			case "active step":
				f.claim.active = "other-step"
			case "expired":
				f.claim.record.Request.ExpiresAt = time.Now().Add(-time.Second)
			}
			err = sockets.check(context.Background(), read, false)
			if (err == nil) != (fault == "") {
				t.Fatal("incorrect socket custody result", fault, err)
			}
			if f.claim.active == "" {
				t.Fatal("socket observation released operation fence")
			}
		})
	}
}
