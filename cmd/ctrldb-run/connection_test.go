// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostpeer"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestControllerSocketIdentity(t *testing.T) {
	for _, fault := range []string{"", "missing", "mode", "link", "regular", "peer uid", "peer gid", "peer error", "canceled", "replacement"} {
		t.Run(fault, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "ctrldb-conn-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.RemoveAll(dir); err != nil {
					t.Error(err)
				}
			})
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			path := filepath.Join(dir, "controller.sock")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			listener.SetUnlinkOnClose(false)
			defer func() { _ = listener.Close() }()
			if err := os.Chmod(path, 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			peer := func(*net.UnixConn) (hostpeer.Credentials, error) {
				value := hostpeer.Credentials{}
				switch fault {
				case "peer uid":
					value.UID = 1000
				case "peer gid":
					value.GID = 1000
				case "peer error":
					return value, errors.New("synthetic peer failure")
				case "replacement":
					if err := os.Rename(path, path+".original"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte("replacement"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return value, nil
			}
			switch fault {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(path, 0666); err != nil {
					t.Fatal(err)
				}
			case "link", "regular":
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if fault == "link" {
					err = os.Symlink(path+".original", path)
				} else {
					err = os.WriteFile(path, []byte("not socket"), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
			case "canceled":
				cancel()
			}
			conn, err := connectController(ctx, root, peer)
			if fault == "" {
				if err != nil {
					t.Fatal(err)
				}
				if err := conn.Close(); err != nil {
					t.Fatal(err)
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("connection changed socket", err)
				}
			} else {
				if err == nil || conn != nil {
					t.Fatal("invalid controller admitted")
				}
				if fault != "missing" {
					if _, err := os.Lstat(path); err != nil {
						t.Fatal("refusal deleted socket", err)
					}
				}
			}
		})
	}
}
