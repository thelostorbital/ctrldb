// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostinstall

import (
	"bytes"
	"context"
	"os"
	"testing"
)

func TestRevalidateInstalledRetainsVerifiedBundle(t *testing.T) {
	root := testRoot(t)
	f := fixture(t)
	b := f.verified(t)
	if _, err := InstallFirst(context.Background(), root, b); err != nil {
		t.Fatal(err)
	}
	// Caller-owned input buffers cannot alter the retained trust anchor.
	f.payload["ctrldb-agent"][0] ^= 1
	f.manifest[0] ^= 1
	f.signature[0] ^= 1
	for i := 0; i < 3; i++ {
		if err := b.RevalidateInstalled(context.Background(), root, b.publicKey); err != nil {
			t.Fatal(err)
		}
	}
	//nolint:staticcheck // Deliberately exercise an invalid nil caller context.
	if (Bundle{}).RevalidateInstalled(context.Background(), root, b.publicKey) == nil || b.RevalidateInstalled(nil, root, b.publicKey) == nil || b.RevalidateInstalled(context.Background(), nil, b.publicKey) == nil || b.RevalidateInstalled(context.Background(), root, fixture(t).public) == nil {
		t.Fatal("missing original bundle, context, root or trusted key accepted")
	}
}

func TestRevalidateInstalledRejectsDrift(t *testing.T) {
	for _, fault := range []string{"payload", "key", "manifest", "signature", "catalog", "script", "mode", "special-mode", "symlink", "truncated", "grown", "missing", "activation", "release-mode", "root-mode", "cancelled", "foreign-owner"} {
		t.Run(fault, func(t *testing.T) {
			root := testRoot(t)
			b := fixture(t).verified(t)
			installation, err := InstallFirst(context.Background(), root, b)
			if err != nil {
				t.Fatal(err)
			}
			if b.RevalidateInstalled(context.Background(), root, b.publicKey) != nil {
				t.Fatal("valid installation rejected before fault")
			}
			name := installation.Directory + "/ctrldb-agent"
			ctx := context.Background()
			switch fault {
			case "payload", "key", "manifest", "signature", "catalog", "script":
				if alternate, ok := map[string]string{"key": "release-key.pem", "manifest": "release-manifest.json", "signature": "release-manifest.sig", "catalog": "AGENT-CHECKSUMS.txt", "script": "scripts/mdb-inspect.js"}[fault]; ok {
					name = installation.Directory + "/" + alternate
				}
				data, readErr := root.ReadFile(name)
				if readErr != nil {
					t.Fatal(readErr)
				}
				data[len(data)-1] ^= 1
				err = root.WriteFile(name, data, 0600)
			case "mode":
				err = root.Chmod(name, 0777)
			case "special-mode":
				err = root.Chmod(name, 0750|os.ModeSetuid)
				if info, e := root.Stat(name); e == nil && info.Mode()&os.ModeSetuid == 0 {
					t.Skip("test filesystem does not retain setuid")
				}
			case "symlink":
				if err = root.Remove(name); err == nil {
					err = root.Symlink("ctrldb-run", name)
				}
			case "truncated":
				err = root.WriteFile(name, b.files["ctrldb-agent"][:1], 0750)
			case "grown":
				err = root.WriteFile(name, append(bytes.Clone(b.files["ctrldb-agent"]), 0), 0750)
			case "missing":
				err = root.Remove(name)
			case "activation":
				if err = root.Remove("bin"); err == nil {
					err = root.Symlink(".release-foreign", "bin")
				}
			case "release-mode":
				err = root.Chmod(installation.Directory, 0777)
			case "root-mode":
				err = root.Chmod(".", 0777)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "foreign-owner":
				if os.Geteuid() != 0 {
					t.Skip("changing synthetic owner requires root")
				}
				err = root.Chown(name, 65534, -1)
				t.Cleanup(func() { _ = root.Chown(name, 0, -1) })
			}
			if err != nil {
				t.Fatal(err)
			}
			if b.RevalidateInstalled(ctx, root, b.publicKey) == nil {
				t.Fatal("installed drift accepted")
			}
		})
	}
}

// A context checkpoint lets these tests change real files between reads without
// depending on scheduler timing or replacing production filesystem operations.
type installedReadContext struct {
	context.Context
	checks int
	change func()
}

func (c *installedReadContext) Err() error {
	c.checks++
	if c.checks == 3 {
		c.change()
	}
	return c.Context.Err()
}

func TestInstalledComparisonRejectsMidReadChanges(t *testing.T) {
	for _, fault := range []string{"earlier-byte", "later-byte", "replace", "grow", "truncate", "mode", "cancel"} {
		t.Run(fault, func(t *testing.T) {
			root := testRoot(t)
			data := bytes.Repeat([]byte("verified bytes"), 8192)
			if err := root.WriteFile("payload", data, 0750); err != nil {
				t.Fatal(err)
			}
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx := &installedReadContext{Context: parent, change: func() {
				var err error
				switch fault {
				case "earlier-byte", "later-byte":
					changed := bytes.Clone(data)
					if fault == "earlier-byte" {
						changed[0] ^= 1
					} else {
						changed[len(changed)-1] ^= 1
					}
					err = root.WriteFile("payload", changed, 0750)
				case "replace":
					if err = root.Rename("payload", "original"); err == nil {
						err = root.WriteFile("payload", data, 0750)
					}
				case "grow":
					err = root.WriteFile("payload", append(bytes.Clone(data), 0), 0750)
				case "truncate":
					err = root.WriteFile("payload", data[:1], 0750)
				case "mode":
					err = root.Chmod("payload", 0777)
				case "cancel":
					cancel()
				}
				if err != nil {
					t.Fatal(err)
				}
			}}
			if compareInstalledFile(ctx, root, "payload", data, 0750, make([]byte, 32<<10)) == nil {
				t.Fatal("change during full-byte comparison accepted")
			}
		})
	}
}
