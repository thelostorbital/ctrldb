// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"encoding/json"
	"testing"
)

// A root-only parent created under daemon umask 0077 makes correctly owned
// secret file binds unreadable by UID10001. Pin root-owned, traversable tmpfs
// parents while keeping the actual inputs read-only and the rootfs immutable.
func TestNonRootMountParents(t *testing.T) {
	service := serviceFixture(t)
	r, now := jobFixture(t)
	job, err := RenderJob(r, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		data    []byte
		parents []string
	}{
		{"mongo", service.JSON(), []string{"/etc/mongodb", "/run/secrets"}},
		{"job", job.JSON(), []string{"/run/secrets"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body struct {
				User       string
				HostConfig struct {
					ReadonlyRootfs bool
					Tmpfs          map[string]string
				}
			}
			if err := json.Unmarshal(tc.data, &body); err != nil {
				t.Fatal(err)
			}
			if body.User != "10001:10001" || !body.HostConfig.ReadonlyRootfs {
				t.Fatal("non-root boundary changed")
			}
			for _, target := range tc.parents {
				if body.HostConfig.Tmpfs[target] != "rw,noexec,nosuid,nodev,size=1m,mode=0555,uid=0,gid=0" {
					t.Fatalf("unsafe or inaccessible parent %s", target)
				}
			}
		})
	}
}
