// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostlayout

import "testing"

func TestLayoutRejectsPathAmbiguityAndUnsafeRoots(t *testing.T) {
	for _, stack := range []string{"", "/opt", "/opt/ctrldb/", "/opt//ctrldb", "/opt/../opt/ctrldb", "/opt/ctrldb/child", "/tmp/ctrldb", "/opt/ctrldb-$(id)", "/opt/ctrldb-${HOME}", "/opt/ctrldb\n", "/opt/ctrldb:other"} {
		if _, err := New(stack, "/srv/example-data"); err == nil {
			t.Fatal("unsafe stack path accepted")
		}
	}
	for _, mount := range []string{"", "/", "/srv", "/srv/data/", "/srv/../srv/data", "/srv/data/child", "/etc/data", "/srv/${DATA}", "/srv/data:other", "/srv/data\n"} {
		if _, err := New("/opt/ctrldb-example", mount); err == nil {
			t.Fatal("unsafe data mount accepted")
		}
	}
	for _, mount := range []string{"/srv/example-data", "/mnt/example-data", "/var/lib/mongodb"} {
		layout, err := New("/opt/ctrldb-example", mount)
		if err != nil || !layout.Valid() || layout.DataMount() != mount || layout.MongoDataDirectory() != mount+"/mongod" || layout.StackName() != "ctrldb-example" {
			t.Fatal("explicit layout changed", err)
		}
	}
	if (Layout{}).Valid() {
		t.Fatal("empty layout valid")
	}
}
