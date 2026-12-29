// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package walltime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestNowEqualsItsSavedCopy(t *testing.T) {
	now := Now()
	raw, err := json.Marshal(now)
	if err != nil {
		t.Fatal(err)
	}
	var saved time.Time
	if json.Unmarshal(raw, &saved) != nil || saved != now || now.Location() != time.UTC {
		t.Fatal("saved time differs from the original", now, saved)
	}
}

// The packages that write and compare records on the VM must not read a UTC
// time any other way.
func TestHostRecordPackagesUseWallTime(t *testing.T) {
	other := regexp.MustCompile(`time\.Now\(\)\.UTC\(\)|\btime\.Now\b[^(]`)
	for _, name := range []string{"hostdocker", "hostmongo", "hostoperation", "hostsystemd"} {
		files, err := filepath.Glob(filepath.Join("..", name, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatal("package source unavailable", name, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if found := other.FindString(string(raw)); found != "" {
				t.Errorf("%s reads %q; use walltime.Now", file, found)
			}
		}
	}
}
