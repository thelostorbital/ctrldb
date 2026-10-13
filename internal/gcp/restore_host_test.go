// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"testing"

	"github.com/thelostorbital/ctrldb/internal/hostmongo"
	"github.com/thelostorbital/ctrldb/internal/hostoperation"
)

func TestRestorePITRTargetIsAfterTheBackupAndInsideTheCopiedWindow(t *testing.T) {
	receipt := func(last, end uint32, window bool) hostoperation.RestoreRehearsalReceipt {
		r := hostoperation.RestoreRehearsalReceipt{Backup: hostmongo.BackupSnapshot{LastWrite: hostmongo.Timestamp{Seconds: last}}}
		if window {
			r.Window = &hostmongo.PITRWindow{End: hostmongo.Timestamp{Seconds: end}}
		}
		return r
	}
	for _, c := range []struct {
		last, end uint32
		window    bool
		want      uint32
		ok        bool
	}{
		{1000, 2000, true, 1940, true},
		// A window shorter than a minute past the backup targets its end.
		{1000, 1030, true, 1030, true},
		{1000, 1000, true, 0, false},
		{1000, 900, true, 0, false},
		{1000, 2000, false, 0, false},
	} {
		got, err := restorePITRTarget(receipt(c.last, c.end, c.window))
		if (err == nil) != c.ok || got != c.want || (c.ok && got <= c.last) {
			t.Fatal("point-in-time target", c, got, err)
		}
	}
}
