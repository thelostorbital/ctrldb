// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostruntime

import (
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostfs"
)

// hashSettle is how long before a hash starts a file's change time must be for
// that hash to be reused. Kernel change times are coarse, so a write in the same
// tick as an earlier change could otherwise leave the time unchanged.
var hashSettle = time.Second

// stampAfterHash returns the status under which a complete matching hash that
// started at started may be reused, or the zero status (hash again next time).
// Linux sets a file's change time on every write, truncation, mode, owner or
// link change, and only a privileged writer, who could equally alter the
// running daemon, can set it back. A later identical status (same device,
// inode, links, mode, owner, size, modification and change times) therefore
// proves the bytes are those already hashed. Live attempt 129: rehashing the
// 250 MB runtime and both daemons on every check took about 2.6 s per process
// check on a CPU without SHA instructions, and the backup storage check, which
// repeats them, ran past its 20-second limit.
func stampAfterHash(before, after hostfs.Status, started time.Time) hostfs.Status {
	if before != after || before.Inode == 0 || !time.Unix(0, before.ChangedNanoseconds).Before(started.Add(-hashSettle)) {
		return hostfs.Status{}
	}
	return before
}
