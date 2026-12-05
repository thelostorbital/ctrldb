// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/base64"
	"hash/crc32"
)

func pitrTestCRC(p []byte) string {
	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	_, _ = h.Write(p)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}
