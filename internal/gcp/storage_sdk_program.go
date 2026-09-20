// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import _ "embed"

//go:embed storage_sdk_insert.py
var sdkBucketInsertProgram string

//go:embed storage_sdk_retention.py
var sdkBucketRetentionProgram string

//go:embed storage_sdk_records.py
var sdkRecordReadProgram string
