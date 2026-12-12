// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"strings"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

type growthBackupTags struct {
	Key, Home, DR string
}

// originalBackupTags recovers provider-assigned tag identities from the
// completed deployment. It does not infer identities from current tag names
// or grant authority to change tag bindings.
func (s *diskGrowthSource) originalBackupTags() (growthBackupTags, error) {
	fail := func() (growthBackupTags, error) { return growthBackupTags{}, errDiskGrowthRecovery }
	var tags growthBackupTags
	for _, kind := range []string{"backup-tag-key", "backup-tag-home", "backup-tag-dr"} {
		record, err := s.originalBackupRecord(kind)
		var operation map[string]json.RawMessage
		if err != nil || decodeVersionJSON(record.Result.Response, &operation) != nil || operationFailed(record.Result.Response) {
			return fail()
		}
		var body provision.BackupTagBody
		var observed struct{ Name, Parent, ShortName string }
		if !canonicalGrowthRecord(record.Intent.Request.Body, &body) || !canonicalGrowthRecord(record.Proof.Result, &observed) {
			return fail()
		}
		parent, prefix := "projects/"+s.number, "tagKeys/"
		if kind != "backup-tag-key" {
			parent, prefix = tags.Key, "tagValues/"
			if body.ShortName != backupClassOf[kind] {
				return fail()
			}
		}
		dispatch, err := json.Marshal(struct {
			Parent      string `json:"parent"`
			ShortName   string `json:"shortName"`
			Description string `json:"description"`
		}{parent, body.ShortName, body.Description})
		want := sdkBackupStorageTarget{Account: s.inputs.Account, Project: s.inputs.Project, Kind: kind, RequestID: record.Intent.RequestID, Body: dispatch}
		if err != nil || !sameGrowthRecord(record.Preparation.Target, want) || observed.Parent != parent || observed.ShortName != body.ShortName || !strings.HasPrefix(observed.Name, prefix) || !backupTagID.MatchString(observed.Name) {
			return fail()
		}
		switch kind {
		case "backup-tag-key":
			tags.Key = observed.Name
		case "backup-tag-home":
			tags.Home = observed.Name
		case "backup-tag-dr":
			tags.DR = observed.Name
		}
	}
	if tags.Home == tags.DR || !s.unchanged() {
		return fail()
	}
	return tags, nil
}
