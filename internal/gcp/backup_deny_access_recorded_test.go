// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// Optional replay of privately captured provider responses. This test performs
// no live cloud calls and is not a substitute for full deployment acceptance.
func TestBackupTagBoundDenyRecordedEvidence(t *testing.T) {
	path := os.Getenv("CTRLDB_RECORDED_BACKUP_DENY")
	if path == "" {
		t.Skip("set CTRLDB_RECORDED_BACKUP_DENY to a private evidence file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Manifest                                               json.RawMessage
		Account, ProjectNumber, PolicyID, TagKeyID, TagValueID string
		Writer, OriginalPolicy, TagKey, TagValue, Bindings     json.RawMessage
		At                                                     time.Time
		Cases                                                  []struct {
			Target    sdkBackupDenyAccessTarget
			Evidence  json.RawMessage
			WantProof bool
		}
	}
	if decodeProviderJSON(data, &v, false) != nil || len(v.Cases) == 0 {
		t.Fatal("recorded evidence shape")
	}
	manifest, err := config.DecodeManifest(v.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ProvisioningConfigurationFromManifest(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := iamParseServiceAccount(v.Writer, cfg.Project(), cfg.HostServiceAccount())
	if err != nil {
		t.Fatal(err)
	}
	r := BackupDenyRequest{Configuration: cfg, Class: BackupHome, ProjectNumber: v.ProjectNumber, PolicyID: v.PolicyID, TagKeyID: v.TagKeyID, TagValueID: v.TagValueID, Writer: writer}
	policy, err := RenderBackupDenyPolicy(r)
	if err != nil {
		t.Fatal(err)
	}
	var identity struct {
		UID string `json:"uid"`
	}
	if json.Unmarshal(v.OriginalPolicy, &identity) != nil {
		t.Fatal("policy identity")
	}
	original, err := policy.Compare(v.OriginalPolicy, identity.UID, v.At)
	if err != nil {
		t.Fatal(err)
	}
	client, sdk := testReadClient(t, "valid", 5*time.Second)
	client.clock = func() time.Time { return v.At }
	if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
		t.Fatal(err)
	}
	scriptResponse(t, sdk, "resource-manager_tags_keys_describe_"+strings.ReplaceAll(v.TagKeyID, "/", "_"), string(v.TagKey), 0)
	scriptResponse(t, sdk, "resource-manager_tags_values_describe_"+strings.ReplaceAll(v.TagValueID, "/", "_"), string(v.TagValue), 0)
	scriptResponse(t, sdk, "resource-manager_tags_bindings_list", string(v.Bindings), 0)
	original.Tags, err = client.observeBackupTags(context.Background(), commandContext{account: v.Account, project: cfg.Project(), projectNumber: v.ProjectNumber}, r)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Target.Probe.Permission, func(t *testing.T) {
			d, p, err := parseBackupTagBoundDeny(c.Evidence, c.Target, r, original, v.At)
			if (err == nil) != c.WantProof {
				t.Fatal("recorded proof result", err)
			}
			if c.WantProof && (!p.ConditionValue || p.Policy != original || d.Evaluation.Decision.Tuple != (struct {
				Principal  string `json:"principal"`
				Resource   string `json:"fullResourceName"`
				Permission string `json:"permission"`
			}{c.Target.Probe.Principal, c.Target.Probe.FullResourceName, c.Target.Probe.Permission})) {
				t.Fatal("recorded binding lost")
			}
			if !c.WantProof && (d != (backupAccessDecision{}) || p.Source != "") {
				t.Fatal("partial proof escaped")
			}
		})
	}
}
