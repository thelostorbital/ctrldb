// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

var backupTagShortName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9_.-]{0,254}[a-zA-Z0-9])?$`)

// BackupTagObservation records direct attachment, not bucket incarnation,
// exclusive use of a tag, effective permissions, or deletion authority.
type BackupTagObservation struct {
	KeyID, ValueID, KeyEtag, ValueEtag    string
	BindingName, Parent, Location, SHA256 string
}

type backupTagTarget struct{ key, bucket, location string }

func backupTarget(r BackupDenyRequest) (backupTagTarget, error) {
	if _, err := RenderBackupDenyPolicy(r); err != nil {
		return backupTagTarget{}, err
	}
	var wire struct {
		Spec struct {
			PBM struct {
				Bucket      string
				Protection  struct{ DenyPolicy struct{ TagKey string } }
				Replication struct {
					DRBucket string
					Regions  []string
				}
			}
		}
	}
	if json.Unmarshal(r.Configuration.Manifest().JSON(), &wire) != nil {
		return backupTagTarget{}, errBackupDeny
	}
	p := wire.Spec.PBM
	if !backupTagShortName.MatchString(p.Protection.DenyPolicy.TagKey) || len(p.Replication.Regions) != 1 || p.Replication.Regions[0] == r.Configuration.Region() || p.Replication.DRBucket == p.Bucket {
		return backupTagTarget{}, errBackupDeny
	}
	target := backupTagTarget{p.Protection.DenyPolicy.TagKey, p.Bucket, r.Configuration.Region()}
	if r.Class == BackupDR {
		target.bucket, target.location = p.Replication.DRBucket, p.Replication.Regions[0]
	}
	return target, nil
}

// String-only projections keep null, aliases, extra fields and unsupported
// provider shapes from being silently interpreted as expected metadata.
func backupTagFields(raw []byte, allowed string) (map[string]string, error) {
	var fields map[string]json.RawMessage
	if len(raw) > 64<<10 || decodeNetworkProviderJSON(raw, &fields) != nil || fields == nil {
		return nil, errBackupDeny
	}
	result := make(map[string]string, len(fields))
	for key, value := range fields {
		if !slices.Contains(strings.Fields(allowed), key) || len(value) == 0 || value[0] != '"' {
			return nil, errBackupDeny
		}
		var s string
		if json.Unmarshal(value, &s) != nil {
			return nil, errBackupDeny
		}
		result[key] = s
	}
	return result, nil
}

func backupTagDates(fields map[string]string, now time.Time) bool {
	created, err := time.Parse(time.RFC3339Nano, fields["createTime"])
	updated, updateErr := time.Parse(time.RFC3339Nano, fields["updateTime"])
	return err == nil && updateErr == nil && !created.IsZero() && strings.HasSuffix(fields["createTime"], "Z") && strings.HasSuffix(fields["updateTime"], "Z") && !updated.Before(created) && !updated.After(now) && iamEtagPattern.MatchString(fields["etag"])
}

func (client *ReadClient) observeBackupTags(ctx context.Context, common commandContext, r BackupDenyRequest) (BackupTagObservation, error) {
	target, err := backupTarget(r)
	if err != nil {
		return BackupTagObservation{}, err
	}
	read := func(group, id string) (map[string]string, error) {
		// Project only supported metadata; purposeData is not needed for ordinary
		// tags because a specialized purpose itself is rejected below.
		fields := "name,parent,shortName,namespacedName,etag,createTime,updateTime"
		allowed := "name parent shortName namespacedName etag createTime updateTime"
		if group == "keys" {
			fields += ",purpose,allowedValuesRegex"
			allowed += " purpose allowedValuesRegex"
		}
		raw, err := client.run(ctx, "BackupTagMetadataV3", globalArguments(common, "resource-manager", "tags", group, "describe", id, "--format=json("+fields+")"))
		if err != nil {
			return nil, errBackupDeny
		}
		return backupTagFields(raw, allowed)
	}
	key, err := read("keys", r.TagKeyID)
	if err != nil {
		return BackupTagObservation{}, err
	}
	namespace := common.project + "/" + target.key
	if key["name"] != r.TagKeyID || (key["parent"] != "projects/"+common.project && key["parent"] != "projects/"+common.projectNumber) || key["shortName"] != target.key || key["namespacedName"] != namespace || (key["purpose"] != "" && key["purpose"] != "PURPOSE_UNSPECIFIED") || key["allowedValuesRegex"] != "" || !backupTagDates(key, client.clock().UTC()) {
		return BackupTagObservation{}, errBackupDeny
	}
	value, err := read("values", r.TagValueID)
	if err != nil {
		return BackupTagObservation{}, err
	}
	if value["name"] != r.TagValueID || value["parent"] != r.TagKeyID || value["shortName"] != r.Class || value["namespacedName"] != namespace+"/"+r.Class || !backupTagDates(value, client.clock().UTC()) {
		return BackupTagObservation{}, errBackupDeny
	}
	parent := "//storage.googleapis.com/projects/_/buckets/" + target.bucket
	raw, err := client.run(ctx, "BackupTagBindingsV3", globalArguments(common, "resource-manager", "tags", "bindings", "list", "--parent="+parent, "--location="+target.location, "--format=json"))
	if err != nil {
		return BackupTagObservation{}, errBackupDeny
	}
	var bindings []json.RawMessage
	if decodeNetworkProviderJSON(raw, &bindings) != nil || bindings == nil {
		return BackupTagObservation{}, errBackupDeny
	}
	seen := make(map[string]bool)
	found := ""
	for _, data := range bindings {
		b, err := backupTagFields(data, "name parent tagValue tagValueNamespacedName")
		id := b["tagValue"]
		if err != nil || !backupTagID.MatchString(id) || !strings.HasPrefix(id, "tagValues/") || b["parent"] != parent || b["name"] != "tagBindings/"+url.PathEscape(parent)+"/"+id || seen[id] {
			return BackupTagObservation{}, errBackupDeny
		}
		seen[id] = true
		if id == r.TagValueID {
			if b["tagValueNamespacedName"] != "" && b["tagValueNamespacedName"] != value["namespacedName"] {
				return BackupTagObservation{}, errBackupDeny
			}
			found = b["name"]
		}
	}
	if found == "" {
		return BackupTagObservation{}, errBackupDeny
	}
	observation := BackupTagObservation{KeyID: r.TagKeyID, ValueID: r.TagValueID, KeyEtag: key["etag"], ValueEtag: value["etag"], BindingName: found, Parent: parent, Location: target.location}
	// Include complete projected metadata in the bracket so timestamp or other
	// provider drift cannot disappear behind equal desired names.
	data, err := json.Marshal(struct {
		Key, Value map[string]string
		Binding    BackupTagObservation
	}{key, value, observation})
	if err != nil {
		return BackupTagObservation{}, errBackupDeny
	}
	observation.SHA256 = backupHash(data)
	return observation, nil
}
