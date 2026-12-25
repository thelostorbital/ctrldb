// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

var errBackupDeny = errors.New("backup deny policy unavailable, unsupported or changed")
var backupPolicyID = regexp.MustCompile(`^[a-z][a-z0-9-]{2,62}$`)
var backupTagID = regexp.MustCompile(`^tag(Keys|Values)/[1-9][0-9]{0,31}$`)
var backupUID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

const BackupHome = "permanent-home"
const BackupDR = "permanent-dr"

// BackupDenyRequest is desired configuration, not evidence of resource
// ownership, active tags, effective permissions, or authority to mutate IAM.
// Resolve and revalidate the tag parent/class and writer incarnation before
// any policy creation or activation. Use distinct tag values for home and DR.
type BackupDenyRequest struct {
	Configuration config.ProvisioningConfiguration
	Class         string
	ProjectNumber string
	PolicyID      string
	TagKeyID      string
	TagValueID    string
	Writer        IAMServiceAccountObservation
}

// BackupDenyPolicy exposes a create body and compare-only observation. It has
// no update, delete, activation or bypass operation. Per D-095/D-118 the one
// keyless data-path writer of each class (home: host identity for PBM; DR:
// transfer identity for faithful mirroring, since a GCS overwrite needs
// objects.delete) is excepted from object deletion only. Bucket deletion and
// administration stay denied to everyone. Writer incarnation is still bound
// to the corresponding allow-policy evidence.
type BackupDenyPolicy struct {
	body       []byte
	name       string
	policySHA  string
	bindingSHA string
}

func (p BackupDenyPolicy) JSON() []byte          { return bytes.Clone(p.body) }
func (p BackupDenyPolicy) Name() string          { return p.name }
func (p BackupDenyPolicy) PolicySHA256() string  { return p.policySHA }
func (p BackupDenyPolicy) BindingSHA256() string { return p.bindingSHA }

type backupCondition struct {
	Expression string `json:"expression"`
}
type backupDenyRule struct {
	DeniedPrincipals     []string        `json:"deniedPrincipals"`
	ExceptionPrincipals  []string        `json:"exceptionPrincipals,omitempty"`
	DeniedPermissions    []string        `json:"deniedPermissions"`
	ExceptionPermissions []string        `json:"exceptionPermissions,omitempty"`
	DenialCondition      backupCondition `json:"denialCondition"`
}
type backupPolicyRule struct {
	DenyRule backupDenyRule `json:"denyRule"`
}
type backupPolicyBody struct {
	DisplayName string             `json:"displayName"`
	Annotations map[string]string  `json:"annotations"`
	Rules       []backupPolicyRule `json:"rules"`
}

func RenderBackupDenyPolicy(r BackupDenyRequest) (BackupDenyPolicy, error) {
	c, err := config.ProvisioningConfigurationFromManifest(r.Configuration.Manifest())
	if err != nil || c.Revision() != r.Configuration.Revision() || !iamUniqueIDPattern.MatchString(r.ProjectNumber) || !backupPolicyID.MatchString(r.PolicyID) || !backupTagID.MatchString(r.TagKeyID) || !strings.HasPrefix(r.TagKeyID, "tagKeys/") || !backupTagID.MatchString(r.TagValueID) || !strings.HasPrefix(r.TagValueID, "tagValues/") {
		return BackupDenyPolicy{}, errBackupDeny
	}
	var wire struct {
		Spec struct {
			PBM struct {
				Protection struct {
					ConvenienceBindingsRemoved bool
					SoftDeleteDays             int
					DataAccessAuditLogs        struct {
						Storage       bool
						SecretManager bool
					}
					DenyPolicy struct {
						Enabled         bool
						TemplateVersion string
					}
				}
				Replication struct {
					Mode                   string
					TransferServiceAccount string
					DRVersioning           struct {
						Enabled                 bool
						NoncurrentRetentionDays int
					}
				}
			}
		}
	}
	if json.Unmarshal(c.Manifest().JSON(), &wire) != nil {
		return BackupDenyPolicy{}, errBackupDeny
	}
	protection, replication := wire.Spec.PBM.Protection, wire.Spec.PBM.Replication
	if !protection.ConvenienceBindingsRemoved || protection.SoftDeleteDays < 30 || !protection.DataAccessAuditLogs.Storage || !protection.DataAccessAuditLogs.SecretManager || !protection.DenyPolicy.Enabled || protection.DenyPolicy.TemplateVersion != "permanent-v1" || replication.Mode != "transfer-copy" || !replication.DRVersioning.Enabled || replication.DRVersioning.NoncurrentRetentionDays < 60 || replication.TransferServiceAccount == c.HostServiceAccount() {
		return BackupDenyPolicy{}, errBackupDeny
	}
	writer := c.HostServiceAccount()
	switch r.Class {
	case BackupHome:
	case BackupDR:
		writer = replication.TransferServiceAccount
	default:
		return BackupDenyPolicy{}, errBackupDeny
	}
	if r.Writer.Email != writer || r.Writer.ProjectID != c.Project() || r.Writer.Name != "projects/"+c.Project()+"/serviceAccounts/"+writer || r.Writer.Disabled || !iamUniqueIDPattern.MatchString(r.Writer.UniqueID) || !iamEtagPattern.MatchString(r.Writer.Etag) {
		return BackupDenyPolicy{}, errBackupDeny
	}
	condition := backupCondition{"resource.matchTagId('" + r.TagKeyID + "', '" + r.TagValueID + "')"}
	body := backupPolicyBody{
		DisplayName: "CtrlDB " + r.Class + " protection",
		Annotations: map[string]string{"ctrldb-environment": c.Environment(), "ctrldb-bucket-class": r.Class},
		Rules: []backupPolicyRule{
			{backupDenyRule{DeniedPrincipals: []string{"principalSet://goog/public:all"}, ExceptionPrincipals: []string{backupDenyWriterPrincipal(writer)}, DeniedPermissions: []string{"storage.googleapis.com/objects.delete"}, DenialCondition: condition}},
			{backupDenyRule{DeniedPrincipals: []string{"principalSet://goog/public:all"}, DeniedPermissions: []string{"storage.googleapis.com/buckets.delete", "storage.googleapis.com/buckets.update", "storage.googleapis.com/buckets.setIamPolicy", "storage.googleapis.com/buckets.deleteTagBinding"}, DenialCondition: condition}},
		},
	}
	data, err := canonicalBackupPolicy(body)
	if err != nil {
		return BackupDenyPolicy{}, errBackupDeny
	}
	name := "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + r.ProjectNumber + "/denypolicies/" + r.PolicyID
	binding, err := json.Marshal(struct{ Name, ManifestSHA256, WriterUniqueID, TagKeyID, TagValueID, PolicySHA256 string }{name, c.Revision(), r.Writer.UniqueID, r.TagKeyID, r.TagValueID, backupHash(data)})
	if err != nil {
		return BackupDenyPolicy{}, errBackupDeny
	}
	return BackupDenyPolicy{data, name, backupHash(data), backupHash(binding)}, nil
}

// backupDenyWriterPrincipal is the IAM v2 deny-policy identifier of one
// service account (cloud.google.com/iam/docs/principal-identifiers).
func backupDenyWriterPrincipal(email string) string {
	return "principal://iam.googleapis.com/projects/-/serviceAccounts/" + email
}

func canonicalBackupPolicy(p backupPolicyBody) ([]byte, error) {
	for i := range p.Rules {
		r := &p.Rules[i].DenyRule
		for _, values := range [][]string{r.DeniedPrincipals, r.ExceptionPrincipals, r.DeniedPermissions, r.ExceptionPermissions} {
			slices.Sort(values)
		}
	}
	slices.SortFunc(p.Rules, func(a, b backupPolicyRule) int {
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		return bytes.Compare(x, y)
	})
	return json.Marshal(p)
}
func backupHash(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// BackupDenyObservation records a matching policy. ObserveBackupDeny also fills
// Tags after bracketed direct-attachment reads; Compare alone leaves it zero.
// Neither proves bucket incarnation, allow IAM, propagation or effective access.
type BackupDenyObservation struct {
	Name          string
	UID           string
	Etag          string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	ObservedAt    time.Time
	PolicySHA256  string
	BindingSHA256 string
	Tags          BackupTagObservation
}

// Compare refuses drift; it never returns a repair action. The caller supplies
// the exact UID observed or created under its operation, so a replacement
// policy with identical content cannot satisfy the original identity check.
func (p BackupDenyPolicy) Compare(data []byte, expectedUID string, now time.Time) (BackupDenyObservation, error) {
	if len(p.body) == 0 || !backupUID.MatchString(expectedUID) || now.IsZero() || len(data) > 64<<10 {
		return BackupDenyObservation{}, errBackupDeny
	}
	var wire struct {
		Name       string `json:"name"`
		UID        string `json:"uid"`
		Kind       string `json:"kind"`
		Etag       string `json:"etag"`
		CreateTime string `json:"createTime"`
		UpdateTime string `json:"updateTime"`
		DeleteTime string `json:"deleteTime"`
		backupPolicyBody
	}
	if decodeNetworkProviderJSON(data, &wire) != nil || !exactBackupPolicyKeys(data) || wire.Name != p.name || wire.UID != expectedUID || wire.Kind != "DenyPolicy" || !iamEtagPattern.MatchString(wire.Etag) || wire.DeleteTime != "" {
		return BackupDenyObservation{}, errBackupDeny
	}
	created, err := time.Parse(time.RFC3339Nano, wire.CreateTime)
	updated, updateErr := time.Parse(time.RFC3339Nano, wire.UpdateTime)
	if err != nil || updateErr != nil || created.IsZero() || !strings.HasSuffix(wire.CreateTime, "Z") || !strings.HasSuffix(wire.UpdateTime, "Z") || updated.Before(created) || updated.After(now) {
		return BackupDenyObservation{}, errBackupDeny
	}
	canonical, err := canonicalBackupPolicy(wire.backupPolicyBody)
	if err != nil || !bytes.Equal(canonical, p.body) {
		return BackupDenyObservation{}, errBackupDeny
	}
	return BackupDenyObservation{p.name, wire.UID, wire.Etag, created, updated, now.UTC(), p.policySHA, p.bindingSHA, BackupTagObservation{}}, nil
}

func exactBackupPolicyKeys(data []byte) bool {
	var value any
	if json.Unmarshal(data, &value) != nil {
		return false
	}
	keys := strings.Fields("name uid kind etag createTime updateTime deleteTime displayName annotations ctrldb-environment ctrldb-bucket-class rules denyRule deniedPrincipals exceptionPrincipals deniedPermissions exceptionPermissions denialCondition expression")
	var check func(any, int) bool
	check = func(v any, depth int) bool {
		if depth > 8 {
			return false
		}
		switch item := v.(type) {
		case map[string]any:
			for key, child := range item {
				if !slices.Contains(keys, key) || !check(child, depth+1) {
					return false
				}
			}
		case []any:
			if len(item) > 32 {
				return false
			}
			for _, child := range item {
				if !check(child, depth+1) {
					return false
				}
			}
		}
		return true
	}
	return check(value, 0)
}
