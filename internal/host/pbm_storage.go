// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/config"
)

// PBMStorageConfiguration is immutable desired configuration, not authority to
// alter a database, enable PITR, or write to a bucket. Applying it requires the
// original operation claim and independently verified storage protections.
type PBMStorageConfiguration struct {
	data             []byte
	manifestRevision string
	digest           string
	pitrSpan         time.Duration
}

func (c PBMStorageConfiguration) JSON() []byte             { return bytes.Clone(c.data) }
func (c PBMStorageConfiguration) SHA256() string           { return c.digest }
func (c PBMStorageConfiguration) ManifestRevision() string { return c.manifestRevision }

// PITRSpan is the manifest's oplogSpanMin. PBM 2.15 starts its slicer timer when
// a backup completes and uploads the first oplog chunk one full span later.
func (c PBMStorageConfiguration) PITRSpan() time.Duration { return c.pitrSpan }

// RenderProvisionedPBMStorage preserves the manifest's destination and PITR
// choice. PBM 2.15 uses GCE metadata credentials when workloadIdentity is true.
// No connection URI or static cloud credential is included in this document.
// Pass it through PBM config.Parse (its strict YAML parser). Unmarshalling into
// PBM types with encoding/json drops GCS credentials because that field is
// intentionally excluded from PBM JSON output.
func RenderProvisionedPBMStorage(configuration config.ProvisioningConfiguration) (PBMStorageConfiguration, error) {
	if _, err := RenderProvisionedStack(configuration); err != nil {
		return PBMStorageConfiguration{}, err
	}
	var wire struct {
		Spec struct {
			PBM struct {
				Bucket string `json:"bucket"`
				Prefix string `json:"prefix"`
				PITR   struct {
					Enabled bool  `json:"enabled"`
					Span    int64 `json:"oplogSpanMin"`
				} `json:"pitr"`
				Backup struct {
					Compression string `json:"compression"`
					Parallel    int    `json:"parallelCollections"`
				} `json:"backup"`
			} `json:"pbm"`
		} `json:"spec"`
	}
	if json.Unmarshal(configuration.Manifest().JSON(), &wire) != nil {
		return PBMStorageConfiguration{}, errors.New("invalid PBM manifest projection")
	}
	p := wire.Spec.PBM
	// Reserve half of GCS's object-name limit for PBM's generated suffixes.
	if !canonicalPBMPrefix(p.Prefix) || p.Backup.Compression != "s2" || p.Backup.Parallel != 1 || p.PITR.Span < 1 || p.PITR.Span > (1<<63-1)/int64(time.Minute) {
		return PBMStorageConfiguration{}, errors.New("unsupported PBM storage profile")
	}
	payload := struct {
		Storage struct {
			Type string `json:"type"`
			GCS  struct {
				Bucket      string `json:"bucket"`
				Prefix      string `json:"prefix"`
				Credentials struct {
					WorkloadIdentity bool `json:"workloadIdentity"`
				} `json:"credentials"`
			} `json:"gcs"`
		} `json:"storage"`
		PITR struct {
			Enabled     bool   `json:"enabled"`
			Span        int64  `json:"oplogSpanMin"`
			Compression string `json:"compression"`
		} `json:"pitr"`
		Backup struct {
			Compression string `json:"compression"`
			Parallel    int    `json:"numParallelCollections"`
		} `json:"backup"`
	}{}
	payload.Storage.Type = "gcs"
	payload.Storage.GCS.Bucket, payload.Storage.GCS.Prefix = p.Bucket, p.Prefix
	payload.Storage.GCS.Credentials.WorkloadIdentity = true
	payload.PITR.Enabled, payload.PITR.Span, payload.PITR.Compression = p.PITR.Enabled, p.PITR.Span, "s2"
	payload.Backup.Compression, payload.Backup.Parallel = "s2", 1
	data, err := json.Marshal(payload)
	if err != nil {
		return PBMStorageConfiguration{}, errors.New("PBM storage configuration encoding failed")
	}
	sum := sha256.Sum256(data)
	return PBMStorageConfiguration{data, configuration.Revision(), hex.EncodeToString(sum[:]), time.Duration(p.PITR.Span) * time.Minute}, nil
}

func canonicalPBMPrefix(value string) bool {
	if value == "" || len(value) > 512 || value == "." || strings.HasPrefix(value, "/") || path.Clean(value) != value {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." || segment == "" {
			return false
		}
	}
	for _, c := range value {
		valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '_' || c == '-' || c == '.'
		if !valid {
			return false
		}
	}
	return true
}
