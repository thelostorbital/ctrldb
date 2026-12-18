// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostdocker

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"path"
	"time"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostsession"
)

// This public registry configuration was verified through the pinned manifest.
// Its original bytes retain the config digest; no registry token is embedded.
//
//go:embed pbm_image_config.json
var pbmImageConfig []byte

type PBMServiceRequest MongoServiceRequest

// PBMService is an immutable fixed recipe, not permission to start an agent.
type PBMService struct {
	request      PBMServiceRequest
	body         []byte
	name, digest string
}

func (s PBMService) JSON() []byte               { return append([]byte(nil), s.body...) }
func (s PBMService) Name() string               { return s.name }
func (s PBMService) SHA256() string             { return s.digest }
func (s PBMService) Request() PBMServiceRequest { return s.request }

func RenderPBMService(r PBMServiceRequest, now time.Time) (PBMService, error) {
	if !r.Layout.Valid() || !fullID.MatchString(r.ClaimSHA256) || !fullID.MatchString(r.BundleSHA256) || !operationName.MatchString(r.OperationID) || now.IsZero() || r.ExpiresAt.Nanosecond() != 0 || !r.ExpiresAt.After(now) || r.ExpiresAt.Sub(now) > hostsession.MaxDuration {
		return PBMService{}, errEngine
	}
	digest := sha256.Sum256(pbmImageConfig)
	if "sha256:"+hex.EncodeToString(digest[:]) != host.PBMImageConfigDigest {
		return PBMService{}, errEngine
	}
	var image struct {
		OS           string `json:"os"`
		Architecture string `json:"architecture"`
		Config       struct {
			Env          []string          `json:"Env"`
			Labels       map[string]string `json:"Labels"`
			Volumes      map[string]any    `json:"Volumes"`
			ExposedPorts map[string]any    `json:"ExposedPorts"`
		} `json:"config"`
	}
	if json.Unmarshal(pbmImageConfig, &image) != nil || image.OS != "linux" || image.Architecture != "amd64" || len(image.Config.Volumes) != 0 || len(image.Config.ExposedPorts) != 0 || image.Config.Labels == nil {
		return PBMService{}, errEngine
	}
	labels := image.Config.Labels
	labels["dev.ctrldb.operation"], labels["dev.ctrldb.claim-sha256"], labels["dev.ctrldb.bundle-sha256"], labels["dev.ctrldb.service"] = r.OperationID, r.ClaimSHA256, r.BundleSHA256, "pbm"
	root := r.Layout.StackDirectory()
	body := map[string]any{
		"Image": host.PBMImage, "Entrypoint": []string{"pbm-agent"}, "Cmd": []string{"-f", "/etc/pbm/agent.yaml"},
		"User": "10001:10001", "WorkingDir": "/tmp",
		"AttachStdout": false, "AttachStderr": false, "OpenStdin": false, "StdinOnce": false, "Tty": false,
		"Env": append(image.Config.Env, "HOME=/tmp"), "Volumes": nil, "ExposedPorts": nil, "Labels": labels,
		"Healthcheck": map[string]any{"Test": []string{"NONE"}},
		"HostConfig": map[string]any{
			"NetworkMode": "host", "ReadonlyRootfs": true, "Privileged": false,
			"CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
			"RestartPolicy": map[string]any{"Name": "unless-stopped", "MaximumRetryCount": 0},
			"AutoRemove":    false, "Init": true, "PidMode": "", "IpcMode": "private", "CgroupnsMode": "private", "UTSMode": "", "UsernsMode": "",
			"PublishAllPorts": false, "Runtime": "runc",
			"Mounts": []jobMount{{"bind", path.Join(root, "secrets/pbm-agent.yaml"), "/etc/pbm/agent.yaml", true}, {"bind", path.Join(root, "tls/pbm"), "/etc/mongodb/tls", true}},
			"Tmpfs":  map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m,mode=1777", "/etc/pbm": host.BindParentTmpfsOptions, "/etc/mongodb": host.BindParentTmpfsOptions},
			"Memory": int64(512 << 20), "MemorySwap": int64(512 << 20), "NanoCpus": int64(500000000), "PidsLimit": 128,
			"Ulimits":   []map[string]any{{"Name": "core", "Soft": 0, "Hard": 0}, {"Name": "nofile", "Soft": 64000, "Hard": 64000}},
			"LogConfig": map[string]any{"Type": "local", "Config": map[string]string{"max-size": "10m", "max-file": "3"}},
		},
	}
	data, err := json.Marshal(body)
	if err != nil {
		return PBMService{}, errEngine
	}
	sum := sha256.Sum256(data)
	return PBMService{request: r, body: data, name: r.Layout.StackName() + "-pbm", digest: hex.EncodeToString(sum[:])}, nil
}
