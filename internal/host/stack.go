package host

import (
	"encoding/json"
	"errors"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"net/netip"
	"path"
	"regexp"
)

// Candidate pins have verified registry manifest/config chains for linux/amd64.
// They are not a supported release combination until live acceptance succeeds.
const MongoImage = "docker.io/library/mongo@sha256:5168166d433e265883eb974bf562f56e0f325ed5df15f7479d7e9ca87820c791"

// MongoImageConfigDigest is the verified configuration blob of MongoImage.
const MongoImageConfigDigest = "sha256:b2574bf288de5392f16a3e4458263998841083b42d7eafb4afe99517f4989ead"

const PBMImage = "docker.io/percona/percona-backup-mongodb@sha256:2c69ec2dbd5be02df31577869df97c72781bf6fe6456471e8087b0e03136f672"

// PBMImageConfigDigest is the verified configuration blob of PBMImage.
const PBMImageConfigDigest = "sha256:2683982b272087d1f299f34872b630a68c9fac35cebade0b1fddc6b61bad0d68"

// BindParentTmpfsOptions gives non-root containers traversal of bind-mount
// parents without depending on the daemon's restrictive umask. Root creates
// the mount targets; the workload cannot write or chmod these root-owned
// directories. The actual credential/config binds remain read-only.
const BindParentTmpfsOptions = "rw,noexec,nosuid,nodev,size=1m,mode=0555,uid=0,gid=0"

var replicaName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

// StackFiles contains only non-secret configuration. Installation must create
// secret mounts separately, verify ownership/mode, and initialize the replica
// set and users before starting the steady-state PBM agent.
type StackFiles struct{ compose, mongod []byte }

func (s StackFiles) ComposeJSON() []byte { return append([]byte(nil), s.compose...) }
func (s StackFiles) MongodJSON() []byte  { return append([]byte(nil), s.mongod...) }

// RenderStack builds the fixed steady-state container layout. JSON is a YAML
// subset accepted by Compose and mongod. No shell interpolation is used. It
// neither installs software nor authorizes execution. Loopback is bound for
// MongoDB's first-user localhost exception; external traffic binds only to the
// explicit private address. TLS clients must use a certificate-covered name/IP.
func RenderStack(privateIP netip.Addr, replicaSet string, layout hostlayout.Layout) (StackFiles, error) {
	if !layout.Valid() || !privateIP.Is4() || !privateIP.IsPrivate() || !replicaName.MatchString(replicaSet) {
		return StackFiles{}, errors.New("invalid private stack identity")
	}
	mongod := map[string]any{
		"storage": map[string]any{"dbPath": "/data/db"},
		"net": map[string]any{"port": 27017, "bindIp": "127.0.0.1," + privateIP.String(), "tls": map[string]any{
			"mode": "requireTLS", "certificateKeyFile": "/etc/mongodb/tls/mongod.pem", "CAFile": "/etc/mongodb/tls/ca.pem", "allowConnectionsWithoutCertificates": true,
		}},
		"security":    map[string]any{"authorization": "enabled", "keyFile": "/run/secrets/mongod-keyfile"},
		"replication": map[string]any{"replSetName": replicaSet},
	}
	mongo := containerService(MongoImage, []string{"/usr/bin/mongod"}, []string{"--config", "/etc/mongodb/mongod.json"}, []mount{
		bindMount(layout.MongoDataDirectory(), "/data/db", false),
		bindMount(path.Join(layout.StackDirectory(), "config/mongod.json"), "/etc/mongodb/mongod.json", true),
		bindMount(path.Join(layout.StackDirectory(), "tls/mongod"), "/etc/mongodb/tls", true),
		bindMount(path.Join(layout.StackDirectory(), "secrets/mongod-keyfile"), "/run/secrets/mongod-keyfile", true),
	})
	// The pinned Mongo image declares both /data/db and /data/configdb as
	// VOLUME destinations. This single replica-set member is not a config
	// server: cover the unused destination so Docker cannot allocate an
	// unrecorded anonymous persistent volume when this service is created.
	mongo["tmpfs"] = []string{
		"/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
		"/data/configdb:rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001",
		"/etc/mongodb:" + BindParentTmpfsOptions,
		"/run/secrets:" + BindParentTmpfsOptions,
	}
	pbm := containerService(PBMImage, []string{"pbm-agent"}, []string{"-f", "/etc/pbm/agent.yaml"}, []mount{
		bindMount(path.Join(layout.StackDirectory(), "secrets/pbm-agent.yaml"), "/etc/pbm/agent.yaml", true),
		bindMount(path.Join(layout.StackDirectory(), "tls/pbm"), "/etc/mongodb/tls", true),
	})
	pbm["tmpfs"] = []string{
		"/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
		"/etc/pbm:" + BindParentTmpfsOptions,
		"/etc/mongodb:" + BindParentTmpfsOptions,
	}
	compose := map[string]any{"name": layout.StackName(), "services": map[string]any{"mongod": mongo, "pbm": pbm}}
	mongoBytes, err := json.MarshalIndent(mongod, "", "  ")
	if err != nil {
		return StackFiles{}, errors.New("stack configuration encoding failed")
	}
	composeBytes, err := json.MarshalIndent(compose, "", "  ")
	if err != nil {
		return StackFiles{}, errors.New("container configuration encoding failed")
	}
	return StackFiles{compose: composeBytes, mongod: mongoBytes}, nil
}

type mount struct {
	Type     string          `json:"type"`
	Source   string          `json:"source"`
	Target   string          `json:"target"`
	ReadOnly bool            `json:"read_only"`
	Bind     map[string]bool `json:"bind"`
}

func bindMount(source, target string, readOnly bool) mount {
	return mount{Type: "bind", Source: source, Target: target, ReadOnly: readOnly, Bind: map[string]bool{"create_host_path": false}}
}
func containerService(image string, entrypoint, command []string, mounts []mount) map[string]any {
	return map[string]any{
		"image": image, "platform": "linux/amd64", "restart": "unless-stopped",
		"network_mode": "host", "user": "10001:10001", "read_only": true,
		"cap_drop": []string{"ALL"}, "security_opt": []string{"no-new-privileges:true"},
		"entrypoint": entrypoint, "command": command, "volumes": mounts,
		"tmpfs":   []string{"/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777"},
		"ulimits": map[string]any{"nofile": map[string]int{"soft": 64000, "hard": 64000}},
		"logging": map[string]any{"driver": "local", "options": map[string]string{"max-size": "10m", "max-file": "3"}},
	}
}
