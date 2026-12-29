package host

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
)

func TestStackRejectsPublicOrInjectableConfiguration(t *testing.T) {
	for _, tc := range []struct{ ip, name string }{
		{"8.8.8.8", "rs0"}, {"127.0.0.1", "rs0"}, {"::ffff:10.20.30.10", "rs0"},
		{"10.20.30.10", "rs0\nsecurity: disabled"}, {"10.20.30.10", "$(command)"}, {"10.20.30.10", ""},
	} {
		files, err := RenderStack(netip.MustParseAddr(tc.ip), tc.name, testLayout(t))
		if err == nil || len(files.ComposeJSON()) != 0 || len(files.MongodJSON()) != 0 {
			t.Fatal("invalid input produced runnable configuration")
		}
	}
}

func TestStackSecurityBoundaries(t *testing.T) {
	files, err := RenderStack(netip.MustParseAddr("10.20.30.10"), "rs0", testLayout(t))
	if err != nil {
		t.Fatal(err)
	}
	var mongo struct {
		Net struct {
			BindIP string `json:"bindIp"`
			TLS    struct {
				Mode, CertificateKeyFile, CAFile    string
				AllowConnectionsWithoutCertificates bool
			}
		}
		Security    struct{ Authorization, KeyFile string }
		Replication struct{ ReplSetName string }
	}
	if err := json.Unmarshal(files.MongodJSON(), &mongo); err != nil {
		t.Fatal(err)
	}
	if mongo.Net.BindIP != "127.0.0.1,10.20.30.10" || mongo.Net.TLS.Mode != "requireTLS" || mongo.Security.Authorization != "enabled" || mongo.Security.KeyFile == "" || mongo.Net.TLS.CertificateKeyFile == "" || mongo.Net.TLS.CAFile == "" {
		t.Fatal("database transport/authentication boundary missing")
	}
	// Password authentication is still mandatory; application clients need not
	// carry a server/member certificate to establish encrypted transport.
	if !mongo.Net.TLS.AllowConnectionsWithoutCertificates {
		t.Fatal("password clients incorrectly require member certificates")
	}
	var compose struct {
		Services map[string]struct {
			Image       string   `json:"image"`
			Platform    string   `json:"platform"`
			User        string   `json:"user"`
			ReadOnly    bool     `json:"read_only"`
			CapDrop     []string `json:"cap_drop"`
			SecurityOpt []string `json:"security_opt"`
			Volumes     []mount  `json:"volumes"`
			Entrypoint  []string `json:"entrypoint"`
		}
	}
	if err := json.Unmarshal(files.ComposeJSON(), &compose); err != nil {
		t.Fatal(err)
	}
	if len(compose.Services) != 2 {
		t.Fatal("unexpected service")
	}
	for name, service := range compose.Services {
		if service.Platform != "linux/amd64" || service.User != "10001:10001" || !service.ReadOnly || len(service.CapDrop) != 1 || service.CapDrop[0] != "ALL" || len(service.SecurityOpt) != 1 || service.SecurityOpt[0] != "no-new-privileges:true" {
			t.Fatal("container privilege boundary missing")
		}
		expected := MongoImage
		if name == "pbm" {
			expected = PBMImage
		}
		if service.Image != expected {
			t.Fatal("unpinned image")
		}
		for _, volume := range service.Volumes {
			if volume.Type != "bind" || volume.Bind["create_host_path"] {
				t.Fatal("missing host file may be created silently")
			}
			if !volume.ReadOnly && (name != "mongod" || volume.Target != "/data/db") {
				t.Fatal("unexpected writable host mount")
			}
		}
		if len(service.Entrypoint) != 1 || service.Entrypoint[0] == "sh" {
			t.Fatal("shell or image wrapper used")
		}
	}
	// Confirm emitted JSON remains consumable by the repository's YAML parser.
	for _, data := range [][]byte{files.ComposeJSON(), files.MongodJSON()} {
		var parsed map[string]any
		if err := yaml.Unmarshal(data, &parsed); err != nil {
			t.Fatal(err)
		}
	}
	again, err := RenderStack(netip.MustParseAddr("10.20.30.10"), "rs0", testLayout(t))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(files.ComposeJSON(), again.ComposeJSON()) || !bytes.Equal(files.MongodJSON(), again.MongodJSON()) {
		t.Fatal("nondeterministic configuration")
	}
	copied := files.ComposeJSON()
	copied[0] = 0
	if files.ComposeJSON()[0] == 0 {
		t.Fatal("mutable configuration alias")
	}
}

func testLayout(t *testing.T) hostlayout.Layout {
	t.Helper()
	layout, err := hostlayout.New("/opt/ctrldb-example", "/srv/example-data")
	if err != nil {
		t.Fatal(err)
	}
	return layout
}
func TestStackUsesExplicitHostPaths(t *testing.T) {
	files, err := RenderStack(netip.MustParseAddr("10.20.30.10"), "rs0", testLayout(t))
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Name     string
		Services map[string]struct{ Volumes []mount }
	}
	if err := json.Unmarshal(files.ComposeJSON(), &compose); err != nil {
		t.Fatal(err)
	}
	if compose.Name != "ctrldb-example" {
		t.Fatal("fixed compose identity")
	}
	expected := map[string]string{"mongod:/data/db": "/srv/example-data/mongod", "mongod:/etc/mongodb/mongod.json": "/opt/ctrldb-example/config/mongod.json", "mongod:/etc/mongodb/tls": "/opt/ctrldb-example/tls/mongod", "mongod:/run/secrets/mongod-keyfile": "/opt/ctrldb-example/secrets/mongod-keyfile", "pbm:/etc/pbm/agent.yaml": "/opt/ctrldb-example/secrets/pbm-agent.yaml", "pbm:/etc/mongodb/tls": "/opt/ctrldb-example/tls/pbm"}
	for service, spec := range compose.Services {
		for _, volume := range spec.Volumes {
			key := service + ":" + volume.Target
			if expected[key] != volume.Source {
				t.Fatal("mount escaped explicit layout")
			}
			delete(expected, key)
		}
	}
	if len(expected) != 0 {
		t.Fatal("expected mount missing")
	}
	if _, err := RenderStack(netip.MustParseAddr("10.20.30.10"), "rs0", hostlayout.Layout{}); err == nil {
		t.Fatal("empty layout accepted")
	}
}

func TestMongoServiceCoversInheritedImageVolumes(t *testing.T) {
	files, err := RenderStack(netip.MustParseAddr("10.20.30.10"), "rs0", testLayout(t))
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Volumes []mount
			Tmpfs   []string
		}
	}
	if err := json.Unmarshal(files.ComposeJSON(), &compose); err != nil {
		t.Fatal(err)
	}
	mongo := compose.Services["mongod"]
	// These are the VOLUME destinations in the pinned image configuration.
	// Each must have exactly one explicit mount; otherwise container creation
	// silently allocates a persistent anonymous volume outside the data disk.
	covered := map[string]int{"/data/db": 0, "/data/configdb": 0}
	for _, m := range mongo.Volumes {
		if _, inherited := covered[m.Target]; inherited {
			covered[m.Target]++
		}
	}
	for _, spec := range mongo.Tmpfs {
		target, options, ok := strings.Cut(spec, ":")
		if !ok {
			t.Fatal("invalid temporary mount")
		}
		if _, inherited := covered[target]; inherited {
			covered[target]++
			if target != "/data/configdb" || options != "rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=10001,gid=10001" {
				t.Fatal("persistent data obscured or unused image volume not bounded")
			}
		}
	}
	for target, count := range covered {
		if count != 1 {
			t.Fatalf("image volume %s has %d explicit mounts", target, count)
		}
	}
}

func TestStackNonRootMountParents(t *testing.T) {
	files, err := RenderStack(netip.MustParseAddr("10.20.30.10"), "rs0", testLayout(t))
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct{ Tmpfs []string }
	}
	if err := json.Unmarshal(files.ComposeJSON(), &compose); err != nil {
		t.Fatal(err)
	}
	for service, targets := range map[string][]string{"mongod": {"/etc/mongodb", "/run/secrets"}, "pbm": {"/etc/pbm", "/etc/mongodb"}} {
		found := map[string]string{}
		for _, spec := range compose.Services[service].Tmpfs {
			target, options, _ := strings.Cut(spec, ":")
			found[target] = options
		}
		for _, target := range targets {
			if found[target] != "rw,noexec,nosuid,nodev,size=1m,mode=0555,uid=0,gid=0" {
				t.Fatalf("%s mount parent %s inaccessible or writable", service, target)
			}
		}
	}
}
