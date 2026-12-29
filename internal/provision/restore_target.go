// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

import (
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"

	"github.com/thelostorbital/ctrldb/internal/config"
)

var errRestoreTarget = errors.New("restore target derivation refused")

var restoreOperationTag = regexp.MustCompile(`^op-([0-9a-f]{16})$`)

// RestoreTarget names the temporary isolated resources of one restore
// rehearsal. All of them are created and deleted by that operation.
type RestoreTarget struct {
	Configuration  config.ProvisioningConfiguration
	Instance       string
	DataDisk       string
	BootDisk       string
	Address        string
	ServiceAccount string
	Bucket         string
	Prefix         string
	Subnet         string
}

// DeriveRestoreTarget renders the restore-target manifest from the source
// deployment's reviewed manifest: the same project, zone, network, replica
// set, pinned host profile and backup prefix, with the primary and restore
// subnets exchanged, new operation-scoped names in the environment's
// namespace, an operation-scoped copy bucket and point-in-time slicing off.
// The target never routes to the source: it lives in the restore subnet with
// its own identity, which no source firewall admits.
func DeriveRestoreTarget(source config.ProvisioningConfiguration, operationID string) (RestoreTarget, error) {
	fail := func() (RestoreTarget, error) { return RestoreTarget{}, errRestoreTarget }
	match := restoreOperationTag.FindStringSubmatch(operationID)
	if match == nil || source.Revision() == "" {
		return fail()
	}
	tag := "rst" + match[1][:8]
	var m map[string]any
	if json.Unmarshal(source.Manifest().JSON(), &m) != nil {
		return fail()
	}
	object := func(parent map[string]any, keys ...string) map[string]any {
		for _, key := range keys {
			next, ok := parent[key].(map[string]any)
			if !ok {
				return nil
			}
			parent = next
		}
		return parent
	}
	spec := object(m, "spec")
	gcp, hostSpec, pbm := object(spec, "gcp"), object(spec, "host"), object(spec, "pbm")
	provisioning, verification := object(gcp, "networkProvisioning"), object(pbm, "verification", "network")
	members, _ := hostSpec["members"].([]any)
	if spec == nil || gcp == nil || hostSpec == nil || pbm == nil || provisioning == nil || verification == nil || len(members) != 1 || object(pbm, "pitr") == nil || object(hostSpec, "privateAddress") == nil || object(hostSpec, "dataDisk") == nil {
		return fail()
	}
	member, ok := members[0].(map[string]any)
	prefix, prefixOK := hostSpec["instancePrefix"].(string)
	restoreCIDR, cidrOK := verification["cidr"].(string)
	restoreSubnet, subnetOK := verification["subnet"].(string)
	backupPrefix, backupOK := pbm["prefix"].(string)
	class, _ := object(m, "metadata")["class"].(string)
	if !ok || !prefixOK || !cidrOK || !subnetOK || !backupOK {
		return fail()
	}
	network, err := netip.ParsePrefix(restoreCIDR)
	if err != nil || !network.Addr().Is4() {
		return fail()
	}
	// The fifth address avoids the provider-reserved low addresses.
	address := network.Masked().Addr().Next().Next().Next().Next().Next()
	namespace := config.GeneratedResourcePrefix
	if class == "disposable" {
		namespace = config.TestResourcePrefix
	}
	instancePrefix := prefix + "-" + tag
	account := namespace + "rst-" + match[1][:8]
	t := RestoreTarget{
		Instance: instancePrefix + "-db", DataDisk: instancePrefix + "-data", Address: instancePrefix + "-address",
		ServiceAccount: account + "@" + source.Project() + ".iam.gserviceaccount.com",
		Bucket:         source.Project() + "-ctrldb-" + tag, Subnet: restoreSubnet, Prefix: backupPrefix,
	}
	hostSpec["instancePrefix"], hostSpec["serviceAccount"] = instancePrefix, t.ServiceAccount
	member["name"] = t.Instance
	object(hostSpec, "dataDisk")["name"] = t.DataDisk
	object(hostSpec, "privateAddress")["name"], object(hostSpec, "privateAddress")["ip"] = t.Address, address.String()
	gcp["subnet"], verification["subnet"] = verification["subnet"], gcp["subnet"]
	provisioning["cidr"], verification["cidr"] = verification["cidr"], provisioning["cidr"]
	pbm["bucket"] = t.Bucket
	object(pbm, "pitr")["enabled"] = false
	raw, err := json.Marshal(m)
	if err != nil {
		return fail()
	}
	document, err := config.DecodeManifest(raw)
	if err != nil {
		return fail()
	}
	t.Configuration, err = config.ProvisioningConfigurationFromManifest(document)
	if err != nil || t.Configuration.Instance() != t.Instance || t.Configuration.Subnet() != t.Subnet || t.Configuration.Project() != source.Project() || t.Configuration.Zone() != source.Zone() || t.Configuration.Network() != source.Network() {
		return fail()
	}
	t.BootDisk = t.Instance + "-boot"
	return t, nil
}
