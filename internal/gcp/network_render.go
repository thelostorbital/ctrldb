// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package gcp

import ()

// Fixed WF-TEST-01 T1-T4 argument templates. Every value interpolated here
// is a validated resource name, region, CIDR, or protocol constant; there is
// no shell, no caller argv, no --async, and every command carries the explicit
// account and project (and region where the resource is regional). Absence is
// proven by an exact-name list which returns an empty JSON array, because
// gcloud describe reports absence only through exit status and human text.
const (
	networkFormat   = "--format=json(id,name,selfLink,autoCreateSubnetworks,IPv4Range,peerings[].name,description)"
	subnetFormat    = "--format=json(id,name,selfLink,region,network,ipCidrRange,privateIpGoogleAccess,purpose,secondaryIpRanges[].ipCidrRange,stackType,enableFlowLogs)"
	routerFormat    = "--format=json(id,name,selfLink,region,network,nats[].name,interfaces[].name,bgpPeers[].name,encryptedInterconnectRouter)"
	natFormat       = "--format=json(name,natIpAllocateOption,sourceSubnetworkIpRangesToNat,natIps,type)"
	natOwnerFormat  = "--format=json(id,name,selfLink,region,network,nats[].name,nats[].natIpAllocateOption,nats[].sourceSubnetworkIpRangesToNat,nats[].natIps,nats[].type)"
	allSubnetFormat = "--format=json(name,region,ipCidrRange,secondaryIpRanges[].ipCidrRange,selfLink)"
	natStatusFmt    = "--format=json(result.network,result.natStatus[].name,result.natStatus[].minExtraNatIpsNeeded)"
	firewallFormat  = "--format=json(id,name,selfLink,network,direction,disabled,priority,description,sourceRanges,sourceTags,targetTags,destinationRanges,sourceServiceAccounts,targetServiceAccounts,allowed[].IPProtocol,allowed[].ports,denied[].IPProtocol,denied[].ports,logConfig.enable)"
)

func exactNameFilter(name string) string { return "--filter=name=" + name }

func networkObserveArguments(command commandContext, vpc string) []string {
	return globalArguments(command, "compute", "networks", "list", exactNameFilter(vpc), networkFormat)
}

func subnetObserveArguments(command commandContext, subnet string) []string {
	return globalArguments(command, "compute", "networks", "subnets", "list", "--regions="+command.region, exactNameFilter(subnet), subnetFormat)
}

func routerObserveArguments(command commandContext, router string) []string {
	return globalArguments(command, "compute", "routers", "list", "--regions="+command.region, exactNameFilter(router), routerFormat)
}

func natObserveArguments(command commandContext, router string) []string {
	return globalArguments(command, "compute", "routers", "nats", "list", "--router="+router, "--region="+command.region, natFormat)
}

func firewallObserveArguments(command commandContext, name string) []string {
	return globalArguments(command, "compute", "firewall-rules", "list", exactNameFilter(name), firewallFormat)
}
