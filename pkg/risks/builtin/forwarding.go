package builtin

import "github.com/threagile/threagile/pkg/types"

// maxForwardingHops bounds the walk back through forwarding assets. A request in a real
// network crosses only a few of them (an edge proxy, a firewall pair, a private endpoint),
// so four hops reach the originating caller without risking a long walk through a cycle.
const maxForwardingHops = 4

// PlatformDeliveredTag marks a link that the cloud platform delivers on the resource's
// behalf, such as a diagnostic setting that sends logs to a workspace. The resource builds
// no request for such a link, so request-forgery rules leave it out.
const PlatformDeliveredTag = "flow:platform-delivered"

// isForwarding reports whether an asset only carries traffic onward (a load balancer, a
// firewall, a reverse proxy, or a private endpoint) rather than acting on its content.
func isForwarding(asset *types.TechnicalAsset) bool {
	return asset != nil && asset.Technologies.GetAttribute(types.IsTrafficForwarding)
}

// originatingLinks returns the links by which non-forwarding callers send traffic into a
// forwarding asset, following further forwarding assets up to maxForwardingHops. A rule
// uses it to charge a finding to the asset that builds the request rather than to the hop
// that only carries it. The result is empty when no such caller exists within the bound.
func originatingLinks(input *types.Model, hop *types.TechnicalAsset) []*types.CommunicationLink {
	result := make([]*types.CommunicationLink, 0)
	visited := map[string]bool{hop.Id: true}
	frontier := []*types.TechnicalAsset{hop}
	for depth := 0; depth < maxForwardingHops && len(frontier) > 0; depth++ {
		next := make([]*types.TechnicalAsset, 0)
		for _, asset := range frontier {
			for _, link := range input.IncomingTechnicalCommunicationLinksMappedByTargetId[asset.Id] {
				caller := input.TechnicalAssets[link.SourceId]
				if caller == nil || visited[caller.Id] {
					continue
				}
				visited[caller.Id] = true
				if isForwarding(caller) {
					next = append(next, caller)
				} else {
					result = append(result, link)
				}
			}
		}
		frontier = next
	}
	return result
}

// shieldedByWaf reports whether every web path into a link's source passes a WAF, following
// forwarding assets up to maxForwardingHops. A source that is itself a WAF is shielded, and
// a forwarding source is shielded when all its incoming web links are.
func shieldedByWaf(input *types.Model, source *types.TechnicalAsset, depth int) bool {
	if source.Technologies.GetAttribute(types.WAF) {
		return true
	}
	if !isForwarding(source) || depth >= maxForwardingHops {
		return false
	}
	found := false
	for _, link := range input.IncomingTechnicalCommunicationLinksMappedByTargetId[source.Id] {
		if !link.Protocol.IsPotentialWebAccessProtocol() {
			continue
		}
		found = true
		if !shieldedByWaf(input, input.TechnicalAssets[link.SourceId], depth+1) {
			return false
		}
	}
	return found
}
