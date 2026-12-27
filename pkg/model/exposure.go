package model

import (
	"sort"

	"github.com/threagile/threagile/pkg/types"
)

// applyOpenPath marks every asset that internet traffic reaches through an edge component. The
// walk starts at each asset that sets internet and either forwards or is an internet-side caller
// (an external entity or an out-of-scope asset), and follows business links. An in-scope
// application that sets internet ends its own path, since its backend calls are not internet
// traffic. Every forwarding asset the walk reaches is marked and walked through, and the first
// asset on a path that does not forward is marked and ends that path. Authentication on a hop does not end the walk, since a
// certificate between a proxy and an application authenticates the proxy, not the party whose
// request the proxy forwards. The grade is derived so that no model can leave it out.
//
// A forwarding asset is one whose technology is marked open_path_forwarding, which is a different
// set from traffic_forwarding: it adds the gateways, the service mesh, and the AI guardrail, and
// leaves out the cross-domain devices and the network encryptor.
func applyOpenPath(parsedModel *types.Model) {
	frontier := make([]string, 0)
	seen := make(map[string]bool)
	for id, asset := range parsedModel.TechnicalAssets {
		if !asset.Internet {
			continue
		}
		seen[id] = true
		if asset.OutOfScope || asset.Type == types.ExternalEntity ||
			asset.Technologies.GetAttribute(types.IsOpenPathForwarding) {
			frontier = append(frontier, id)
		}
	}
	sort.Strings(frontier)

	for len(frontier) > 0 {
		source := parsedModel.TechnicalAssets[frontier[len(frontier)-1]]
		frontier = frontier[:len(frontier)-1]
		for _, link := range source.CommunicationLinks {
			target, ok := parsedModel.TechnicalAssets[link.TargetId]
			if !ok || link.Usage != types.Business || seen[target.Id] {
				continue
			}
			seen[target.Id] = true
			target.InternetReachable = true
			if target.Technologies.GetAttribute(types.IsOpenPathForwarding) {
				frontier = append(frontier, target.Id)
			}
		}
	}
}
