package model

import (
	"sort"

	"github.com/threagile/threagile/pkg/types"
)

// applyOpenPath marks every asset that internet traffic reaches through an edge component. The
// walk starts at each asset that sets internet and follows business links. Every forwarding
// asset it reaches is marked and walked through, and the first asset on a path that does not
// forward is marked and ends that path. Authentication on a hop does not end the walk, since a
// certificate between a proxy and an application authenticates the proxy, not the party whose
// request the proxy forwards. The grade is derived so that no model can leave it out.
func applyOpenPath(parsedModel *types.Model) {
	frontier := make([]string, 0)
	seen := make(map[string]bool)
	for id, asset := range parsedModel.TechnicalAssets {
		if asset.Internet {
			frontier = append(frontier, id)
			seen[id] = true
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
