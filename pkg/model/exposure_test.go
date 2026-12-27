package model

import (
	"testing"

	"github.com/threagile/threagile/pkg/types"
)

func exposureAsset(id string, internet, forwarding bool, links ...*types.CommunicationLink) *types.TechnicalAsset {
	asset := &types.TechnicalAsset{Id: id, Internet: internet, CommunicationLinks: links}
	if forwarding {
		asset.Technologies = types.TechnologyList{{Name: "reverse-proxy", Attributes: map[string]bool{types.IsOpenPathForwarding: true}}}
	}
	return asset
}

func exposureLink(target string, usage types.Usage) *types.CommunicationLink {
	return &types.CommunicationLink{TargetId: target, Usage: usage}
}

func TestApplyOpenPath(t *testing.T) {
	// edge (internet) -> proxy (forwarding) -> app -> database, with a devops link from the edge
	// to a build server and an internal caller of a second app.
	assets := map[string]*types.TechnicalAsset{
		"edge":     exposureAsset("edge", true, true, exposureLink("proxy", types.Business), exposureLink("build", types.DevOps)),
		"proxy":    exposureAsset("proxy", false, true, exposureLink("app", types.Business)),
		"app":      exposureAsset("app", false, false, exposureLink("database", types.Business)),
		"database": exposureAsset("database", false, false),
		"build":    exposureAsset("build", false, false),
		"internal": exposureAsset("internal", false, false, exposureLink("other", types.Business)),
		"other":    exposureAsset("other", false, false),
	}
	applyOpenPath(&types.Model{TechnicalAssets: assets})

	expected := map[string]bool{
		"edge":     false, // direct, which IsInternetExposed already covers
		"proxy":    true,  // forwarding, on the path
		"app":      true,  // the first asset that does not forward
		"database": false, // behind the application, so the walk has ended
		"build":    false, // reached over a devops link only
		"internal": false,
		"other":    false,
	}
	for id, want := range expected {
		if got := assets[id].InternetReachable; got != want {
			t.Errorf("%s: InternetReachable = %v, want %v", id, got, want)
		}
	}
}

func TestApplyOpenPathHandlesCycles(t *testing.T) {
	assets := map[string]*types.TechnicalAsset{
		"edge": exposureAsset("edge", true, true, exposureLink("a", types.Business)),
		"a":    exposureAsset("a", false, true, exposureLink("b", types.Business)),
		"b":    exposureAsset("b", false, true, exposureLink("a", types.Business), exposureLink("edge", types.Business)),
	}
	applyOpenPath(&types.Model{TechnicalAssets: assets})
	if !assets["a"].InternetReachable || !assets["b"].InternetReachable || assets["edge"].InternetReachable {
		t.Errorf("unexpected grades on a cycle: a=%v b=%v edge=%v",
			assets["a"].InternetReachable, assets["b"].InternetReachable, assets["edge"].InternetReachable)
	}
}
