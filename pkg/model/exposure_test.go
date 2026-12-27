package model

import (
	"strings"
	"testing"

	"github.com/threagile/threagile/pkg/input"
	"github.com/threagile/threagile/pkg/types"
)

func exposureAsset(id string, internet, forwarding bool, links ...*types.CommunicationLink) *types.TechnicalAsset {
	asset := &types.TechnicalAsset{Id: id, Type: types.Process, Internet: internet, CommunicationLinks: links}
	if forwarding {
		asset.Technologies = types.TechnologyList{{Name: "reverse-proxy", Attributes: map[string]bool{types.IsOpenPathForwarding: true}}}
	}
	return asset
}

func TestApplyOpenPathSeeds(t *testing.T) {
	// An in-scope application that sets internet ends its own path. An out-of-scope client and an
	// external entity are internet-side callers, so the walk starts from each.
	client := exposureAsset("client", true, false, exposureLink("desktop", types.Business))
	client.OutOfScope = true
	partner := exposureAsset("partner", true, false, exposureLink("api", types.Business))
	partner.Type = types.ExternalEntity
	hop := exposureAsset("hop", false, true, exposureLink("behind", types.Business))
	hop.OutOfScope = true
	assets := map[string]*types.TechnicalAsset{
		"site":     {Id: "site", Type: types.Process, Internet: true, CommunicationLinks: []*types.CommunicationLink{exposureLink("database", types.Business)}},
		"database": {Id: "database", Type: types.Datastore},
		"client":   client,
		"desktop":  {Id: "desktop", Type: types.Process, CommunicationLinks: []*types.CommunicationLink{exposureLink("hop", types.Business)}},
		"hop":      hop,
		"behind":   {Id: "behind", Type: types.Process},
		"partner":  partner,
		"api":      {Id: "api", Type: types.Process},
		// A forwarding hop that is out of scope is still walked through.
		"portal": exposureAsset("portal", true, true, exposureLink("cdn", types.Business)),
		"cdn":    hopOutOfScope("cdn", exposureLink("origin", types.Business)),
		"origin": {Id: "origin", Type: types.Process},
	}
	applyOpenPath(&types.Model{TechnicalAssets: assets})
	for id, want := range map[string]bool{"database": false, "desktop": true, "hop": false, "behind": false, "api": true, "cdn": true, "origin": true} {
		if got := assets[id].InternetReachable; got != want {
			t.Errorf("%s: InternetReachable = %v, want %v", id, got, want)
		}
	}
}

func hopOutOfScope(id string, links ...*types.CommunicationLink) *types.TechnicalAsset {
	asset := exposureAsset(id, false, true, links...)
	asset.OutOfScope = true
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

// ParseModel runs the walk with the catalog's own forwarding attribute, and rejects the retired
// model field.
func TestParseModelDerivesOpenPath(t *testing.T) {
	edge := createTechnicalAsset(types.Internal, types.Operational, types.Operational)
	edge.ID, edge.Technology, edge.Internet = "edge", "gateway", true
	edge.CommunicationLinks = map[string]input.CommunicationLink{"Forward": {
		Target: "app", Usage: "business", Protocol: "https", Authentication: "none", Authorization: "none",
	}}
	app := createTechnicalAsset(types.Internal, types.Operational, types.Operational)
	app.ID, app.Technology = "app", "web-application"

	parsed, err := ParseModel(&mockConfig{}, createInputModel(map[string]input.TechnicalAsset{"Edge": edge, "App": app},
		map[string]input.DataAsset{}), make(types.RiskRules), make(types.RiskRules))
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.TechnicalAssets["app"].InternetReachable || parsed.TechnicalAssets["edge"].InternetReachable {
		t.Errorf("app = %v, edge = %v", parsed.TechnicalAssets["app"].InternetReachable, parsed.TechnicalAssets["edge"].InternetReachable)
	}

	retired := false
	app.InternetReachable = &retired
	_, err = ParseModel(&mockConfig{}, createInputModel(map[string]input.TechnicalAsset{"Edge": edge, "App": app},
		map[string]input.DataAsset{}), make(types.RiskRules), make(types.RiskRules))
	if err == nil || !strings.Contains(err.Error(), "internet_reachable, which is retired") {
		t.Errorf("a model that sets the retired field should fail, got %v", err)
	}
}
