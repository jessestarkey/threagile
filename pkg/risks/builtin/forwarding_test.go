package builtin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/threagile/threagile/pkg/types"
)

func forwardingAsset(id string) *types.TechnicalAsset {
	return &types.TechnicalAsset{
		Id:    id,
		Title: id,
		Technologies: types.TechnologyList{
			{Name: "private-endpoint", Attributes: map[string]bool{types.IsTrafficForwarding: true}},
		},
	}
}

func webApplication(id string) *types.TechnicalAsset {
	return &types.TechnicalAsset{
		Id:    id,
		Title: id,
		Technologies: types.TechnologyList{
			{Name: "web-application", Attributes: map[string]bool{types.WebApplication: true}},
		},
	}
}

func queryableDatabase(id string) *types.TechnicalAsset {
	return &types.TechnicalAsset{
		Id:    id,
		Title: id,
		Type:  types.Datastore,
		Technologies: types.TechnologyList{
			{Name: "database", Attributes: map[string]bool{types.IsVulnerableToQueryInjection: true}},
		},
	}
}

func TestServerSideRequestForgeryRuleSkipsForwardingAssets(t *testing.T) {
	hop := forwardingAsset("fw1")
	hop.CommunicationLinks = []*types.CommunicationLink{{Id: "fw1>gateway", Protocol: types.HTTPS, SourceId: "fw1", TargetId: "gateway"}}

	risks, err := NewServerSideRequestForgeryRule().GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{"fw1": hop, "gateway": {Id: "gateway", Title: "gateway"}},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

// No tag stops a finding. A link that the platform sends is disposed of in risk tracking.
func TestServerSideRequestForgeryRuleReadsNoTag(t *testing.T) {
	app := webApplication("app")
	app.RAA = 20
	app.CommunicationLinks = []*types.CommunicationLink{
		{Id: "app>logs", Title: "Logs", Protocol: types.HTTPS, SourceId: "app", TargetId: "workspace", Tags: []string{"flow:platform-delivered"}},
		{Id: "app>api", Title: "API", Protocol: types.HTTPS, SourceId: "app", TargetId: "api"},
	}

	risks, err := NewServerSideRequestForgeryRule().GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"app":       app,
			"workspace": {Id: "workspace", Title: "workspace"},
			"api":       {Id: "api", Title: "api"},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"app": {{Id: "user>app", SourceId: "user", TargetId: "app"}},
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 2)
	assert.Empty(t, NewServerSideRequestForgeryRule().SupportedTags())
}

func TestSqlNoSqlInjectionRuleChargesTheCallerBehindAPrivateEndpoint(t *testing.T) {
	appToHop := &types.CommunicationLink{Id: "app>database", Title: "Database", Protocol: types.JdbcEncrypted, SourceId: "app", TargetId: "pe"}
	hopToDb := &types.CommunicationLink{Id: "pe>server", Title: "Server", Protocol: types.JdbcEncrypted, SourceId: "pe", TargetId: "db"}

	risks, err := NewSqlNoSqlInjectionRule().GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"app": webApplication("app"),
			"pe":  forwardingAsset("pe"),
			"db":  queryableDatabase("db"),
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"pe": {appToHop},
			"db": {hopToDb},
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, "sql-nosql-injection@app@db@app>database", risks[0].SyntheticId)
	assert.Equal(t, "app", risks[0].MostRelevantTechnicalAssetId)
}

func TestSqlNoSqlInjectionRuleKeepsTheFindingOnAHopWithNoCaller(t *testing.T) {
	hopToDb := &types.CommunicationLink{Id: "pe>server", Title: "Server", Protocol: types.JdbcEncrypted, SourceId: "pe", TargetId: "db"}

	risks, err := NewSqlNoSqlInjectionRule().GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"pe": forwardingAsset("pe"),
			"db": queryableDatabase("db"),
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{"db": {hopToDb}},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, "sql-nosql-injection@pe@db@pe>server", risks[0].SyntheticId)
}

func TestOriginatingLinksFollowsSeveralHopsAndStopsOnACycle(t *testing.T) {
	appToLb := &types.CommunicationLink{Id: "app>lb", SourceId: "app", TargetId: "lb"}
	lbToFw := &types.CommunicationLink{Id: "lb>fw", SourceId: "lb", TargetId: "fw"}
	fwToLb := &types.CommunicationLink{Id: "fw>lb", SourceId: "fw", TargetId: "lb"}
	model := &types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"app": webApplication("app"),
			"lb":  forwardingAsset("lb"),
			"fw":  forwardingAsset("fw"),
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"lb": {appToLb, fwToLb},
			"fw": {lbToFw},
		},
	}

	links := originatingLinks(model, model.TechnicalAssets["fw"])

	assert.Len(t, links, 1)
	assert.Equal(t, "app>lb", links[0].Id)
}

// wafChainModel builds a web application behind a load balancer, in its own network trust
// boundary, reached through the given callers of the load balancer.
func wafChainModel(callers map[string]*types.TechnicalAsset) *types.Model {
	appBoundary := &types.TrustBoundary{Id: "tb-app", TechnicalAssetsInside: []string{"app"}, Type: types.NetworkCloudProvider}
	edgeBoundary := &types.TrustBoundary{Id: "tb-edge", TechnicalAssetsInside: []string{"lb"}, Type: types.NetworkCloudProvider}
	assets := map[string]*types.TechnicalAsset{"app": webApplication("app"), "lb": forwardingAsset("lb")}
	intoLb := make([]*types.CommunicationLink, 0)
	for id, caller := range callers {
		assets[id] = caller
		intoLb = append(intoLb, &types.CommunicationLink{Id: id + ">lb", SourceId: id, TargetId: "lb", Protocol: types.HTTPS})
	}
	return &types.Model{
		TechnicalAssets: assets,
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"app": {{Id: "lb>app", SourceId: "lb", TargetId: "app", Protocol: types.HTTPS}},
			"lb":  intoLb,
		},
		TrustBoundaries: map[string]*types.TrustBoundary{"tb-app": appBoundary, "tb-edge": edgeBoundary},
		DirectContainingTrustBoundaryMappedByTechnicalAssetId: map[string]*types.TrustBoundary{
			"app": appBoundary,
			"lb":  edgeBoundary,
		},
	}
}

func TestMissingWafRuleAcceptsAWafBehindForwardingHops(t *testing.T) {
	waf := &types.TechnicalAsset{Id: "waf", Title: "waf", Technologies: types.TechnologyList{{Name: "waf", Attributes: map[string]bool{types.WAF: true}}}}

	risks, err := NewMissingWafRule().GenerateRisks(wafChainModel(map[string]*types.TechnicalAsset{"waf": waf}))

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestMissingWafRuleFlagsAForwardingHopWithAPathAroundTheWaf(t *testing.T) {
	waf := &types.TechnicalAsset{Id: "waf", Title: "waf", Technologies: types.TechnologyList{{Name: "waf", Attributes: map[string]bool{types.WAF: true}}}}
	browser := &types.TechnicalAsset{Id: "browser", Title: "browser"}

	risks, err := NewMissingWafRule().GenerateRisks(wafChainModel(map[string]*types.TechnicalAsset{"waf": waf, "browser": browser}))

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
}
