package builtin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/threagile/threagile/pkg/types"
)

func uniqueIds(t *testing.T, risks []*types.Risk) {
	t.Helper()
	seen := map[string]bool{}
	for _, risk := range risks {
		assert.False(t, seen[risk.SyntheticId], "duplicate id %s", risk.SyntheticId)
		seen[risk.SyntheticId] = true
	}
}

func TestUnencryptedCommunicationRuleLeavesTheLinksDataAssetsAsModeled(t *testing.T) {
	sent := make([]string, 3, 4) // spare capacity, as a parsed list of three has
	copy(sent, []string{"b", "c", "d"})
	link := &types.CommunicationLink{Id: "p>q", SourceId: "p", TargetId: "q", Protocol: types.HTTP,
		DataAssetsSent: sent, DataAssetsReceived: []string{"a"}}
	model := &types.Model{
		DataAssets: map[string]*types.DataAsset{
			"a": {Id: "a", Confidentiality: types.StrictlyConfidential}, "b": {Id: "b"}, "c": {Id: "c"}, "d": {Id: "d"},
		},
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"p": {Id: "p", Title: "p", CommunicationLinks: []*types.CommunicationLink{link}},
			"q": {Id: "q", Title: "q"},
		},
	}

	risks, err := NewUnencryptedCommunicationRule().GenerateRisks(model)

	require.NoError(t, err)
	require.Len(t, risks, 1)
	assert.Equal(t, []string{"b", "c", "d"}, link.DataAssetsSent)
}

func TestUnencryptedCommunicationRuleGivesAnOutOfScopeSourcesFindingToTheTarget(t *testing.T) {
	link := &types.CommunicationLink{Id: "user>web", SourceId: "user", TargetId: "web", Protocol: types.HTTP,
		DataAssetsSent: []string{"a"}}
	model := &types.Model{
		DataAssets: map[string]*types.DataAsset{"a": {Id: "a", Confidentiality: types.StrictlyConfidential}},
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"user": {Id: "user", Title: "user", OutOfScope: true, RAA: 90, CommunicationLinks: []*types.CommunicationLink{link}},
			"web":  {Id: "web", Title: "web"},
		},
	}

	risks, err := NewUnencryptedCommunicationRule().GenerateRisks(model)

	require.NoError(t, err)
	require.Len(t, risks, 1)
	assert.Equal(t, "web", risks[0].MostRelevantTechnicalAssetId)
	assert.Equal(t, types.Unlikely, risks[0].ExploitationLikelihood, "scored on the target, whose RAA is low, and not on the source")
	assert.Equal(t, "unencrypted-communication@user>web@user@web", risks[0].SyntheticId)
}

func TestPushInsteadPullDeploymentRuleGivesEachTargetItsOwnId(t *testing.T) {
	pipeline := &types.TechnicalAsset{Id: "ci", Title: "ci",
		Technologies: types.TechnologyList{{Name: "build-pipeline", Attributes: map[string]bool{types.BuildPipeline: true}}},
		CommunicationLinks: []*types.CommunicationLink{
			{Id: "ci>a1", SourceId: "ci", TargetId: "a1", Usage: types.DevOps},
			{Id: "ci>a2", SourceId: "ci", TargetId: "a2", Usage: types.DevOps},
		}}
	model := &types.Model{TechnicalAssets: map[string]*types.TechnicalAsset{
		"ci": pipeline,
		"a1": {Id: "a1", Title: "a1", Usage: types.Business},
		"a2": {Id: "a2", Title: "a2", Usage: types.Business},
	}}

	risks, err := NewPushInsteadPullDeploymentRule().GenerateRisks(model)

	require.NoError(t, err)
	require.Len(t, risks, 2)
	uniqueIds(t, risks)
	for _, risk := range risks {
		assert.Equal(t, "push-instead-of-pull-deployment@ci@"+risk.MostRelevantTechnicalAssetId, risk.SyntheticId)
	}
}

func TestDosRiskyAccessAcrossTrustBoundaryRuleSkipsALoadBalancer(t *testing.T) {
	link := &types.CommunicationLink{Id: "cl>lb", SourceId: "cl", TargetId: "lb", Protocol: types.HTTPS}
	model := &types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"cl": {Id: "cl", Title: "cl", CommunicationLinks: []*types.CommunicationLink{link}},
			"lb": {Id: "lb", Title: "lb", Availability: types.MissionCritical,
				Technologies: types.TechnologyList{{Name: "load-balancer", Attributes: map[string]bool{types.LoadBalancer: true}}}},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{"lb": {link}},
		DirectContainingTrustBoundaryMappedByTechnicalAssetId: map[string]*types.TrustBoundary{
			"lb": {Id: "network", Type: types.NetworkCloudProvider},
		},
	}

	risks, err := NewDosRiskyAccessAcrossTrustBoundaryRule().GenerateRisks(model)

	require.NoError(t, err)
	assert.Empty(t, risks)
}

func TestWrongCommunicationLinkContentRuleGivesOneFindingForALinkWithTwoFaults(t *testing.T) {
	link := &types.CommunicationLink{Id: "p>q", Title: "p to q", SourceId: "p", TargetId: "q", Readonly: true,
		Protocol: types.LocalFileAccess, DataAssetsSent: []string{"a"}}
	model := &types.Model{TechnicalAssets: map[string]*types.TechnicalAsset{
		"p": {Id: "p", Title: "p", CommunicationLinks: []*types.CommunicationLink{link}},
		"q": {Id: "q", Title: "q"},
	}}

	risks, err := NewWrongCommunicationLinkContentRule().GenerateRisks(model)

	require.NoError(t, err)
	require.Len(t, risks, 1)
	assert.Contains(t, risks[0].Title, "readonly flag")
	assert.Contains(t, risks[0].Title, types.LocalFileAccess.String())
}

func TestFormatRulesGiveOneFindingWhenAFormatIsListedTwice(t *testing.T) {
	model := &types.Model{TechnicalAssets: map[string]*types.TechnicalAsset{
		"app": {Id: "app", Title: "app", CustomDevelopedParts: true,
			DataFormatsAccepted: []types.DataFormat{types.XML, types.File, types.XML, types.File}},
	}}

	files, err := NewMissingFileValidationRule().GenerateRisks(model)
	require.NoError(t, err)
	assert.Len(t, files, 1)

	entities, err := NewXmlExternalEntityRule().GenerateRisks(model)
	require.NoError(t, err)
	assert.Len(t, entities, 1)
}
