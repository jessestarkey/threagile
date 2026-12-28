package builtin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/threagile/threagile/pkg/types"
)

func TestServerSideRequestForgeryRuleGenerateRisksEmptyModelNotRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()

	risks, err := rule.GenerateRisks(&types.Model{})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestServerSideRequestForgeryRuleGenerateRisksOutOfScopeNoRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Title:      "Test Technical Asset",
				OutOfScope: true,
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
			},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestServerSideRequestForgeryRuleGenerateRisksLoadBalancerNoRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Title:      "Test Technical Asset",
				OutOfScope: false,
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: true,
						},
					},
				},
			},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestServerSideRequestForgeryRuleGenerateRisksIsClientNoRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Title:      "Test Technical Asset",
				OutOfScope: false,
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     true,
							types.LoadBalancer: false,
						},
					},
				},
			},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestServerSideRequestForgeryRuleGenerateRisksNotWebAccessCommunicationNoRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Title:      "Test Technical Asset",
				OutOfScope: false,
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{
					{
						Protocol: types.SqlAccessProtocol,
						TargetId: "ta2",
					},
				},
			},
			"ta2": {
				Title:      "Test Target Asset",
				OutOfScope: false,
			},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestServerSideRequestForgeryRuleGenerateRisksLowImpactRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{
					{
						Protocol: types.HTTP,
						TargetId: "ta2",
						Title:    "Test Communication Link",
					},
				},
			},
			"ta2": {
				Id:         "ta2",
				Title:      "Test Target Asset",
				OutOfScope: false,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta1": {{Id: "caller>ta1", SourceId: "caller", TargetId: "ta1"}},
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.LowImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksStrictlyConfidentialHighImpactRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{
					{
						Protocol: types.HTTP,
						TargetId: "ta2",
						Title:    "Test Communication Link",
					},
				},
			},
			"ta2": {
				Id:              "ta2",
				Title:           "Test Target Asset",
				OutOfScope:      false,
				Confidentiality: types.StrictlyConfidential,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta1": {{Id: "caller>ta1", SourceId: "caller", TargetId: "ta1"}},
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.HighImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksTrustBoundaryWithinCloudMediumImpactRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	tb1 := &types.TrustBoundary{
		Id:                    "tb1",
		Type:                  types.NetworkCloudProvider,
		TechnicalAssetsInside: []string{"ta1", "ta2"},
	}
	comm := &types.CommunicationLink{
		Protocol: types.HTTP,
		TargetId: "ta2",
		Title:    "Test Communication Link",
	}
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{comm},
			},
			"ta2": {
				Id:         "ta2",
				Title:      "Test Target Asset",
				OutOfScope: false,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta2": {comm},
			"ta1": {{Id: "caller>ta1", SourceId: "caller", TargetId: "ta1"}},
		},
		TrustBoundaries: map[string]*types.TrustBoundary{
			"tb1": tb1,
		},
		DirectContainingTrustBoundaryMappedByTechnicalAssetId: map[string]*types.TrustBoundary{
			"ta1": tb1,
			"ta2": tb1,
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.MediumImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksStrictlyConfidentialTrustBoundaryNotCloudHighImpactRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	tb1 := &types.TrustBoundary{
		Id:                    "tb1",
		Type:                  types.NetworkVirtualLAN,
		TechnicalAssetsInside: []string{"ta1", "ta2"},
	}
	comm := &types.CommunicationLink{
		Protocol: types.HTTP,
		TargetId: "ta2",
		Title:    "Test Communication Link",
	}
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{comm},
			},
			"ta2": {
				Id:              "ta2",
				Title:           "Test Target Asset",
				OutOfScope:      false,
				Confidentiality: types.StrictlyConfidential,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta2": {comm},
			"ta1": {{Id: "caller>ta1", SourceId: "caller", TargetId: "ta1"}},
		},
		TrustBoundaries: map[string]*types.TrustBoundary{
			"tb1": tb1,
		},
		DirectContainingTrustBoundaryMappedByTechnicalAssetId: map[string]*types.TrustBoundary{
			"ta1": tb1,
			"ta2": tb1,
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.HighImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksStrictlyConfidentialDifferentTrustBoundaryNotCloudHighImpactRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	tb1 := &types.TrustBoundary{
		Id:                    "tb1",
		Type:                  types.NetworkVirtualLAN,
		TechnicalAssetsInside: []string{"ta1"},
	}
	tb2 := &types.TrustBoundary{
		Id:                    "tb2",
		Type:                  types.NetworkVirtualLAN,
		TechnicalAssetsInside: []string{"ta2"},
	}
	comm := &types.CommunicationLink{
		Protocol: types.HTTP,
		TargetId: "ta2",
		Title:    "Test Communication Link",
	}
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{comm},
			},
			"ta2": {
				Id:              "ta2",
				Title:           "Test Target Asset",
				OutOfScope:      false,
				Confidentiality: types.Confidential,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta2": {comm},
			"ta1": {{Id: "caller>ta1", SourceId: "caller", TargetId: "ta1"}},
		},
		TrustBoundaries: map[string]*types.TrustBoundary{
			"tb1": tb1,
			"tb2": tb2,
		},
		DirectContainingTrustBoundaryMappedByTechnicalAssetId: map[string]*types.TrustBoundary{
			"ta1": tb1,
			"ta2": tb2,
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.HighImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksWithinDevopsUnlikelyLikelihoodRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{
					{
						Protocol: types.HTTP,
						TargetId: "ta2",
						Title:    "Test Communication Link",
						Usage:    types.DevOps,
					},
				},
			},
			"ta2": {
				Id:         "ta2",
				Title:      "Test Target Asset",
				OutOfScope: false,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta1": {{Id: "caller>ta1", SourceId: "caller", TargetId: "ta1"}},
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.LowImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.Unlikely, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksStrictlyConfidentialNotHttpAccessDifferentTrustBoundaryNotCloudHighImpactRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	tb1 := &types.TrustBoundary{
		Id:                    "tb1",
		Type:                  types.NetworkVirtualLAN,
		TechnicalAssetsInside: []string{"ta1"},
	}
	tb2 := &types.TrustBoundary{
		Id:                    "tb2",
		Type:                  types.NetworkVirtualLAN,
		TechnicalAssetsInside: []string{"ta2", "ta3"},
	}
	comm := &types.CommunicationLink{
		Protocol: types.HTTP,
		TargetId: "ta2",
		Title:    "Test Communication Link",
	}
	comm2 := &types.CommunicationLink{
		Protocol: types.SqlAccessProtocol,
		TargetId: "ta1",
		Title:    "Test Communication Link 2",
	}
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Id:         "ta1",
				Title:      "Test Technical Asset",
				OutOfScope: false,
				RAA:        20, // neutral RAA so this test exercises only the usage/target-based likelihood, not the RAA delta
				Technologies: types.TechnologyList{
					{
						Name: "service-registry",
						Attributes: map[string]bool{
							types.IsClient:     false,
							types.LoadBalancer: false,
						},
					},
				},
				CommunicationLinks: []*types.CommunicationLink{comm, comm2},
			},
			"ta2": {
				Id:              "ta2",
				Title:           "Test Target Asset",
				OutOfScope:      false,
				Confidentiality: types.Confidential,
			},
			"ta3": {
				Id:              "ta3",
				Title:           "Test Source Asset",
				OutOfScope:      false,
				Confidentiality: types.StrictlyConfidential,
			},
		},
		IncomingTechnicalCommunicationLinksMappedByTargetId: map[string][]*types.CommunicationLink{
			"ta2": {comm},
			"ta1": {comm2},
		},
		TrustBoundaries: map[string]*types.TrustBoundary{
			"tb1": tb1,
			"tb2": tb2,
		},
		DirectContainingTrustBoundaryMappedByTechnicalAssetId: map[string]*types.TrustBoundary{
			"ta1": tb1,
			"ta2": tb2,
			"ta3": tb2,
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1)
	assert.Equal(t, types.HighImpact, risks[0].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
	assert.Equal(t, "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>Test Technical Asset</b> server-side web-requesting the target <b>Test Target Asset</b> via <b>Test Communication Link</b>", risks[0].Title)
}

func TestServerSideRequestForgeryRuleGenerateRisksPullingJobRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ingest": {
				Id:    "ingest",
				Title: "Ingest Job",
				CommunicationLinks: []*types.CommunicationLink{
					{Protocol: types.HTTPS, TargetId: "store", Title: "Pull Documents", DataAssetsReceived: []string{"documents"}},
				},
			},
			"store": {Id: "store", Title: "Store"},
		},
	})

	assert.Nil(t, err)
	assert.Len(t, risks, 1, "nothing calls the job, but the documents it pulls can steer its fetch")
}

func TestServerSideRequestForgeryRuleGenerateRisksNoInputNoRisksCreated(t *testing.T) {
	rule := NewServerSideRequestForgeryRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"job": {
				Id:    "job",
				Title: "Scheduled Job",
				CommunicationLinks: []*types.CommunicationLink{
					{Protocol: types.HTTPS, TargetId: "store", Title: "Upload"},
				},
			},
			"store": {Id: "store", Title: "Store"},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks, "the job takes in no data, so nothing can steer its fetch")
}
