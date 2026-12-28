package builtin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/threagile/threagile/pkg/types"
)

func TestMissingIdentityStoreRuleGenerateRisksEmptyModelNotRisksCreated(t *testing.T) {
	rule := NewMissingIdentityStoreRule()

	risks, err := rule.GenerateRisks(&types.Model{})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestMissingIdentityStoreRuleGenerateRisksThereIsIdenityStoreWithinScopeNoRisksCreated(t *testing.T) {
	rule := NewMissingIdentityStoreRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Title:      "Test Technical Asset",
				OutOfScope: false,
				Technologies: types.TechnologyList{
					{
						Name: "some-technology",
						Attributes: map[string]bool{
							types.IsIdentityStore: true,
						},
					},
				},
			},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

func TestMissingIdentityStoreRuleGenerateRisksNoEndUserIdentityPropagationNoRisksCreated(t *testing.T) {
	rule := NewMissingIdentityStoreRule()
	risks, err := rule.GenerateRisks(&types.Model{
		TechnicalAssets: map[string]*types.TechnicalAsset{
			"ta1": {
				Title:      "Test Technical Asset",
				OutOfScope: false,
			},
			"ta2": {
				Title:      "Test Sparring Technical Asset",
				OutOfScope: false,
				CommunicationLinks: []*types.CommunicationLink{
					{
						TargetId:      "ta1",
						Authorization: types.NoneAuthorization,
					},
				},
			},
		},
	})

	assert.Nil(t, err)
	assert.Empty(t, risks)
}

type MissingIdentityStoreRuleTest struct {
	targetConfidentiality types.Confidentiality
	targetIntegrity       types.Criticality
	targetAvailability    types.Criticality

	dataProcessedConfidentiality types.Confidentiality
	dataProcessedIntegrity       types.Criticality
	dataProcessedAvailability    types.Criticality

	sourceConfidentiality types.Confidentiality
	sourceIntegrity       types.Criticality
	sourceAvailability    types.Criticality

	expectedImpact types.RiskExploitationImpact
}

func TestMissingIdentityStoreRule(t *testing.T) {
	testCases := map[string]MissingIdentityStoreRuleTest{
		"low impact": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"source asset more relevant": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Confidential,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"medium impact confidential target asset": {
			targetConfidentiality: types.Confidential,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"medium impact critical integrity target asset": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Critical,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"medium impact critical availability target asset": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Critical,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"medium impact process confidential data asset": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Confidential,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"medium impact process critical integrity data asset": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Critical,
			dataProcessedAvailability:    types.Important,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
		"medium impact process critical availability data asset": {
			targetConfidentiality: types.Restricted,
			targetAvailability:    types.Important,
			targetIntegrity:       types.Important,

			dataProcessedConfidentiality: types.Restricted,
			dataProcessedIntegrity:       types.Important,
			dataProcessedAvailability:    types.Critical,

			sourceConfidentiality: types.Restricted,
			sourceIntegrity:       types.Important,
			sourceAvailability:    types.Important,

			expectedImpact: types.LowImpact,
		},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			rule := NewMissingIdentityStoreRule()
			risks, err := rule.GenerateRisks(&types.Model{
				TechnicalAssets: map[string]*types.TechnicalAsset{
					"ta1": {
						Title:               "Test Technical Asset",
						OutOfScope:          false,
						Availability:        testCase.targetAvailability,
						Confidentiality:     testCase.targetConfidentiality,
						Integrity:           testCase.targetIntegrity,
						DataAssetsProcessed: []string{"da1"},
					},
					"ta2": {
						Title:           "Test Sparring Technical Asset",
						OutOfScope:      false,
						Availability:    testCase.sourceAvailability,
						Confidentiality: testCase.sourceConfidentiality,
						Integrity:       testCase.sourceIntegrity,
						CommunicationLinks: []*types.CommunicationLink{
							{
								TargetId:      "ta1",
								Authorization: types.EndUserIdentityPropagation,
							},
						},
					},
				},
				DataAssets: map[string]*types.DataAsset{
					"da1": {
						Title:           "Test Data Asset",
						Availability:    testCase.dataProcessedAvailability,
						Confidentiality: testCase.dataProcessedConfidentiality,
						Integrity:       testCase.dataProcessedIntegrity,
					},
				},
			})

			assert.Nil(t, err)
			assert.Len(t, risks, 1)
			assert.Equal(t, testCase.expectedImpact, risks[0].ExploitationImpact)
			expTitle := "<b>Missing Identity Store</b> in the threat model"
			assert.Equal(t, expTitle, risks[0].Title)
			assert.Empty(t, risks[0].MostRelevantTechnicalAssetId, "the system's finding, not an example asset's")
		})
	}
}

// An application usually inherits an enterprise identity service, so an out-of-scope identity
// store or an identity provider answers the check as an in-scope store does.
func TestMissingIdentityStoreRuleAcceptsAnInheritedIdentityService(t *testing.T) {
	caller := &types.TechnicalAsset{
		Id: "app", Title: "app",
		CommunicationLinks: []*types.CommunicationLink{{Id: "app>api", TargetId: "api", Authorization: types.EndUserIdentityPropagation}},
	}
	services := map[string]*types.TechnicalAsset{
		"none":                      nil,
		"out-of-scope store":        {Id: "ids", OutOfScope: true, Technologies: types.TechnologyList{{Name: "identity-store-ldap", Attributes: map[string]bool{types.IsIdentityStore: true}}}},
		"in-scope provider":         {Id: "ids", Technologies: types.TechnologyList{{Name: "identity-provider", Attributes: map[string]bool{types.IdentityProvider: true}}}},
		"out-of-scope provider":     {Id: "ids", OutOfScope: true, Technologies: types.TechnologyList{{Name: "identity-provider", Attributes: map[string]bool{types.IdentityProvider: true}}}},
		"an unrelated out-of-scope": {Id: "ids", OutOfScope: true, Technologies: types.TechnologyList{{Name: "database", Attributes: map[string]bool{}}}},
	}
	for name, service := range services {
		assets := map[string]*types.TechnicalAsset{"app": caller, "api": {Id: "api", Title: "api"}}
		if service != nil {
			assets["ids"] = service
		}
		risks, err := NewMissingIdentityStoreRule().GenerateRisks(&types.Model{TechnicalAssets: assets})
		assert.Nil(t, err)
		if name == "none" || name == "an unrelated out-of-scope" {
			assert.Len(t, risks, 1, name)
		} else {
			assert.Empty(t, risks, name)
		}
	}
}
