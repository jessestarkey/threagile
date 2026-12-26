package scripts

// Per-rule tests for the third-party tool server, coding agent, and shared accelerator rules. Helpers come from
// ai_excessive_agency_tool_misuse_test.go (agencyAsset, agencyLink), ai_agentic_rules_test.go
// (generateScriptRisks), and hardcoded_credentials_secrets_sprawl_test.go (secretsSprawlModel).

import (
	_ "embed"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/threagile/threagile/pkg/types"
)

//go:embed ai-third-party-tool-server-trust.yaml
var aiThirdPartyToolServerTrust string

//go:embed ai-coding-agent-delivery-write-access.yaml
var aiCodingAgentDeliveryWriteAccess string

//go:embed ai-shared-accelerator-isolation.yaml
var aiSharedAcceleratorIsolation string

func multiTenant(asset *types.TechnicalAsset) *types.TechnicalAsset {
	asset.MultiTenant = true
	return asset
}

func TestSharedAcceleratorFiresOnMultiTenantServingAndTraining(t *testing.T) {
	model := secretsSprawlModel(
		multiTenant(agencyAsset("serving", "ai-model-serving")),
		multiTenant(agencyAsset("training", "ai-training-pipeline")),
	)

	risks := generateScriptRisks(t, aiSharedAcceleratorIsolation, model)

	require.Len(t, risks, 2)
	for _, risk := range risks {
		assert.Equal(t, types.Unlikely, risk.ExploitationLikelihood)
	}
}

func TestSharedAcceleratorIgnoresSingleTenantOutOfScopeAndOtherTechnologies(t *testing.T) {
	model := secretsSprawlModel(
		agencyAsset("single", "ai-model-serving"),
		outOfScope(multiTenant(agencyAsset("provider", "ai-model-serving"))),
		// A multi-tenant endpoint or vector store is the context-bleed and vector-store rules' case.
		multiTenant(agencyAsset("endpoint", "ai-llm-endpoint")),
		multiTenant(agencyAsset("vectors", "ai-vector-store")),
	)

	assert.Empty(t, generateScriptRisks(t, aiSharedAcceleratorIsolation, model))
}

func TestSharedAcceleratorImpactFollowsConfidentiality(t *testing.T) {
	for rating, impact := range map[types.Confidentiality]types.RiskExploitationImpact{
		types.Internal:             types.LowImpact,
		types.Restricted:           types.MediumImpact,
		types.StrictlyConfidential: types.HighImpact,
	} {
		serving := multiTenant(agencyAsset("serving", "ai-model-serving"))
		serving.Confidentiality = rating
		// Integrity and availability must not move an information disclosure rating.
		serving.Integrity, serving.Availability = types.MissionCritical, types.MissionCritical

		risks := generateScriptRisks(t, aiSharedAcceleratorIsolation, secretsSprawlModel(serving))

		require.Len(t, risks, 1)
		assert.Equal(t, impact, risks[0].ExploitationImpact, rating.String())
	}
}

func outOfScope(asset *types.TechnicalAsset) *types.TechnicalAsset {
	asset.OutOfScope = true
	return asset
}

func TestThirdPartyToolServerTrustFiresOnAnAgentThatCallsAnOutOfScopeToolServer(t *testing.T) {
	for _, technology := range []string{"ai-agent-orchestrator", "ai-coding-agent"} {
		for _, readonly := range []bool{true, false} {
			t.Run(technology, func(t *testing.T) {
				model := secretsSprawlModel(
					agencyAsset("agent", technology, agencyLink("agent>vendor", "vendor", readonly)),
					outOfScope(agencyAsset("vendor", "ai-tool-server")),
				)

				risks := generateScriptRisks(t, aiThirdPartyToolServerTrust, model)

				require.Len(t, risks, 1)
				assert.Equal(t, "agent", risks[0].MostRelevantTechnicalAssetId)
				assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
				assert.Equal(t, types.LowImpact, risks[0].ExploitationImpact)
			})
		}
	}
}

func TestThirdPartyToolServerTrustIgnoresOwnToolServersAndOtherOutsideAssets(t *testing.T) {
	model := secretsSprawlModel(
		agencyAsset("agent", "ai-agent-orchestrator",
			agencyLink("agent>own", "own", false),
			agencyLink("agent>partner", "partner", false)),
		agencyAsset("own", "ai-tool-server"),
		outOfScope(agencyAsset("partner", "web-service-rest")),
		// A tool server that is not an agent does not read tool definitions as instructions.
		agencyAsset("relay", "ai-tool-server", agencyLink("relay>vendor", "vendor", false)),
		outOfScope(agencyAsset("vendor", "ai-tool-server")),
	)

	assert.Empty(t, generateScriptRisks(t, aiThirdPartyToolServerTrust, model))
}

func TestThirdPartyToolServerTrustImpactFollowsTheAgentsHighestRating(t *testing.T) {
	agent := agencyAsset("agent", "ai-agent-orchestrator", agencyLink("agent>vendor", "vendor", true))
	agent.Availability = types.Critical
	model := secretsSprawlModel(agent, outOfScope(agencyAsset("vendor", "ai-tool-server")))

	risks := generateScriptRisks(t, aiThirdPartyToolServerTrust, model)

	require.Len(t, risks, 1)
	assert.Equal(t, types.HighImpact, risks[0].ExploitationImpact)
}

func TestCodingAgentFiresOnAWritableLinkToADeliveryAsset(t *testing.T) {
	for _, target := range []string{"sourcecode-repository", "build-pipeline", "artifact-registry"} {
		t.Run(target, func(t *testing.T) {
			model := secretsSprawlModel(
				agencyAsset("coder", "ai-coding-agent", agencyLink("coder>target", "target", false)),
				agencyAsset("target", target),
			)

			risks := generateScriptRisks(t, aiCodingAgentDeliveryWriteAccess, model)

			require.Len(t, risks, 1)
			assert.Equal(t, "coder", risks[0].MostRelevantTechnicalAssetId)
			assert.Equal(t, types.PossibleLikelihood, risks[0].ExploitationLikelihood)
			assert.Equal(t, types.MediumImpact, risks[0].ExploitationImpact)
		})
	}
}

func TestCodingAgentIgnoresReadonlyLinksOtherTargetsAndOtherAgents(t *testing.T) {
	model := secretsSprawlModel(
		agencyAsset("coder", "ai-coding-agent",
			agencyLink("coder>repo", "repo", true),
			agencyLink("coder>db", "db", false)),
		// An orchestrator that writes to a repository is the excessive agency rule's case.
		agencyAsset("agent", "ai-agent-orchestrator", agencyLink("agent>repo", "repo", false)),
		agencyAsset("repo", "sourcecode-repository"),
		agencyAsset("db", "database"),
	)

	assert.Empty(t, generateScriptRisks(t, aiCodingAgentDeliveryWriteAccess, model))
}

func TestCodingAgentImpactFollowsTheIntegrityOfWhatItCanWrite(t *testing.T) {
	repo := agencyAsset("repo", "sourcecode-repository")
	repo.Integrity = types.MissionCritical
	// A readonly link to a higher-rated asset must not raise the impact.
	registry := agencyAsset("registry", "artifact-registry")
	registry.Confidentiality = types.StrictlyConfidential
	model := secretsSprawlModel(
		agencyAsset("coder", "ai-coding-agent",
			agencyLink("coder>repo", "repo", false),
			agencyLink("coder>registry", "registry", true)),
		repo, registry,
	)

	risks := generateScriptRisks(t, aiCodingAgentDeliveryWriteAccess, model)

	require.Len(t, risks, 1)
	assert.Equal(t, types.VeryHighImpact, risks[0].ExploitationImpact)
}
