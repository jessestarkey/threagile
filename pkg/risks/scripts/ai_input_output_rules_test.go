package scripts

// Per-rule tests for the input/output AI rules of the rework plan (#3, #4, #5). Helpers come
// from the other per-rule test files.

import (
	_ "embed"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/threagile/threagile/pkg/types"
)

func withAttributes(asset *types.TechnicalAsset, attributes ...string) *types.TechnicalAsset {
	for _, attribute := range attributes {
		asset.Technologies[0].Attributes[attribute] = true
	}
	return asset
}

// --- #3 Hidden Context Exposure ---

//go:embed ai-hidden-context-exposure.yaml
var aiHiddenContextExposure string

func TestHiddenContextExposureFiresOnlyWhenRequestsComeFromOutside(t *testing.T) {
	for _, technology := range []string{"ai-llm-endpoint", "ai-rag-pipeline", "ai-agent-orchestrator"} {
		t.Run(technology, func(t *testing.T) {
			exposed := exposureModel(technology, "dmz", "core")
			exposed.TechnicalAssets["llm"].Confidentiality = types.Confidential
			risks := generateScriptRisks(t, aiHiddenContextExposure, exposed)
			require.Len(t, risks, 1)
			assert.Equal(t, types.Likely, risks[0].ExploitationLikelihood)
			assert.Equal(t, types.MediumImpact, risks[0].ExploitationImpact)

			assert.Empty(t, generateScriptRisks(t, aiHiddenContextExposure, exposureModel(technology, "core", "core")))
		})
	}
	assert.Empty(t, generateScriptRisks(t, aiHiddenContextExposure, exposureModel("ai-model-serving", "dmz", "core")))
}

func TestHiddenContextExposureFiresOnAnAssetOnTheOpenPath(t *testing.T) {
	behindForwarder := exposureModel("ai-llm-endpoint", "core", "core")
	behindForwarder.TechnicalAssets["llm"].Confidentiality = types.Confidential
	behindForwarder.TechnicalAssets["llm"].InternetReachable = true

	assert.Len(t, generateScriptRisks(t, aiHiddenContextExposure, behindForwarder), 1,
		"an asset the open path reaches receives requests from outside, though its direct caller is inside")
}

// --- #4 Improper Output Handling ---

//go:embed ai-improper-output-handling.yaml
var aiImproperOutputHandling string

func TestImproperOutputHandlingFiresWhenOutputIsConsumed(t *testing.T) {
	monitoringStack := withAttributes(agencyAsset("metrics", "monitoring"), "monitoring")
	db := agencyAsset("db", "database")
	db.Integrity = types.Critical
	backend := agencyAsset("backend", "web-service-rest", agencyLink("backend>called", "called", false))
	backend.Integrity = types.Critical
	model := boundaryModel(map[string]string{},
		backend,
		agencyAsset("called", "ai-llm-endpoint"),
		agencyAsset("telemetry-only", "ai-llm-endpoint", agencyLink("telemetry-only>metrics", "metrics", false)),
		monitoringStack,
		agencyAsset("agent", "ai-agent-orchestrator", agencyLink("agent>model", "model", false)),
		agencyAsset("model", "ai-llm-endpoint"),
		agencyAsset("writer", "ai-agent-orchestrator", agencyLink("writer>db", "db", false)),
		db,
	)

	fired := firedOn(generateScriptRisks(t, aiImproperOutputHandling, model))

	assert.ElementsMatch(t, []string{"called", "writer"}, keys(fired),
		"called has a caller that consumes its output; writer writes to a datastore; telemetry-only "+
			"only sends metrics; agent only calls its own model; model's only caller is an agent, which "+
			"passes the output on and carries the finding itself where it lands")
	assert.Equal(t, types.HighImpact, fired["called"].ExploitationImpact, "consumed by a critical-integrity backend")
	assert.Equal(t, types.HighImpact, fired["writer"].ExploitationImpact, "output reaches a critical-integrity datastore")
	assert.Equal(t, types.Likely, fired["writer"].ExploitationLikelihood)
}

func TestImproperOutputHandlingCountsAGatewayOnlyWhenItRelaysToAConsumer(t *testing.T) {
	app := agencyAsset("app", "web-service-rest", agencyLink("app>app-gateway", "app-gateway", false))
	app.Integrity = types.Critical
	model := boundaryModel(map[string]string{},
		app,
		withAttributes(agencyAsset("app-gateway", "ai-gateway", agencyLink("app-gateway>app-model", "app-model", false)), "ai-gateway"),
		agencyAsset("app-model", "ai-llm-endpoint"),
		agencyAsset("agent", "ai-agent-orchestrator", agencyLink("agent>guardrail", "guardrail", false)),
		withAttributes(agencyAsset("guardrail", "ai-guardrails", agencyLink("guardrail>agent-model", "agent-model", false)), "ai-guardrails"),
		agencyAsset("agent-model", "ai-llm-endpoint"),
		withAttributes(agencyAsset("lone-gateway", "ai-gateway", agencyLink("lone-gateway>lone-model", "lone-model", false)), "ai-gateway"),
		agencyAsset("lone-model", "ai-llm-endpoint"),
	)

	fired := firedOn(generateScriptRisks(t, aiImproperOutputHandling, model))

	assert.ElementsMatch(t, []string{"app-model", "lone-model"}, keys(fired),
		"app-model reaches an application through its gateway, which is the only path to that sink; "+
			"lone-model's gateway has no modeled caller, so the model does not show where the output lands; "+
			"agent-model reaches only an agent through its guardrail, and the agent carries the finding "+
			"where the output lands")
	assert.Equal(t, types.HighImpact, fired["app-model"].ExploitationImpact,
		"the critical-integrity application behind the gateway sets the impact, as it would on a direct call")
}

// --- #5 Unsafe Natural-Language Data Gateway ---

//go:embed ai-unsafe-nl-data-gateway.yaml
var aiUnsafeNLDataGateway string

func TestUnsafeNLDataGatewayFiresOnAIAssetsLinkingToDatastores(t *testing.T) {
	datastore := func(id string, confidentiality types.Confidentiality) *types.TechnicalAsset {
		asset := agencyAsset(id, "database")
		asset.Type = types.Datastore
		asset.Confidentiality = confidentiality
		return asset
	}
	model := secretsSprawlModel(
		withAttributes(agencyAsset("sql-agent", "ai-agent-orchestrator", agencyLink("sql-agent>crm", "crm", true)), "ai"),
		withAttributes(agencyAsset("rag", "ai-rag-pipeline", agencyLink("rag>api", "api", false)), "ai"),
		agencyAsset("app", "web-application", agencyLink("app>crm", "crm", false)),
		datastore("crm", types.StrictlyConfidential),
		agencyAsset("api", "web-service-rest"),
	)

	fired := firedOn(generateScriptRisks(t, aiUnsafeNLDataGateway, model))

	assert.ElementsMatch(t, []string{"sql-agent"}, keys(fired),
		"read-only links count; rag's target is not a datastore; app is not AI")
	assert.Equal(t, types.HighImpact, fired["sql-agent"].ExploitationImpact)
	assert.Equal(t, types.PossibleLikelihood, fired["sql-agent"].ExploitationLikelihood)
}

// Review finding 6: only query-composing AI assets fire, and vector stores are left to #20.
func TestUnsafeNLDataGatewayIgnoresPipelinesAndVectorStores(t *testing.T) {
	datastore := func(id, technology string) *types.TechnicalAsset {
		asset := agencyAsset(id, technology)
		asset.Type = types.Datastore
		return asset
	}
	model := secretsSprawlModel(
		agencyAsset("train", "ai-training-pipeline", agencyLink("train>data", "data", true)),
		agencyAsset("ingest", "ai-rag-ingest-pipeline", agencyLink("ingest>vectors", "vectors", false)),
		agencyAsset("rag", "ai-rag-pipeline", agencyLink("rag>vectors", "vectors", true)),
		agencyAsset("tools", "ai-tool-server", agencyLink("tools>crm", "crm", false)),
		datastore("data", "ai-dataset-store"),
		datastore("vectors", "ai-vector-store"),
		datastore("crm", "database"),
	)

	assert.ElementsMatch(t, []string{"tools"}, keys(firedOn(generateScriptRisks(t, aiUnsafeNLDataGateway, model))),
		"training and ingest pipelines do not compose queries; the RAG pipeline only reaches a vector store")
}

func TestImproperOutputHandlingReadsTheApplicationBehindTwoRelays(t *testing.T) {
	app := agencyAsset("app", "web-service-rest", agencyLink("app>guardrail", "guardrail", false))
	app.Integrity = types.Critical
	gateway := withAttributes(agencyAsset("gateway", "ai-gateway", agencyLink("gateway>model", "model", false)), "ai-gateway")
	gateway.Integrity = types.MissionCritical
	model := boundaryModel(map[string]string{},
		app,
		withAttributes(agencyAsset("guardrail", "ai-guardrails", agencyLink("guardrail>gateway", "gateway", false)), "ai-guardrails"),
		gateway,
		agencyAsset("model", "ai-llm-endpoint"),
	)

	fired := firedOn(generateScriptRisks(t, aiImproperOutputHandling, model))

	require.Contains(t, fired, "model")
	assert.Equal(t, types.HighImpact, fired["model"].ExploitationImpact,
		"the critical-integrity application sets the impact through both relays")

	app.Integrity = types.Operational
	fired = firedOn(generateScriptRisks(t, aiImproperOutputHandling, model))
	assert.Equal(t, types.LowImpact, fired["model"].ExploitationImpact,
		"the gateway's own mission-critical rating is not counted")
}

