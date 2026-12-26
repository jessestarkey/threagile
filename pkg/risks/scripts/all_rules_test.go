package scripts

// Harness covering every embedded script rule at once. Per-rule behaviour (fires when it should,
// stays quiet when it shouldn't, likelihood steps) belongs in a per-rule test such as
// hardcoded_credentials_secrets_sprawl_test.go; this file only guarantees that no rule is
// broken, incomplete, or silently dead.

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/threagile/threagile/pkg/risks"
	"github.com/threagile/threagile/pkg/types"
)

// Rules that legitimately cannot fire on the kitchen-sink model below. Every entry needs a reason;
// the test fails if an entry is listed here but does fire (stale) or isn't a real rule id.
var scriptRulesNotExpectedToFireOnKitchenSink = map[string]string{}

func loadAllScriptRules(t *testing.T) map[string]types.RiskRule {
	t.Helper()
	rules, err := risks.GetScriptRiskRules()
	require.NoError(t, err)
	result := make(map[string]types.RiskRule, len(rules))
	for id, rule := range rules {
		result[id] = rule
	}
	return result
}

func scriptRuleFileIds(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	ids := make([]string, 0)
	for _, entry := range entries {
		if !entry.IsDir() && filepath.Ext(entry.Name()) == ".yaml" {
			ids = append(ids, strings.TrimSuffix(entry.Name(), ".yaml"))
		}
	}
	sort.Strings(ids)
	return ids
}

func TestEveryScriptRuleLoadsWithCompleteMetadata(t *testing.T) {
	rules := loadAllScriptRules(t)
	fileIds := scriptRuleFileIds(t)

	require.Len(t, rules, len(fileIds), "every .yaml file must load as exactly one rule")

	for _, id := range fileIds {
		t.Run(id, func(t *testing.T) {
			rule, ok := rules[id]
			require.True(t, ok, "rule id must match its file name")

			category := rule.Category()
			assert.Equal(t, id, category.ID)
			assert.NotEmpty(t, category.Title, "title")
			assert.NotEmpty(t, category.Description, "description")
			assert.NotEmpty(t, category.Impact, "impact")
			assert.NotEmpty(t, category.Action, "action")
			assert.NotEmpty(t, category.Mitigation, "mitigation")
			assert.NotEmpty(t, category.References, "references")
			assert.NotContains(t, category.Mitigation, "References", "references belong in their own field")
			assert.NotEmpty(t, category.Check, "check")
			assert.NotEmpty(t, category.DetectionLogic, "detection_logic")
			assert.NotEmpty(t, category.RiskAssessment, "risk_assessment")
			assert.NotEmpty(t, category.FalsePositives, "false_positives")
			assert.Greater(t, category.CWE, 0, "cwe")
			// The asvs and aisvs lines are optional, since neither standard has a requirement for
			// infrastructure or process risks. When present, asvs names ASVS 5.0 chapters, and
			// aisvs names AISVS sections.
			if category.ASVS != "" {
				for _, chapter := range strings.Split(category.ASVS, " / ") {
					assert.Contains(t, asvs5Chapters, chapter, "asvs must name an ASVS 5.0 chapter")
				}
			}
			if category.AISVS != "" {
				for _, section := range strings.Split(category.AISVS, " / ") {
					assert.Contains(t, aisvsSections, section, "aisvs must name an AISVS section")
				}
			}
		})
	}
}

// Every AI script rule but ai-retrieval-resilience-gap cites AISVS, since AISVS has no section on
// the availability of retrieval indexes. This also confirms the aisvs key reaches the category.
func TestAiScriptRulesCiteAisvs(t *testing.T) {
	for id, rule := range loadAllScriptRules(t) {
		if !strings.HasPrefix(id, "ai-") || id == "ai-retrieval-resilience-gap" {
			continue
		}
		assert.NotEmpty(t, rule.Category().AISVS, id)
	}
}

var asvs5Chapters = []string{
	"V1 - Encoding and Sanitization", "V2 - Validation and Business Logic",
	"V3 - Web Frontend Security", "V4 - API and Web Service", "V5 - File Handling",
	"V6 - Authentication", "V7 - Session Management", "V8 - Authorization",
	"V9 - Self-contained Tokens", "V10 - OAuth and OIDC", "V11 - Cryptography",
	"V12 - Secure Communication", "V13 - Configuration", "V14 - Data Protection",
	"V15 - Secure Coding and Architecture", "V16 - Security Logging and Error Handling",
	"V17 - WebRTC",
}

// The AISVS 1.01 sections, matching the requirement keys in threat-modeling-2's library 02 (which
// this repository cannot read). Update both together when AISVS changes.
var aisvsSections = []string{
	"C1.1 - Training Data Origin & Data Security",
	"C1.2 - Data Labeling and Annotation Security",
	"C1.3 - Training Data Quality and Security Assurance",
	"C2.1 - Prompt Injection Defenses",
	"C2.2 - Content & Policy Screening",
	"C3.1 - Model Authorization & Integrity",
	"C3.2 - Model Validation & Testing",
	"C3.3 - Controlled Deployment & Rollback",
	"C3.4 - Secure Development Practices",
	"C3.5 - Pipeline Fine-Tuning",
	"C4.1 - AI Workload Sandboxing & Validation",
	"C4.2 - AI Hardware Security",
	"C4.3 - Edge & Distributed AI Security",
	"C5.1 - Authentication",
	"C5.2 - AI Resource Authorization & Classification",
	"C5.3 - Multi-Tenant Isolation",
	"C6.1 - Model Artifact Integrity",
	"C6.2 - AI BOM & Supply Chain Monitoring",
	"C7.1 - Output Format Enforcement",
	"C7.2 - Hallucination Detection & Mitigation",
	"C7.3 - Output Safety",
	"C7.4 - Source Attribution & Citation Integrity",
	"C8.1 - Access Controls on Memory & RAG Indices",
	"C8.2 - Embedding Sanitization & Validation",
	"C8.3 - Memory Expiry & Revocation",
	"C9.1 - Execution Budgets, Loop Control, and Circuit Breakers",
	"C9.2 - High-Impact Action Approval and Irreversibility Controls",
	"C9.3 - Component Isolation and Tool Authorization",
	"C9.4 - Agent and Orchestrator Identity",
	"C9.5 - Agent Authorization, Delegation, and Continuous Enforcement",
	"C9.6 - Shutdown and Graceful Degradation",
	"C10.1 - Component Integrity",
	"C10.2 - Authentication & Authorization",
	"C10.3 - Secure Transport",
	"C10.4 - Schema, Message, and Input Validation",
	"C11.1 - Model Alignment, Safety, and Robustness Testing and Training",
	"C11.2 - Membership-Inference and Model-Inversion Mitigation",
	"C11.3 - Model-Extraction Defense",
	"C11.4 - Model Runtime Anomaly Detection",
	"C12.1 - Request & Response Logging",
	"C12.2 - Detection and Alerting",
	"C12.3 - Model, Data, and Performance Drift Detection",
	"C12.4 - Proactive Security Behavior Monitoring",
	"C12.5 - Training Data & Model Lifecycle Audit",
}

// The built-in rules follow the same convention as the scripts: an optional asvs value that names
// ASVS 5.0 chapters.
func TestEveryBuiltInRuleCitesAsvs5ChaptersOnly(t *testing.T) {
	for id, rule := range risks.GetBuiltInRiskRules() {
		asvs := rule.Category().ASVS
		if asvs == "" {
			continue
		}
		t.Run(id, func(t *testing.T) {
			for _, chapter := range strings.Split(asvs, " / ") {
				assert.Contains(t, asvs5Chapters, chapter, "asvs must name an ASVS 5.0 chapter")
			}
		})
	}
}

// kitchenSinkModel holds, for every technology in the catalog, one in-scope process on a
// container and one in-scope datastore on physical hardware, plus a few assets for rules gated on
// machine, multi-tenancy or link facts. Everything is rated at the top of every CIA scale, so a
// rule that matches anything here should fire.
func kitchenSinkModel(t *testing.T) *types.Model {
	t.Helper()
	technologies := make(types.TechnologyMap)
	require.NoError(t, technologies.LoadDefault())
	technologies.PropagateAttributes()

	model := &types.Model{
		DataAssets: map[string]*types.DataAsset{
			"data": {
				Id:              "data",
				Title:           "Data",
				Confidentiality: types.StrictlyConfidential,
				Integrity:       types.MissionCritical,
				Availability:    types.MissionCritical,
			},
		},
		TechnicalAssets: map[string]*types.TechnicalAsset{},
	}

	add := func(id string, technology string, machine types.TechnicalAssetMachine, assetType types.TechnicalAssetType) *types.TechnicalAsset {
		tech := technologies.Get(technology)
		require.NotNil(t, tech, "technology %q", technology)
		asset := &types.TechnicalAsset{
			Id:                   id,
			Title:                id,
			Type:                 assetType,
			Machine:              machine,
			Technologies:         types.TechnologyList{tech},
			CustomDevelopedParts: true,
			MultiTenant:          true,
			Confidentiality:      types.StrictlyConfidential,
			Integrity:            types.MissionCritical,
			Availability:         types.MissionCritical,
			RAA:                  50,
			DataAssetsProcessed:  []string{"data"},
			DataAssetsStored:     []string{"data"},
		}
		model.TechnicalAssets[id] = asset
		return asset
	}

	for name := range technologies {
		add(name+"-container", name, types.Container, types.Process)
		add(name+"-physical", name, types.Physical, types.Datastore)
	}
	add("vm", "web-application", types.Virtual, types.Process)
	add("function", "web-application", types.Serverless, types.Process)

	// A static-secret link, for rules that read outgoing-link authentication.
	app := model.TechnicalAssets["web-application-container"]
	require.NotNil(t, app)
	app.CommunicationLinks = append(app.CommunicationLinks, &types.CommunicationLink{
		Id:             "app>database",
		SourceId:       app.Id,
		TargetId:       "database-physical",
		Authentication: types.Credentials,
	})

	// A writable tool link from an agent, for rules that read link targets and readonly.
	agent := model.TechnicalAssets["ai-agent-orchestrator-container"]
	require.NotNil(t, agent)
	agent.CommunicationLinks = append(agent.CommunicationLinks, &types.CommunicationLink{
		Id:       "agent>database",
		SourceId: agent.Id,
		TargetId: "database-physical",
	})

	// An agent-to-agent link under the agent's own identity over an unencrypted protocol, for
	// rules that read delegation, authorization, and protocol.
	agent.CommunicationLinks = append(agent.CommunicationLinks, &types.CommunicationLink{
		Id:             "agent>multi-agent-gateway",
		SourceId:       agent.Id,
		TargetId:       "ai-multi-agent-gateway-container",
		Authentication: types.Token,
		Authorization:  types.TechnicalUser,
		Protocol:       types.HTTP,
	})

	// An internet-facing LLM endpoint, for rules gated on exposure outside the trust boundary.
	llm := model.TechnicalAssets["ai-llm-endpoint-container"]
	require.NotNil(t, llm)
	llm.Internet = true

	// An external content source the RAG ingest pipeline pulls from, for rules gated on content
	// coming in from outside.
	ingest := model.TechnicalAssets["ai-rag-ingest-pipeline-container"]
	require.NotNil(t, ingest)
	external := add("external-source", "web-server", types.Physical, types.ExternalEntity)
	external.OutOfScope = true
	ingest.CommunicationLinks = append(ingest.CommunicationLinks, &types.CommunicationLink{
		Id:       "ingest>external",
		SourceId: ingest.Id,
		TargetId: external.Id,
		Readonly: true,
	})

	// A tool server that another party operates, called by the agent, and a coding agent that can
	// write to a source repository, for the rules that read those two links. The agent's link is
	// writable, since a readonly link to an outside asset is what the supply-chain rule reads.
	vendorTools := add("vendor-tool-server", "ai-tool-server", types.Virtual, types.Process)
	vendorTools.OutOfScope = true
	agent.CommunicationLinks = append(agent.CommunicationLinks, &types.CommunicationLink{
		Id:       "agent>vendor-tool-server",
		SourceId: agent.Id,
		TargetId: vendorTools.Id,
	})
	codingAgent := model.TechnicalAssets["ai-coding-agent-container"]
	require.NotNil(t, codingAgent)
	codingAgent.CommunicationLinks = append(codingAgent.CommunicationLinks, &types.CommunicationLink{
		Id:       "coding-agent>repository",
		SourceId: codingAgent.Id,
		TargetId: "sourcecode-repository-physical",
	})

	return model
}

func TestEveryScriptRuleRunsAndFiresOnKitchenSinkModel(t *testing.T) {
	rules := loadAllScriptRules(t)
	model := kitchenSinkModel(t)

	for id := range scriptRulesNotExpectedToFireOnKitchenSink {
		_, ok := rules[id]
		assert.True(t, ok, "allowlist entry %q is not a script rule", id)
	}

	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			generated, err := rules[id].GenerateRisks(model)
			require.NoError(t, err, "rule must run without a script error")

			reason, allowed := scriptRulesNotExpectedToFireOnKitchenSink[id]
			if allowed {
				assert.Empty(t, generated, "allowlisted as not firing (%s) but fired: remove the entry", reason)
				return
			}
			assert.NotEmpty(t, generated, "rule fired on nothing in the kitchen-sink model: check its match conditions for a misspelled attribute or field")
		})
	}
}

// TestMitigationsListOneStepPerLineWithoutReferences checks the shape the reports rely on: a
// mitigation holds one step per line, with no empty step, and leaves its references to the
// references field (or, for a built-in rule, to central-security-repo's library 10).
func TestMitigationsListOneStepPerLineWithoutReferences(t *testing.T) {
	for id, category := range allRuleCategories(t) {
		assert.NotContains(t, category.Mitigation, "References", id)
		for _, step := range strings.Split(category.Mitigation, "\n") {
			assert.NotEmpty(t, strings.TrimSpace(step), "%s has an empty step", id)
		}
	}
}
