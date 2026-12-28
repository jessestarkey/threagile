package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/threagile/threagile/pkg/types"
	"github.com/xuri/excelize/v2"
)

func findingClassModel() *types.Model {
	return &types.Model{
		Title:  "Test",
		Author: &types.Author{},
		BuiltInRiskCategories: types.RiskCategories{
			{ID: "shown", Title: "Shown Category", FindingClass: types.FindingClassWeaknessShown},
			{ID: "control", Title: "Control Category", FindingClass: types.FindingClassControlNotEvidenced},
		},
		CustomRiskCategories: types.RiskCategories{{ID: "custom", Title: "Custom Category"}},
		GeneratedRisksByCategory: map[string][]*types.Risk{
			"shown":   {{CategoryId: "shown", SyntheticId: "shown@a", Severity: types.HighSeverity}},
			"control": {{CategoryId: "control", SyntheticId: "control@a", Severity: types.CriticalSeverity}, {CategoryId: "control", SyntheticId: "control@b", Severity: types.LowSeverity}},
			"custom":  {{CategoryId: "custom", SyntheticId: "custom@a", Severity: types.MediumSeverity}},
		},
		RiskTracking: map[string]*types.RiskTracking{
			"shown@a":  {SyntheticRiskId: "shown@a", Status: types.Mitigated},
			"custom@a": {SyntheticRiskId: "custom@a", Status: types.Mitigated},
		},
	}
}

func headlines(parts []findingClassPart) []string {
	result := make([]string, 0)
	for _, part := range parts {
		result = append(result, part.Headline())
	}
	return result
}

func TestSplitByFindingClassCountsEveryRisk(t *testing.T) {
	model := findingClassModel()

	initial := splitByFindingClass(model, true)
	assert.Equal(t, []string{"Model Weaknesses (1)", "Control Verifications (2)", "Unclassified Risks (1)"}, headlines(initial))
	assert.Equal(t, "1 critical, 1 low", initial[1].SeverityBreakdown())

	// The mitigated weakness leaves its part empty but visible, while the unclassified part goes.
	assert.Equal(t, []string{"Model Weaknesses (0)", "Control Verifications (2)"}, headlines(splitByFindingClass(model, false)))
}

func TestAdocImpactAnalysisListsCategoriesUnderTheirClass(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "impact.adoc")
	file, err := os.Create(filename)
	require.NoError(t, err)
	adocReport{model: findingClassModel()}.impactAnalysis(file, true)
	require.NoError(t, file.Close())
	content, err := os.ReadFile(filename)
	require.NoError(t, err)

	last := -1
	for _, text := range []string{"== Model Weaknesses (1)", "Shown Category", "== Control Verifications (2)", "Control Category", "== Unclassified Risks (1)", "Custom Category"} {
		position := strings.Index(string(content), text)
		assert.Greater(t, position, last, text)
		last = position
	}
}

type excelConfig struct{ reportConfigReader }

func (excelConfig) GetRiskExcelConfigHideColumns() []string              { return nil }
func (excelConfig) GetRiskExcelConfigSortByColumns() []string            { return []string{"Finding Class"} }
func (excelConfig) GetRiskExcelConfigWidthOfColumns() map[string]float64 { return nil }
func (excelConfig) GetRiskExcelWrapText() bool                           { return false }
func (excelConfig) GetRiskExcelShrinkColumnsToFit() bool                 { return false }
func (excelConfig) GetRiskExcelColorText() bool                          { return true }

func TestRisksExcelHasFindingClassColumn(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "risks.xlsx")
	require.NoError(t, WriteRisksExcelToFile(findingClassModel(), filename, excelConfig{}))

	file, err := excelize.OpenFile(filename)
	require.NoError(t, err)
	defer func() { _ = file.Close() }()
	rows, err := file.GetRows("Test")
	require.NoError(t, err)
	values := make([]string, 0)
	for _, row := range rows {
		values = append(values, row[len(row)-1])
	}
	assert.Equal(t, []string{"Finding Class", "Control Verification", "Control Verification", "Model Weakness", "Unclassified"}, values)
}
