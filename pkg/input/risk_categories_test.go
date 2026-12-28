package input

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

const listForm = "custom_risk_categories:\n  - id: listed\n    title: Listed\n"
const olderForm = "individual_risk_categories:\n  Named By Key:\n    id: older\n"

func TestRiskCategoriesAcceptBothNamesAndForms(t *testing.T) {
	model := new(Model).Defaults()
	require.NoError(t, yaml.Unmarshal([]byte("title: Kept\n"+listForm+olderForm), model))

	assert.Equal(t, "Kept", model.Title)
	assert.NotNil(t, model.Questions, "defaults survive")
	require.Len(t, model.CustomRiskCategories, 2)
	assert.Equal(t, "Listed", model.CustomRiskCategories[0].Title)
	assert.Equal(t, "older", model.CustomRiskCategories[1].ID)
	assert.Equal(t, "Named By Key", model.CustomRiskCategories[1].Title)
}

func TestRiskCategoriesAcceptEmptyValues(t *testing.T) {
	for _, text := range []string{"individual_risk_categories:\n", "individual_risk_categories: {}\n", "custom_risk_categories:\n"} {
		model := new(Model).Defaults()
		require.NoError(t, yaml.Unmarshal([]byte(text), model), text)
		assert.Empty(t, model.CustomRiskCategories)
	}
}

func TestIncludedFileWithBothNamesMergesOnce(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "included.yaml"), []byte(listForm+olderForm), 0600))
	model := new(Model).Defaults()
	require.NoError(t, model.Merge(dir, "included.yaml"))
	assert.Len(t, model.CustomRiskCategories, 2)
}
