package types

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// The schema repeats the technology names by hand, so this test fails when the two lists differ.
func TestSchemaListsEveryTechnology(t *testing.T) {
	technologiesYAML, err := os.ReadFile("technologies.yaml")
	require.NoError(t, err)
	var technologies map[string]any
	require.NoError(t, yaml.Unmarshal(technologiesYAML, &technologies))
	names := make([]string, 0, len(technologies))
	for name := range technologies {
		names = append(names, name)
	}

	schemaJSON, err := os.ReadFile(filepath.Join("..", "..", "support", "schema.json"))
	require.NoError(t, err)
	var schema struct {
		Properties struct {
			TechnicalAssets struct {
				AdditionalProperties struct {
					Properties struct {
						Technology struct {
							Enum []string `json:"enum"`
						} `json:"technology"`
						Technologies struct {
							Items struct {
								Enum []string `json:"enum"`
							} `json:"items"`
						} `json:"technologies"`
					} `json:"properties"`
				} `json:"additionalProperties"`
			} `json:"technical_assets"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(schemaJSON, &schema))

	asset := schema.Properties.TechnicalAssets.AdditionalProperties.Properties
	assert.ElementsMatch(t, names, asset.Technology.Enum)
	assert.ElementsMatch(t, names, asset.Technologies.Items.Enum)
}
