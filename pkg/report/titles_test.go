package report

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/xuri/excelize/v2"
)

func TestSheetNameForGivesANameExcelAccepts(t *testing.T) {
	titles := []string{
		"Confluence Threat Model",
		"Mission Planning Agent Threat Model",
		"Ops: Build/Release [v2]? Threat*Model",
		"'Quoted'",
		"A title of exactly thirty-one c'",
		"",
		"://",
	}
	for _, title := range titles {
		name := sheetNameFor(title)
		excel := excelize.NewFile()
		_, err := excel.NewSheet(name)
		assert.NoError(t, err, "%q gave %q", title, name)
		assert.NotEmpty(t, name)
	}
	assert.Equal(t, "Confluence Threat Model", sheetNameFor("Confluence Threat Model"))
}

func TestEncodeEscapesGraphvizMarkup(t *testing.T) {
	assert.Equal(t, "Dev &amp; Test &lt;Subnet&gt;", encode("Dev & Test <Subnet>"))
}
