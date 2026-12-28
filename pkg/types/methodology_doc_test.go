package types

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// docs/risk-methodology.md states the scoring values in prose and tables. These tests hold its
// numbers to the code, since nothing else ties the two.

func methodologyTables(t *testing.T) (string, map[string][][]string) {
	raw, err := os.ReadFile("../../docs/risk-methodology.md")
	require.NoError(t, err)
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	tables := make(map[string][][]string)
	section := ""
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "## ") {
			section = strings.TrimPrefix(line, "## ")
		}
		if !strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|---") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i := range cells {
			cells[i] = strings.Trim(strings.TrimSpace(cells[i]), "*")
		}
		tables[section] = append(tables[section], cells)
	}
	return strings.Join(strings.Fields(text), " "), tables
}

func TestMethodologyDocumentStatesTheSeverityMatrix(t *testing.T) {
	_, tables := methodologyTables(t)
	rows := tables["Severity"]
	require.Len(t, rows, 5)

	for column, impact := range []RiskExploitationImpact{LowImpact, MediumImpact, HighImpact, VeryHighImpact} {
		assert.Equal(t, impact.Title(), rows[0][column+1])
	}
	for row, likelihood := range []RiskExploitationLikelihood{Unlikely, PossibleLikelihood, Likely, VeryLikely} {
		assert.Equal(t, likelihood.Title(), rows[row+1][0])
		for column, impact := range []RiskExploitationImpact{LowImpact, MediumImpact, HighImpact, VeryHighImpact} {
			assert.Equal(t, CalculateSeverity(likelihood, impact).Title(), rows[row+1][column+1],
				"%s and %s", likelihood.Title(), impact.Title())
		}
	}
}

func TestMethodologyDocumentStatesTheStepsAndThresholds(t *testing.T) {
	text, tables := methodologyTables(t)

	assert.Contains(t, text, fmt.Sprintf("Relative Attacker Attractiveness is %g or more", RAALikelihoodThreshold))
	assert.Contains(t, text, fmt.Sprintf("it is below %g", RAALikelihoodLowThreshold))
	assert.Contains(t, text, fmt.Sprintf("Each level weighs %d, %d, %d, or %d",
		Unlikely.Weight(), PossibleLikelihood.Weight(), Likely.Weight(), VeryLikely.Weight()))

	stepByRating := make(map[string]string)
	for _, row := range tables["Impact"][1:] {
		for _, rating := range strings.FieldsFunc(row[0], func(r rune) bool { return r == ',' || r == ' ' }) {
			if rating != "or" {
				stepByRating[rating] = row[1]
			}
		}
	}
	stepName := map[int]string{-1: "one level down", 0: "none", 1: "one level up"}
	for rank, delta := range CIARankToDelta {
		assert.Equal(t, stepName[delta], stepByRating[Confidentiality(rank).String()], Confidentiality(rank).String())
		assert.Equal(t, stepName[delta], stepByRating[Criticality(rank).String()], Criticality(rank).String())
	}
}
