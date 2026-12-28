package report

import (
	"strconv"
	"strings"

	"github.com/threagile/threagile/pkg/types"
)

// findingClassSection is one part of the split between what the model shows and what it cannot show.
type findingClassSection struct {
	Class       string
	Title       string // for one finding or category
	PluralTitle string
	Explanation string
}

var findingClassSections = []findingClassSection{
	{
		Class:       types.FindingClassWeaknessShown,
		Title:       "Model Weakness",
		PluralTitle: "Model Weaknesses",
		Explanation: "The facts in the model show the weakness, such as an unencrypted link.",
	},
	{
		Class:       types.FindingClassControlNotEvidenced,
		Title:       "Control Verification",
		PluralTitle: "Control Verifications",
		Explanation: "The model cannot show whether a control is in place, so a reviewer confirms it. The severity applies if the control is missing.",
	},
	{
		Class:       "",
		Title:       "Unclassified",
		PluralTitle: "Unclassified Risks",
		Explanation: "The risk category sets no finding class.",
	},
}

// findingClassOf returns the section of a category. A category that is missing or sets no class,
// which only a custom category can do, is unclassified, so that no finding drops out of the split.
func findingClassOf(category *types.RiskCategory) findingClassSection {
	unclassified := findingClassSections[len(findingClassSections)-1]
	if category == nil {
		return unclassified
	}
	for _, section := range findingClassSections {
		if section.Class == category.FindingClass {
			return section
		}
	}
	return unclassified
}

func reduceToFindingClass(parsedModel *types.Model, risksByCategory map[string][]*types.Risk, section findingClassSection) map[string][]*types.Risk {
	result := make(map[string][]*types.Risk)
	for categoryId, risks := range risksByCategory {
		if findingClassOf(parsedModel.GetRiskCategory(categoryId)).Class == section.Class {
			result[categoryId] = risks
		}
	}
	return result
}

// findingClassPart is a section together with its risks in one model.
type findingClassPart struct {
	findingClassSection
	RisksByCategory map[string][]*types.Risk
	Count           int
}

// splitByFindingClass returns the parts to show. The two real classes always appear, since an empty
// one is a result in itself, while the unclassified part appears only when it holds a risk.
func splitByFindingClass(parsedModel *types.Model, initialRisks bool) []findingClassPart {
	parts := make([]findingClassPart, 0, len(findingClassSections))
	for _, section := range findingClassSections {
		risksByCategory := reduceToFindingClass(parsedModel, parsedModel.GeneratedRisksByCategoryWithCurrentStatus(), section)
		count := 0
		for _, risks := range risksByCategory {
			if !initialRisks {
				risks = types.ReduceToOnlyStillAtRisk(risks)
			}
			count += len(risks)
		}
		if count == 0 && section.Class == "" {
			continue
		}
		parts = append(parts, findingClassPart{findingClassSection: section, RisksByCategory: risksByCategory, Count: count})
	}
	return parts
}

// Headline is the title of the part with its count, such as "Model Weaknesses (41)".
func (what findingClassPart) Headline() string {
	return what.PluralTitle + " (" + strconv.Itoa(what.Count) + ")"
}

// SeverityBreakdown lists the initial risks by severity, such as "8 critical, 48 high".
func (what findingClassPart) SeverityBreakdown() string {
	counts := make(map[types.RiskSeverity]int)
	for _, risks := range what.RisksByCategory {
		for _, risk := range risks {
			counts[risk.Severity]++
		}
	}
	texts := make([]string, 0)
	for severity := types.CriticalSeverity; severity >= types.LowSeverity; severity-- {
		if counts[severity] > 0 {
			texts = append(texts, strconv.Itoa(counts[severity])+" "+severity.String())
		}
	}
	if len(texts) == 0 {
		return "none"
	}
	return strings.Join(texts, ", ")
}
