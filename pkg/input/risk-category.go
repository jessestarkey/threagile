package input

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type RiskCategory struct {
	ID                         string                    `yaml:"id,omitempty" json:"id,omitempty"`
	Title                      string                    `json:"title,omitempty" yaml:"title,omitempty"`
	Description                string                    `yaml:"description,omitempty" json:"description,omitempty"`
	Impact                     string                    `yaml:"impact,omitempty" json:"impact,omitempty"`
	ASVS                       string                    `yaml:"asvs,omitempty" json:"asvs,omitempty"`
	CheatSheet                 string                    `yaml:"cheat_sheet,omitempty" json:"cheat_sheet,omitempty"`
	Action                     string                    `yaml:"action,omitempty" json:"action,omitempty"`
	Mitigation                 string                    `yaml:"mitigation,omitempty" json:"mitigation,omitempty"`
	Check                      string                    `yaml:"check,omitempty" json:"check,omitempty"`
	Function                   string                    `yaml:"function,omitempty" json:"function,omitempty"`
	STRIDE                     string                    `yaml:"stride,omitempty" json:"stride,omitempty"`
	DetectionLogic             string                    `yaml:"detection_logic,omitempty" json:"detection_logic,omitempty"`
	RiskAssessment             string                    `yaml:"risk_assessment,omitempty" json:"risk_assessment,omitempty"`
	FalsePositives             string                    `yaml:"false_positives,omitempty" json:"false_positives,omitempty"`
	ModelFailurePossibleReason bool                      `yaml:"model_failure_possible_reason,omitempty" json:"model_failure_possible_reason,omitempty"`
	FindingClass               string                    `yaml:"finding_class,omitempty" json:"finding_class,omitempty"`
	CWE                        int                       `yaml:"cwe,omitempty" json:"cwe,omitempty"`
	RisksIdentified            map[string]RiskIdentified `yaml:"risks_identified,omitempty" json:"risks_identified,omitempty"`
}

type RiskCategories []*RiskCategory

// UnmarshalYAML accepts a list, or the older mapping whose keys are the category titles.
func (what *RiskCategories) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		var list []*RiskCategory
		if err := node.Decode(&list); err != nil {
			return err
		}
		*what = list
		return nil
	}

	categories := make(RiskCategories, 0, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		category := new(RiskCategory)
		if err := node.Content[i+1].Decode(category); err != nil {
			return err
		}
		if category.Title == "" {
			category.Title = node.Content[i].Value
		}
		categories = append(categories, category)
	}
	*what = categories
	return nil
}

func (what *RiskCategory) Merge(other RiskCategory) error {
	var mergeError error
	what.ID, mergeError = new(Strings).MergeSingleton(what.ID, other.ID)
	if mergeError != nil {
		return fmt.Errorf("failed to merge id: %w", mergeError)
	}

	what.Description, mergeError = new(Strings).MergeSingleton(what.Description, other.Description)
	if mergeError != nil {
		return fmt.Errorf("failed to merge description: %w", mergeError)
	}

	what.Impact, mergeError = new(Strings).MergeSingleton(what.Impact, other.Impact)
	if mergeError != nil {
		return fmt.Errorf("failed to merge impact: %w", mergeError)
	}

	what.ASVS, mergeError = new(Strings).MergeSingleton(what.ASVS, other.ASVS)
	if mergeError != nil {
		return fmt.Errorf("failed to merge asvs: %w", mergeError)
	}

	what.CheatSheet, mergeError = new(Strings).MergeSingleton(what.CheatSheet, other.CheatSheet)
	if mergeError != nil {
		return fmt.Errorf("failed to merge cheat_sheet: %w", mergeError)
	}

	what.Action, mergeError = new(Strings).MergeSingleton(what.Action, other.Action)
	if mergeError != nil {
		return fmt.Errorf("failed to merge action: %w", mergeError)
	}

	what.Mitigation, mergeError = new(Strings).MergeSingleton(what.Mitigation, other.Mitigation)
	if mergeError != nil {
		return fmt.Errorf("failed to merge mitigation: %w", mergeError)
	}

	what.Check, mergeError = new(Strings).MergeSingleton(what.Check, other.Check)
	if mergeError != nil {
		return fmt.Errorf("failed to merge check: %w", mergeError)
	}

	what.Function, mergeError = new(Strings).MergeSingleton(what.Function, other.Function)
	if mergeError != nil {
		return fmt.Errorf("failed to merge function: %w", mergeError)
	}

	what.STRIDE, mergeError = new(Strings).MergeSingleton(what.STRIDE, other.STRIDE)
	if mergeError != nil {
		return fmt.Errorf("failed to merge STRIDE: %w", mergeError)
	}

	what.DetectionLogic, mergeError = new(Strings).MergeSingleton(what.DetectionLogic, other.DetectionLogic)
	if mergeError != nil {
		return fmt.Errorf("failed to merge detection_logic: %w", mergeError)
	}

	what.RiskAssessment, mergeError = new(Strings).MergeSingleton(what.RiskAssessment, other.RiskAssessment)
	if mergeError != nil {
		return fmt.Errorf("failed to merge risk_assessment: %w", mergeError)
	}

	what.FalsePositives, mergeError = new(Strings).MergeSingleton(what.FalsePositives, other.FalsePositives)
	if mergeError != nil {
		return fmt.Errorf("failed to merge false_positives: %w", mergeError)
	}

	what.FindingClass, mergeError = new(Strings).MergeSingleton(what.FindingClass, other.FindingClass)
	if mergeError != nil {
		return fmt.Errorf("failed to merge finding_class: %w", mergeError)
	}

	if !what.ModelFailurePossibleReason {
		what.ModelFailurePossibleReason = other.ModelFailurePossibleReason
	}

	if what.CWE == 0 {
		what.CWE = other.CWE
	}

	what.RisksIdentified, mergeError = new(RiskIdentified).MergeMap(what.RisksIdentified, other.RisksIdentified)
	if mergeError != nil {
		return fmt.Errorf("failed to merge identified risks: %w", mergeError)
	}

	return nil
}

func (what *RiskCategories) Add(items ...*RiskCategory) error {
	for _, item := range items {
		for _, value := range *what {
			if strings.EqualFold(value.ID, item.ID) {
				return fmt.Errorf("duplicate item %q in risk category list", value.ID)
			}
		}

		*what = append(*what, item)
	}

	return nil
}
