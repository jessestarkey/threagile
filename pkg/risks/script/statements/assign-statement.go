package statements

import (
	"fmt"
	"maps"
	"slices"

	"github.com/threagile/threagile/pkg/risks/script/common"
	"github.com/threagile/threagile/pkg/risks/script/expressions"
)

type AssignStatement struct {
	literal string
	items   []assignment
}

// A list of assignments runs in the order written, so that one may read another.
type assignment struct {
	name       string
	expression common.Expression
}

func (what *AssignStatement) Parse(script any) (common.Statement, any, error) {
	literal := common.ToLiteral(script)
	defer func() { what.literal = literal }()

	switch castScript := script.(type) {
	case map[string]any:
		return what.parse(castScript)

	case []any:
		for _, statement := range castScript {
			_, errorScript, itemError := what.Parse(statement)
			if itemError != nil {
				return nil, errorScript, fmt.Errorf("failed to parse assign-statement: %w", itemError)
			}
		}

	default:
		return nil, script, fmt.Errorf("unexpected assign-statement format %T", script)
	}

	return what, nil, nil
}

func (what *AssignStatement) parse(script map[string]any) (common.Statement, any, error) {
	// A YAML map has no order to keep, so its keys run sorted.
	for _, key := range slices.Sorted(maps.Keys(script)) {
		value := script[key]
		expression, errorScript, parseError := new(expressions.ExpressionList).ParseAny(value)
		if parseError != nil {
			return nil, errorScript, fmt.Errorf("failed to parse %q of assign-statement: %w", key, parseError)
		}

		what.items = append(what.items, assignment{name: key, expression: expression})
	}

	return what, nil, nil
}

func (what *AssignStatement) Run(scope *common.Scope) (string, error) {
	if scope.HasReturned {
		return "", nil
	}

	for _, item := range what.items {
		value, errorLiteral, evalError := item.expression.EvalAny(scope)
		if evalError != nil {
			return errorLiteral, fmt.Errorf("failed to eval %q of assign-statement: %w", item.name, evalError)
		}

		scope.Set(item.name, value)
	}

	return "", nil
}

func (what *AssignStatement) Literal() string {
	return what.literal
}
