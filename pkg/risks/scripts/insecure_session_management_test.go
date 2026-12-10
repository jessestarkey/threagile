package scripts

import (
	_ "embed"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/threagile/threagile/pkg/risks/script"
	"github.com/threagile/threagile/pkg/types"
)

//go:embed insecure-session-management.yaml
var insecureSessionManagement string

func generateInsecureSessionRisks(t *testing.T, asset *types.TechnicalAsset) []*types.Risk {
	t.Helper()
	rule, err := new(script.RiskRule).Init().ParseFromData([]byte(insecureSessionManagement))
	require.NoError(t, err)
	risks, err := rule.GenerateRisks(&types.Model{TechnicalAssets: map[string]*types.TechnicalAsset{asset.Id: asset}})
	require.NoError(t, err)
	return risks
}

func TestInsecureSessionManagementFiresOnAFrontendApplication(t *testing.T) {
	app := &types.TechnicalAsset{Id: "app", Title: "App", Integrity: types.Important,
		Technologies: types.TechnologyList{{Name: "web-application", Attributes: map[string]bool{types.IsExclusivelyFrontendRelated: true}}}}

	assert.Len(t, generateInsecureSessionRisks(t, app), 1)
}

func TestInsecureSessionManagementSkipsForwardingAssets(t *testing.T) {
	proxy := &types.TechnicalAsset{Id: "proxy", Title: "Proxy", Integrity: types.Important,
		Technologies: types.TechnologyList{{Name: "reverse-proxy", Attributes: map[string]bool{
			types.IsExclusivelyFrontendRelated: true,
			types.IsTrafficForwarding:          true,
		}}}}

	assert.Empty(t, generateInsecureSessionRisks(t, proxy))
}
