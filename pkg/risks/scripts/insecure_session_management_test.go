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

func TestInsecureSessionManagementFiresOnAssetsThatServeAWebApplication(t *testing.T) {
	asset := func(technology string, attributes ...string) *types.TechnicalAsset {
		technologyAttributes := map[string]bool{}
		for _, attribute := range attributes {
			technologyAttributes[attribute] = true
		}
		return &types.TechnicalAsset{Id: technology, Title: technology, Integrity: types.Important,
			Technologies: types.TechnologyList{{Name: technology, Attributes: technologyAttributes}}}
	}

	assert.Len(t, generateInsecureSessionRisks(t, asset("web-application", "web_application", types.IsExclusivelyFrontendRelated)), 1)
	assert.Len(t, generateInsecureSessionRisks(t, asset("application-server", "web_application")), 1)
	assert.Empty(t, generateInsecureSessionRisks(t, asset("iot-device", types.IsExclusivelyFrontendRelated)),
		"a client or device is frontend-related, but it issues no sessions")
}

func TestInsecureSessionManagementSkipsOutOfScopeAssets(t *testing.T) {
	app := &types.TechnicalAsset{Id: "app", Title: "App", OutOfScope: true,
		Technologies: types.TechnologyList{{Name: "web-application", Attributes: map[string]bool{"web_application": true}}}}

	assert.Empty(t, generateInsecureSessionRisks(t, app))
}

func TestInsecureSessionManagementSkipsForwardingAssets(t *testing.T) {
	proxy := &types.TechnicalAsset{Id: "proxy", Title: "Proxy", Integrity: types.Important,
		Technologies: types.TechnologyList{{Name: "reverse-proxy", Attributes: map[string]bool{
			"web_application":         true,
			types.IsTrafficForwarding: true,
		}}}}

	assert.Empty(t, generateInsecureSessionRisks(t, proxy))
}
