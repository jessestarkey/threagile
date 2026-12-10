package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/threagile/threagile/pkg/types"
)

func TestAttackerAttractivenessScalesAPrivateEndpointLikeAReverseProxy(t *testing.T) {
	data := &types.DataAsset{Id: "records", Confidentiality: types.Confidential, Integrity: types.Critical, Availability: types.Important, Quantity: types.Many}
	asset := func(technology string) *types.TechnicalAsset {
		return &types.TechnicalAsset{
			Id:                  technology,
			Confidentiality:     types.Confidential,
			Integrity:           types.Critical,
			Availability:        types.Important,
			DataAssetsProcessed: []string{"records"},
			Technologies:        types.TechnologyList{{Name: technology, Attributes: map[string]bool{technology: true}}},
		}
	}
	input := &types.Model{DataAssets: map[string]*types.DataAsset{"records": data}}

	proxy := calculateAttackerAttractiveness(input, asset(types.ReverseProxy))
	endpoint := calculateAttackerAttractiveness(input, asset(types.PrivateEndpoint))
	application := calculateAttackerAttractiveness(input, asset("web-application"))

	assert.Equal(t, proxy, endpoint)
	assert.InDelta(t, application/5.5, endpoint, 1e-9)
}
