package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/threagile/threagile/pkg/input"
	"github.com/threagile/threagile/pkg/types"
)

// The parser raises an asset's ratings from the data on the links it initiates, sent or received,
// and from its stored data. It does not raise the target of a link, though the target's processed
// set gains the link's data. The custom engine outside this repository copies these cases, and
// reads the raised ratings from the analyze-raa output.
func TestRaisedRatingsBySource(t *testing.T) {
	uneven := createDataAsset(types.Public, types.MissionCritical, types.Archive)
	data := map[string]input.DataAsset{"Uneven": uneven}
	link := func(target string, sent, received []string) map[string]input.CommunicationLink {
		return map[string]input.CommunicationLink{"Link": {
			Target: target, Usage: "business", Protocol: "https", Authentication: "none", Authorization: "none",
			DataAssetsSent: sent, DataAssetsReceived: received,
		}}
	}
	low := func(id string) input.TechnicalAsset {
		asset := createTechnicalAsset(types.Internal, types.Operational, types.Operational)
		asset.ID = id
		return asset
	}

	target := low("target")
	sender := low("sender")
	sender.CommunicationLinks = link("target", []string{uneven.ID}, nil)
	receiver := low("receiver")
	receiver.CommunicationLinks = link("target", nil, []string{uneven.ID})
	store := low("store")
	store.DataAssetsStored = []string{uneven.ID}
	outside := low("outside")
	outside.OutOfScope, outside.JustificationOutOfScope = true, "owned by another program"
	outside.DataAssetsProcessed = []string{uneven.ID}

	parsed, err := ParseModel(&mockConfig{}, createInputModel(map[string]input.TechnicalAsset{
		"Target": target, "Sender": sender, "Receiver": receiver, "Store": store, "Outside": outside,
	}, data), make(types.RiskRules), make(types.RiskRules))
	assert.NoError(t, err)

	for _, id := range []string{"sender", "receiver", "store", "outside"} {
		asset := parsed.TechnicalAssets[id]
		assert.Equal(t, types.Internal, asset.Confidentiality, id)
		assert.Equal(t, types.MissionCritical, asset.Integrity, id)
		assert.Equal(t, types.Operational, asset.Availability, id)
	}
	assert.Equal(t, types.Operational, parsed.TechnicalAssets["target"].Integrity, "a link does not raise its target")
	assert.Contains(t, parsed.TechnicalAssets["target"].DataAssetsProcessed, uneven.ID)
}
