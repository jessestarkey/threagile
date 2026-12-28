package builtin

import (
	"sort"

	"github.com/threagile/threagile/pkg/types"
)

type ServerSideRequestForgeryRule struct{}

func NewServerSideRequestForgeryRule() *ServerSideRequestForgeryRule {
	return &ServerSideRequestForgeryRule{}
}

func (*ServerSideRequestForgeryRule) Category() *types.RiskCategory {
	return &types.RiskCategory{
		ID:    "server-side-request-forgery",
		Title: "Server-Side Request Forgery (SSRF)",
		Description: "When a server system (i.e. not a client) is accessing other server systems via typical web protocols " +
			"Server-Side Request Forgery (SSRF) or Local-File-Inclusion (LFI) or Remote-File-Inclusion (RFI) risks might arise. ",
		Impact:     "If this risk is unmitigated, attackers might be able to access sensitive services or files of network-reachable components by modifying outgoing calls of affected components.",
		ASVS:       "V1 - Encoding and Sanitization",
		CheatSheet: "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
		Action: "Remove caller control over outbound request destinations, or enforce a destination allowlist validated after " +
			"DNS resolution, and block egress to metadata endpoints and internal address ranges.",
		Mitigation: "Avoid building outbound URLs from caller input, and map caller choices to server-side configured destinations instead.\n" +
			"Where a caller-supplied URL is unavoidable (webhooks or link previews), allow only https and allowlisted hosts, resolve DNS once, reject loopback, link-local (including 169.254.169.254), RFC 1918, and equivalent IPv6 addresses, and connect to the validated address to defeat DNS rebinding.\n" +
			"Disable automatic redirects or revalidate every hop, and disable unused URL schemes (file, gopher, dict, and ftp).\n" +
			"Route outbound traffic through an egress proxy with a default-deny allowlist, require IMDSv2 or the equivalent metadata protection, and give the workload a least-privilege identity so stolen metadata credentials grant little.\n" +
			"Return no raw upstream responses or error detail to the caller.\n" +
			"For third-party products, confirm the vendor's SSRF protection, and keep the product patched.",
		Check:          "Are recommendations from the linked cheat sheet and referenced ASVS chapter applied?",
		Function:       types.Development,
		STRIDE:         types.InformationDisclosure,
		FindingClass:   types.FindingClassControlNotEvidenced,
		DetectionLogic: "In-scope non-client systems that take in data (over an incoming communication link, or as data received over an outgoing one) and access (using outgoing communication links) targets with either HTTP or HTTPS protocol.",
		RiskAssessment: "Likelihood starts at Possible (fixed at Unlikely for DevOps links). Impact starts at Medium and steps on the confidentiality of the most confidential target reachable over web protocols, and is at least Medium inside a cloud trust boundary, where the metadata endpoint is always reachable. Each step is one level: impact up for a rating of confidential/critical or above, down for internal/operational or below; likelihood also moves with the asset's attractiveness (RAA) and internet exposure.",
		FalsePositives: "Servers not sending outgoing web requests, and servers whose outgoing destinations are fixed by configuration, can be considered " +
			"as false positives after review. That includes a link that the cloud platform sends on the resource's behalf, such as a diagnostic setting that writes logs to a workspace, since the asset builds no request for it. " +
			"An asset that takes in no data, with no incoming link and no data received over an outgoing link, is left out, since nothing upstream can steer its fetches.",
		ModelFailurePossibleReason: false,
		CWE:                        918,
	}
}

func (*ServerSideRequestForgeryRule) SupportedTags() []string {
	return []string{}
}

func (r *ServerSideRequestForgeryRule) GenerateRisks(input *types.Model) ([]*types.Risk, error) {
	risks := make([]*types.Risk, 0)
	for _, id := range input.SortedTechnicalAssetIDs() {
		technicalAsset := input.TechnicalAssets[id]
		// A forwarding asset passes on a request its caller built, so it does not let an attacker
		// choose the destination.
		if technicalAsset.OutOfScope || technicalAsset.Technologies.GetAttribute(types.IsClient) || isForwarding(technicalAsset) {
			continue
		}
		// The weakness needs input from an upstream component to steer the fetch (CWE-918). An
		// asset that nothing calls and that receives no data over its own links takes in none.
		if !takesInput(input, technicalAsset) {
			continue
		}
		for _, outgoingFlow := range technicalAsset.CommunicationLinks {
			if outgoingFlow.Protocol.IsPotentialWebAccessProtocol() {
				risks = append(risks, r.createRisk(input, technicalAsset, outgoingFlow))
			}
		}
	}
	return risks, nil
}

func (r *ServerSideRequestForgeryRule) createRisk(input *types.Model, technicalAsset *types.TechnicalAsset, outgoingFlow *types.CommunicationLink) *types.Risk {
	target := input.TechnicalAssets[outgoingFlow.TargetId]
	title := "<b>Server-Side Request Forgery (SSRF)</b> risk at <b>" + technicalAsset.Title + "</b> server-side web-requesting " +
		"the target <b>" + target.Title + "</b> via <b>" + outgoingFlow.Title + "</b>"
	// check by the target itself (can be in another trust-boundary)
	rank := processedRank(input, r.Category().STRIDE, target)
	// check all potential attack targets within the same trust boundary (accessible via web protocols)
	uniqueDataBreachTechnicalAssetIDs := make(map[string]interface{})
	uniqueDataBreachTechnicalAssetIDs[technicalAsset.Id] = true
	for _, potentialTargetAsset := range input.TechnicalAssets {
		if !isSameTrustBoundaryNetworkOnly(input, technicalAsset, potentialTargetAsset.Id) {
			continue
		}
		for _, commLinkIncoming := range input.IncomingTechnicalCommunicationLinksMappedByTargetId[potentialTargetAsset.Id] {
			if !commLinkIncoming.Protocol.IsPotentialWebAccessProtocol() {
				continue
			}
			uniqueDataBreachTechnicalAssetIDs[potentialTargetAsset.Id] = true
			rank = max(rank, processedRank(input, r.Category().STRIDE, potentialTargetAsset))
		}
	}
	// adjust for cloud-based special risks
	trustBoundaryId := input.GetTechnicalAssetTrustBoundaryId(technicalAsset)
	// Medium baseline, since a steered request reaches internal services and, in the cloud, the
	// credential-bearing metadata endpoint. The confidentiality step follows the most confidential
	// reachable target, and the floor stays Medium inside a cloud boundary.
	impact := types.AdjustImpactForRank(types.MediumImpact, rank)
	if impact == types.LowImpact && len(trustBoundaryId) > 0 && input.TrustBoundaries[input.GetTechnicalAssetTrustBoundaryId(technicalAsset)].Type.IsWithinCloud() {
		impact = types.MediumImpact
	}
	dataBreachTechnicalAssetIDs := make([]string, 0)
	for key := range uniqueDataBreachTechnicalAssetIDs {
		dataBreachTechnicalAssetIDs = append(dataBreachTechnicalAssetIDs, key)
	}
	sort.Strings(dataBreachTechnicalAssetIDs)
	likelihood := types.PossibleLikelihood
	if outgoingFlow.Usage == types.DevOps {
		// A DevOps link has a fixed, operator-configured destination that no caller can steer, so
		// it is not an SSRF vector, and the asset's general attractiveness (the RAA and internet
		// steps) is skipped.
		likelihood = types.Unlikely
	} else {
		likelihood = computeLikelihood(likelihood, technicalAsset)
	}
	risk := &types.Risk{
		CategoryId:                      r.Category().ID,
		Severity:                        types.CalculateSeverity(likelihood, impact),
		ExploitationLikelihood:          likelihood,
		ExploitationImpact:              impact,
		Title:                           title,
		MostRelevantTechnicalAssetId:    technicalAsset.Id,
		MostRelevantCommunicationLinkId: outgoingFlow.Id,
		DataBreachProbability:           types.Possible,
		DataBreachTechnicalAssetIDs:     dataBreachTechnicalAssetIDs,
	}
	risk.SyntheticId = risk.CategoryId + "@" + technicalAsset.Id + "@" + target.Id + "@" + outgoingFlow.Id
	return risk
}

// takesInput reports whether any data reaches the asset, either over a link another asset opens
// or as data received over a link the asset opens itself, such as a pull from a document store.
func takesInput(input *types.Model, technicalAsset *types.TechnicalAsset) bool {
	if len(input.IncomingTechnicalCommunicationLinksMappedByTargetId[technicalAsset.Id]) > 0 {
		return true
	}
	for _, link := range technicalAsset.CommunicationLinks {
		if len(link.DataAssetsReceived) > 0 {
			return true
		}
	}
	return false
}
