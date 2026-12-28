# Risk methodology

This document summarizes how the rules in this fork score a finding. The full methodology, which
covers the calibration of each rule and the reasoning behind it, is maintained in the
[threat-modeling-2 repository](https://github.com/jessestarkey/threat-modeling-2/blob/HEAD/docs/risk-methodology.md).
Code comments that mention `central-security-repo` refer to the directory
`models/central-security-repo` in that repository, whose custom engine mirrors the values below.

## Likelihood

The scale is Unlikely, Possible, Likely, and Very Likely. A rule states a baseline, which then
moves by whole levels and is held to the scale. There are three kinds of step. First, the RAA step
adds a level when the asset's Relative Attacker Attractiveness is 40 or more, and removes one when
it is below 15. Second, the internet step adds a level when the asset sets `internet: true` or sits
on an open path. Third, a rule can add its own steps from facts in the model.

RAA is a score from 0 to 100 that ranks an asset against the others in its model. It is computed in
`pkg/model/raa.go` from (1) the asset's own ratings, (2) the data it stores, processes, and
transfers, and (3) its technology. The full methodology gives the formula step by step.

An asset is on an open path when internet traffic reaches it over business links through
forwarding assets alone, such as a gateway, a load balancer, or a WAF. The parser derives this from
the links, and no model field sets it.

## Impact

The scale is Low, Medium, High, and Very High. A rule's baseline moves by one step, which depends
on the rating of what the finding endangers:

| Rating | Step |
|---|---|
| public or internal, archive or operational | one level down |
| restricted, important | none |
| confidential or strictly-confidential, critical or mission-critical | one level up |

Most rules use the dimension that their STRIDE category threatens: confidentiality for information
disclosure, availability for denial of service, and integrity for spoofing, tampering, and
repudiation. Elevation of privilege uses the highest of the three.

The rating is the raised rating. The parser raises each of an asset's three ratings to the highest
among the data that the asset stores, processes, or carries over its own links, so an asset is
never rated below its data. The `analyze-raa` command writes the raised ratings, with each asset's
RAA and internet exposure, for the custom engine to read.

## Severity

Each level weighs 1, 2, 3, or 5, and severity follows from the product of the two weights. A
product of 1 is Low, up to 3 is Medium, up to 6 is Elevated, up to 15 is High, and 25 is Critical.

| | Low | Medium | High | Very High |
|---|---|---|---|---|
| **Unlikely** | Low | Medium | Medium | Elevated |
| **Possible** | Medium | Elevated | Elevated | High |
| **Likely** | Medium | Elevated | High | High |
| **Very Likely** | Elevated | High | High | Critical |

Thus, Critical appears only when both axes are at their maximum.

## Risk calibration

Each rule carries a finding class. A `weakness-shown` finding rests on facts in the model, such as
an unencrypted link. A `control-not-evidenced` finding means that the model cannot show whether a
control is in place, so a reviewer confirms it. The PDF and AsciiDoc reports list the two classes
separately, as Model Weaknesses and Control Verifications, and the risks spreadsheet has a Finding
Class column. A custom category that sets no `finding_class` is listed as unclassified. Baselines
are set for an asset rated restricted and important, and the calibration tests in
`pkg/risks/scripts` fail when a rating or a class changes. The approved rating and class of each
rule, and the review that set them, are recorded in the full methodology.

A few rules depart from these steps. For example, the checks for mistakes in the model itself, and
the whole-model checks for missing build infrastructure and a missing identity store, keep flat
ratings.

## Keeping this in sync

The values live in three places. First, `pkg/types/risk_scoring.go` holds the RAA thresholds and
the impact step. Second, `CalculateSeverity` in `pkg/types/model.go` holds the severity thresholds,
and the `Weight` method of each level holds its weight. Third, `pkg/model/raa.go` computes RAA from
the weight tables in `pkg/types/confidentiality.go`, `criticality.go`, and `quantity.go`. A test in
`pkg/types` fails when the thresholds, the impact step table, or the severity matrix in this
document differ from the code. However, nothing checks the full methodology or the custom engine
against this fork, so a change to any of these values also requires a change to both.
