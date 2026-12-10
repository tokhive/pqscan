package report

import (
	"fmt"
	"sort"

	"github.com/tokhive/pqscan/internal/engine"
	"github.com/tokhive/pqscan/internal/rules"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	Help             sarifText      `json:"help"`
	Properties       map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

var sarifLevel = map[string]string{"P0": "error", "P1": "warning", "P2": "note", "legacy": "warning"}

// security-severity drives GitHub code scanning's severity labels.
var securitySeverity = map[string]string{"P0": "9.0", "P1": "7.0", "P2": "4.0", "legacy": "5.0"}

// SARIF converts a result into SARIF 2.1.0 for GitHub code scanning. Rules
// are algorithms, so alerts group by "P-256", "secp256k1" and so on.
func SARIF(pack *rules.Pack, res *engine.Result) any {
	used := map[string]bool{}
	var results []sarifResult
	for _, f := range res.Findings {
		if f.Tier == "safe" {
			continue
		}
		used[f.Algorithm] = true
		r := sarifResult{
			RuleID:              f.Algorithm,
			Level:               sarifLevel[f.Tier],
			Message:             sarifText{Text: fmt.Sprintf("[%s] %s: %s", f.Tier, f.Name, f.Evidence)},
			PartialFingerprints: map[string]string{"pqscanFindingId": f.ID},
			Properties:          map[string]any{"score": f.Score, "confidence": f.Confidence, "detector": f.Detector},
		}
		if f.Location.File != "" {
			loc := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: f.Location.File}}}
			if f.Location.Line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Location.Line}
			}
			r.Locations = []sarifLocation{loc}
		} else if f.Location.Endpoint != "" {
			r.Properties["endpoint"] = f.Location.Endpoint
		}
		results = append(results, r)
	}
	var ids []string
	for k := range used {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	var rs []sarifRule
	for _, id := range ids {
		a := pack.Lookup(id)
		help := a.Migrate
		for _, u := range pack.SourceURLs(a) {
			help += "\nSource: " + u
		}
		rs = append(rs, sarifRule{
			ID: id, Name: id, ShortDescription: sarifText{Text: fmt.Sprintf("%s (%s)", a.Name, a.Tier)},
			Help: sarifText{Text: help},
			Properties: map[string]any{
				"tags":              []string{"cryptography", "pqc", a.Tier},
				"security-severity": securitySeverity[a.Tier],
			},
		})
	}
	if results == nil {
		results = []sarifResult{}
	}
	return sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "pqscan", Version: res.ToolVersion, InformationURI: "https://github.com/tokhive/pqscan", Rules: rs}},
			Results: results,
		}},
	}
}
