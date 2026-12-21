package report

import (
	"encoding/json"
	"io"
	"sort"
	"strings"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/scan"
)

// SARIF 2.1.0, the format GitHub code scanning and many security dashboards
// read. Each check is a rule; each finding is a result whose location is
// the file involved (as a file:// URI of the guest path).

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool         `json:"tool"`
	Results    []sarifResult     `json:"results"`
	Properties map[string]string `json:"properties,omitempty"`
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
	HelpURI          string         `json:"helpUri"`
	Properties       map[string]any `json:"properties,omitempty"`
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
	Properties          map[string]any    `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

func sarifLevel(s check.Severity) string {
	switch s {
	case check.Malicious, check.Suspicious:
		return "error"
	case check.Review:
		return "warning"
	}
	return "note"
}

// SARIF writes the result as a SARIF 2.1.0 log.
func SARIF(w io.Writer, r *scan.Result) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: "spoor", Version: r.Version,
			InformationURI: "https://github.com/corvus-gateway/spoor",
		}},
		Results:    []sarifResult{},
		Properties: map[string]string{"host": r.Host, "os": r.OS, "root": r.Root},
	}
	ruleSeen := map[string]bool{}
	for _, c := range r.Checks {
		ruleSeen[c.ID] = true
		run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
			ID: c.ID, Name: c.ID, ShortDescription: sarifText{Text: c.Title},
			HelpURI:    "https://github.com/corvus-gateway/spoor/tree/main/checks/" + c.ID,
			Properties: map[string]any{"tags": append([]string{"security"}, c.Attack...)},
		})
	}
	for _, f := range r.Findings {
		if !ruleSeen[f.Check] {
			ruleSeen[f.Check] = true
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{ID: f.Check, Name: f.Check, ShortDescription: sarifText{Text: f.Check}})
		}
		msg := f.Title
		if f.Reason != "" {
			msg += ". " + f.Reason
		}
		if f.Verify != "" {
			msg += " Check: " + f.Verify
		}
		res := sarifResult{
			RuleID: f.Check, Level: sarifLevel(f.Severity), Message: sarifText{Text: msg},
			PartialFingerprints: map[string]string{"spoorFindingId": f.ID},
			Properties:          map[string]any{"severity": f.Severity.String(), "attack": f.Attack},
		}
		if f.Path != "" {
			res.Locations = []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: "file://" + escapePath(f.Path)}}}}
		}
		// The IDs of the findings about the same object. Not
		// relatedLocations: those are places that belong to this result,
		// and a related finding often has no file at all (a process).
		if len(f.Related) > 0 {
			res.Properties["related"] = f.Related
		}
		if len(f.Evidence) > 0 {
			keys := make([]string, 0, len(f.Evidence))
			for k := range f.Evidence {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			ev := map[string]string{}
			for _, k := range keys {
				ev[k] = f.Evidence[k]
			}
			res.Properties["evidence"] = ev
		}
		run.Results = append(run.Results, res)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}

// escapePath percent-encodes characters that are not allowed in a URI path.
func escapePath(p string) string {
	var b strings.Builder
	for _, c := range []byte(p) {
		if c == '/' || c == '-' || c == '_' || c == '.' || c == '~' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			continue
		}
		const hex = "0123456789ABCDEF"
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&15])
	}
	return b.String()
}
