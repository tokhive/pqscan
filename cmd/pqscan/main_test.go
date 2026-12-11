package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixture = "../../testdata/repo"

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScanTable(t *testing.T) {
	code, out, _ := runCLI(t, "scan", fixture)
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, s := range []string{"TIER", "P0", "P-256", "contracts/Vault.sol:9", "Rule pack"} {
		if !strings.Contains(out, s) {
			t.Errorf("table missing %q", s)
		}
	}
}

func TestGateExitCodes(t *testing.T) {
	if code, _, errs := runCLI(t, "gate", fixture); code != 1 || !strings.Contains(errs, "at or above P0") {
		t.Errorf("gate on fixture: exit %d, stderr %q", code, errs)
	}
	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "ok.go"), []byte("package ok\n"), 0o600)
	if code, _, _ := runCLI(t, "gate", clean); code != 0 {
		t.Errorf("gate on clean dir: exit %d", code)
	}
	if code, _, _ := runCLI(t, "scan", fixture, "--fail-on", "P2"); code != 1 {
		t.Errorf("scan --fail-on P2: exit %d", code)
	}
	if code, _, _ := runCLI(t, "scan", fixture, "--fail-on", "bogus"); code != 2 {
		t.Errorf("bad --fail-on: exit %d", code)
	}
}

func TestFormats(t *testing.T) {
	_, js, _ := runCLI(t, "scan", fixture, "--format", "json")
	var res map[string]any
	if err := json.Unmarshal([]byte(js), &res); err != nil || res["tool"] != "pqscan" {
		t.Fatalf("json output: %v", err)
	}

	_, cb, _ := runCLI(t, "scan", fixture, "--format", "cbom")
	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type             string `json:"type"`
			Name             string `json:"name"`
			CryptoProperties struct {
				AssetType string `json:"assetType"`
			} `json:"cryptoProperties"`
			Evidence struct {
				Occurrences []map[string]any `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(cb), &bom); err != nil {
		t.Fatal(err)
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.6" || len(bom.Components) == 0 {
		t.Fatalf("bad cbom header %+v", bom)
	}
	if bom.Components[0].Name != "P-256" || len(bom.Components[0].Evidence.Occurrences) < 5 {
		t.Errorf("first CBOM component = %s with %d occurrences", bom.Components[0].Name, len(bom.Components[0].Evidence.Occurrences))
	}
	for _, c := range bom.Components {
		if c.Type != "cryptographic-asset" || c.CryptoProperties.AssetType == "" {
			t.Errorf("bad component %+v", c)
		}
	}

	_, sf, _ := runCLI(t, "scan", fixture, "--format", "sarif")
	var sarif struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sf), &sarif); err != nil || sarif.Version != "2.1.0" || len(sarif.Runs[0].Results) == 0 {
		t.Fatalf("bad sarif: %v", err)
	}
	for _, r := range sarif.Runs[0].Results {
		if r.RuleID == "P-256" && r.Level != "error" {
			t.Errorf("P-256 level = %s", r.Level)
		}
		if r.RuleID == "ML-KEM" {
			t.Error("safe algorithm reported in SARIF")
		}
	}
}

func TestReportRescoresWithRulePack(t *testing.T) {
	dir := t.TempDir()
	saved := filepath.Join(dir, "res.json")
	if code, _, _ := runCLI(t, "scan", fixture+"/contracts", "--format", "json", "-o", saved); code != 0 {
		t.Fatal("scan failed")
	}
	// A rule pack where secp256k1 becomes P0.
	_, packJSON, _ := runCLI(t, "rules", "--format", "json")
	packJSON = strings.Replace(packJSON, `"secp256k1": {
      "tier": "P1"`, `"secp256k1": {
      "tier": "P0"`, 1)
	packJSON = strings.Replace(packJSON, `"version": "`, `"version": "escalated-`, 1)
	custom := filepath.Join(dir, "pack.json")
	os.WriteFile(custom, []byte(packJSON), 0o600)

	code, out, _ := runCLI(t, "report", "--in", saved, "--rules", custom, "--format", "json", "--fail-on", "P0")
	if code != 1 {
		t.Errorf("expected gate failure after escalation, exit %d", code)
	}
	if !strings.Contains(out, `"rulePack": "escalated-`) {
		t.Error("report did not use the new rule pack")
	}
}

func TestRulesAndVersion(t *testing.T) {
	if code, out, _ := runCLI(t, "rules"); code != 0 || !strings.Contains(out, "P-256") {
		t.Errorf("rules: %d", code)
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.HasPrefix(out, "pqscan ") {
		t.Errorf("version: %q", out)
	}
	if code, _, _ := runCLI(t, "nope"); code != 2 {
		t.Error("unknown command should exit 2")
	}
}

func TestMarkdownFormat(t *testing.T) {
	code, out, _ := runCLI(t, "scan", fixture, "--format", "markdown")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, s := range []string{"## pqscan", "| P0 |", "| Tier | Score |", "`contracts/Vault.sol:", "**Top action:**", "Rule pack"} {
		if !strings.Contains(out, s) {
			t.Errorf("markdown missing %q", s)
		}
	}
	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "ok.go"), []byte("package ok\n"), 0o600)
	if _, out, _ := runCLI(t, "scan", clean, "--format", "md"); !strings.Contains(out, "No affected cryptography found.") {
		t.Errorf("clean markdown: %q", out)
	}
}

func TestRelativeTo(t *testing.T) {
	// Scanning a subdirectory reports paths relative to that directory by
	// default, and relative to --relative-to when given, so SARIF URIs
	// resolve from the repository root in GitHub code scanning.
	_, js, _ := runCLI(t, "scan", fixture+"/contracts", "--format", "json")
	if !strings.Contains(js, `"file": "Vault.sol"`) {
		t.Errorf("default paths not relative to scan root")
	}
	_, sf, _ := runCLI(t, "scan", fixture+"/contracts", "--relative-to", fixture, "--format", "sarif")
	if !strings.Contains(sf, `"uri": "contracts/Vault.sol"`) {
		t.Errorf("--relative-to not applied to SARIF URIs")
	}
	_, js, _ = runCLI(t, "scan", fixture+"/contracts", "--relative-to", fixture, "--exclude", "contracts/**", "--format", "json")
	if strings.Contains(js, "Vault.sol") {
		t.Errorf("--exclude should match paths relative to --relative-to")
	}
}
