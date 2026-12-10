// Package engine is the UI-agnostic core: detectors produce reproducible
// facts (Findings), the rule pack assigns tiers, and Score ranks them. The
// CLI is only one shell around it; an MCP server, a local JSON-RPC API and
// a desktop app are meant to call the same functions.
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// Detector names.
const (
	DetSource      = "source"
	DetDependency  = "dependency"
	DetCertificate = "certificate"
	DetConfig      = "config"
	DetEndpoint    = "endpoint"
)

// Confidence levels: confirmed (measured in a handshake or parsed from a
// certificate), high (explicit constant in code), inferred (defaults,
// dependency knowledge base).
const (
	Confirmed = "confirmed"
	High      = "high"
	Inferred  = "inferred"
)

// Location says where a finding was seen.
type Location struct {
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func (l Location) String() string {
	switch {
	case l.Endpoint != "":
		return l.Endpoint
	case l.Line > 0:
		return fmt.Sprintf("%s:%d", l.File, l.Line)
	default:
		return l.File
	}
}

// Certificate holds public facts about an X.509 certificate.
type Certificate struct {
	Subject      string `json:"subject"`
	Issuer       string `json:"issuer"`
	NotBefore    string `json:"notBefore"`
	NotAfter     string `json:"notAfter"`
	IsCA         bool   `json:"isCA"`
	Role         string `json:"role"` // leaf, intermediate, root, single
	KeyAlgorithm string `json:"keyAlgorithm"`
	SigAlgorithm string `json:"signatureAlgorithm"`
	SHA256       string `json:"sha256"`
}

// Finding is one observed use of a cryptographic algorithm. Detectors fill
// the fact fields; Assess fills the assessment fields from the rule pack.
type Finding struct {
	ID         string            `json:"id"`
	Detector   string            `json:"detector"`
	RuleID     string            `json:"ruleId"`
	Algorithm  string            `json:"algorithm"`
	Primitive  string            `json:"primitive,omitempty"`
	Location   Location          `json:"location"`
	Evidence   string            `json:"evidence"`
	Confidence string            `json:"confidence"`
	Cert       *Certificate      `json:"certificate,omitempty"`
	Context    map[string]string `json:"context,omitempty"`

	// Assessment, recomputed from the rule pack on every report.
	Tier      string   `json:"tier,omitempty"`
	TierLabel string   `json:"tierLabel,omitempty"`
	Name      string   `json:"name,omitempty"`
	Score     int      `json:"score,omitempty"`
	Migrate   string   `json:"migrate,omitempty"`
	Sources   []string `json:"sources,omitempty"`
}

func (f *Finding) setID() {
	h := sha256.Sum256([]byte(f.Detector + "|" + f.RuleID + "|" + f.Algorithm + "|" + f.Location.String() + "|" + f.Location.Fingerprint))
	f.ID = hex.EncodeToString(h[:8])
}

// Event is a progress event; shells may stream these (CLI --progress,
// future JSON-RPC subscriptions).
type Event struct {
	Kind     string `json:"kind"` // start, file, endpoint, finding, done, warn
	Detector string `json:"detector,omitempty"`
	Target   string `json:"target,omitempty"`
	Message  string `json:"message,omitempty"`
	Count    int    `json:"count,omitempty"`
}
