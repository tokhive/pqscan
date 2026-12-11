package report

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tokhive/pqscan/internal/engine"
	"github.com/tokhive/pqscan/internal/rules"
)

// CycloneDX 1.6 subset used for a Cryptography Bill of Materials.
type Bom struct {
	BomFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     BomMetadata `json:"metadata"`
	Components   []Component `json:"components"`
}

type BomMetadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      BomTools   `json:"tools"`
	Properties []Property `json:"properties,omitempty"`
}

type BomTools struct {
	Components []ToolComponent `json:"components"`
}

type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Component struct {
	Type             string            `json:"type"`
	BomRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *Evidence         `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type CryptoProperties struct {
	AssetType             string                 `json:"assetType"`
	AlgorithmProperties   *AlgorithmProperties   `json:"algorithmProperties,omitempty"`
	CertificateProperties *CertificateProperties `json:"certificateProperties,omitempty"`
	ProtocolProperties    *ProtocolProperties    `json:"protocolProperties,omitempty"`
	OID                   string                 `json:"oid,omitempty"`
}

type AlgorithmProperties struct {
	Primitive                string `json:"primitive"`
	Curve                    string `json:"curve,omitempty"`
	NistQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type CertificateProperties struct {
	SubjectName           string `json:"subjectName"`
	IssuerName            string `json:"issuerName"`
	NotValidBefore        string `json:"notValidBefore"`
	NotValidAfter         string `json:"notValidAfter"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat"`
}

type ProtocolProperties struct {
	Type string `json:"type"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Occurrence struct {
	Location          string `json:"location"`
	Line              int    `json:"line,omitempty"`
	AdditionalContext string `json:"additionalContext,omitempty"`
}

var validPrimitive = map[string]bool{
	"drbg": true, "mac": true, "block-cipher": true, "stream-cipher": true, "signature": true, "hash": true,
	"pke": true, "xof": true, "kdf": true, "key-agree": true, "kem": true, "ae": true, "combiner": true, "other": true, "unknown": true,
}

var curveName = map[string]string{
	"P-256": "secp256r1", "P-224": "secp224r1", "P-384": "secp384r1", "P-521": "secp521r1",
	"secp256k1": "secp256k1", "Ed25519": "Ed25519", "X25519": "Curve25519", "BN254": "BN254", "BLS12-381": "BLS12-381",
}

func uuid4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func algRef(key string) string { return "crypto/algorithm/" + key }

// CBOM converts a result into a CycloneDX 1.6 CBOM: one component per
// algorithm (with every occurrence as evidence), one per certificate, and
// protocol components for key-exchange posture findings.
func CBOM(pack *rules.Pack, res *engine.Result) *Bom {
	bom := &Bom{
		BomFormat: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + uuid4(), Version: 1,
		Metadata: BomMetadata{
			Timestamp: res.FinishedAt.Format(time.RFC3339),
			Tools:     BomTools{Components: []ToolComponent{{Type: "application", Name: "pqscan", Version: res.ToolVersion}}},
			Properties: []Property{
				{Name: "pqscan:rulePack", Value: res.RulePack},
				{Name: "pqscan:targets", Value: strings.Join(res.Targets, ", ")},
			},
		},
	}
	algs := map[string]*Component{}
	worst := map[string]int{}
	var order []string
	certs := map[string]bool{}
	var certComps []Component

	for _, f := range res.Findings {
		if f.Algorithm == "classical-kex-only" || f.Algorithm == "TLS-legacy" {
			proto := "tls"
			if strings.HasPrefix(f.RuleID, "ssh") {
				proto = "ssh"
			}
			bom.Components = append(bom.Components, Component{
				Type: "cryptographic-asset", BomRef: "crypto/protocol/" + f.ID, Name: proto + " " + f.Algorithm,
				Description:      f.Name,
				CryptoProperties: &CryptoProperties{AssetType: "protocol", ProtocolProperties: &ProtocolProperties{Type: proto}},
				Evidence:         &Evidence{Occurrences: []Occurrence{occurrence(f)}},
				Properties:       findingProps(f),
			})
			continue
		}
		c, ok := algs[f.Algorithm]
		if !ok {
			a := pack.Lookup(f.Algorithm)
			prim := f.Primitive
			if !validPrimitive[prim] {
				prim = map[string]string{"hash": "hash", "cipher": "block-cipher", "pqc": "kem"}[a.Family]
				if prim == "" {
					prim = "unknown"
				}
			}
			ap := &AlgorithmProperties{Primitive: prim, Curve: curveName[f.Algorithm]}
			if a.Family != "pqc" {
				zero := 0
				ap.NistQuantumSecurityLevel = &zero
			}
			c = &Component{
				Type: "cryptographic-asset", BomRef: algRef(f.Algorithm), Name: f.Algorithm, Description: a.Name,
				CryptoProperties: &CryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap, OID: a.OID},
				Evidence:         &Evidence{},
				Properties: []Property{
					{Name: "pqscan:tier", Value: a.Tier},
					{Name: "pqscan:migrate", Value: a.Migrate},
				},
			}
			algs[f.Algorithm] = c
			order = append(order, f.Algorithm)
		}
		c.Evidence.Occurrences = append(c.Evidence.Occurrences, occurrence(f))
		if f.Score > worst[f.Algorithm] {
			worst[f.Algorithm] = f.Score
		}
		if f.Cert != nil && !certs[f.Cert.SHA256] {
			certs[f.Cert.SHA256] = true
			certComps = append(certComps, Component{
				Type: "cryptographic-asset", BomRef: "crypto/certificate/" + f.Cert.SHA256, Name: f.Cert.Subject,
				CryptoProperties: &CryptoProperties{AssetType: "certificate", CertificateProperties: &CertificateProperties{
					SubjectName: f.Cert.Subject, IssuerName: f.Cert.Issuer,
					NotValidBefore: f.Cert.NotBefore, NotValidAfter: f.Cert.NotAfter,
					SubjectPublicKeyRef: algRef(f.Algorithm), CertificateFormat: "X.509",
				}},
				Evidence: &Evidence{Occurrences: []Occurrence{occurrence(f)}},
				Properties: []Property{
					{Name: "pqscan:role", Value: f.Cert.Role},
					{Name: "pqscan:isCA", Value: strconv.FormatBool(f.Cert.IsCA)},
					{Name: "pqscan:keyAlgorithm", Value: f.Cert.KeyAlgorithm},
					{Name: "pqscan:signatureAlgorithm", Value: f.Cert.SigAlgorithm},
					{Name: "pqscan:sha256", Value: f.Cert.SHA256},
				},
			})
		}
	}
	sort.SliceStable(order, func(i, j int) bool { return worst[order[i]] > worst[order[j]] })
	var comps []Component
	for _, k := range order {
		c := algs[k]
		c.Properties = append(c.Properties, Property{Name: "pqscan:maxScore", Value: strconv.Itoa(worst[k])})
		comps = append(comps, *c)
	}
	bom.Components = append(append(comps, certComps...), bom.Components...)
	return bom
}

func occurrence(f engine.Finding) Occurrence {
	loc := f.Location.File
	if f.Location.Endpoint != "" {
		loc = f.Location.Endpoint
	}
	ctx := fmt.Sprintf("[%s/%s, %s, score %d] %s", f.Detector, f.RuleID, f.Confidence, f.Score, f.Evidence)
	return Occurrence{Location: loc, Line: f.Location.Line, AdditionalContext: ctx}
}

func findingProps(f engine.Finding) []Property {
	return []Property{
		{Name: "pqscan:tier", Value: f.Tier},
		{Name: "pqscan:score", Value: strconv.Itoa(f.Score)},
		{Name: "pqscan:migrate", Value: f.Migrate},
	}
}
