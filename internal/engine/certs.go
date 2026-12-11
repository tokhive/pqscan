package engine

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/tokhive/pqscan/internal/rules"
	"golang.org/x/crypto/ssh"
)

// keyAlgorithm maps a public key to a rule-pack algorithm key and a label.
func keyAlgorithm(pub any) (alg, label string) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		switch name {
		case "P-256":
			return "P-256", "ECDSA P-256"
		case "P-224":
			return "P-224", "ECDSA P-224"
		case "P-384":
			return "P-384", "ECDSA P-384"
		case "P-521":
			return "P-521", "ECDSA P-521"
		}
		return "EC-unspecified", "ECDSA " + name
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return rules.RSABySize(bits), fmt.Sprintf("RSA %d", bits)
	case ed25519.PublicKey:
		return "Ed25519", "Ed25519"
	}
	return "", fmt.Sprintf("%T", pub)
}

func certInfo(c *x509.Certificate, role string) *Certificate {
	_, label := keyAlgorithm(c.PublicKey)
	sum := sha256.Sum256(c.Raw)
	return &Certificate{
		Subject:      c.Subject.String(),
		Issuer:       c.Issuer.String(),
		NotBefore:    c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:     c.NotAfter.UTC().Format(time.RFC3339),
		IsCA:         c.IsCA,
		Role:         role,
		KeyAlgorithm: label,
		SigAlgorithm: c.SignatureAlgorithm.String(),
		SHA256:       hex.EncodeToString(sum[:]),
	}
}

// chainRole names a certificate's position in a chain of n certificates.
func chainRole(c *x509.Certificate, i, n int) string {
	switch {
	case n == 1 && c.IsCA:
		if c.Subject.String() == c.Issuer.String() {
			return "root"
		}
		return "intermediate"
	case n == 1:
		return "leaf"
	case i == 0 && !c.IsCA:
		return "leaf"
	case c.Subject.String() == c.Issuer.String():
		return "root"
	default:
		return "intermediate"
	}
}

// certFindings turns a chain into findings, one per certificate key.
func certFindings(det string, loc Location, chain []*x509.Certificate) []Finding {
	var out []Finding
	for i, c := range chain {
		alg, label := keyAlgorithm(c.PublicKey)
		if alg == "" {
			continue
		}
		role := chainRole(c, i, len(chain))
		info := certInfo(c, role)
		l := loc
		l.Fingerprint = info.SHA256
		ctx := map[string]string{"role": role, "subject": info.Subject}
		if c.IsCA && alg == "P-256" {
			ctx["deadline"] = "Chrome stops trusting P-256 CA keys on 2027-03-15"
		}
		out = append(out, Finding{
			Detector:   det,
			RuleID:     "cert.key",
			Algorithm:  alg,
			Primitive:  "signature",
			Location:   l,
			Evidence:   fmt.Sprintf("%s certificate %q key %s", role, shortName(c), label),
			Confidence: Confirmed,
			Cert:       info,
			Context:    ctx,
		})
		// Weak signature hashes are reported once per certificate.
		switch c.SignatureAlgorithm {
		case x509.MD5WithRSA:
			out = append(out, sigFinding(det, l, c, "MD5"))
		case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
			out = append(out, sigFinding(det, l, c, "SHA-1"))
		}
	}
	return out
}

func sigFinding(det string, l Location, c *x509.Certificate, alg string) Finding {
	return Finding{
		Detector: det, RuleID: "cert.sighash", Algorithm: alg, Primitive: "hash", Location: l,
		Evidence:   fmt.Sprintf("certificate %q signed with %s", shortName(c), c.SignatureAlgorithm),
		Confidence: Confirmed,
	}
}

func shortName(c *x509.Certificate) string {
	if c.Subject.CommonName != "" {
		return c.Subject.CommonName
	}
	if len(c.Subject.Organization) > 0 {
		return c.Subject.Organization[0]
	}
	return c.Subject.String()
}

// scanCertFile parses PEM/DER certificates and keys. For private keys only
// the key type is recorded: key material never leaves this function.
func scanCertFile(rel string, data []byte) []Finding {
	var out []Finding
	var chain []*x509.Certificate
	rest := data
	found := false
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		found = true
		switch b.Type {
		case "CERTIFICATE":
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				chain = append(chain, c)
			}
		case "PUBLIC KEY":
			if pub, err := x509.ParsePKIXPublicKey(b.Bytes); err == nil {
				out = append(out, keyFinding(rel, "public key", pub, false))
			}
		case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "DSA PRIVATE KEY":
			out = append(out, privateKeyFinding(rel, b))
		}
	}
	if !found {
		if c, err := x509.ParseCertificate(data); err == nil {
			chain = append(chain, c)
		} else if pub, _, _, _, err := ssh.ParseAuthorizedKey(data); err == nil {
			out = append(out, sshKeyFinding(rel, pub))
		}
	}
	out = append(certFindings(DetCertificate, Location{File: rel}, chain), out...)
	return out
}

func keyFinding(rel, what string, pub any, private bool) Finding {
	alg, label := keyAlgorithm(pub)
	if alg == "" {
		alg = "EC-unspecified"
	}
	f := Finding{
		Detector: DetCertificate, RuleID: "key.public", Algorithm: alg, Primitive: "signature",
		Location: Location{File: rel}, Evidence: what + " " + label, Confidence: Confirmed,
	}
	if private {
		f.RuleID = "key.private"
		f.Context = map[string]string{"warning": "private key material committed to the scanned tree"}
	}
	return f
}

func privateKeyFinding(rel string, b *pem.Block) Finding {
	var pub any
	switch b.Type {
	case "EC PRIVATE KEY":
		if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
			pub = &k.PublicKey
		}
	case "RSA PRIVATE KEY":
		if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
			pub = &k.PublicKey
		}
	case "PRIVATE KEY":
		if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
			switch kk := k.(type) {
			case *ecdsa.PrivateKey:
				pub = &kk.PublicKey
			case *rsa.PrivateKey:
				pub = &kk.PublicKey
			case ed25519.PrivateKey:
				pub = kk.Public()
			}
		}
	case "DSA PRIVATE KEY":
		return Finding{Detector: DetCertificate, RuleID: "key.private", Algorithm: "DSA", Primitive: "signature",
			Location: Location{File: rel}, Evidence: "private key DSA", Confidence: Confirmed,
			Context: map[string]string{"warning": "private key material committed to the scanned tree"}}
	case "OPENSSH PRIVATE KEY":
		if k, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(b)); err == nil {
			switch kk := k.(type) {
			case *ecdsa.PrivateKey:
				pub = &kk.PublicKey
			case *rsa.PrivateKey:
				pub = &kk.PublicKey
			case *ed25519.PrivateKey:
				pub = kk.Public()
			}
		}
	}
	if pub == nil {
		return Finding{Detector: DetCertificate, RuleID: "key.private", Algorithm: "EC-unspecified",
			Location: Location{File: rel}, Evidence: "private key (" + strings.ToLower(b.Type) + "), type not parsed",
			Confidence: Inferred, Context: map[string]string{"warning": "private key material committed to the scanned tree"}}
	}
	return keyFinding(rel, "private key", pub, true)
}

func sshKeyFinding(rel string, pub ssh.PublicKey) Finding {
	alg := sshKeyAlg(pub)
	return Finding{Detector: DetCertificate, RuleID: "key.ssh", Algorithm: alg, Primitive: "signature",
		Location: Location{File: rel, Fingerprint: ssh.FingerprintSHA256(pub)},
		Evidence: "SSH public key " + pub.Type(), Confidence: Confirmed}
}

func sshKeyAlg(pub ssh.PublicKey) string {
	switch pub.Type() {
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoSKECDSA256:
		return "P-256"
	case ssh.KeyAlgoECDSA384:
		return "P-384"
	case ssh.KeyAlgoECDSA521:
		return "P-521"
	case ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519:
		return "Ed25519"
	case ssh.KeyAlgoRSA:
		if cp, ok := pub.(ssh.CryptoPublicKey); ok {
			if rk, ok := cp.CryptoPublicKey().(*rsa.PublicKey); ok {
				return rules.RSABySize(rk.N.BitLen())
			}
		}
		return "RSA"
	case ssh.KeyAlgoDSA: //nolint:staticcheck
		return "DSA"
	}
	return "EC-unspecified"
}
