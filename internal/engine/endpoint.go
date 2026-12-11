package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// parseEndpoint accepts host, host:port, tls://host:port, https://host, ssh://host[:port].
func parseEndpoint(ep string) (scheme, addr string, err error) {
	scheme = "tls"
	s := ep
	if i := strings.Index(s, "://"); i >= 0 {
		scheme, s = strings.ToLower(s[:i]), s[i+3:]
	}
	s = strings.TrimSuffix(strings.SplitN(s, "/", 2)[0], "/")
	if scheme == "https" {
		scheme = "tls"
	}
	if scheme != "tls" && scheme != "ssh" {
		return "", "", fmt.Errorf("unsupported scheme %q (use tls:// or ssh://)", scheme)
	}
	if _, _, e := net.SplitHostPort(s); e != nil {
		port := "443"
		if scheme == "ssh" {
			port = "22"
		}
		s = net.JoinHostPort(strings.Trim(s, "[]"), port)
	}
	return scheme, s, nil
}

// scanEndpoint probes a TLS or SSH endpoint the user is authorized to test.
func scanEndpoint(ctx context.Context, ep string, timeout time.Duration) ([]Finding, error) {
	scheme, addr, err := parseEndpoint(ep)
	if err != nil {
		return nil, err
	}
	if scheme == "ssh" {
		return scanSSH(ctx, addr, timeout)
	}
	return scanTLS(ctx, addr, timeout)
}

func scanTLS(ctx context.Context, addr string, timeout time.Duration) ([]Finding, error) {
	host, _, _ := net.SplitHostPort(addr)
	loc := Location{Endpoint: "tls://" + addr}
	dial := func(curves []tls.CurveID) (*tls.Conn, error) {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: timeout},
			// We inspect the chain ourselves; verification status is recorded separately.
			Config: &tls.Config{ServerName: host, InsecureSkipVerify: true, CurvePreferences: curves, MinVersion: tls.VersionTLS10}, //nolint:gosec
		}
		cctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		c, err := d.DialContext(cctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		return c.(*tls.Conn), nil
	}

	conn, err := dial(nil)
	if err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	conn.Close()

	verified := "yes"
	if len(st.PeerCertificates) > 0 {
		inter := x509Pool(st.PeerCertificates[1:])
		if _, err := st.PeerCertificates[0].Verify(verifyOpts(host, inter)); err != nil {
			verified = "no: " + err.Error()
		}
	}

	out := certFindings(DetEndpoint, loc, st.PeerCertificates)
	for i := range out {
		if out[i].Context == nil {
			out[i].Context = map[string]string{}
		}
		out[i].Context["tlsVersion"] = tls.VersionName(st.Version)
		out[i].Context["chainVerified"] = verified
	}

	if st.Version < tls.VersionTLS12 {
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "tls.version", Algorithm: "TLS-legacy",
			Location: loc, Evidence: "negotiated " + tls.VersionName(st.Version), Confidence: Confirmed})
	}

	// Probe for the hybrid group by offering it alone.
	if c, err := dial([]tls.CurveID{tls.X25519MLKEM768}); err == nil {
		c.Close()
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "tls.kex", Algorithm: "X25519MLKEM768", Primitive: "kem",
			Location: loc, Evidence: "server accepts X25519MLKEM768", Confidence: Confirmed})
	} else if st.Version >= tls.VersionTLS13 {
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "tls.kex", Algorithm: "classical-kex-only", Primitive: "key-agree",
			Location: loc, Evidence: "server rejected a handshake offering only X25519MLKEM768", Confidence: Confirmed})
	} else {
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "tls.kex", Algorithm: "classical-kex-only", Primitive: "key-agree",
			Location: loc, Evidence: "TLS " + tls.VersionName(st.Version) + " cannot negotiate hybrid post-quantum key exchange", Confidence: Confirmed})
	}

	// Which classical groups does it accept?
	for _, g := range []struct {
		id  tls.CurveID
		alg string
	}{{tls.CurveP256, "P-256"}, {tls.X25519, "X25519"}} {
		if c, err := dial([]tls.CurveID{g.id}); err == nil {
			c.Close()
			out = append(out, Finding{Detector: DetEndpoint, RuleID: "tls.group", Algorithm: g.alg, Primitive: "key-agree",
				Location: loc, Evidence: "server accepts key exchange group " + g.id.String(), Confidence: Confirmed})
		}
	}
	return out, nil
}

var errHostKeySeen = errors.New("host key captured")

func scanSSH(ctx context.Context, addr string, timeout time.Duration) ([]Finding, error) {
	loc := Location{Endpoint: "ssh://" + addr}
	probe := func(kex []string, hostKeyAlgs []string) (ssh.PublicKey, error) {
		var got ssh.PublicKey
		cfg := &ssh.ClientConfig{
			User:    "pqscan",
			Timeout: timeout,
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				got = key
				return errHostKeySeen // stop before authentication
			},
			HostKeyAlgorithms: hostKeyAlgs,
		}
		cfg.KeyExchanges = kex
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, _, _, err = ssh.NewClientConn(conn, addr, cfg)
		if got != nil {
			return got, nil
		}
		return nil, err
	}

	var out []Finding
	key, err := probe(nil, nil)
	if err != nil {
		return nil, err
	}
	out = append(out, Finding{Detector: DetEndpoint, RuleID: "ssh.hostkey", Algorithm: sshKeyAlg(key), Primitive: "signature",
		Location: Location{Endpoint: loc.Endpoint, Fingerprint: ssh.FingerprintSHA256(key)},
		Evidence: "default host key " + key.Type(), Confidence: Confirmed})

	// Does the server also offer a P-256 host key?
	if key.Type() != ssh.KeyAlgoECDSA256 {
		if k, err := probe(nil, []string{ssh.KeyAlgoECDSA256}); err == nil && k != nil {
			out = append(out, Finding{Detector: DetEndpoint, RuleID: "ssh.hostkey", Algorithm: "P-256", Primitive: "signature",
				Location: Location{Endpoint: loc.Endpoint, Fingerprint: ssh.FingerprintSHA256(k)},
				Evidence: "server also offers host key " + k.Type(), Confidence: Confirmed})
		}
	}

	if _, err := probe([]string{ssh.KeyExchangeMLKEM768X25519}, nil); err == nil {
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "ssh.kex", Algorithm: "ML-KEM", Primitive: "kem",
			Location: loc, Evidence: "server accepts mlkem768x25519-sha256", Confidence: Confirmed})
	} else {
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "ssh.kex", Algorithm: "classical-kex-only", Primitive: "key-agree",
			Location: loc, Evidence: "server rejected mlkem768x25519-sha256", Confidence: Confirmed})
	}
	if _, err := probe([]string{ssh.KeyExchangeECDHP256}, nil); err == nil {
		out = append(out, Finding{Detector: DetEndpoint, RuleID: "ssh.kex", Algorithm: "P-256", Primitive: "key-agree",
			Location: loc, Evidence: "server accepts ecdh-sha2-nistp256", Confidence: Confirmed})
	}
	return out, nil
}

func x509Pool(certs []*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

func verifyOpts(host string, inter *x509.CertPool) x509.VerifyOptions {
	return x509.VerifyOptions{DNSName: host, Intermediates: inter}
}
