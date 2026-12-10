package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestTLSEndpoint(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	fs, err := scanEndpoint(context.Background(), "tls://"+addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var cert, hybrid, p256 bool
	for _, f := range fs {
		if f.Confidence != Confirmed || f.Location.Endpoint != "tls://"+addr {
			t.Errorf("bad finding %+v", f)
		}
		switch {
		case f.RuleID == "cert.key":
			cert = true
		case f.Algorithm == "X25519MLKEM768":
			hybrid = true
		case f.RuleID == "tls.group" && f.Algorithm == "P-256":
			p256 = true
		}
	}
	if !cert || !hybrid || !p256 {
		t.Errorf("cert=%v hybrid=%v p256=%v: %+v", cert, hybrid, p256, fs)
	}
}

func TestTLSEndpointWithoutHybrid(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519}}
	srv.StartTLS()
	defer srv.Close()
	fs, err := scanEndpoint(context.Background(), srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.Algorithm == "classical-kex-only" {
			found = true
		}
		if f.Algorithm == "X25519MLKEM768" {
			t.Error("hybrid reported for a server without it")
		}
	}
	if !found {
		t.Errorf("classical-kex-only not reported: %+v", fs)
	}
}

func TestSSHEndpoint(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: false, PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
		return nil, net.ErrClosed
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _, _, _ = ssh.NewServerConn(c, cfg); c.Close() }()
		}
	}()
	fs, err := scanEndpoint(context.Background(), "ssh://"+ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var hostKey, mlkem bool
	for _, f := range fs {
		if f.RuleID == "ssh.hostkey" && f.Algorithm == "Ed25519" {
			hostKey = true
		}
		if f.RuleID == "ssh.kex" && f.Algorithm == "ML-KEM" {
			mlkem = true
		}
	}
	if !hostKey || !mlkem {
		t.Errorf("hostKey=%v mlkem=%v: %+v", hostKey, mlkem, fs)
	}
}
