package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

func Keys() {
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = rsa.GenerateKey(rand.Reader, 1024)
	_, _ = mlkem.GenerateKey768()
}
