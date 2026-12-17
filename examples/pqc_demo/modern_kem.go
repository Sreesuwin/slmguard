package main

import (
	"crypto/mlkem"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func keys() {
	dk, _ := mlkem.GenerateKey768() // ML-KEM-768, FIPS 203
	_ = dk
	sk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = sk
}
