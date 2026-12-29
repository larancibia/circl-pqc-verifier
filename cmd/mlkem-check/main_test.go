package main

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, name := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		t.Run(name, func(t *testing.T) {
			pub, err := roundTrip(name)
			if err != nil {
				t.Fatal(err)
			}
			again, err := roundTrip(name)
			if err != nil || len(pub) == 0 || !bytes.Equal(pub, again) {
				t.Fatalf("expected reproducible public key, error %v", err)
			}
		})
	}
}
