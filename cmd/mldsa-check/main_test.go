package main

import (
	"bytes"
	"testing"
)

func TestProbeOrder(t *testing.T) {
	want := []string{
		"ML-DSA-44/sig_boundaries",
		"ML-DSA-65/sig_boundaries",
		"ML-DSA-87/sig_boundaries",
		"Dilithium3/trailing_bytes",
	}
	var first, second bytes.Buffer
	for _, transcript := range []*bytes.Buffer{&first, &second} {
		probes := runAdversarialProbes(transcript)
		if len(probes) != len(want) {
			t.Fatalf("got %d probes, want %d", len(probes), len(want))
		}
		for i, probe := range probes {
			if probe.Name != want[i] {
				t.Errorf("probe %d: got %q, want %q", i, probe.Name, want[i])
			}
		}
	}
	if first.Len() == 0 || !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Fatal("expected identical nonempty probe transcripts")
	}
}
