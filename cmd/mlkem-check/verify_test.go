package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/kem/schemes"
	"github.com/larancibia/circl-pqc-verifier/internal/acvp"
)

func TestVerifyACVP(t *testing.T) {
	// Distinct seed halves make a reversal of d and z observable.
	sch := schemes.ByName("ML-KEM-512")
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i)
	}
	ek, dk := sch.DeriveKeyPair(seed)
	pub, err := ek.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := dk.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	msg := bytes.Repeat([]byte{0x71}, 32)
	ct, key, err := sch.EncapsulateDeterministically(ek, msg)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	write := func(suite, file, groups string) {
		t.Helper()
		dir := filepath.Join(root, suite)
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		data := []byte(`{"testGroups":[` + groups + `]}`)
		if err := os.WriteFile(filepath.Join(dir, file), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(acvp.KEMKeyGen, "prompt.json", fmt.Sprintf(
		`{"tgId":1,"parameterSet":"ML-KEM-512","tests":[{"tcId":1,"d":"%x","z":"%x"}]}`, seed[:32], seed[32:]))
	write(acvp.KEMKeyGen, "expectedResults.json", fmt.Sprintf(
		`{"tgId":1,"tests":[{"tcId":1,"ek":"%x","dk":"%x"}]}`, pub, priv))

	var transcript bytes.Buffer
	if _, err := verify(root, &transcript); !os.IsNotExist(err) {
		t.Fatalf("missing second suite: got %v", err)
	}

	write(acvp.KEMEncDec, "prompt.json", fmt.Sprintf(`
		{"tgId":4,"parameterSet":"ML-KEM-512","function":"encapsulation","tests":[{"tcId":1,"ek":"%x","m":"%x"}]},
		{"tgId":3,"parameterSet":"ML-KEM-512","function":"decapsulation","dk":"%x","tests":[{"tcId":1,"c":"%x"}]},
		{"tgId":2,"parameterSet":"ML-KEM-512","function":"encapsulationKeyCheck","tests":[{"tcId":1,"ek":"%x"},{"tcId":2,"ek":"ab"}]},
		{"tgId":1,"parameterSet":"ML-KEM-512","function":"decapsulationKeyCheck","tests":[{"tcId":1,"dk":"ab"},{"tcId":2,"dk":"%x"}]}`,
		pub, msg, priv, ct, pub, priv))

	for _, mismatch := range []bool{false, true} {
		wantCT, wantKey := bytes.Clone(ct), bytes.Clone(key)
		var prefix bytes.Buffer
		prefix.Write(pub[:16])
		prefix.Write(priv[:16])
		failures := 0
		if mismatch {
			wantCT[len(wantCT)-1] ^= 1
			wantKey[len(wantKey)-1] ^= 1
			failures = 3
		} else {
			prefix.Write(ct[:16])
			prefix.Write(key)
			prefix.Write(key)
			prefix.WriteByte(1)
		}
		prefix.Write([]byte{0, 0, 1})
		write(acvp.KEMEncDec, "expectedResults.json", fmt.Sprintf(`
			{"tgId":1,"tests":[{"tcId":1,"testPassed":false},{"tcId":2,"testPassed":true}]},
			{"tgId":2,"tests":[{"tcId":2,"testPassed":false},{"tcId":1,"testPassed":%t}]},
			{"tgId":3,"tests":[{"tcId":1,"k":"%x"}]},
			{"tgId":4,"tests":[{"tcId":1,"c":"%x","k":"%x"}]}`, !mismatch, wantKey, wantCT, key))

		transcript.Reset()
		report, err := verify(root, &transcript)
		if err != nil {
			t.Fatal(err)
		}
		if report.ACVPKeyGenPass != 1 || report.ACVPKeyGenFail != 0 || report.EncapDecap == nil ||
			report.ACVPEncDecPass != 6-failures || report.ACVPEncDecFail != failures {
			t.Fatalf("mismatch=%v: unexpected counts: %+v %+v", mismatch, report, report.EncapDecap)
		}
		prefix.WriteString("ek_mod_ok")
		if !bytes.HasPrefix(transcript.Bytes(), prefix.Bytes()) {
			t.Fatalf("mismatch=%v: wrong ACVP transcript before probes", mismatch)
		}
		if len(report.Probes) != 12 {
			t.Fatalf("expected 12 probes, got %d", len(report.Probes))
		}
		sets := []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}
		names := []string{"ek_modulus_check", "dk_hash_check", "implicit_rejection", "length_boundaries"}
		for i, probe := range report.Probes {
			want := sets[i/4] + "/" + names[i%4]
			if probe.Name != want || probe.Status != "PASS" {
				t.Errorf("expected %s to pass, got %+v", want, probe)
			}
		}
	}
}
