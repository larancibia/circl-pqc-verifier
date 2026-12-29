package main

import (
	"bytes"
	"fmt"
	"maps"
	"slices"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/larancibia/circl-pqc-verifier/internal/acvp"
	"github.com/larancibia/circl-pqc-verifier/internal/check"
)

var mldsaSchemes = map[string]sign.Scheme{
	"ML-DSA-44": mldsa44.Scheme(),
	"ML-DSA-65": mldsa65.Scheme(),
	"ML-DSA-87": mldsa87.Scheme(),
}

func main() {
	check.Main(verify, check.Standalone(slices.Sorted(maps.Keys(mldsaSchemes)), roundTrip))
}

func roundTrip(name string) ([]byte, error) {
	sch := mldsaSchemes[name]
	if sch == nil {
		return nil, fmt.Errorf("unavailable scheme %q", name)
	}
	pk, sk := sch.DeriveKey(bytes.Repeat([]byte{0x55}, sch.SeedSize()))
	pub, priv, err := check.MarshalKeyPair(pk, sk)
	if err != nil {
		return nil, err
	}
	pk, err = sch.UnmarshalBinaryPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	sk, err = sch.UnmarshalBinaryPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	msg := []byte("standalone/" + name)
	sig := sch.Sign(sk, msg, nil)
	if len(sig) != sch.SignatureSize() || !sch.Verify(pk, msg, sig, nil) {
		return nil, fmt.Errorf("signature round trip failed")
	}
	return pub, nil
}

func verify(root string, h *bytes.Buffer) (check.Report, error) {
	var report check.Report
	groups, err := acvp.Load(root, acvp.DSAKeyGen)
	if err != nil {
		return report, err
	}
	for _, g := range groups {
		sch := mldsaSchemes[g.ParameterSet]
		if sch == nil {
			return report, fmt.Errorf("%s: unsupported parameter set %q", acvp.DSAKeyGen, g.ParameterSet)
		}
		for _, tc := range g.Tests {
			pk, sk := sch.DeriveKey(tc.Seed)
			if err := report.CheckKeyPair(h, pk, sk, tc.Expected.PK, tc.Expected.SK); err != nil {
				return report, fmt.Errorf("%s: tgId %d tcId %d: %w", acvp.DSAKeyGen, g.ID, tc.ID, err)
			}
		}
	}
	report.Probes = runAdversarialProbes(h)
	return report, nil
}

func runAdversarialProbes(h *bytes.Buffer) []check.Probe {
	var out []check.Probe
	// Probe order is part of the archived behavioral digest.
	for _, name := range slices.Sorted(maps.Keys(mldsaSchemes)) {
		sch := mldsaSchemes[name]
		seed := bytes.Repeat([]byte{0x55}, sch.SeedSize())
		pk, sk := sch.DeriveKey(seed)
		msg := []byte("pqc-release-verifier-fips204-probe")
		sig := sch.Sign(sk, msg, nil)
		validBase := sch.Verify(pk, msg, sig, nil)
		trailing := append(append([]byte(nil), sig...), 0x00)
		acceptsTrailing := sch.Verify(pk, msg, trailing, nil)
		badSig := append([]byte(nil), sig...)
		badSig[len(badSig)/2] ^= 0x01
		acceptsFlipped := sch.Verify(pk, msg, badSig, nil)
		if validBase && !acceptsTrailing && !acceptsFlipped {
			out = append(out, check.Probe{Name: name + "/sig_boundaries", Status: "PASS", Detail: "valid sig accepted; trailing byte & flipped bit rejected"})
			h.WriteString(name + "_ok")
		} else {
			out = append(out, check.Probe{Name: name + "/sig_boundaries", Status: "FAIL", Detail: fmt.Sprintf("valid=%v trailing=%v flipped=%v", validBase, acceptsTrailing, acceptsFlipped)})
			h.WriteString(name + "_fail")
		}
	}

	// Keep the historical Dilithium control last in the transcript.
	var seed32 [32]byte
	for i := range seed32 {
		seed32[i] = 0x33
	}
	dpk, dsk := mode3.NewKeyFromSeed(&seed32)
	msg := []byte("dilithium-trailing-byte-control")
	var dsig [mode3.SignatureSize]byte
	mode3.SignTo(dsk, msg, dsig[:])
	trailing := append(append([]byte(nil), dsig[:]...), 0xAA, 0xBB)
	acceptsTrailing := mode3.Verify(dpk, msg, trailing)
	if acceptsTrailing {
		out = append(out, check.Probe{Name: "Dilithium3/trailing_bytes", Status: "DIFF_ACCEPTS_TRAILING", Detail: "ACCEPTED signature with trailing bytes (pre-fix behavior)"})
		h.WriteString("dil3_trailing_accept")
	} else {
		out = append(out, check.Probe{Name: "Dilithium3/trailing_bytes", Status: "PASS", Detail: "rejected signature with trailing bytes"})
		h.WriteString("dil3_trailing_reject")
	}
	return out
}
