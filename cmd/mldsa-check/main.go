package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

type ProbeResult struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type Report struct {
	Release        string        `json:"release"`
	ACVPKeyGenPass int           `json:"acvp_keygen_pass"`
	ACVPKeyGenFail int           `json:"acvp_keygen_fail"`
	Probes         []ProbeResult `json:"probes"`
	Digest         string        `json:"behavior_digest_sha256"`
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mldsaSchemes() map[string]sign.Scheme {
	return map[string]sign.Scheme{
		"ML-DSA-44": mldsa44.Scheme(),
		"ML-DSA-65": mldsa65.Scheme(),
		"ML-DSA-87": mldsa87.Scheme(),
	}
}

func runKeyGenACVP(dir string, h *bytes.Buffer) (pass, fail int) {
	rawP, err := os.ReadFile(filepath.Join(dir, "prompt.json"))
	if err != nil {
		panic(err)
	}
	rawE, err := os.ReadFile(filepath.Join(dir, "expectedResults.json"))
	if err != nil {
		panic(err)
	}
	var pr struct {
		TestGroups []struct {
			ParameterSet string `json:"parameterSet"`
			Tests        []struct {
				TcID int    `json:"tcId"`
				Seed string `json:"seed"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	var ex struct {
		TestGroups []struct {
			Tests []struct {
				TcID int    `json:"tcId"`
				Pk   string `json:"pk"`
				Sk   string `json:"sk"`
			} `json:"tests"`
		} `json:"testGroups"`
	}
	_ = json.Unmarshal(rawP, &pr)
	_ = json.Unmarshal(rawE, &ex)
	expMap := map[int][2][]byte{}
	for _, g := range ex.TestGroups {
		for _, t := range g.Tests {
			expMap[t.TcID] = [2][]byte{mustHex(t.Pk), mustHex(t.Sk)}
		}
	}
	sm := mldsaSchemes()
	for _, g := range pr.TestGroups {
		sch, ok := sm[g.ParameterSet]
		if !ok {
			continue
		}
		for _, tc := range g.Tests {
			pk, sk := sch.DeriveKey(mustHex(tc.Seed))
			pkB, _ := pk.MarshalBinary()
			skB, _ := sk.MarshalBinary()
			want := expMap[tc.TcID]
			if bytes.Equal(pkB, want[0]) && bytes.Equal(skB, want[1]) {
				pass++
				h.Write(pkB[:16])
				h.Write(skB[:16])
			} else {
				fail++
			}
		}
	}
	return
}

func runAdversarialProbes(h *bytes.Buffer) []ProbeResult {
	var out []ProbeResult
	// 1. ML-DSA-44/65/87 trailing-byte signature rejection & flipped-bit rejection
	for name, sch := range mldsaSchemes() {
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
			out = append(out, ProbeResult{name + "/sig_boundaries", "PASS", "valid sig accepted; trailing byte & flipped bit rejected"})
			h.WriteString(name + "_ok")
		} else {
			out = append(out, ProbeResult{name + "/sig_boundaries", "FAIL", fmt.Sprintf("valid=%v trailing=%v flipped=%v", validBase, acceptsTrailing, acceptsFlipped)})
			h.WriteString(name + "_fail")
		}
	}

	// 2. Positive control for release-diff detection: Dilithium mode3 trailing-byte acceptance!
	// In v1.6.1, dilithium mode3 accepted trailing bytes on signatures; fixed in later releases.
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
		out = append(out, ProbeResult{"Dilithium3/trailing_bytes", "DIFF_ACCEPTS_TRAILING", "ACCEPTED signature with trailing bytes (pre-fix behavior)"})
		h.WriteString("dil3_trailing_accept")
	} else {
		out = append(out, ProbeResult{"Dilithium3/trailing_bytes", "PASS", "rejected signature with trailing bytes"})
		h.WriteString("dil3_trailing_reject")
	}
	return out
}

func main() {
	rel := flag.String("release", "unknown", "release tag")
	acvp := flag.String("acvp", "", "ACVP root")
	flag.Parse()
	var buf bytes.Buffer
	kgp, kgf := runKeyGenACVP(filepath.Join(*acvp, "ML-DSA-keyGen-FIPS204"), &buf)
	probes := runAdversarialProbes(&buf)
	sum := sha256.Sum256(buf.Bytes())
	rep := Report{
		Release:        *rel,
		ACVPKeyGenPass: kgp,
		ACVPKeyGenFail: kgf,
		Probes:         probes,
		Digest:         hex.EncodeToString(sum[:]),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
}
