package main

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/schemes"
	"github.com/larancibia/circl-pqc-verifier/internal/acvp"
	"github.com/larancibia/circl-pqc-verifier/internal/check"
)

var parameterSets = []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"}

func main() {
	check.Main(verify, check.Standalone(parameterSets, roundTrip))
}

func roundTrip(name string) ([]byte, error) {
	sch := schemes.ByName(name)
	if sch == nil {
		return nil, fmt.Errorf("unavailable scheme %q", name)
	}
	ek, dk := sch.DeriveKeyPair(bytes.Repeat([]byte{0x42}, sch.SeedSize()))
	pub, priv, err := check.MarshalKeyPair(ek, dk)
	if err != nil {
		return nil, err
	}
	ek, err = sch.UnmarshalBinaryPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	dk, err = sch.UnmarshalBinaryPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	ct, want, err := sch.EncapsulateDeterministically(ek, bytes.Repeat([]byte{0x11}, sch.EncapsulationSeedSize()))
	if err != nil {
		return nil, fmt.Errorf("encapsulate: %w", err)
	}
	if len(ct) != sch.CiphertextSize() || len(want) != sch.SharedKeySize() {
		return nil, fmt.Errorf("unexpected ciphertext or shared key size")
	}
	got, err := sch.Decapsulate(dk, ct)
	if err != nil {
		return nil, fmt.Errorf("decapsulate: %w", err)
	}
	if !bytes.Equal(got, want) {
		return nil, fmt.Errorf("shared keys differ")
	}
	return pub, nil
}

func verify(root string, h *bytes.Buffer) (check.Report, error) {
	report := check.Report{EncapDecap: &check.EncapDecap{}}
	for _, suite := range []string{acvp.KEMKeyGen, acvp.KEMEncDec} {
		groups, err := acvp.Load(root, suite)
		if err != nil {
			return report, err
		}
		for _, g := range groups {
			sch := schemes.ByName(g.ParameterSet)
			if sch == nil || !slices.Contains(parameterSets, g.ParameterSet) {
				return report, fmt.Errorf("%s: unsupported parameter set %q", suite, g.ParameterSet)
			}
			for _, tc := range g.Tests {
				if suite == acvp.KEMKeyGen {
					seed := append(tc.D, tc.Z...)
					ek, dk := sch.DeriveKeyPair(seed)
					if err := report.CheckKeyPair(h, ek, dk, tc.Expected.EK, tc.Expected.DK); err != nil {
						return report, fmt.Errorf("%s: tgId %d tcId %d: %w", suite, g.ID, tc.ID, err)
					}
				} else if checkEncDec(sch, g.Function, tc, h) {
					report.ACVPEncDecPass++
				} else {
					report.ACVPEncDecFail++
				}
			}
		}
	}
	var err error
	report.Probes, err = runAdversarialProbes(h)
	return report, err
}

func checkEncDec(sch kem.Scheme, function string, tc acvp.Test, h *bytes.Buffer) bool {
	want := tc.Expected
	switch function {
	case "encapsulation":
		ek, err := sch.UnmarshalBinaryPublicKey(tc.EK)
		if err != nil {
			return false
		}
		ct, ss, err := sch.EncapsulateDeterministically(ek, tc.M)
		if err != nil || len(ct) < 16 || !bytes.Equal(ct, want.C) || !bytes.Equal(ss, want.K) {
			return false
		}
		h.Write(ct[:16])
		h.Write(ss)
	case "decapsulation":
		dk, err := sch.UnmarshalBinaryPrivateKey(tc.DK)
		if err != nil {
			return false
		}
		ss, err := sch.Decapsulate(dk, tc.C)
		if err != nil || !bytes.Equal(ss, want.K) {
			return false
		}
		h.Write(ss)
	case "encapsulationKeyCheck", "decapsulationKeyCheck":
		var err error
		if function == "encapsulationKeyCheck" {
			_, err = sch.UnmarshalBinaryPublicKey(tc.EK)
		} else {
			_, err = sch.UnmarshalBinaryPrivateKey(tc.DK)
		}
		if (err == nil) != *want.TestPassed {
			return false
		}
		if err == nil {
			h.WriteByte(1)
		} else {
			h.WriteByte(0)
		}
	default:
		return false
	}
	return true
}

func runAdversarialProbes(h *bytes.Buffer) ([]check.Probe, error) {
	var out []check.Probe
	for _, name := range parameterSets {
		sch := schemes.ByName(name)
		if sch == nil {
			return nil, fmt.Errorf("unavailable probe scheme %q", name)
		}
		seed := bytes.Repeat([]byte{0x42}, sch.SeedSize())
		ek, dk := sch.DeriveKeyPair(seed)
		ekB, err := ek.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("%s: marshal probe ek: %w", name, err)
		}
		dkB, err := dk.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("%s: marshal probe dk: %w", name, err)
		}

		// 1. FIPS 203 §7.2: 12-bit coefficient >= q (3329 = 0x0d01, 4095 = 0x0fff) in ek
		badEkAccepted := 0
		for _, badVal := range []uint16{3329, 3330, 4095} {
			for _, coeffPairIdx := range []int{0, 127, (len(ekB)-32)/3 - 1} {
				bad := append([]byte(nil), ekB...)
				off := coeffPairIdx * 3
				bad[off] = byte(badVal & 0xff)
				bad[off+1] = (bad[off+1] & 0xf0) | byte((badVal>>8)&0x0f)
				if _, err := sch.UnmarshalBinaryPublicKey(bad); err == nil {
					badEkAccepted++
				}
			}
		}
		if badEkAccepted == 0 {
			out = append(out, check.Probe{Name: name + "/ek_modulus_check", Status: "PASS", Detail: "all 9 non-canonical coefficients (>=3329) rejected"})
			h.WriteString("ek_mod_ok")
		} else {
			out = append(out, check.Probe{Name: name + "/ek_modulus_check", Status: "FAIL", Detail: fmt.Sprintf("%d/9 malformed ek accepted!", badEkAccepted)})
			h.WriteString("ek_mod_fail")
		}

		// 2. FIPS 203 §7.3: Corrupt embedded H(ek) inside dk (bytes len-64..len-32)
		badDkHash := append([]byte(nil), dkB...)
		badDkHash[len(badDkHash)-48] ^= 0x01
		_, errHash := sch.UnmarshalBinaryPrivateKey(badDkHash)
		if errHash != nil {
			out = append(out, check.Probe{Name: name + "/dk_hash_check", Status: "PASS", Detail: "corrupted H(ek) in dk rejected"})
			h.WriteString("dk_hash_ok")
		} else {
			out = append(out, check.Probe{Name: name + "/dk_hash_check", Status: "WARN", Detail: "corrupted H(ek) inside dk ACCEPTED by UnmarshalBinaryPrivateKey (FIPS 203 §7.3 check)"})
			h.WriteString("dk_hash_accept")
		}

		// 3. FIPS 203 Implicit rejection on corrupted ciphertext
		msg := bytes.Repeat([]byte{0x11}, sch.EncapsulationSeedSize())
		ct, ss, err := sch.EncapsulateDeterministically(ek, msg)
		if err != nil {
			out = append(out, check.Probe{Name: name + "/implicit_rejection", Status: "FAIL", Detail: err.Error()})
			continue
		}
		badCt := append([]byte(nil), ct...)
		badCt[0] ^= 0x80
		ssBad1, err1 := sch.Decapsulate(dk, badCt)
		ssBad2, err2 := sch.Decapsulate(dk, badCt)
		if err1 != nil || err2 != nil || bytes.Equal(ssBad1, ss) || !bytes.Equal(ssBad1, ssBad2) {
			out = append(out, check.Probe{Name: name + "/implicit_rejection", Status: "FAIL", Detail: "implicit rejection violated"})
			h.WriteString("imprej_fail")
		} else {
			out = append(out, check.Probe{Name: name + "/implicit_rejection", Status: "PASS", Detail: "deterministic implicit rejection key != valid ss"})
			h.Write(ssBad1)
		}

		// 4. Length boundary checks (no panics, clean errors)
		lenFail := 0
		if _, err := sch.UnmarshalBinaryPublicKey(ekB[:len(ekB)-1]); err == nil {
			lenFail++
		}
		if _, err := sch.UnmarshalBinaryPublicKey(append(append([]byte(nil), ekB...), 0x00)); err == nil {
			lenFail++
		}
		if _, err := sch.UnmarshalBinaryPrivateKey(dkB[:len(dkB)-1]); err == nil {
			lenFail++
		}
		if _, err := sch.Decapsulate(dk, ct[:len(ct)-1]); err == nil {
			lenFail++
		}
		if lenFail == 0 {
			out = append(out, check.Probe{Name: name + "/length_boundaries", Status: "PASS", Detail: "all tested input lengths rejected cleanly"})
			h.WriteString("len_ok")
		} else {
			out = append(out, check.Probe{Name: name + "/length_boundaries", Status: "FAIL", Detail: fmt.Sprintf("%d boundary checks failed", lenFail)})
		}
	}
	return out, nil
}
