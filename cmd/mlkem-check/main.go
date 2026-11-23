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

	"github.com/cloudflare/circl/kem/schemes"
)

type acvpPrompt struct {
	TestGroups []json.RawMessage `json:"testGroups"`
}
type acvpExpected struct {
	TestGroups []struct {
		TgID  int               `json:"tgId"`
		Tests []json.RawMessage `json:"tests"`
	} `json:"testGroups"`
}

type ProbeResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS, FAIL, WARN
	Detail string `json:"detail"`
}

type ReleaseReport struct {
	Release          string        `json:"release"`
	ACVPKeyGenPass   int           `json:"acvp_keygen_pass"`
	ACVPKeyGenFail   int           `json:"acvp_keygen_fail"`
	ACVPEncDecPass   int           `json:"acvp_encapdecap_pass"`
	ACVPEncDecFail   int           `json:"acvp_encapdecap_fail"`
	Probes           []ProbeResult `json:"probes"`
	BehaviorDigest   string        `json:"behavior_digest_sha256"`
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func loadExpectedMap(path string) map[int]json.RawMessage {
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var exp acvpExpected
	if err := json.Unmarshal(raw, &exp); err != nil {
		panic(err)
	}
	m := make(map[int]json.RawMessage)
	for _, g := range exp.TestGroups {
		for _, t := range g.Tests {
			var idObj struct {
				TcID int `json:"tcId"`
			}
			if err := json.Unmarshal(t, &idObj); err == nil {
				m[idObj.TcID] = t
			}
		}
	}
	return m
}

func runACVPKeyGen(dir string, h *bytes.Buffer) (pass, fail int) {
	raw, err := os.ReadFile(filepath.Join(dir, "prompt.json"))
	if err != nil {
		panic(err)
	}
	expMap := loadExpectedMap(filepath.Join(dir, "expectedResults.json"))
	var pr acvpPrompt
	if err := json.Unmarshal(raw, &pr); err != nil {
		panic(err)
	}
	for _, rg := range pr.TestGroups {
		var g struct {
			TestType     string `json:"testType"`
			ParameterSet string `json:"parameterSet"`
			Tests        []struct {
				TcID int    `json:"tcId"`
				D    string `json:"d"`
				Z    string `json:"z"`
			} `json:"tests"`
		}
		if err := json.Unmarshal(rg, &g); err != nil {
			panic(err)
		}
		sch := schemes.ByName(g.ParameterSet)
		if sch == nil {
			fail += len(g.Tests)
			continue
		}
		for _, tc := range g.Tests {
			var res struct {
				Ek string `json:"ek"`
				Dk string `json:"dk"`
			}
			if err := json.Unmarshal(expMap[tc.TcID], &res); err != nil {
				fail++
				continue
			}
			seed := append(mustHex(tc.D), mustHex(tc.Z)...)
			ek, dk := sch.DeriveKeyPair(seed)
			ekB, err1 := ek.MarshalBinary()
			dkB, err2 := dk.MarshalBinary()
			if err1 != nil || err2 != nil || !bytes.Equal(ekB, mustHex(res.Ek)) || !bytes.Equal(dkB, mustHex(res.Dk)) {
				fail++
			} else {
				pass++
				h.Write(ekB[:16])
				h.Write(dkB[:16])
			}
		}
	}
	return
}

func runACVPEncapDecap(dir string, h *bytes.Buffer) (pass, fail int) {
	raw, err := os.ReadFile(filepath.Join(dir, "prompt.json"))
	if err != nil {
		panic(err)
	}
	expMap := loadExpectedMap(filepath.Join(dir, "expectedResults.json"))
	var pr acvpPrompt
	if err := json.Unmarshal(raw, &pr); err != nil {
		panic(err)
	}
	for _, rg := range pr.TestGroups {
		var meta struct {
			TestType     string `json:"testType"`
			Function     string `json:"function"`
			ParameterSet string `json:"parameterSet"`
		}
		if err := json.Unmarshal(rg, &meta); err != nil {
			panic(err)
		}
		sch := schemes.ByName(meta.ParameterSet)
		if sch == nil {
			continue
		}
		switch meta.Function {
		case "encapsulation":
			var g struct {
				Tests []struct {
					TcID int    `json:"tcId"`
					Ek   string `json:"ek"`
					M    string `json:"m"`
				} `json:"tests"`
			}
			_ = json.Unmarshal(rg, &g)
			for _, tc := range g.Tests {
				var res struct {
					C string `json:"c"`
					K string `json:"k"`
				}
				_ = json.Unmarshal(expMap[tc.TcID], &res)
				ek, err := sch.UnmarshalBinaryPublicKey(mustHex(tc.Ek))
				if err != nil {
					fail++
					continue
				}
				ct, ss, err := sch.EncapsulateDeterministically(ek, mustHex(tc.M))
				if err != nil || !bytes.Equal(ct, mustHex(res.C)) || !bytes.Equal(ss, mustHex(res.K)) {
					fail++
				} else {
					pass++
					h.Write(ct[:16])
					h.Write(ss)
				}
			}
		case "decapsulation":
			var g struct {
				Dk    string `json:"dk"`
				Tests []struct {
					TcID int    `json:"tcId"`
					Dk   string `json:"dk"`
					C    string `json:"c"`
				} `json:"tests"`
			}
			_ = json.Unmarshal(rg, &g)
			for _, tc := range g.Tests {
				var res struct {
					K string `json:"k"`
				}
				_ = json.Unmarshal(expMap[tc.TcID], &res)
				dkHex := tc.Dk
				if dkHex == "" {
					dkHex = g.Dk
				}
				dk, err := sch.UnmarshalBinaryPrivateKey(mustHex(dkHex))
				if err != nil {
					fail++
					continue
				}
				ss, err := sch.Decapsulate(dk, mustHex(tc.C))
				if err != nil || !bytes.Equal(ss, mustHex(res.K)) {
					fail++
				} else {
					pass++
					h.Write(ss)
				}
			}
		case "encapsulationKeyCheck":
			var g struct {
				Tests []struct {
					TcID int    `json:"tcId"`
					Ek   string `json:"ek"`
				} `json:"tests"`
			}
			_ = json.Unmarshal(rg, &g)
			for _, tc := range g.Tests {
				var res struct {
					TestPassed bool `json:"testPassed"`
				}
				_ = json.Unmarshal(expMap[tc.TcID], &res)
				_, err := sch.UnmarshalBinaryPublicKey(mustHex(tc.Ek))
				gotPass := (err == nil)
				if gotPass != res.TestPassed {
					fail++
				} else {
					pass++
					if gotPass {
						h.WriteByte(1)
					} else {
						h.WriteByte(0)
					}
				}
			}
		case "decapsulationKeyCheck":
			var g struct {
				Tests []struct {
					TcID int    `json:"tcId"`
					Dk   string `json:"dk"`
				} `json:"tests"`
			}
			_ = json.Unmarshal(rg, &g)
			for _, tc := range g.Tests {
				var res struct {
					TestPassed bool `json:"testPassed"`
				}
				_ = json.Unmarshal(expMap[tc.TcID], &res)
				_, err := sch.UnmarshalBinaryPrivateKey(mustHex(tc.Dk))
				gotPass := (err == nil)
				if gotPass != res.TestPassed {
					fail++
				} else {
					pass++
					if gotPass {
						h.WriteByte(1)
					} else {
						h.WriteByte(0)
					}
				}
			}
		}
	}
	return
}

func runAdversarialProbes(h *bytes.Buffer) []ProbeResult {
	var out []ProbeResult
	for _, name := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
		sch := schemes.ByName(name)
		seed := bytes.Repeat([]byte{0x42}, sch.SeedSize())
		ek, dk := sch.DeriveKeyPair(seed)
		ekB, _ := ek.MarshalBinary()
		dkB, _ := dk.MarshalBinary()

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
			out = append(out, ProbeResult{name + "/ek_modulus_check", "PASS", "all 9 non-canonical coefficients (>=3329) rejected"})
			h.WriteString("ek_mod_ok")
		} else {
			out = append(out, ProbeResult{name + "/ek_modulus_check", "FAIL", fmt.Sprintf("%d/9 malformed ek accepted!", badEkAccepted)})
			h.WriteString("ek_mod_fail")
		}

		// 2. FIPS 203 §7.3: Corrupt embedded H(ek) inside dk (bytes len-64..len-32)
		badDkHash := append([]byte(nil), dkB...)
		badDkHash[len(badDkHash)-48] ^= 0x01
		_, errHash := sch.UnmarshalBinaryPrivateKey(badDkHash)
		if errHash != nil {
			out = append(out, ProbeResult{name + "/dk_hash_check", "PASS", "corrupted H(ek) in dk rejected"})
			h.WriteString("dk_hash_ok")
		} else {
			out = append(out, ProbeResult{name + "/dk_hash_check", "WARN", "corrupted H(ek) inside dk ACCEPTED by UnmarshalBinaryPrivateKey (FIPS 203 §7.3 check)"})
			h.WriteString("dk_hash_accept")
		}

		// 3. FIPS 203 Implicit rejection on corrupted ciphertext
		msg := bytes.Repeat([]byte{0x11}, sch.EncapsulationSeedSize())
		ct, ss, err := sch.EncapsulateDeterministically(ek, msg)
		if err != nil {
			out = append(out, ProbeResult{name + "/implicit_rejection", "FAIL", err.Error()})
			continue
		}
		badCt := append([]byte(nil), ct...)
		badCt[0] ^= 0x80
		ssBad1, err1 := sch.Decapsulate(dk, badCt)
		ssBad2, err2 := sch.Decapsulate(dk, badCt)
		if err1 != nil || err2 != nil || bytes.Equal(ssBad1, ss) || !bytes.Equal(ssBad1, ssBad2) {
			out = append(out, ProbeResult{name + "/implicit_rejection", "FAIL", "implicit rejection violated"})
			h.WriteString("imprej_fail")
		} else {
			out = append(out, ProbeResult{name + "/implicit_rejection", "PASS", "deterministic implicit rejection key != valid ss"})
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
			out = append(out, ProbeResult{name + "/length_boundaries", "PASS", "all truncated/overlong inputs rejected cleanly"})
			h.WriteString("len_ok")
		} else {
			out = append(out, ProbeResult{name + "/length_boundaries", "FAIL", fmt.Sprintf("%d boundary checks failed", lenFail)})
		}
	}
	return out
}

func main() {
	rel := flag.String("release", "unknown", "release tag")
	acvpRoot := flag.String("acvp", "", "path to ACVP json-files directory")
	flag.Parse()

	var buf bytes.Buffer
	kgPass, kgFail := runACVPKeyGen(filepath.Join(*acvpRoot, "ML-KEM-keyGen-FIPS203"), &buf)
	edPass, edFail := runACVPEncapDecap(filepath.Join(*acvpRoot, "ML-KEM-encapDecap-FIPS203"), &buf)
	probes := runAdversarialProbes(&buf)
	sum := sha256.Sum256(buf.Bytes())

	rep := ReleaseReport{
		Release:        *rel,
		ACVPKeyGenPass: kgPass,
		ACVPKeyGenFail: kgFail,
		ACVPEncDecPass: edPass,
		ACVPEncDecFail: edFail,
		Probes:         probes,
		BehaviorDigest: hex.EncodeToString(sum[:]),
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(rep)
}
