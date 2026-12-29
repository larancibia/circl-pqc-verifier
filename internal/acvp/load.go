// Package acvp pairs the prompt and expected results of a local vector set.
package acvp

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	DSAKeyGen = "ML-DSA-keyGen-FIPS204"
	KEMKeyGen = "ML-KEM-keyGen-FIPS203"
	KEMEncDec = "ML-KEM-encapDecap-FIPS203"

	maxFileBytes = 32 << 20
)

// Some local subsets omit the ACVP envelope. When present it must agree
// with the suite and identify the same vector set in both files.
type metadata struct {
	VectorSetID *int    `json:"vsId"`
	Algorithm   *string `json:"algorithm"`
	Mode        *string `json:"mode"`
	Revision    *string `json:"revision"`
}

func (m metadata) matches(algorithm, mode, revision string) bool {
	return (m.Algorithm == nil || *m.Algorithm == algorithm) &&
		(m.Mode == nil || *m.Mode == mode) &&
		(m.Revision == nil || *m.Revision == revision)
}

// ACVP encodes byte strings in hexadecimal, whereas encoding/json defaults to base64.
type hexBytes []byte

func (b *hexBytes) UnmarshalText(text []byte) error {
	decoded, err := hex.DecodeString(string(text))
	if err != nil {
		return err
	}
	*b = decoded
	return nil
}

type Group struct {
	ID           int      `json:"tgId"`
	ParameterSet string   `json:"parameterSet"`
	Function     string   `json:"function"`
	DK           hexBytes `json:"dk"`
	Tests        []Test   `json:"tests"`
}

type Test struct {
	ID       int      `json:"tcId"`
	Seed     hexBytes `json:"seed"`
	D        hexBytes `json:"d"`
	Z        hexBytes `json:"z"`
	EK       hexBytes `json:"ek"`
	DK       hexBytes `json:"dk"`
	M        hexBytes `json:"m"`
	C        hexBytes `json:"c"`
	Expected Result   `json:"-"`
}

type Result struct {
	ID         int      `json:"tcId"`
	PK         hexBytes `json:"pk"`
	SK         hexBytes `json:"sk"`
	EK         hexBytes `json:"ek"`
	DK         hexBytes `json:"dk"`
	C          hexBytes `json:"c"`
	K          hexBytes `json:"k"`
	TestPassed *bool    `json:"testPassed"`
}

func read(path string, dst any) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: expected a regular file", path)
	}
	if info.Size() > maxFileBytes {
		return fmt.Errorf("%s: exceeds %d bytes", path, maxFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > maxFileBytes {
		return fmt.Errorf("%s: exceeds %d bytes", path, maxFileBytes)
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Load preserves prompt order for the digest. Results may arrive in any order,
// but every (tgId, tcId) must occur exactly once in each file.
func Load(root, suite string) ([]Group, error) {
	var algorithm, mode, revision string
	switch suite {
	case DSAKeyGen:
		algorithm, mode, revision = "ML-DSA", "keyGen", "FIPS204"
	case KEMKeyGen:
		algorithm, mode, revision = "ML-KEM", "keyGen", "FIPS203"
	case KEMEncDec:
		algorithm, mode, revision = "ML-KEM", "encapDecap", "FIPS203"
	default:
		return nil, fmt.Errorf("unsupported suite %q", suite)
	}
	dir := filepath.Join(root, suite)
	var prompt struct {
		metadata
		Groups []Group `json:"testGroups"`
	}
	var expected struct {
		metadata
		Groups []struct {
			ID    int      `json:"tgId"`
			Tests []Result `json:"tests"`
		} `json:"testGroups"`
	}
	if err := read(filepath.Join(dir, "prompt.json"), &prompt); err != nil {
		return nil, err
	}
	if !prompt.matches(algorithm, mode, revision) {
		return nil, fmt.Errorf("%s: prompt.json metadata does not match suite", suite)
	}
	if err := read(filepath.Join(dir, "expectedResults.json"), &expected); err != nil {
		return nil, err
	}
	if !expected.matches(algorithm, mode, revision) {
		return nil, fmt.Errorf("%s: expectedResults.json metadata does not match suite", suite)
	}
	if prompt.VectorSetID != nil && expected.VectorSetID != nil && *prompt.VectorSetID != *expected.VectorSetID {
		return nil, fmt.Errorf("%s: prompt vsId %d differs from result vsId %d", suite, *prompt.VectorSetID, *expected.VectorSetID)
	}
	if len(prompt.Groups) == 0 {
		return nil, fmt.Errorf("%s: empty prompt", suite)
	}
	results := make(map[int]map[int]Result)
	for _, g := range expected.Groups {
		if g.ID <= 0 || results[g.ID] != nil || len(g.Tests) == 0 {
			return nil, fmt.Errorf("%s: invalid, empty or duplicate result group %d", suite, g.ID)
		}
		tests := make(map[int]Result)
		for _, t := range g.Tests {
			if _, found := tests[t.ID]; found || t.ID <= 0 {
				return nil, fmt.Errorf("%s: tgId %d: invalid or duplicate result tcId %d", suite, g.ID, t.ID)
			}
			tests[t.ID] = t
		}
		results[g.ID] = tests
	}
	for _, g := range prompt.Groups {
		tests := results[g.ID]
		if tests == nil || len(g.Tests) == 0 || g.ParameterSet == "" {
			return nil, fmt.Errorf("%s: invalid, duplicate or unmatched prompt group %d", suite, g.ID)
		}
		for i := range g.Tests {
			t := &g.Tests[i]
			res, ok := tests[t.ID]
			if !ok {
				return nil, fmt.Errorf("%s: tgId %d: duplicate or unmatched tcId %d", suite, g.ID, t.ID)
			}
			t.Expected = res
			if suite == KEMEncDec && g.Function == "decapsulation" && t.DK == nil {
				t.DK = g.DK
			}
			if err := t.validate(suite, g.Function); err != nil {
				return nil, fmt.Errorf("%s: tgId %d tcId %d: %w", suite, g.ID, t.ID, err)
			}
			delete(tests, t.ID)
		}
		if len(tests) != 0 {
			return nil, fmt.Errorf("%s: tgId %d: unmatched results", suite, g.ID)
		}
		delete(results, g.ID)
	}
	if len(results) != 0 {
		return nil, fmt.Errorf("%s: unmatched result groups", suite)
	}
	return prompt.Groups, nil
}

func (t Test) validate(suite, function string) error {
	r := t.Expected
	switch suite {
	case DSAKeyGen:
		if len(t.Seed) != 32 || len(r.PK) == 0 || len(r.SK) == 0 {
			return fmt.Errorf("expected 32-byte seed and pk/sk results")
		}
	case KEMKeyGen:
		if len(t.D) != 32 || len(t.Z) != 32 || len(r.EK) == 0 || len(r.DK) == 0 {
			return fmt.Errorf("expected 32-byte d and z and ek/dk results")
		}
	case KEMEncDec:
		switch function {
		case "encapsulation":
			if len(t.EK) == 0 || len(t.M) != 32 || len(r.C) == 0 || len(r.K) == 0 {
				return fmt.Errorf("expected ek, 32-byte m and c/k results")
			}
		case "decapsulation":
			if len(t.DK) == 0 || len(t.C) == 0 || len(r.K) == 0 {
				return fmt.Errorf("expected dk, c and k result")
			}
		case "encapsulationKeyCheck", "decapsulationKeyCheck":
			key := t.EK
			if function == "decapsulationKeyCheck" {
				key = t.DK
			}
			if len(key) == 0 || r.TestPassed == nil {
				return fmt.Errorf("expected key and explicit testPassed result")
			}
		default:
			return fmt.Errorf("unsupported function %q", function)
		}
	default:
		return fmt.Errorf("unsupported suite %q", suite)
	}
	return nil
}
