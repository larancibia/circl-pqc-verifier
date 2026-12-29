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
	return (m.VectorSetID == nil || *m.VectorSetID >= 0) &&
		(m.Algorithm == nil || *m.Algorithm == algorithm) &&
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

func openSuite(path string) (*suiteDir, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s: expected a suite directory", path)
	}
	dir, err := openDirectory(path)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat()
	if err != nil || !os.SameFile(info, opened) {
		dir.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%s: suite changed while opening", path)
	}
	return dir, nil
}

func read(dir *suiteDir, name string, dst any) error {
	if name != "prompt.json" && name != "expectedResults.json" {
		return fmt.Errorf("unsupported vector filename")
	}
	path := filepath.Join(dir.Name(), name)
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: expected a regular file", path)
	}
	if info.Size() > maxFileBytes {
		return fmt.Errorf("%s: exceeds %d bytes", path, maxFileBytes)
	}
	f, err := dir.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return fmt.Errorf("%s: file changed while opening", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > maxFileBytes {
		return fmt.Errorf("%s: exceeds %d bytes", path, maxFileBytes)
	}
	if err := checkJSON(data); err != nil {
		return fmt.Errorf("%s: %w", path, err)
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
	// Pin the suite across both reads, even if its pathname is replaced.
	dir, err := openSuite(filepath.Join(root, suite))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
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
	if err := read(dir, "prompt.json", &prompt); err != nil {
		return nil, err
	}
	if !prompt.matches(algorithm, mode, revision) {
		return nil, fmt.Errorf("%s: prompt.json metadata does not match suite", suite)
	}
	if err := read(dir, "expectedResults.json", &expected); err != nil {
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
	results := make(map[int]map[int]Result, len(expected.Groups))
	for _, g := range expected.Groups {
		if g.ID <= 0 || results[g.ID] != nil || len(g.Tests) == 0 {
			return nil, fmt.Errorf("%s: invalid, empty or duplicate result group %d", suite, g.ID)
		}
		tests := make(map[int]Result, len(g.Tests))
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
		if tests == nil || len(g.Tests) == 0 {
			return nil, fmt.Errorf("%s: invalid, duplicate or unmatched prompt group %d", suite, g.ID)
		}
		sizes, ok := sizesFor(suite, g.ParameterSet)
		if !ok {
			return nil, fmt.Errorf("%s: tgId %d: unsupported parameter set %.64q", suite, g.ID, g.ParameterSet)
		}
		if suite != KEMEncDec && g.Function != "" && g.Function != "keyGen" {
			return nil, fmt.Errorf("%s: tgId %d: unexpected keyGen function", suite, g.ID)
		}
		if g.DK != nil && (suite != KEMEncDec || g.Function != "decapsulation" || len(g.DK) != sizes.private) {
			return nil, fmt.Errorf("%s: tgId %d: invalid group dk", suite, g.ID)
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
			if err := t.validate(suite, g.Function, sizes); err != nil {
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

// Encoded byte lengths for the ACVP parameter sets. Wrong-sized vectors
// are input errors even when the caller permits comparison mismatches.
type vectorSizes struct{ public, private, ciphertext int }

func sizesFor(suite, set string) (vectorSizes, bool) {
	if suite == DSAKeyGen {
		switch set {
		case "ML-DSA-44":
			return vectorSizes{1312, 2560, 0}, true
		case "ML-DSA-65":
			return vectorSizes{1952, 4032, 0}, true
		case "ML-DSA-87":
			return vectorSizes{2592, 4896, 0}, true
		}
	} else if suite == KEMKeyGen || suite == KEMEncDec {
		switch set {
		case "ML-KEM-512":
			return vectorSizes{800, 1632, 768}, true
		case "ML-KEM-768":
			return vectorSizes{1184, 2400, 1088}, true
		case "ML-KEM-1024":
			return vectorSizes{1568, 3168, 1568}, true
		}
	}
	return vectorSizes{}, false
}

func (t Test) validate(suite, function string, sizes vectorSizes) error {
	r := t.Expected
	switch suite {
	case DSAKeyGen:
		if len(t.Seed) != 32 || len(r.PK) != sizes.public || len(r.SK) != sizes.private {
			return fmt.Errorf("expected 32-byte seed and %d/%d-byte pk/sk results", sizes.public, sizes.private)
		}
	case KEMKeyGen:
		if len(t.D) != 32 || len(t.Z) != 32 || len(r.EK) != sizes.public || len(r.DK) != sizes.private {
			return fmt.Errorf("expected 32-byte d and z and %d/%d-byte ek/dk results", sizes.public, sizes.private)
		}
	case KEMEncDec:
		switch function {
		case "encapsulation":
			if len(t.EK) != sizes.public || len(t.M) != 32 || len(r.C) != sizes.ciphertext || len(r.K) != 32 {
				return fmt.Errorf("expected %d-byte ek, %d-byte c and 32-byte m and k", sizes.public, sizes.ciphertext)
			}
		case "decapsulation":
			if len(t.DK) != sizes.private || len(t.C) != sizes.ciphertext || len(r.K) != 32 {
				return fmt.Errorf("expected %d-byte dk, %d-byte c and 32-byte k", sizes.private, sizes.ciphertext)
			}
		case "encapsulationKeyCheck", "decapsulationKeyCheck":
			// A negative KeyCheck may deliberately supply a malformed key.
			key, size := t.EK, sizes.public
			if function == "decapsulationKeyCheck" {
				key, size = t.DK, sizes.private
			}
			if len(key) == 0 || r.TestPassed == nil {
				return fmt.Errorf("expected key and explicit testPassed result")
			}
			if *r.TestPassed && len(key) != size {
				return fmt.Errorf("expected %d-byte key for positive KeyCheck", size)
			}
		default:
			return fmt.Errorf("unsupported function %.64q", function)
		}
	default:
		return fmt.Errorf("unsupported suite %q", suite)
	}
	return nil
}
