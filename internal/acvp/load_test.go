package acvp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadPair(t *testing.T, suite, prompt, results string) ([]Group, error) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, suite)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"prompt.json": prompt, "expectedResults.json": results} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return Load(root, suite)
}

func TestMatchByGroupAndCaseInPromptOrder(t *testing.T) {
	groups, err := loadPair(t, KEMEncDec, `{"testGroups":[
		{"tgId":2,"parameterSet":"ML-KEM-512","function":"decapsulation","dk":"ab",
		 "tests":[{"tcId":2,"c":"01"},{"tcId":1,"c":"02","dk":"cd"}]},
		{"tgId":1,"parameterSet":"ML-KEM-512","function":"encapsulationKeyCheck",
		 "tests":[{"tcId":1,"ek":"ef"}]}]}`, `{"testGroups":[
		{"tgId":1,"tests":[{"tcId":1,"testPassed":false}]},
		{"tgId":2,"tests":[{"tcId":1,"k":"11"},{"tcId":2,"k":"22"}]}]}`)
	if err != nil {
		t.Fatal(err)
	}
	cases := groups[0].Tests
	if groups[0].ID != 2 || cases[0].Expected.K[0] != 0x22 || cases[1].Expected.K[0] != 0x11 {
		t.Fatal("results do not match prompt order")
	}
	if cases[0].DK[0] != 0xab || cases[1].DK[0] != 0xcd {
		t.Fatal("incorrect group or case key selection")
	}
	if passed := groups[1].Tests[0].Expected.TestPassed; passed == nil || *passed {
		t.Fatal("lost explicit false result")
	}
}

func TestKeyGen(t *testing.T) {
	seed := strings.Repeat("AB", 32)
	for _, tc := range []struct{ suite, set, input, result string }{
		{DSAKeyGen, "ML-DSA-44", `"seed":"` + seed + `"`, `"pk":"aa","sk":"bb"`},
		{KEMKeyGen, "ML-KEM-512", `"d":"` + seed + `","z":"` + seed + `"`, `"ek":"ee","dk":"dd"`},
	} {
		prompt := fmt.Sprintf(`{"testGroups":[{"tgId":1,"parameterSet":%q,"tests":[{"tcId":1,%s}]}]}`, tc.set, tc.input)
		results := fmt.Sprintf(`{"testGroups":[{"tgId":1,"tests":[{"tcId":1,%s}]}]}`, tc.result)
		if _, err := loadPair(t, tc.suite, prompt, results); err != nil {
			t.Fatal(err)
		}
		if _, err := loadPair(t, tc.suite, strings.Replace(prompt, seed, "ab", 1), results); err == nil {
			t.Errorf("%s accepted a short seed", tc.suite)
		}
	}
}

func TestRejectInvalidVectors(t *testing.T) {
	const prompt = `{"testGroups":[{"tgId":1,"parameterSet":"ML-KEM-512","function":"decapsulationKeyCheck","tests":[{"tcId":1,"dk":"aa"}]}]}`
	const result = `{"testGroups":[{"tgId":1,"tests":[{"tcId":1,"testPassed":false}]}]}`
	for _, tc := range []struct{ name, input, output string }{
		{"bad prompt", "{", result},
		{"bad result", prompt, result + "{}"},
		{"empty prompt", "{}", result},
		{"missing group", prompt, "{}"},
		{"wrong group", prompt, strings.Replace(result, `"tgId":1`, `"tgId":2`, 1)},
		{"missing case", prompt, strings.Replace(result, `"tcId":1`, `"tcId":2`, 1)},
		{"duplicate result", prompt, strings.Replace(result, "false}", `false},{"tcId":1}`, 1)},
		{"extra result", prompt, strings.Replace(result, "false}", `false},{"tcId":2}`, 1)},
		{"duplicate prompt", strings.Replace(prompt, `"aa"}`, `"aa"},{"tcId":1,"dk":"bb"}`, 1), result},
		{"missing verdict", prompt, strings.Replace(result, "false", "null", 1)},
		{"broken hex", strings.Replace(prompt, "aa", "xx", 1), result},
		{"missing key", strings.Replace(prompt, "aa", "", 1), result},
		{"unknown function", strings.Replace(prompt, "decapsulationKeyCheck", "other", 1), result},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadPair(t, KEMEncDec, tc.input, tc.output); err == nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
}

func TestVectorSetMetadata(t *testing.T) {
	const prompt = `{"vsId":10,"algorithm":"ML-KEM","mode":"encapDecap","revision":"FIPS203","testGroups":[{"tgId":1,"parameterSet":"ML-KEM-512","function":"encapsulationKeyCheck","tests":[{"tcId":1,"ek":"ab"}]}]}`
	const result = `{"vsId":10,"testGroups":[{"tgId":1,"tests":[{"tcId":1,"testPassed":false}]}]}`
	if _, err := loadPair(t, KEMEncDec, prompt, result); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ field, input, output string }{
		{"vsId", prompt, strings.Replace(result, "10", "11", 1)},
		{"algorithm", strings.Replace(prompt, "ML-KEM", "ML-DSA", 1), result},
		{"mode", strings.Replace(prompt, "encapDecap", "keyGen", 1), result},
		{"revision", prompt, strings.Replace(result, "{", `{"revision":"FIPS204",`, 1)},
	} {
		t.Run(tc.field, func(t *testing.T) {
			if _, err := loadPair(t, KEMEncDec, tc.input, tc.output); err == nil {
				t.Fatal("accepted inconsistent metadata")
			}
		})
	}
}

func TestReadFileLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "prompt.json")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, maxFileBytes+1); err != nil {
		t.Fatal(err)
	}
	var dst any
	if err := read(path, &dst); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size error, got %v", err)
	}
	if err := read(dir, &dst); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected file type error, got %v", err)
	}
}
