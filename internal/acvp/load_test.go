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
	prompt := fmt.Sprintf(`{"testGroups":[
		{"tgId":2,"parameterSet":"ML-KEM-512","function":"decapsulation","dk":"%s",
		 "tests":[{"tcId":2,"c":"%s"},{"tcId":1,"c":"%s","dk":"%s"}]},
		{"tgId":1,"parameterSet":"ML-KEM-512","function":"encapsulationKeyCheck",
		 "tests":[{"tcId":1,"ek":"ef"}]}]}`, strings.Repeat("ab", 1632), strings.Repeat("01", 768), strings.Repeat("02", 768), strings.Repeat("cd", 1632))
	results := fmt.Sprintf(`{"testGroups":[
		{"tgId":1,"tests":[{"tcId":1,"testPassed":false}]},
		{"tgId":2,"tests":[{"tcId":1,"k":"%s"},{"tcId":2,"k":"%s"}]}]}`, strings.Repeat("11", 32), strings.Repeat("22", 32))
	groups, err := loadPair(t, KEMEncDec, prompt, results)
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
	for _, tc := range []struct {
		suite, set      string
		public, private int
	}{
		{DSAKeyGen, "ML-DSA-44", 1312, 2560},
		{DSAKeyGen, "ML-DSA-65", 1952, 4032},
		{DSAKeyGen, "ML-DSA-87", 2592, 4896},
		{KEMKeyGen, "ML-KEM-512", 800, 1632},
		{KEMKeyGen, "ML-KEM-768", 1184, 2400},
		{KEMKeyGen, "ML-KEM-1024", 1568, 3168},
	} {
		input := fmt.Sprintf(`"seed":"%s"`, seed)
		pub, priv := "pk", "sk"
		if tc.suite == KEMKeyGen {
			input = fmt.Sprintf(`"d":"%s","z":"%s"`, seed, seed)
			pub, priv = "ek", "dk"
		}
		prompt := fmt.Sprintf(`{"testGroups":[{"tgId":1,"parameterSet":%q,"tests":[{"tcId":1,%s}]}]}`, tc.set, input)
		results := fmt.Sprintf(`{"testGroups":[{"tgId":1,"tests":[{"tcId":1,%q:"%s",%q:"%s"}]}]}`,
			pub, strings.Repeat("aa", tc.public), priv, strings.Repeat("bb", tc.private))
		if _, err := loadPair(t, tc.suite, prompt, strings.Replace(results, "bb", "", 1)); err == nil {
			t.Errorf("%s accepted a short private key", tc.set)
		}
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
		{"wrong parameter set", strings.Replace(prompt, "ML-KEM-512", "ML-DSA-44", 1), result},
		{"negative vsId", strings.Replace(prompt, "{", `{"vsId":-1,`, 1), result},
		{"duplicate verdict", prompt, strings.Replace(result, "false", `true,"testPassed":false`, 1)},
		{"short positive key", prompt, strings.Replace(result, "false", "true", 1)},
		{"odd hex", strings.Replace(prompt, "aa", "a", 1), result},
		{"null mode", strings.Replace(prompt, "{", `{"mode":null,`, 1), result},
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
	suite, err := openSuite(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer suite.Close()
	var dst any
	if err := read(suite, "prompt.json", &dst); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected size error, got %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "expectedResults.json"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := read(suite, "expectedResults.json", &dst); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected file type error, got %v", err)
	}
}

func TestSuiteReplacement(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, DSAKeyGen)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	suite, err := openSuite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer suite.Close()
	if err := os.Rename(path, filepath.Join(root, "original")); err != nil {
		t.Skipf("cannot rename open directory: %v", err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "prompt.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	var dst any
	if err := read(suite, "prompt.json", &dst); err == nil {
		t.Fatal("read input from replacement directory")
	}
	if err := read(suite, "../"+DSAKeyGen+"/prompt.json", &dst); err == nil {
		t.Fatal("accepted a path instead of a fixed filename")
	}
}

func TestJSONBoundaries(t *testing.T) {
	array := func(size int) string {
		return "[" + strings.Repeat("{},", size-1) + "{}]"
	}
	fields := make([]string, maxFields+1)
	for i := range fields {
		fields[i] = fmt.Sprintf(`"field%d":1`, i)
	}
	for name, input := range map[string]string{
		"empty":             "",
		"truncated":         `{"testGroups":[`,
		"trailing":          `{} {}`,
		"array root":        `[]`,
		"null root":         "null",
		"null metadata":     `{"algorithm":null}`,
		"null key":          `{"tests":[{"dk":null}]}`,
		"invalid UTF-8":     "{\"note\":\"\xff\"}",
		"lone surrogate":    `{"note":"\uD800"}`,
		"case alias":        `{"tgId":1,"TGID":2}`,
		"escaped duplicate": `{"tests":[{"tcId":1,"tc\u0049d":2}]}`,
		"Unicode alias":     `{"dk":"aa","dK":"bb"}`,
		"too deep":          `{"x":` + strings.Repeat("[", maxDepth) + "0" + strings.Repeat("]", maxDepth) + "}",
		"too many fields":   "{" + strings.Join(fields, ",") + "}",
		"too many groups":   `{"testGroups":` + array(maxGroups+1) + "}",
		"too many tests":    `{"testGroups":[{"tests":` + array(maxTests) + `},{"TESTS":[{}]}]}`,
		"large string":      `{"dk":"` + strings.Repeat("a", maxStringBytes+1) + `"}`,
		"huge ID":           `{"vsId":` + strings.Repeat("1", 1024) + "}",
	} {
		t.Run(name, func(t *testing.T) {
			if err := checkJSON([]byte(input)); err == nil {
				t.Fatal("invalid JSON input accepted")
			}
		})
	}
	valid := `{"note":"válido 東京 \ud83d\ude80","tests":` + array(maxTests) + `,"hex":"` + strings.Repeat("a", maxStringBytes) + `"}`
	if err := checkJSON([]byte(valid)); err != nil {
		t.Fatal(err)
	}
}

func TestMissingAndLinkedInput(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, KEMEncDec)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"prompt.json", "expectedResults.json"} {
		if _, err := Load(root, KEMEncDec); !os.IsNotExist(err) || !strings.Contains(err.Error(), file) {
			t.Fatalf("expected missing %s, got %v", file, err)
		}
		if file == "prompt.json" {
			if err := os.WriteFile(filepath.Join(dir, file), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Symlink("prompt.json", filepath.Join(dir, "expectedResults.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Load(root, KEMEncDec); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected linked file rejection, got %v", err)
	}
	// Exercise the open itself, as if the link appeared after Lstat.
	suite, err := openSuite(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer suite.Close()
	if err := os.Remove(filepath.Join(dir, "expectedResults.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "other.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "other.json"), filepath.Join(dir, "expectedResults.json")); err != nil {
		t.Fatal(err)
	}
	if f, err := suite.Open("expectedResults.json"); err == nil {
		f.Close()
		t.Fatal("opened a link outside the suite")
	}
}

func TestConcurrentLoad(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, KEMEncDec)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		"prompt.json":          `{"testGroups":[{"tgId":1,"parameterSet":"ML-KEM-512","function":"encapsulationKeyCheck","tests":[{"tcId":1,"ek":"ef"}]}]}`,
		"expectedResults.json": `{"testGroups":[{"tgId":1,"tests":[{"tcId":1,"testPassed":false}]}]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for range 8 {
		t.Run("reader", func(t *testing.T) {
			t.Parallel()
			groups, err := Load(root, KEMEncDec)
			if err != nil {
				t.Fatal(err)
			}
			tc := groups[0].Tests[0]
			if tc.EK[0] != 0xef || *tc.Expected.TestPassed {
				t.Fatal("shared vector data")
			}
			tc.EK[0] = 0
			*tc.Expected.TestPassed = true
		})
	}
}

func TestEncapsulationLengths(t *testing.T) {
	prompt := fmt.Sprintf(`{"testGroups":[{"tgId":1,"parameterSet":"ML-KEM-768","function":"encapsulation",
		"tests":[{"tcId":1,"ek":"%s","m":"%s"}]}]}`, strings.Repeat("ab", 1184), strings.Repeat("01", 32))
	results := fmt.Sprintf(`{"testGroups":[{"tgId":1,"tests":[{"tcId":1,"c":"%s","k":"%s"}]}]}`,
		strings.Repeat("cd", 1088), strings.Repeat("ef", 32))
	if _, err := loadPair(t, KEMEncDec, prompt, results); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{strings.Replace(prompt, "ab", "", 1), results},
		{strings.Replace(prompt, "01", "0101", 1), results},
		{prompt, strings.Replace(results, "cd", "cdcd", 1)},
		{prompt, strings.Replace(results, "ef", "", 1)},
	} {
		if _, err := loadPair(t, KEMEncDec, pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), "tgId 1 tcId 1") {
			t.Errorf("expected length error with group and test IDs, got %v", err)
		}
	}
}
