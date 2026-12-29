package acvp

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadRequiresOneToOneGroups(t *testing.T) {
	const prompt = `{"tgId":1,"parameterSet":"ML-KEM-512","function":"encapsulationKeyCheck","tests":[{"tcId":1,"ek":"ab"}]}`
	const result = `{"tgId":1,"tests":[{"tcId":1,"testPassed":false}]}`
	wrap := func(groups string) string { return `{"testGroups":[` + groups + `]}` }
	for _, tc := range []struct{ name, groups, results, want string }{
		{"duplicate prompt group", prompt + "," + prompt, result, "duplicate or unmatched prompt group 1"},
		{"duplicate result group", prompt, result + "," + result, "duplicate result group 1"},
		{"empty result group", prompt, `{"tgId":1,"tests":[]}`, "empty or duplicate result group 1"},
		{"extra result group", prompt, result + `,{"tgId":2,"tests":[{"tcId":1}]}`, "unmatched result groups"},
		{"missing verdict", prompt, `{"tgId":1,"tests":[{"tcId":1}]}`, "explicit testPassed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadPair(t, KEMEncDec, wrap(tc.groups), wrap(tc.results))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestDecapsulationKeySelection(t *testing.T) {
	const format = `{"testGroups":[{"tgId":7,"parameterSet":"ML-KEM-768","function":"decapsulation"%s,
		"tests":[{"tcId":9,"c":"%s"%s}]}]}`
	dk := func(n int) string { return `,"dk":"` + strings.Repeat("12", n) + `"` }
	for _, tc := range []struct {
		name, group, test string
		c, k              int
		wantErr           string
	}{
		{"group key", dk(2400), "", 1088, 32, ""},
		{"case key", "", dk(2400), 1088, 32, ""},
		{"short group key with valid case key", dk(2399), dk(2400), 1088, 32, "tgId 7: invalid group dk"},
		{"missing key", "", "", 1088, 32, "tgId 7 tcId 9"},
		{"empty override", dk(2400), dk(0), 1088, 32, "tgId 7 tcId 9"},
		{"long override", dk(2400), dk(2401), 1088, 32, "tgId 7 tcId 9"},
		{"short ciphertext", dk(2400), "", 1087, 32, "tgId 7 tcId 9"},
		{"long shared key", dk(2400), "", 1088, 33, "tgId 7 tcId 9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prompt := fmt.Sprintf(format, tc.group, strings.Repeat("34", tc.c), tc.test)
			result := fmt.Sprintf(`{"testGroups":[{"tgId":7,"tests":[{"tcId":9,"k":"%s"}]}]}`, strings.Repeat("56", tc.k))
			groups, err := loadPair(t, KEMEncDec, prompt, result)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := groups[0].Tests[0]
			if len(got.DK) != 2400 || got.DK[0] != 0x12 || got.C[0] != 0x34 || got.Expected.K[0] != 0x56 {
				t.Fatal("incorrectly decoded decapsulation vector")
			}
		})
	}
}

func TestLoadSuiteDirectory(t *testing.T) {
	root := t.TempDir()
	if _, err := Load(root, "../other"); err == nil || !strings.Contains(err.Error(), "unsupported suite") {
		t.Fatalf("unexpected suite error: %v", err)
	}
	if _, err := Load(root, DSAKeyGen); !os.IsNotExist(err) {
		t.Fatalf("expected missing directory, got %v", err)
	}
	if err := os.Mkdir(filepath.Join(root, "vectors"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("vectors", filepath.Join(root, DSAKeyGen)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := Load(root, DSAKeyGen); err == nil || !strings.Contains(err.Error(), "expected a suite directory") {
		t.Fatalf("expected suite symlink rejection, got %v", err)
	}
}
