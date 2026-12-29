package check

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestArchivedReportSchema(t *testing.T) {
	for _, file := range []string{"circl-fips203-releases.json", "circl-fips204-releases.json"} {
		t.Run(file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "reports", file))
			if err != nil {
				t.Fatal(err)
			}
			var reports []Report
			if err := json.Unmarshal(data, &reports); err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(reports)
			if err != nil {
				t.Fatal(err)
			}
			var want bytes.Buffer
			if err := json.Compact(&want, data); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want.Bytes()) {
				t.Fatal("report schema differs from archive")
			}
		})
	}
}

func TestRun(t *testing.T) {
	var out bytes.Buffer
	err := run("vectors", "test", &out, func(root string, h *bytes.Buffer) (Report, error) {
		if root != "vectors" {
			t.Errorf("unexpected vector root %q", root)
		}
		h.WriteString("abc")
		return Report{ACVPKeyGenPass: 1}, nil
	}, false, prettyJSON)
	if err != nil {
		t.Fatal(err)
	}
	var report Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Release != "test" || report.ACVPKeyGenPass != 1 || report.Digest != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestRunErrors(t *testing.T) {
	var out bytes.Buffer
	err := run(".", "test", &out, func(string, *bytes.Buffer) (Report, error) {
		return Report{}, os.ErrNotExist
	}, false, prettyJSON)
	if !errors.Is(err, os.ErrNotExist) || out.Len() != 0 {
		t.Fatal("input errors must stop report generation")
	}
	err = run(".", "test", failedWriter{}, func(string, *bytes.Buffer) (Report, error) {
		return Report{}, nil
	}, false, prettyJSON)
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("lost output error")
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

type encodedKey []byte

func (k encodedKey) MarshalBinary() ([]byte, error) { return k, nil }

func TestKeyPairTranscript(t *testing.T) {
	var report Report
	var h bytes.Buffer
	pk, sk := encodedKey("0123456789abcdef0"), encodedKey("fedcba98765432101")
	if err := report.CheckKeyPair(&h, pk, sk, pk, sk); err != nil {
		t.Fatal(err)
	}
	if err := report.CheckKeyPair(&h, pk, sk, pk, sk[:16]); err != nil {
		t.Fatal(err)
	}
	if report.ACVPKeyGenPass != 1 || report.ACVPKeyGenFail != 1 || h.String() != "0123456789abcdeffedcba9876543210" {
		t.Fatal("expected full comparison and only the passing prefixes in the digest")
	}
}

func TestKeyPairRejectsInvalidEncodings(t *testing.T) {
	pk, sk := encodedKey("0123456789abcdef0"), encodedKey("fedcba98765432101")
	for _, tc := range []struct {
		name                      string
		pub, priv, wantPK, wantSK encodedKey
	}{
		{"empty pair", nil, nil, nil, nil},
		{"matching short public", pk[:15], sk, pk[:15], sk},
		{"matching short private", pk, sk[:15], pk, sk[:15]},
		{"different public suffix", pk, sk, encodedKey("0123456789abcdef1"), sk},
		{"different private suffix", pk, sk, pk, encodedKey("fedcba98765432100")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Report{ACVPKeyGenPass: 2, ACVPKeyGenFail: 1}
			h := bytes.NewBufferString("previous")
			if err := r.CheckKeyPair(h, tc.pub, tc.priv, tc.wantPK, tc.wantSK); err != nil {
				t.Fatal(err)
			}
			if r.ACVPKeyGenPass != 2 || r.ACVPKeyGenFail != 2 || h.String() != "previous" {
				t.Fatalf("invalid pair changed passing results: %+v, transcript %q", r, h)
			}
		})
	}
}

func TestStandalone(t *testing.T) {
	local := Standalone([]string{"first", "second"}, func(name string) ([]byte, error) {
		return []byte(name), nil
	})
	var previous string
	for range 2 {
		var out, stderr bytes.Buffer
		if code := execute([]string{"-standalone", "-release", "local"}, &out, &stderr, nil, local); code != 0 || stderr.Len() != 0 {
			t.Fatalf("exit %d: %s", code, &stderr)
		}
		var r Report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if r.Mode != "standalone" || r.Release != "local" || r.ACVPKeyGenPass != 0 || len(r.Probes) != 2 || len(r.Digest) != 64 {
			t.Fatalf("unexpected report: %+v", r)
		}
		if previous != "" && previous != out.String() {
			t.Fatal("inconsistent standalone reports")
		}
		previous = out.String()
	}
}

func TestStandaloneFailure(t *testing.T) {
	local := Standalone([]string{"first", "second"}, func(name string) ([]byte, error) {
		if name == "first" {
			return nil, errors.New("round trip failed")
		}
		return []byte(name), nil
	})
	var out, stderr bytes.Buffer
	code := execute([]string{"-standalone"}, &out, &stderr, nil, local)
	var r Report
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if code != 1 || stderr.Len() == 0 || len(r.Probes) != 2 || r.Probes[0].Status != "FAIL" || r.Probes[1].Status != "PASS" {
		t.Fatalf("exit %d: %s %s", code, &stderr, &out)
	}
}

func TestStrict(t *testing.T) {
	pass := []Probe{{Name: "check", Status: "PASS"}}
	for _, tc := range []struct {
		name   string
		report Report
		want   int
	}{
		{"pass", Report{Probes: pass}, 0},
		{"keygen", Report{Probes: pass, ACVPKeyGenFail: 1}, 1},
		{"encdec", Report{Probes: pass, EncapDecap: &EncapDecap{ACVPEncDecFail: 1}}, 1},
		{"no probes", Report{}, 1},
		{"warn", Report{Probes: []Probe{{Status: "WARN"}}}, 1},
		{"diff", Report{Probes: []Probe{{Status: "DIFF_ACCEPTS_TRAILING"}}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verify := func(root string, h *bytes.Buffer) (Report, error) {
				if root != "vectors" {
					t.Fatalf("unexpected root %q", root)
				}
				return tc.report, nil
			}
			for _, strict := range []bool{false, true} {
				args := []string{"-acvp", "vectors"}
				want := 0
				if strict {
					args = append(args, "-strict")
					want = tc.want
				}
				var out, stderr bytes.Buffer
				code := execute(args, &out, &stderr, verify, nil)
				if code != want || !json.Valid(out.Bytes()) || (stderr.Len() > 0) != (want != 0) {
					t.Fatalf("args %v: exit %d: %s %s", args, code, &stderr, &out)
				}
			}
		})
	}
}

func TestCLIUsage(t *testing.T) {
	for _, args := range [][]string{{"-standalone", "-acvp", "."}, {"-acvp="}, {"-release", " "}, {"-unknown"}, {"arg"}, {"-h"}} {
		want := 2
		if args[0] == "-h" {
			want = 0
		}
		var out, stderr bytes.Buffer
		if code := execute(args, &out, &stderr, nil, nil); code != want || out.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("args %v: exit %d: %s %s", args, code, &stderr, &out)
		}
	}
}
