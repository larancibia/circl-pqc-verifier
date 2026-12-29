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
	})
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
	})
	if !errors.Is(err, os.ErrNotExist) || out.Len() != 0 {
		t.Fatal("input errors must stop report generation")
	}
	err = run(".", "test", failedWriter{}, func(string, *bytes.Buffer) (Report, error) {
		return Report{}, nil
	})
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
