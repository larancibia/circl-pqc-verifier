package check

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--help"}, {"standalone", "-h"}, {"acvp", "--help"}} {
		var out, stderr bytes.Buffer
		if code := execute(args, &out, &stderr, nil, nil); code != 0 || out.Len() != 0 {
			t.Fatalf("%v: exit %d, stdout %q", args, code, &out)
		}
		for _, want := range []string{"standalone --text", "acvp [DIR]", "--strict --json", "Exit codes:"} {
			if !strings.Contains(stderr.String(), want) {
				t.Errorf("%v: missing %q in help", args, want)
			}
		}
	}
}

func TestArgumentErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"invalid"}, "unknown command"},
		{[]string{"standalone", "extra"}, "unexpected argument"},
		{[]string{"standalone", "--acvp", "."}, "mutually exclusive"},
		{[]string{"acvp", "--standalone"}, "mutually exclusive"},
		{[]string{"standalone", "--standalone=false"}, "remove --standalone=false"},
		{[]string{"acvp", "one", "--acvp", "two"}, "specify the ACVP directory once"},
		{[]string{"acvp", "--acvp", "one", "two"}, "specify the ACVP directory once"},
		{[]string{"acvp", ""}, "directory cannot be empty"},
		{[]string{"--release", " "}, "non-empty label"},
		{[]string{"--release", "--strict"}, "--release requires a value"},
		{[]string{"--acvp", "--strict"}, "--acvp requires a value"},
		{[]string{"--json", "--text"}, "choose only one output format"},
		{[]string{"--typo"}, "typo"},
	} {
		var out, stderr bytes.Buffer
		code := execute(tc.args, &out, &stderr, nil, nil)
		if code != 2 || out.Len() != 0 || !strings.Contains(stderr.String(), tc.want) || !strings.Contains(stderr.String(), "--help") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", tc.args, code, &out, &stderr)
		}
	}
}

func TestACVPFormats(t *testing.T) {
	verify := func(root string, h *bytes.Buffer) (Report, error) {
		if root != "my vectors" {
			t.Fatalf("unexpected root %q", root)
		}
		h.WriteString("example")
		return Report{
			ACVPKeyGenPass: 3,
			EncapDecap:     &EncapDecap{ACVPEncDecPass: 2, ACVPEncDecFail: 1},
			Probes:         []Probe{{Name: "local", Status: "PASS", Detail: "ok"}},
		}, nil
	}
	var pretty, stderr bytes.Buffer
	if code := execute([]string{"-acvp", "my vectors"}, &pretty, &stderr, verify, nil); code != 0 || stderr.Len() != 0 || !strings.Contains(pretty.String(), "\n  \"release\"") {
		t.Fatalf("legacy output: exit %d, stdout %q, stderr %q", code, &pretty, &stderr)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, pretty.Bytes()); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"acvp", "my vectors", "--json"}, {"acvp", "--json", "my vectors"}, {"--acvp", "my vectors", "--json"}} {
		var out, stderr bytes.Buffer
		if code := execute(args, &out, &stderr, verify, nil); code != 0 || stderr.Len() != 0 || out.String() != compact.String()+"\n" {
			t.Errorf("%v: exit %d, stdout %q, stderr %q", args, code, &out, &stderr)
		}
	}

	var report Report
	if err := json.Unmarshal(pretty.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	code := execute([]string{"acvp", "my vectors", "--text", "--strict"}, &out, &stderr, verify, nil)
	if code != 1 || !strings.Contains(stderr.String(), "verification failed") {
		t.Fatalf("exit %d, stderr %q", code, &stderr)
	}
	for _, want := range []string{"Key generation: 3 passed, 0 failed", "Encapsulation/decapsulation: 2 passed, 1 failed", "1/1 passed", "PASS  local  ok", report.Digest} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, &out)
		}
	}
}

func TestStandaloneText(t *testing.T) {
	local := Standalone([]string{"first"}, func(string) ([]byte, error) {
		return nil, os.ErrInvalid
	})
	var out, stderr bytes.Buffer
	code := execute([]string{"standalone", "--text", "--release", "local", "--strict=false"}, &out, &stderr, nil, local)
	if code != 1 || !strings.Contains(stderr.String(), "first/round_trip") {
		t.Fatalf("exit %d, stderr %q", code, &stderr)
	}
	if !strings.Contains(out.String(), `Release: "local"`) || !strings.Contains(out.String(), "FAIL  first/round_trip") || strings.Contains(out.String(), "Key generation") {
		t.Fatalf("unexpected report %q", &out)
	}
}

func TestCLIIOErrors(t *testing.T) {
	var out, stderr bytes.Buffer
	missing := func(string, *bytes.Buffer) (Report, error) { return Report{}, os.ErrNotExist }
	code := execute([]string{"acvp"}, &out, &stderr, missing, nil)
	if code != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), "gen-val/json-files") || !strings.Contains(stderr.String(), "standalone") {
		t.Fatalf("missing input: exit %d, stdout %q, stderr %q", code, &out, &stderr)
	}
	for _, format := range []string{"--json", "--text"} {
		stderr.Reset()
		verify := func(string, *bytes.Buffer) (Report, error) { return Report{}, nil }
		code := execute([]string{format}, failedWriter{}, &stderr, verify, nil)
		if code != 1 || !strings.Contains(stderr.String(), "write report") {
			t.Errorf("%s: exit %d, stderr %q", format, code, &stderr)
		}
	}
}
