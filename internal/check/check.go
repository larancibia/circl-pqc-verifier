// Package check provides the common command line and JSON report format.
package check

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

type Probe struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type EncapDecap struct {
	ACVPEncDecPass int `json:"acvp_encapdecap_pass"`
	ACVPEncDecFail int `json:"acvp_encapdecap_fail"`
}

type Report struct {
	Release        string `json:"release"`
	Mode           string `json:"mode,omitempty"`
	ACVPKeyGenPass int    `json:"acvp_keygen_pass"`
	ACVPKeyGenFail int    `json:"acvp_keygen_fail"`
	*EncapDecap
	Probes []Probe `json:"probes"`
	Digest string  `json:"behavior_digest_sha256"`
}

type Verifier func(root string, transcript *bytes.Buffer) (Report, error)

// RoundTrip returns the encoded public key after a successful local check.
type RoundTrip func(parameterSet string) ([]byte, error)

func Standalone(sets []string, roundTrip RoundTrip) Verifier {
	return func(_ string, h *bytes.Buffer) (Report, error) {
		report := Report{Mode: "standalone"}
		h.WriteString("standalone/v1\n")
		for _, name := range sets {
			pk, err := roundTrip(name)
			p := Probe{Name: name + "/round_trip", Status: "PASS", Detail: "local round trip succeeded"}
			if err != nil {
				p.Status, p.Detail = "FAIL", err.Error()
			}
			report.Probes = append(report.Probes, p)
			fmt.Fprintf(h, "%s %s %x\n", name, p.Status, sha256.Sum256(pk))
		}
		return report, nil
	}
}

func Main(verify, local Verifier) {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr, verify, local))
}

func execute(args []string, out, stderr io.Writer, verify, local Verifier) int {
	flags := flag.NewFlagSet(os.Args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	release := flags.String("release", "unknown", "release label for the report")
	root := flags.String("acvp", ".", "path to ACVP json-files directory")
	standalone := flags.Bool("standalone", false, "run deterministic local round trips without ACVP files (implies -strict)")
	strict := flags.Bool("strict", false, "exit 1 after reporting any failed vector or non-PASS probe")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	var explicitRoot bool
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "acvp" {
			explicitRoot = true
		}
	})
	if *standalone && explicitRoot {
		fmt.Fprintln(stderr, "-standalone and -acvp are mutually exclusive")
		return 2
	}
	if flags.NArg() != 0 || strings.TrimSpace(*root) == "" || strings.TrimSpace(*release) == "" {
		flags.Usage()
		return 2
	}
	if *standalone {
		verify = local
	}
	if err := run(*root, *release, out, verify, *strict || *standalone); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func run(root, release string, out io.Writer, verify Verifier, strict bool) error {
	var transcript bytes.Buffer
	report, err := verify(root, &transcript)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(transcript.Bytes())
	report.Release = release
	report.Digest = hex.EncodeToString(sum[:])
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return err
	}
	if strict {
		if report.ACVPKeyGenFail != 0 || (report.EncapDecap != nil && report.ACVPEncDecFail != 0) {
			return fmt.Errorf("verification failed: ACVP mismatches")
		}
		if len(report.Probes) == 0 {
			return fmt.Errorf("verification failed: no probes ran")
		}
		for _, p := range report.Probes {
			if p.Status != "PASS" {
				return fmt.Errorf("verification failed: %s (%s)", p.Name, p.Status)
			}
		}
	}
	return nil
}

func MarshalKeyPair(public, private encoding.BinaryMarshaler) ([]byte, []byte, error) {
	pk, err := public.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("marshal public key: %w", err)
	}
	sk, err := private.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("marshal private key: %w", err)
	}
	return pk, sk, nil
}

// CheckKeyPair compares full encodings and records the same 16-byte prefixes
// as the archived release reports.
func (r *Report) CheckKeyPair(h *bytes.Buffer, public, private encoding.BinaryMarshaler, wantPublic, wantPrivate []byte) error {
	pk, sk, err := MarshalKeyPair(public, private)
	if err != nil {
		return err
	}
	if len(pk) < 16 || len(sk) < 16 || !bytes.Equal(pk, wantPublic) || !bytes.Equal(sk, wantPrivate) {
		r.ACVPKeyGenFail++
		return nil
	}
	r.ACVPKeyGenPass++
	h.Write(pk[:16])
	h.Write(sk[:16])
	return nil
}
