// Package check provides the common command line and JSON report format.
package check

import (
	"bytes"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

var (
	errWriteReport = errors.New("write report")
	errStrict      = errors.New("verification failed")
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

func run(root, release string, out io.Writer, verify Verifier, strict bool, format outputFormat) error {
	var transcript bytes.Buffer
	report, err := verify(root, &transcript)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(transcript.Bytes())
	report.Release = release
	report.Digest = hex.EncodeToString(sum[:])
	if err := format.write(out, report); err != nil {
		return fmt.Errorf("%w: %w", errWriteReport, err)
	}
	if strict {
		failures := report.ACVPKeyGenFail
		if report.EncapDecap != nil {
			failures += report.ACVPEncDecFail
		}
		if failures != 0 {
			return fmt.Errorf("%w: ACVP mismatches: %d (see report for vector counts)", errStrict, failures)
		}
		if len(report.Probes) == 0 {
			return fmt.Errorf("%w: no probes ran", errStrict)
		}
		for _, p := range report.Probes {
			if p.Status != "PASS" {
				return fmt.Errorf("%w: %s (%s)", errStrict, p.Name, p.Status)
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
