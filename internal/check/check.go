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
	ACVPKeyGenPass int    `json:"acvp_keygen_pass"`
	ACVPKeyGenFail int    `json:"acvp_keygen_fail"`
	*EncapDecap
	Probes []Probe `json:"probes"`
	Digest string  `json:"behavior_digest_sha256"`
}

type Verifier func(root string, transcript *bytes.Buffer) (Report, error)

func Main(verify Verifier) {
	release := flag.String("release", "unknown", "release label for the report")
	root := flag.String("acvp", ".", "path to ACVP json-files directory")
	flag.Parse()
	if flag.NArg() != 0 || *root == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*root, *release, os.Stdout, verify); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(root, release string, out io.Writer, verify Verifier) error {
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
	return enc.Encode(report)
}

// CheckKeyPair compares full encodings and records the same 16-byte prefixes
// as the archived release reports.
func (r *Report) CheckKeyPair(h *bytes.Buffer, public, private encoding.BinaryMarshaler, wantPublic, wantPrivate []byte) error {
	pk, err := public.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal public key: %w", err)
	}
	sk, err := private.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal private key: %w", err)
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
