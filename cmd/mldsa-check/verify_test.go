package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/larancibia/circl-pqc-verifier/internal/acvp"
)

func TestVerifyKeyGen(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, acvp.DSAKeyGen)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}

	// Generate local fixtures independently of the verifier's parameter-set map.
	var want bytes.Buffer
	var prompts, results [2]string
	var mismatchResult string
	for i, id := range []int{9, 3} {
		seed := bytes.Repeat([]byte{byte(id)}, 32)
		pk, sk := mldsa44.Scheme().DeriveKey(seed)
		pub, err := pk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		priv, err := sk.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		want.Write(pub[:16])
		want.Write(priv[:16])
		prompts[i] = fmt.Sprintf(`{"tcId":%d,"seed":"%X"}`, id, seed)
		const result = `{"tcId":%d,"pk":"%x","sk":"%x"}`
		results[i] = fmt.Sprintf(result, id, pub, priv)
		if i == 1 {
			// A mismatch beyond the digest prefix must still fail comparison.
			priv[len(priv)-1] ^= 1
			mismatchResult = fmt.Sprintf(result, id, pub, priv)
		}
	}

	write("prompt.json", fmt.Sprintf(`{"testGroups":[{"tgId":8,"parameterSet":"ML-DSA-44","tests":[%s,%s]}]}`, prompts[0], prompts[1]))
	for _, mismatch := range []bool{false, true} {
		second := results[1]
		prefix := want.Bytes()
		failures := 0
		if mismatch {
			second = mismatchResult
			prefix = prefix[:32]
			failures = 1
		}
		write("expectedResults.json", fmt.Sprintf(`{"testGroups":[{"tgId":8,"tests":[%s,%s]}]}`, second, results[0]))
		var transcript bytes.Buffer
		report, err := verify(root, &transcript)
		if err != nil {
			t.Fatal(err)
		}
		if report.ACVPKeyGenPass != 2-failures || report.ACVPKeyGenFail != failures || report.EncapDecap != nil {
			t.Fatalf("mismatch=%v: unexpected counts: %+v", mismatch, report)
		}
		const probes = "ML-DSA-44_okML-DSA-65_okML-DSA-87_okdil3_trailing_reject"
		if len(report.Probes) != 4 || transcript.String() != string(prefix)+probes {
			t.Fatalf("mismatch=%v: unexpected key order or probe transcript", mismatch)
		}
	}
}
