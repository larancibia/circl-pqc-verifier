# Release Verification Report — `cloudflare/circl` (ML-KEM / FIPS 203)

- **Library:** `github.com/cloudflare/circl` (Go)
- **Releases Verified:** `v1.6.1`, `v1.6.2`, `v1.6.3`, `v1.6.4`, `v1.6.5`
- **Date:** 2026-11-23
- The [ML-KEM verifier](../cmd/mlkem-check/main.go) uses the NIST ACVP `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203` suites and FIPS 203 §7.2/§7.3 boundary probes.

## Summary Table

| Release | ACVP KeyGen | ACVP Encap/Decap & KeyCheck | Adversarial Probes (12) | Behavioral SHA-256 Digest | Verdict |
|---|---|---|---|---|---|
| `v1.6.1` | `75 / 75` PASS | `165 / 165` PASS | `12 / 12` PASS | `b2933c0584c37615...` | **PASS** |
| `v1.6.2` | `75 / 75` PASS | `165 / 165` PASS | `12 / 12` PASS | `b2933c0584c37615...` | **PASS** |
| `v1.6.3` | `75 / 75` PASS | `165 / 165` PASS | `12 / 12` PASS | `b2933c0584c37615...` | **PASS** |
| `v1.6.4` | `75 / 75` PASS | `165 / 165` PASS | `12 / 12` PASS | `b2933c0584c37615...` | **PASS** |
| `v1.6.5` | `75 / 75` PASS | `165 / 165` PASS | `12 / 12` PASS | `b2933c0584c37615...` | **PASS** |

## Exact Properties Checked (and Explicit Scope Bounds)

### Verified (`PASS`)
1. **NIST FIPS 203 ACVP Conformance:** 240/240 official test cases (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) pass identically across all 5 releases.
2. **FIPS 203 §7.2 Modulus Validation (`ek`):** All 9 non-canonical 12-bit coefficients (`3329`, `3330`, `4095` at start/mid/end positions) rejected cleanly for all 3 parameter sets.
3. **FIPS 203 §7.3 Private Key Hash Validation (`dk`):** Corrupted embedded $H(ek)$ inside `dk` rejected cleanly by `UnmarshalBinaryPrivateKey` for all 3 parameter sets.
4. **Implicit Rejection (`Decapsulate`):** Corrupted ciphertexts produce deterministic implicit rejection keys distinct from valid shared secrets with zero panics.
5. The length probes checked truncated `ek`, `dk`, and `ct` inputs and an overlong `ek`. All four inputs were rejected for each parameter set.
6. **Cross-Release Behavioral Equivalence:** Exact bit-for-bit behavioral digest match (`b2933c0584c37615...`) across `v1.6.1` → `v1.6.5`.

### Explicitly Out of Scope (Not Claimed)
- Timing / cache / power side-channel resistance (constant-time execution at CPU microarchitecture level).
- Memory zeroization of secret buffers after garbage collection in Go.
- Packages outside ML-KEM. See the [separate signature results](circl-fips204-releases.json).
