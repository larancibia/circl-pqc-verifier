# circl-pqc-verifier

Deterministic **NIST FIPS 203 (ML-KEM)** and **FIPS 204 (ML-DSA / Dilithium)** differential release verifier for [`cloudflare/circl`](https://github.com/cloudflare/circl).

Combines official NIST ACVP test vectors with adversarial boundary probes (§7.2 encapsulation-key modulus checks, §7.3 decapsulation-key hash checks, implicit rejection, and signature trailing-byte validation) and computes a canonical SHA-256 behavioral digest per release to detect silent regressions or validation changes across dependency upgrades.

## Verified Results (`v1.6.1` → `v1.6.5`)

### ML-KEM (FIPS 203)
- **240 / 240** official NIST ACVP `keyGen` and `encapDecap` vectors (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) pass identically across `v1.6.1`–`v1.6.5`.
- **12 / 12** adversarial boundary probes pass on all 5 releases (non-canonical 12-bit coefficients $\ge 3329$ rejected, corrupted embedded $H(ek)$ in `dk` rejected, deterministic implicit rejection verified, length boundaries enforced).
- Identical behavioral SHA-256 digest `b2933c0584c37615...` across all 5 releases.
- Full report: [`reports/circl-fips203-v1.6.1-v1.6.5.md`](reports/circl-fips203-v1.6.1-v1.6.5.md)

### ML-DSA & Dilithium (FIPS 204)
- **75 / 75** official NIST ACVP `keyGen` vectors (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) pass across all 5 releases.
- Automated differential check caught two historical trailing-byte signature validation changes across releases:
  - `v1.6.1` (`digest: d97a5061585dfa4d`): ML-DSA-44/65/87 and Dilithium3 accepted signatures with trailing bytes.
  - `v1.6.2`–`v1.6.4` (`digest: 106a086f1422af88`): ML-DSA-44/65/87 rejected trailing bytes; Dilithium3 still accepted them.
  - `v1.6.5` (`digest: 84de521436cc1aab`): all 4 schemes rejected trailing bytes cleanly.

## Usage

Use Go 1.25.0 or later to build the commands. Both binaries run locally without credentials, network access or a database. Offline builds require the Go modules in the local cache.

### Standalone checks

```bash
go run ./cmd/mlkem-check -standalone
go run ./cmd/mldsa-check -standalone
```

Each command derives a test key pair from a fixed public seed for each of its three parameter sets, then encodes and decodes both keys. ML-KEM checks that encapsulation and decapsulation produce the same shared key. ML-DSA signs a fixed message and verifies the signature.

Standalone reports include `"mode": "standalone"` and zero ACVP counts. Their digest covers the ordered parameter sets, round-trip outcomes and public key hashes. Compare these digests only with other standalone runs of the same command. These checks exercise local consistency. Official conformance checks require ACVP vectors.

### ACVP checks

Set `ACVP_ROOT` to the `gen-val/json-files` directory of a [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) checkout. Each suite needs both `prompt.json` and `expectedResults.json` (regular files up to 32 MiB each). If supplied, algorithm, mode and revision must match the suite. When both files declare a `vsId`, the IDs must match.

| Command | Required directories under `ACVP_ROOT` |
|---|---|
| `mlkem-check` | `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` |
| `mldsa-check` | `ML-DSA-keyGen-FIPS204` |

```bash
go test ./...
go vet ./...
go run ./cmd/mlkem-check -release v1.6.5 -acvp "$ACVP_ROOT"
go run ./cmd/mldsa-check -release v1.6.5 -acvp "$ACVP_ROOT"
```

`-release` labels the report. To compare releases, select the target CIRCL version in `go.mod` and confirm it with `go list -m github.com/cloudflare/circl`. Use the same vector revision and prompt order for each run. The verifier matches results by `tgId` and `tcId` and processes ML-DSA probes in parameter-set order.

### Reports and exit codes

Each completed run writes one JSON report to stdout. By default, ACVP runs use the current directory and exit zero even when the report records mismatches. Add `-strict` in CI to exit 1 after writing the report if any vector fails or any probe status differs from `PASS`. Standalone mode always uses strict checks. Missing files, invalid vector sets and output errors produce diagnostics on stderr and exit 1. Invalid arguments, including combining `-standalone` and `-acvp`, exit 2.

## Scope Bounds

This tool verifies functional conformance, input-validation boundaries, and cross-release behavioral equivalence. It does not claim constant-time microarchitectural side-channel immunity or Go heap memory zeroization guarantees.
