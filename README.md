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

Build both commands from the repository root with Go 1.25.0 or later. Offline builds require the Go modules in the local cache. The binaries run locally without credentials, network access or a database.

```bash
go build -o mlkem-check ./cmd/mlkem-check
go build -o mldsa-check ./cmd/mldsa-check
./mlkem-check --help
./mldsa-check --help
```

### Production launcher and container

`./start_prod.sh` defaults to `mlkem-check standalone --json`. Select either
binary as the first argument. The launcher builds it offline in
`.prod_runtime/bin` using cached Go modules. To use the binaries built above,
export `VERIFIER_BIN_DIR="$PWD"` from the repository root. See `.env.example`
for optional settings. The launcher preserves the caller's working directory
and the verifier's exit code.

```bash
./start_prod.sh mldsa-check standalone --text
./start_prod.sh mlkem-check acvp "$ACVP_ROOT" --strict --json
```

The image contains both static binaries and runs as UID/GID 65532. The
builder downloads the pinned modules. Runtime checks work with a read-only
filesystem and networking disabled. For ACVP, mount an absolute vector
directory readable by this user at `/vectors`.

```bash
docker build -t circl-pqc-verifier .
docker run --rm --read-only --network none circl-pqc-verifier
docker run --rm --read-only --network none --entrypoint /usr/local/bin/mldsa-check \
  circl-pqc-verifier standalone --json
docker run --rm --read-only --network none \
  --mount "type=bind,src=$ACVP_ROOT,dst=/vectors,readonly" \
  circl-pqc-verifier acvp /vectors --strict --json
```

### Standalone checks

```bash
./mlkem-check standalone --text
./mldsa-check standalone --json
```

Each command derives a test key pair from a fixed public seed for each of its three parameter sets, then encodes and decodes both keys. ML-KEM checks that encapsulation and decapsulation produce the same shared key. ML-DSA signs a fixed message and verifies the signature.

Standalone reports include `"mode": "standalone"` and zero ACVP counts. Their digest covers the ordered parameter sets, round-trip outcomes and public key hashes. Compare these digests only with other standalone runs of the same command. These checks exercise local consistency. Official conformance checks require ACVP vectors.

### Offline smoke test

Run `./scripts/smoke_prod.py` on POSIX with Python 3, Go 1.25.0 or later and the modules from `go.sum` already cached. The script builds both binaries in a temporary directory inside the checkout. It checks all six standalone round trips, compares two JSON reports per binary byte for byte and verifies exit codes for missing ACVP files and conflicting flags. It removes the temporary directory on completion or interruption.

The build uses absolute entries from `PATH` and honors exported `GOPATH` and `GOMODCACHE`. It ignores per-user Go settings and build flags. Both verifier processes run with an empty environment.

### ACVP checks

Set `ACVP_ROOT` to the `gen-val/json-files` directory of a [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) checkout. Each suite needs both `prompt.json` and `expectedResults.json` (regular files up to 32 MiB each). Use real suite directories and files. Symbolic links at either level are rejected.

Choose a trusted root and keep the vectors read-only during a run. Use public test data only. Directory handles protect against a suite path being replaced between reads, but a writer can still modify a file in place. Release labels appear in reports and local paths can appear in diagnostics.

| Command | Required directories under `ACVP_ROOT` |
|---|---|
| `mlkem-check` | `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` |
| `mldsa-check` | `ML-DSA-keyGen-FIPS204` |

```bash
release=$(go list -m -f '{{.Version}}' github.com/cloudflare/circl)
./mlkem-check acvp "$ACVP_ROOT" --release "$release" --strict --json > mlkem-report.json
./mldsa-check acvp "$ACVP_ROOT" --release "$release" --strict --json > mldsa-report.json
```

The shell passes `ACVP_ROOT` as a directory argument. Omitting the directory uses the current directory. If a file is missing, check that the suite directories listed above are directly inside the directory you passed.

`--release` labels the report and defaults to `unknown`. To compare releases, select the target CIRCL version in `go.mod` and rebuild both binaries before running the examples. Use the same vector revision and prompt order for each run. The verifier matches results by `tgId` and `tcId` and processes ML-DSA probes in parameter-set order.

### Input limits

Both commands allow two minutes for reading inputs and running checks. Set a positive duration such as `--timeout=30s` or `--timeout=5m` to change this limit. A timeout exits with code 1 and leaves stdout empty. Report writing is outside this limit.

- Provide each option once. Arguments must be valid UTF-8 without control characters, bidirectional controls or line separators. Release labels allow up to 128 bytes and directory paths up to 4096 bytes.
- Each JSON file allows 256 groups and 16,384 tests in total. The reader limits nesting to eight levels, objects to 64 fields and string values to 16 KiB. It rejects nulls, invalid UTF-8, Unicode replacement characters and duplicate field names, including case variants.
- If supplied, algorithm, mode and revision must match the suite. Vector set IDs must be nonnegative and match when both files declare them.
- Parameter sets and encoded lengths must match the suite, even without `--strict`. Negative key checks may supply a malformed, nonempty key with `"testPassed": false`.

### Reports and exit codes

Each completed run writes one report to stdout. The default is indented JSON. Use `--json` for one compact JSON object per line or `--text` for counts, probe details and the digest. The format does not affect the digest. Help and diagnostics go to stderr.

| Exit | Meaning |
|---|---|
| `0` | Help or a completed run. Without `--strict`, ACVP reports mismatches and exits successfully. |
| `1` | Timeout, input or output error, or a strict check failed. Strict runs write the report before returning failure for any vector mismatch, missing probes or non-`PASS` status. |
| `2` | Invalid arguments, such as combining `--json` and `--text` or specifying the ACVP directory twice. |

Use the compiled binaries in CI to preserve these exit codes. Standalone checks are always strict. Existing flag-only invocations such as `./mlkem-check -standalone` and `./mldsa-check -acvp "$ACVP_ROOT" -strict` still work. Running either binary without arguments runs ACVP checks in the current directory.

Run `go test ./...` and `go vet ./...` to check the source tree.

## Scope Bounds

This tool verifies functional conformance, input-validation boundaries, and cross-release behavioral equivalence. It does not claim constant-time microarchitectural side-channel immunity or Go heap memory zeroization guarantees.
