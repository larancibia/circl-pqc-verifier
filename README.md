# circl-pqc-verifier

Two Go commands check the behavior of [Cloudflare CIRCL](https://github.com/cloudflare/circl) during dependency upgrades. Run a local consistency check after installation, or compare a build against public NIST ACVP test vectors. Each command writes one report and exits.

| Command | Parameter sets | ACVP coverage |
| --- | --- | --- |
| `mlkem-check` | ML-KEM-512, 768, 1024 | FIPS 203 key generation, encapsulation, decapsulation and key checks |
| `mldsa-check` | ML-DSA-44, 65, 87 | FIPS 204 key generation, with separate local signature checks and a Dilithium3 control |

The module currently pins CIRCL v1.6.5. These functional checks cannot establish FIPS certification, constant-time execution or memory erasure.

## Build and run

From the repository root, use Go 1.25.0 or later. The download step requires access to the modules or a populated Go module cache. The compiled binaries need no network, credentials or database.

```bash
go mod download
go mod verify
go build -mod=readonly -trimpath -o bin/ ./cmd/...
./bin/mlkem-check standalone --text
./bin/mldsa-check standalone --json
```

Expect three `PASS` probes per command and exit status 0. Standalone mode derives keys from fixed public test seeds and checks key serialization. ML-KEM compares the two shared keys after encapsulation and decapsulation. ML-DSA signs and verifies a fixed message. Both commands enforce strict results in this mode. ACVP counts are zero.

## Launcher and environment

`./start_prod.sh` runs `mlkem-check standalone --json` by default. Choose either command as the first argument. With no further arguments the launcher selects `standalone --json`. A **bare binary** with no arguments instead reads ACVP suites in the current directory.

```bash
export VERIFIER_BIN_DIR="$PWD/bin"
./start_prod.sh
./start_prod.sh mldsa-check standalone --text --timeout=30s
```

No variables are required. The launcher uses Bash and does not source `.env`. See [the example settings](.env.example).

| Variable | Consumer and default |
| --- | --- |
| `VERIFIER_BIN_DIR` | Optional trusted directory of prebuilt executables. When unset or empty, the launcher builds the selected command offline in `.prod_runtime/bin/`. This requires Go, cached modules and a writable checkout. |
| `ACVP_ROOT` | Shell variable used in the examples. Pass the directory explicitly to the CLI. Relative paths resolve from the caller's working directory. |
| `GOPATH`, `GOMODCACHE` | Optional Go cache locations for offline builds. Export them when the modules are outside Go's default cache. |

## Run against ACVP vectors

Use the `gen-val/json-files` directory of a [NIST ACVP-Server](https://github.com/usnistgov/ACVP-Server) checkout. The vectors are external to this repository. Pin the vector revision for comparisons and keep the directory read-only throughout the run. Use only public test data.

Each suite directory below must contain both `prompt.json` and `expectedResults.json`.

```text
gen-val/json-files/
├── ML-KEM-keyGen-FIPS203/
├── ML-KEM-encapDecap-FIPS203/
└── ML-DSA-keyGen-FIPS204/
```

ML-KEM needs both ML-KEM suites. ML-DSA needs only its key generation suite. For a release check, run the binaries built from the current module with **`--strict`**. Without this flag ACVP can exit 0 even when the report records failures.

```bash
set -e
ACVP_ROOT="$PWD/ACVP-Server/gen-val/json-files"
release=$(go list -m -f '{{.Version}}' github.com/cloudflare/circl)
./bin/mlkem-check acvp "$ACVP_ROOT" --release "$release" --strict --json > mlkem-report.json
./bin/mldsa-check acvp "$ACVP_ROOT" --release "$release" --strict --json > mldsa-report.json
```

`--release` sets a public report label (default `unknown`, up to 128 bytes). Rebuild after changing the dependency. The label alone cannot select a CIRCL version. The flag forms `--acvp DIR` and `--standalone` also work.

### Input limits

- Use real suite directories and regular files up to 32 MiB each. The reader rejects symlinks at the suite and file levels. A writer could still change a file in place.
- Each file permits up to 256 groups, 16,384 tests, eight nesting levels, 64 fields per object and 16 KiB per string. Duplicate fields including case variants, nulls and invalid Unicode are rejected.
- When present, algorithm, mode and revision must match the suite. Vector set IDs must be nonnegative and agree across the pair. Invalid encodings and unmatched cases fail even without `--strict`.
- Supply each option once. Arguments must be valid UTF-8 without control characters, bidirectional controls or line separators. Directory paths can contain up to 4096 bytes.

## Reports and diagnostics

Capture stdout and stderr separately. Stdout defaults to indented JSON. Use `--json` for one compact object per run or `--text` for a summary. Check the process status before consuming redirected output.

| Exit | Meaning and operator action |
| --- | --- |
| 0 | Help or completed run. Inspect counts and probe statuses for non-strict ACVP runs. |
| 1 | On `strict_failure`, retain the completed report and inspect mismatches, missing probes and non-`PASS` statuses. Input errors and timeouts produce no report. A write failure can leave partial output. |
| 2 | Invalid arguments. Run the binary with `--help` and check for duplicate options or conflicting formats. |

The binaries write a single JSON error record to stderr with `time`, `level`, `msg`, `event` and `exit`. The standard executable names also appear in `command`. Runtime errors include `mode`. Some events include a recovery `hint`. Successful checks are quiet on stderr. Help is plain text on stderr. Build and launcher errors use their own formats.

| Event | What to check |
| --- | --- |
| `invalid_arguments` | Check the command, flags and values against `--help`. |
| `input_missing`, `input_permission` | Check the suite layout, file names and read access for the executing user. |
| `verification_error` | Check the JSON limits, metadata, group and case IDs, and field lengths. |
| `timeout` | Input reading and verification share a two-minute deadline. Set a positive duration such as `--timeout=5m`. Report writing is outside this deadline. |
| `strict_failure` | Inspect stdout and compare with a known build using the same inputs. |
| `output_error` | Check the destination, pipe and available disk space. |

Diagnostics omit raw arguments, paths and vector contents. Reports include the release label. Keep credentials and production keys out of arguments and input files. For job monitoring, use the exit code of the executable or launcher. There is no service or HTTP health endpoint.

## Architecture and comparisons

1. [The command packages](cmd/) select CIRCL schemes and implement the checks. Standalone runs require no files.
2. [The ACVP loader](internal/acvp/) validates input pairs, matches results by `tgId` and `tcId`, and preserves prompt order.
3. [The shared CLI](internal/check/) applies the deadline, computes `behavior_digest_sha256` from the verification transcript, writes the report and evaluates the strict exit status.

Compare digests only for the same command, mode, verifier revision and ordered inputs. Standalone reports include `"mode":"standalone"`. ACVP reports omit `mode` for compatibility with the archives. Output formatting and the release label do not affect the digest. The digest covers selected results. Always compare counts and probe statuses as well.

The archived runs cover CIRCL v1.6.1 through v1.6.5. The [ML-KEM reports](reports/circl-fips203-releases.json) record 75 key generation and 165 encapsulation/decapsulation suite cases per release with a common digest. The [ML-DSA reports](reports/circl-fips204-releases.json) record 75 key generation cases per release and changes in signature probe results. See the [ML-KEM comparison](reports/circl-fips203-v1.6.1-v1.6.5.md) for historical detail.

## Test and CI

```bash
gofmt -l cmd internal
go vet -mod=readonly ./...
go test -mod=readonly -count=1 ./...
python3 scripts/smoke_prod.py
```

Formatting should print no paths. The [CI workflow](.github/workflows/ci.yml) verifies dependencies, checks formatting, runs vet, builds both commands and runs the tests on pushes and pull requests. The offline smoke test requires POSIX, Python 3, Go, cached modules and a writable checkout. It builds in a temporary directory, checks all six standalone probes, compares repeated JSON output byte for byte and exercises exit codes 0, 1 and 2. CI does not download the external ACVP suites.

## Container operation

The [Dockerfile](Dockerfile) builds both static binaries and runs as UID/GID 65532. The build downloads modules. For ACVP, use an absolute host path readable by that user.

```bash
docker build -t circl-pqc-verifier .
docker run --rm --read-only --network none circl-pqc-verifier
docker run --rm --read-only --network none --entrypoint /usr/local/bin/mldsa-check \
  circl-pqc-verifier standalone --json
docker run --rm --read-only --network none \
  --mount "type=bind,src=$ACVP_ROOT,dst=/vectors,readonly" \
  circl-pqc-verifier acvp /vectors --strict --json
```
