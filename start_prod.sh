#!/usr/bin/env bash
set -euo pipefail

verifier=mlkem-check
case "${1-}" in
    mlkem-check|mldsa-check)
        verifier=$1
        shift
        ;;
esac
if (( $# == 0 )); then
    set -- standalone --json
fi

if [[ -n ${VERIFIER_BIN_DIR:-} ]]; then
    # A packaged installation can run without Go or a writable checkout.
    exec "$VERIFIER_BIN_DIR/$verifier" "$@"
fi

root=$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
bin="$root/.prod_runtime/bin/$verifier"
mkdir -p -- "$root/.prod_runtime/bin"
# Build in the module, keeping relative vector paths local to the caller.
GOENV=off GOWORK=off GOPROXY=off GONOPROXY=none CGO_ENABLED=0 \
    go -C "$root" build -mod=readonly -buildvcs=false -trimpath \
    -o "$bin" "./cmd/$verifier"
exec "$bin" "$@"
