#!/usr/bin/env python3
"""Build and smoke-test both verifier CLIs offline on POSIX."""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
COMMANDS = {
    "mlkem-check": ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"),
    "mldsa-check": ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"),
}


def build_env(work):
    # Keep module cache discovery, but exclude credentials, build hooks and
    # relative PATH entries that could select an executable from the checkout.
    path = os.environ.get("PATH", os.defpath).split(os.pathsep)
    env = {
        "PATH": os.pathsep.join(p for p in path if os.path.isabs(p)) or os.defpath,
        "HOME": str(work),
        "GOPATH": os.environ.get("GOPATH") or str(Path.home() / "go"),
        "GOENV": "off",
        "GOPROXY": "off",
        "GONOPROXY": "none",
        "GOWORK": "off",
        "CGO_ENABLED": "0",
        "TMPDIR": str(work),
        "GOTMPDIR": str(work),
        "GOCACHE": str(work / "cache"),
    }
    if os.environ.get("GOMODCACHE"):
        env["GOMODCACHE"] = os.environ["GOMODCACHE"]
    return env


def run(args, cwd, *, env=None, expected=0, event=None, timeout=30):
    with subprocess.Popen(
        args,
        cwd=cwd,
        env={} if env is None else env,
        start_new_session=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as child:
        try:
            out, err = child.communicate(timeout=timeout)
        except BaseException:
            # The Go compiler can have several workers in this process group.
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            raise
    if child.returncode != expected:
        raise RuntimeError(
            f"{args}: expected exit {expected}, got {child.returncode}\n"
            f"{err.decode(errors='replace').strip()}"
        )
    if expected:
        # A Go panic can also exit 2. Require the specific CLI diagnostic.
        if out or len(err.splitlines()) != 1:
            raise RuntimeError(f"{args}: expected one diagnostic only on stderr")
        record = json.loads(err)
        if (
            not isinstance(record, dict)
            or record.get("level") != "ERROR"
            or record.get("exit") != expected
            or record.get("event") != event
        ):
            raise RuntimeError(f"{args}: expected {event} diagnostic")
    elif err and env is None:
        raise RuntimeError(f"{args}: unexpected stderr on success")
    return out


def smoke(work, name, sets):
    binary = str(work / name)
    args = [binary, "standalone", "--json", "--release", "smoke", "--timeout=15s"]
    out = run(args, work)
    report = json.loads(out)
    if not isinstance(report, dict) or len(out.splitlines()) != 1:
        raise RuntimeError(f"{name}: expected one compact JSON report")
    fields = {
        "mode": "standalone",
        "release": "smoke",
        "acvp_keygen_pass": 0,
        "acvp_keygen_fail": 0,
    }
    for key, value in fields.items():
        if report.get(key) != value:
            raise RuntimeError(f"{name}: unexpected {key} value {report.get(key)!r}")
    probes = report.get("probes")
    if not isinstance(probes, list) or len(probes) != len(sets):
        raise RuntimeError(f"{name}: expected {len(sets)} probes")
    for probe, scheme in zip(probes, sets):
        if (
            not isinstance(probe, dict)
            or probe.get("name") != scheme + "/round_trip"
            or probe.get("status") != "PASS"
        ):
            raise RuntimeError(f"{name}: failed or missing round trip for {scheme}")
    digest = report.get("behavior_digest_sha256")
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise RuntimeError(f"{name}: invalid behavior digest")
    if run(args, work) != out:
        raise RuntimeError(f"{name}: standalone report changed on repeat")
    run([binary, "acvp", ".", "--strict"], work, expected=1, event="input_missing")
    run(
        [binary, "standalone", "--json", "--text"],
        work,
        expected=2,
        event="invalid_arguments",
    )
    print(f"PASS {name} ({len(sets)} round trips, exits 0/1/2) {digest}")


def interrupt(signum, frame):
    raise SystemExit(128 + signum)


def main():
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    with tempfile.TemporaryDirectory(prefix=".smoke-", dir=ROOT) as temp:
        work = Path(temp)
        packages = [f"./cmd/{name}" for name in COMMANDS]
        run(
            ["go", "build", "-mod=readonly", "-buildvcs=false", "-o", temp, *packages],
            ROOT,
            env=build_env(work),
            timeout=180,
        )
        for name, sets in COMMANDS.items():
            smoke(work, name, sets)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Smoke failed: {error}")
