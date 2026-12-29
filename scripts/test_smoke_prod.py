"""Regression checks for the smoke runner's exit and diagnostic handling."""

import json
from pathlib import Path
import sys
import unittest

from smoke_prod import run


class DiagnosticTests(unittest.TestCase):
    def invoke(self, code, stderr, stdout=""):
        child = (
            "import sys; sys.stdout.write(sys.argv[1]); "
            "sys.stderr.write(sys.argv[2]); sys.exit(int(sys.argv[3]))"
        )
        return run(
            [sys.executable, "-I", "-c", child, stdout, stderr, str(code)],
            Path.cwd(),
            expected=code,
            event={1: "input_missing", 2: "invalid_arguments"}.get(code),
        )

    def test_expected_outputs(self):
        self.assertEqual(self.invoke(0, "", "report"), b"report")
        for code, event in [(1, "input_missing"), (2, "invalid_arguments")]:
            record = json.dumps({"level": "ERROR", "event": event, "exit": code})
            self.assertEqual(self.invoke(code, record + "\n"), b"")

    def test_wrong_diagnostic_or_stream(self):
        missing = '{"level":"ERROR","event":"input_missing","exit":1}\n'
        for code, stderr, stdout in [
            (2, "panic: unexpected failure\n", ""),
            (1, missing.replace("input_missing", "timeout"), ""),
            (1, missing.replace("ERROR", "WARN"), ""),
            (1, missing.replace("1", "2"), ""),
            (1, missing + missing, ""),
            (1, missing, "partial report"),
            (0, "unexpected diagnostic\n", "report"),
        ]:
            with self.subTest(code=code, stderr=stderr, stdout=stdout):
                with self.assertRaises((RuntimeError, ValueError)):
                    self.invoke(code, stderr, stdout)
