"""Tests for the command-line interface."""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from inscope.cli import main

SCOPE = "10.0.0.0/24\n*.example.com\n!10.0.0.1\n"


def run(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    real_stdin = sys.stdin
    sys.stdin = io.StringIO(stdin)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
    finally:
        sys.stdin = real_stdin
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.scope = os.path.join(self.dir.name, "e.scope")
        with open(self.scope, "w", encoding="utf-8") as fh:
            fh.write(SCOPE)

    def tearDown(self):
        self.dir.cleanup()

    def test_filters_args_to_stdout(self):
        code, out, _ = run(["-s", self.scope, "10.0.0.5", "8.8.8.8", "api.example.com"])
        self.assertEqual(code, 0)
        self.assertEqual(out.split(), ["10.0.0.5", "api.example.com"])

    def test_reads_stdin(self):
        code, out, _ = run(["-s", self.scope], stdin="10.0.0.9\n8.8.8.8\n")
        self.assertEqual(out.split(), ["10.0.0.9"])

    def test_warns_out_of_scope_on_stderr(self):
        _, _, err = run(["-s", self.scope, "8.8.8.8"])
        self.assertIn("out of scope", err)

    def test_denied_mode(self):
        code, out, _ = run(["-s", self.scope, "--denied", "10.0.0.5", "8.8.8.8", "10.0.0.1"])
        self.assertEqual(out.split(), ["8.8.8.8", "10.0.0.1"])

    def test_explain(self):
        _, _, err = run(["-s", self.scope, "--explain", "10.0.0.5", "8.8.8.8"])
        self.assertIn("IN ", err)
        self.assertIn("OUT", err)

    def test_strict_exit_code(self):
        code, _, _ = run(["-s", self.scope, "--strict", "10.0.0.5"])
        self.assertEqual(code, 0)
        code, _, _ = run(["-s", self.scope, "--strict", "8.8.8.8"])
        self.assertEqual(code, 1)

    def test_missing_scope_file(self):
        code, _, err = run(["-s", os.path.join(self.dir.name, "nope.scope"), "10.0.0.1"])
        self.assertEqual(code, 2)
        self.assertIn("inscope:", err)

    def test_empty_scope_file(self):
        empty = os.path.join(self.dir.name, "empty.scope")
        with open(empty, "w", encoding="utf-8") as fh:
            fh.write("# nothing\n")
        code, _, err = run(["-s", empty, "10.0.0.1"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
