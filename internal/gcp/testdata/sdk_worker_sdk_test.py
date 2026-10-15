# Copyright 2026 CtrlBoard.dev
# SPDX-License-Identifier: Apache-2.0
"""The persistent SDK read worker answers like a separate gcloud process:
same stdout, stderr and exit status, offline, with an empty configuration."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = str(Path(sys.argv.pop(1)).resolve())
WORKER = (Path(__file__).parent.parent / "sdk_worker.py").read_text()
SETTER = '''
import sys
sys.path[:0] = [sys.argv[1] + "/lib/third_party", sys.argv[1] + "/lib"]
from googlecloudsdk.core import properties
properties.VALUES.core.account.Set("leaked@example.invalid")
properties.VALUES.billing.quota_project.Set("leaked-project")
sys.stdout.buffer.write(b"\\xff\\x00binary")
'''


class WorkerTest(unittest.TestCase):
    def setUp(self):
        self.config = tempfile.TemporaryDirectory()
        self.env = dict(os.environ, CLOUDSDK_CONFIG=self.config.name, CLOUDSDK_CORE_DISABLE_PROMPTS="1", CLOUDSDK_PYTHON=sys.executable)
        self.worker = subprocess.Popen([sys.executable, "-I", "-S", "-c", WORKER, ROOT], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=self.env)
        self.next = 0

    def tearDown(self):
        self.worker.stdin.close()
        self.worker.wait(timeout=30)
        self.worker.stdout.close()
        self.config.cleanup()

    def ask(self, request):
        self.next += 1
        self.worker.stdin.write(json.dumps(dict(request, id=self.next)).encode() + b"\n")
        self.worker.stdin.flush()
        reply = json.loads(self.worker.stdout.readline())
        self.assertEqual(reply["id"], self.next)
        return base64.b64decode(reply["stdout"]), base64.b64decode(reply["stderr"]), reply["code"]

    def process(self, args):
        p = subprocess.run([ROOT + "/bin/gcloud", *args], capture_output=True, env=self.env)
        return p.stdout, p.stderr, p.returncode

    def test_cli_matches_a_separate_process(self):
        for args in (["version", "--format=json"], ["config", "list", "--format=json"],
                     ["compute", "networks", "describe", "x", "--project=example-project-000", "--account=nobody@example.invalid", "--format=json"],
                     ["no-such-group", "--format=json"], ["version", "--format=json"]):
            with self.subTest(args=args[:3]):
                self.assertEqual(self.ask({"cli": args}), self.process(args))

    def test_program_state_does_not_leak(self):
        out, _, code = self.ask({"program": SETTER, "argv": [ROOT, "{}"]})
        self.assertEqual((out, code), (b"\xff\x00binary", 0))
        args = ["config", "list", "--format=json"]
        self.assertEqual(self.ask({"cli": args}), self.process(args))
        _, _, code = self.ask({"program": "import sys\nsys.exit(0 if len(sys.argv) == 3 and sys.argv[0] == '-c' else 4)\n", "argv": [ROOT, "{}"]})
        self.assertEqual(code, 0)

    def test_descriptor_and_child_output_is_captured_in_order(self):
        text = "import os, subprocess, sys\nprint('a', flush=True)\nos.write(1, b'b\\n')\nsys.stdout.buffer.write(b'c\\n')\nsys.stdout.flush()\nsubprocess.run(['/bin/echo', 'd'], check=True)\nos.write(2, b'e\\n')\n"
        out, err, code = self.ask({"program": text, "argv": [ROOT, "{}"]})
        p = subprocess.run([sys.executable, "-I", "-S", "-c", text, ROOT, "{}"], capture_output=True, env=self.env)
        self.assertEqual((out, err, code), (p.stdout, p.stderr, p.returncode))
        self.assertEqual(out, b"a\nb\nc\nd\n")

    def test_program_exit_status_and_failure(self):
        self.assertEqual(self.ask({"program": "import sys\nprint('partial')\nsys.exit(3)\n", "argv": [ROOT, "{}"]})[2], 3)
        out, err, code = self.ask({"program": "raise RuntimeError('secret detail')\n", "argv": [ROOT, "{}"]})
        self.assertEqual((code, b"secret" in err), (1, False))

    def test_unsupported_request_ends_the_worker(self):
        self.worker.stdin.write(b'{"id": 1, "shell": "true"}\n')
        self.worker.stdin.flush()
        self.assertEqual(self.worker.stdout.readline(), b"")
        self.assertNotEqual(self.worker.wait(timeout=30), 0)


if __name__ == "__main__":
    unittest.main()
