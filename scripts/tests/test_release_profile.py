# SPDX-FileCopyrightText: 2026 Curtis Galloway
# SPDX-License-Identifier: Apache-2.0
"""Verify that the vendored profile checker understands CLI usage lines."""

from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

CHECKER = runpy.run_path(str(Path(__file__).parents[1] / "check-release-profile.py"))


class SmokeProfileTest(unittest.TestCase):
    """Require real command names, including executable-prefixed usage output."""

    def check_help(self, help_text):
        """Return findings for a profile requesting doctor."""
        lines = ["## Smoke contract\n", "| S1 | `op-go doctor --json` | ok |\n"]
        findings = []
        with patch(
            "subprocess.run", return_value=SimpleNamespace(stdout=help_text, stderr="")
        ):
            CHECKER["check_smoke"](
                lines, {"## Smoke contract": (0, 2)}, "/tmp/op-go", findings
            )
        return findings

    def test_usage_and_command_list_formats(self):
        self.assertEqual(self.check_help("Usage:\n  op-go doctor [options]\n"), [])
        self.assertEqual(self.check_help("Commands:\n  doctor check metadata\n"), [])

    def test_rejects_absent_command_and_prose_only(self):
        self.assertTrue(self.check_help("Usage:\n  op-go run [options]\n"))
        self.assertTrue(self.check_help("Read the doctor instructions.\n"))


class SourcesTableTest(unittest.TestCase):
    """A Sources row must never drop out of drift checking (issue #12)."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.repo = Path(self.temporary.name)
        (self.repo / "packaging.py").write_text("changed packaging source\n")
        self.blob = CHECKER["blob_id"](self.repo / "packaging.py")

    def tearDown(self):
        self.temporary.cleanup()

    def findings(self, row, update=False):
        """Return findings and lines for a Sources table holding one data row."""
        lines = [
            "## Sources\n",
            "| path | blob | feeds |\n",
            "|---|:--:|---|\n",
            row,
        ]
        found = []
        CHECKER["check_sources"](
            lines, CHECKER["sections"](lines), self.repo, found, update
        )
        return found, lines

    def statuses(self, row):
        """Return the status of every finding for one row."""
        return [f["status"] for f in self.findings(row)[0]]

    def test_malformed_blob_cells_are_reported(self):
        for cell in ["not-a-hash", "", "abc12", "`000000000000`", "ABCDEF0123"]:
            with self.subTest(cell=cell):
                self.assertEqual(
                    self.statuses(f"| `packaging.py` | {cell} | Channels |\n"),
                    ["MALFORMED"],
                )

    def test_wrong_cell_count_is_reported(self):
        self.assertEqual(
            self.statuses("| `packaging.py` | Channels |\n"), ["MALFORMED"]
        )
        self.assertEqual(
            self.statuses("| | 000000000000 | Channels |\n"), ["MALFORMED"]
        )

    def test_valid_rows_keep_their_statuses(self):
        self.assertEqual(
            self.statuses("| `packaging.py` | 000000000000 | Channels |\n"), ["CHANGED"]
        )
        for cell in ["unknown", "-"]:
            self.assertEqual(
                self.statuses(f"| `packaging.py` | {cell} | Channels |\n"),
                ["UNRECORDED"],
            )
        self.assertEqual(
            self.statuses(f"| `packaging.py` | {self.blob[:12]} | Channels |\n"), []
        )
        self.assertEqual(
            self.statuses("| `missing.py` | 000000000000 | Channels |\n"), ["MISSING"]
        )

    def test_update_repairs_malformed_blob(self):
        _, lines = self.findings("| `packaging.py` | not-a-hash | Channels |\n", True)
        self.assertEqual(
            lines[3], f"| `packaging.py` | {self.blob[:12]} | Channels |\n"
        )

    def test_cli_exits_nonzero_for_malformed_profile(self):
        profile = self.repo / "RELEASE-TRAIN.md"
        profile.write_text("## Sources\n\n| `packaging.py` | not-a-hash | Channels |\n")
        result = subprocess.run(
            [
                sys.executable,
                str(Path(__file__).parents[1] / "check-release-profile.py"),
                str(profile),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MALFORMED", result.stdout)


if __name__ == "__main__":
    unittest.main()
