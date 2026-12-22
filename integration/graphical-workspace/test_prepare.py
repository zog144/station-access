"""Offline consumer validation with the actual Box-control specification loader."""
from argparse import ArgumentTypeError
from pathlib import Path
import tempfile
import unittest

from prepare import prepare, COMMANDS
from zog.box_control.specification import discover_applications


class WorkspaceDeclarations(unittest.TestCase):
    def test_actual_box_parser(self):
        with tempfile.TemporaryDirectory() as scratch:
            dest = Path(scratch) / "review"
            prepare(dest, "test-desktop", "test-desktop")
            specs = discover_applications(dest)
            self.assertEqual(set(specs), set(COMMANDS))
            for name, spec in specs.items():
                role, command = COMMANDS[name]
                self.assertEqual(spec.workspace_role, role)
                self.assertTrue(spec.multiple_instances)
                self.assertFalse(spec.persistent)
                self.assertEqual(spec.start_policy.value, "externally-controlled")
                self.assertEqual(len(spec.programs), 1)
                program = spec.programs[0]
                self.assertEqual(program.command, command)
                self.assertEqual((program.user, program.group), ("test-desktop", "test-desktop"))
                self.assertFalse(program.environment)
                self.assertFalse(program.mounts)
            desktop = specs["vnc-workspace"].programs[0].command
            self.assertIn("{workspace-vnc-socket}", desktop)
            self.assertEqual(desktop[desktop.index("-rfbunixmode")+1], "0600")
            self.assertEqual(desktop[desktop.index("-securitytypes")+1], "None")
            self.assertNotIn("-rfbport", desktop)
            self.assertNotIn("-rfbauth", desktop)
            with self.assertRaises(FileExistsError):
                prepare(dest, "test-desktop", "test-desktop")

    def test_reject_root_and_compiler_account(self):
        with tempfile.TemporaryDirectory() as scratch:
            dest = Path(scratch) / "review"
            for account in ("root", "0", "certbot-build-owner", "certbot-build-worker"):
                with self.subTest(account=account), self.assertRaises(ArgumentTypeError):
                    prepare(dest, account, "test-desktop")
                self.assertFalse(dest.exists())


if __name__ == "__main__":
    unittest.main()
