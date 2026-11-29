#!/usr/bin/env python3
"""Guards for the installer TUI's whiptail wrapper (scripts/lib/tui_dialog.py),
with a fake whiptail: answers come back through the private descriptor, a
password box has no initial text, private text is shown from a 0600 file that
is gone afterwards and never in an argument, Cancel and Esc raise Cancelled,
yes/no follows the exit code, and menus pass their default and labels."""
import json
import os
from pathlib import Path
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts/lib"))
import tui_dialog  # noqa: E402

FAKE = textwrap.dedent("""\
    #!/usr/bin/env python3
    import json, os, stat, sys
    args = sys.argv[1:]
    record = {"args": args}
    if "--textbox" in args:
        path = args[args.index("--textbox") + 1]
        record["file_mode"] = oct(stat.S_IMODE(os.stat(path).st_mode))
        record["file_text"] = open(path).read()
        record["file"] = path
    with open(os.environ["RECORD"], "a") as out:
        out.write(json.dumps(record) + "\\n")
    fd = int(args[args.index("--output-fd") + 1])
    os.write(fd, os.environ.get("ANSWER", "").encode())
    sys.exit(int(os.environ.get("CODE", "0")))
    """)


class DialogTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fake = self.directory / "whiptail"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        self.record = self.directory / "record.jsonl"
        self.enterContext(mock.patch.dict(os.environ, {"PATH": f"{self.directory}:{os.environ['PATH']}", "RECORD": str(self.record)}))
        self.dialog = tui_dialog.Dialog(backtitle="Setup")

    def calls(self):
        return [json.loads(line) for line in self.record.read_text().splitlines()]

    def answer(self, value="", code=0):
        os.environ["ANSWER"], os.environ["CODE"] = value, str(code)

    def test_text_comes_back_through_the_descriptor(self):
        self.answer("  example.com \n")
        self.assertEqual("example.com", self.dialog.text("Domain", "acme.fr"))
        args = self.calls()[-1]["args"]
        self.assertEqual("acme.fr", args[-1])
        self.assertIn("--backtitle", args)

    def test_password_has_no_initial_text(self):
        self.answer("s3cret")
        self.assertEqual("s3cret", self.dialog.password("Password"))
        args = self.calls()[-1]["args"]
        self.assertEqual(str(self.dialog.width), args[-1], "nothing follows the box size")
        self.assertNotIn("s3cret", " ".join(args))

    def test_private_text_is_a_0600_file_removed_afterwards(self):
        self.answer()
        self.dialog.private("The generated password is Tq9#vLm2!x")
        call = self.calls()[-1]
        self.assertEqual("0o600", call["file_mode"])
        self.assertIn("Tq9#vLm2!x", call["file_text"])
        self.assertNotIn("Tq9#vLm2!x", " ".join(call["args"]))
        self.assertFalse(Path(call["file"]).exists())

    def test_cancel_and_yes_no(self):
        for box in (lambda: self.dialog.text("x"), lambda: self.dialog.password("x"), lambda: self.dialog.menu("x", [("a", "A")])):
            self.answer(code=1)
            with self.assertRaises(tui_dialog.Cancelled):
                box()
        self.answer(code=0)
        self.assertTrue(self.dialog.yes_no("Go?"))
        self.answer(code=1)
        self.assertFalse(self.dialog.yes_no("Go?", default=False))
        self.assertIn("--defaultno", self.calls()[-1]["args"])
        self.answer(code=255)
        with self.assertRaises(tui_dialog.Cancelled):
            self.dialog.yes_no("Go?")

    def test_menu(self):
        self.answer("b")
        self.assertEqual("b", self.dialog.menu("Pick", [("a", "First"), ("b", "Second")], default="b"))
        args = self.calls()[-1]["args"]
        self.assertEqual(["a", "First", "b", "Second"], args[-4:])
        self.assertEqual("b", args[args.index("--default-item") + 1])

    def test_missing_whiptail(self):
        with mock.patch.object(tui_dialog.shutil, "which", return_value=None), self.assertRaisesRegex(SystemExit, "whiptail is required"):
            tui_dialog.Dialog()


if __name__ == "__main__":
    unittest.main()
