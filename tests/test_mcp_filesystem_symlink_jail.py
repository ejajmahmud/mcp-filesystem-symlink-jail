"""Unit tests for mcp-filesystem-symlink-jail."""
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_filesystem_symlink_jail import (
    FilesystemJail,
    FilesystemJailError,
    GlobRule,
    JailPolicy,
    match_glob,
)
from mcp_filesystem_symlink_jail.cli import main as cli_main


class TestMcpFilesystemSymlinkJail(unittest.TestCase):
    def test_allows_contained_paths_and_blocks_dotdot_escape(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            (root / "src").mkdir(parents=True)
            jail = FilesystemJail(str(root))
            ok = jail.authorize("src/new_file.py", "write")
            bad = jail.authorize("../outside.txt", "read")
            self.assertTrue(ok.allowed)
            self.assertEqual(ok.relative_path, "src/new_file.py")
            self.assertFalse(bad.allowed)
            self.assertEqual(bad.reason, "PATH_TRAVERSAL_ESCAPE")

    def test_blocks_symlink_and_dangling_ancestor_escape(self) -> None:
        jail = FilesystemJail(
            "/sandbox/ws",
            virtual_symlinks={"/sandbox/ws/link_etc": "/etc"},
            use_os_fs=False,
        )
        res = jail.authorize("link_etc/cron.d/backdoor", "write")
        self.assertFalse(res.allowed)
        self.assertEqual(res.reason, "SYMLINK_ESCAPE")

    def test_blocks_sibling_prefix_confusion_and_real_os_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "app"
            sib = Path(tmp) / "app_secrets"
            ws.mkdir()
            sib.mkdir()
            jail = FilesystemJail(str(ws))
            res = jail.authorize(str(sib / "key.txt"), "read")
            self.assertFalse(res.allowed)
            self.assertEqual(res.reason, "PATH_TRAVERSAL_ESCAPE")

    def test_ordered_allow_and_deny_glob_rules(self) -> None:
        policy = JailPolicy(
            rules=(
                GlobRule("deny", "**/.env*", ("read", "write", "delete")),
                GlobRule("deny", "secrets/**", ("read", "write", "delete")),
                GlobRule("allow", "src/**", ("read", "write")),
                GlobRule("allow", "**", ("read",)),
            )
        )
        jail = FilesystemJail("/ws", policy=policy, use_os_fs=False)
        self.assertTrue(jail.authorize("src/core.py", "write").allowed)
        self.assertFalse(jail.authorize("src/.env.local", "read").allowed)
        self.assertEqual(jail.authorize("src/.env.local", "read").matched_rule, "deny:**/.env*")
        self.assertTrue(jail.authorize("README.md", "read").allowed)
        self.assertFalse(jail.authorize("README.md", "write").allowed)
        self.assertTrue(match_glob("a/**/c.py", "a/b/d/c.py"))

    def test_rejects_null_bytes_symlink_loops_and_invalid_rules(self) -> None:
        jail = FilesystemJail(
            "/ws",
            virtual_symlinks={"/ws/a": "/ws/b", "/ws/b": "/ws/a"},
            use_os_fs=False,
        )
        self.assertEqual(jail.authorize("a/file", "read").reason, "SYMLINK_LOOP")
        self.assertEqual(jail.authorize("bad\x00path", "read").reason, "INVALID_PATH")
        with self.assertRaises(FilesystemJailError):
            GlobRule("invalid", "**")

    def test_cli_demo_and_input_file(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["demo"])
        self.assertTrue(out["decisions"][0]["allowed"])
        self.assertFalse(out["decisions"][1]["allowed"])
        self.assertFalse(out["decisions"][3]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "jail.json"
            p.write_text(
                json.dumps(
                    {
                        "root": "/repo",
                        "use_os_fs": False,
                        "checks": [{"path": "docs/guide.md", "action": "read"}],
                    }
                ),
                encoding="utf-8",
            )
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["decisions"][0]["allowed"])


if __name__ == "__main__":
    unittest.main()
