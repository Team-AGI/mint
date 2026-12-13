"""Check the observer's config selection and directory traversal on a synthetic home."""
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


source = Path(__file__).resolve().parents[2] / "endpoint-agent" / "agent.py"
spec = importlib.util.spec_from_file_location("observer", source)
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)
PRUNED = sys.platform == "linux" and hasattr(Path, "walk")


class ConfigPaths(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name) / "home"
        self.home.mkdir()
        observer.SCAN_PATHS = [self.home]
        observer.SCAN_ERRORS.clear()

    def write(self, name):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}", encoding="utf-8")
        return path

    def test_selection_priority_and_duplicates(self):
        keep = [self.write(name) for name in (
            "a/b/c/mcp.json", ".claude.json", ".codex/config.toml", ".grok/config.toml",
            ".cursor/custom.json", ".claude/custom.toml", ".vscode/.json", "managed_config.toml",
        )]
        for name in ("a/b/c/d/mcp.json", "p/node_modules/settings.json", "config.toml",
                     ".cursor/config.toml", "other.json", ".vscode/custom.yaml"):
            self.write(name)
        upper = self.write(".vscode/custom.JSON")
        if os.name == "nt":
            keep.append(upper)
        explicit = self.write("node_modules/manual.txt")
        observer.SCAN_PATHS = [explicit, self.home / "missing", self.home / "p/node_modules",
                               self.home, self.home / ".grok"]
        self.assertEqual(observer.candidate_files(), [explicit, *sorted(keep), self.home / ".grok/config.toml"])
        self.assertFalse(observer.SCAN_ERRORS)

    @unittest.skipIf(os.name == "nt", "creating Windows symlinks may require privileges")
    def test_link_roots_and_entries(self):
        outside = self.home.parent / "outside"
        outside.mkdir()
        target = outside / "mcp.json"
        target.touch()
        linked = self.home / "link"
        linked.symlink_to(outside, target_is_directory=True)
        config = self.home / "settings.json"
        config.symlink_to(target)
        broken = self.home / ".mcp.json"
        broken.symlink_to(outside / "absent")
        observer.SCAN_PATHS = [self.home, linked]
        self.assertEqual(observer.candidate_files(), [*sorted([config, broken]), linked / "mcp.json"])

    def test_directory_matching_a_config_name_still_reports_read_error(self):
        folder = self.home / "mcp.json"
        folder.mkdir()
        self.assertEqual(observer.candidate_files(), [folder])
        self.assertEqual(observer.collect_configs(), [])
        self.assertEqual(observer.SCAN_ERRORS, {"config_unreadable"})

    def test_failed_scan_discards_partial_root_and_keeps_next_root(self):
        explicit = self.write("manual.txt")
        observer.SCAN_PATHS.append(explicit)

        def interrupted(*args):
            if PRUNED:
                yield self.home, [], ["settings.json"]
            else:
                yield self.home / "settings.json"
            raise OSError("interrupted")

        with patch.object(Path, "walk" if PRUNED else "rglob", interrupted):
            self.assertEqual(observer.candidate_files(), [explicit])
        self.assertEqual(observer.SCAN_ERRORS, {"config_unreadable"})

    @unittest.skipUnless(PRUNED, "Path.walk on Linux")
    def test_prunes_before_opening_directories_and_skips_permission_errors(self):
        self.write("node_modules/mcp.json")
        self.write("one/two/three/four/mcp.json")
        keep = self.write("one/two/three/settings.json")
        self.write("private/mcp.json")
        opened = set()
        scandir = os.scandir

        def track(path):
            opened.add(Path(path))
            if Path(path) == self.home / "private":
                raise PermissionError
            return scandir(path)

        with patch("os.scandir", track):
            self.assertEqual(observer.candidate_files(), [keep])
        self.assertNotIn(self.home / "node_modules", opened)
        self.assertNotIn(self.home / "one/two/three/four", opened)
        self.assertIn(self.home / "private", opened)
        self.assertFalse(observer.SCAN_ERRORS)


if __name__ == "__main__":
    unittest.main()
