import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinel.core.estimate import assess_estimate, estimate_directory
from sentinel.core.scanner import ScanCancelled, scan_directory


def _make_repo(root: Path, node_files: int = 5) -> None:
    (root / "node_modules" / "pkg").mkdir(parents=True)
    for i in range(node_files):
        (root / "node_modules" / "pkg" / f"f{i}.js").write_text(str(i), encoding="utf-8")
    (root / ".git" / "objects").mkdir(parents=True)
    (root / ".git" / "hooks").mkdir()
    (root / ".git" / "objects" / "o").write_text("o", encoding="utf-8")
    (root / ".git" / "index").write_text("i", encoding="utf-8")
    (root / ".git" / "config").write_text("c", encoding="utf-8")
    (root / ".git" / "hooks" / "pre-commit").write_text("h", encoding="utf-8")
    (root / "__pycache__").mkdir()
    (root / "__pycache__" / "x.pyc").write_text("x", encoding="utf-8")
    (root / "app.py").write_text("print(1)", encoding="utf-8")


def _paths(root: Path, **kw) -> list:
    snaps, errs = scan_directory(root, **kw)
    assert not errs, errs
    return [s.path for s in snaps]


class TestDefaultIgnores(unittest.TestCase):
    def test_defaults_skip_noise_but_keep_git_hooks_and_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root)
            self.assertEqual(
                _paths(root, use_default_ignores=True),
                [".git/config", ".git/hooks/pre-commit", "app.py"],
            )

    def test_scanner_default_is_unchanged_without_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root)
            paths = _paths(root)
            self.assertIn("node_modules/pkg/f0.js", paths)
            self.assertIn(".git/objects/o", paths)

    def test_sentinelignore_negation_reenables_a_default_ignored_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, node_files=2)
            (root / ".sentinelignore").write_text("!node_modules/\n", encoding="utf-8")
            paths = _paths(root, use_default_ignores=True)
            self.assertIn("node_modules/pkg/f0.js", paths)
            self.assertNotIn(".git/objects/o", paths)

    def test_git_hook_and_config_changes_are_high_severity(self) -> None:
        from sentinel.integrations.severity import _is_high

        self.assertTrue(_is_high(".git/hooks/pre-commit"))
        self.assertTrue(_is_high(".git/config"))
        self.assertFalse(_is_high("src/app.py"))


class TestScannerProgressAndCancel(unittest.TestCase):
    def test_progress_reports_every_file_with_running_totals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("aaa", encoding="utf-8")
            (root / "b.txt").write_text("bb", encoding="utf-8")
            calls = []
            scan_directory(root, progress=lambda n, b, p: calls.append((n, b, p)))
            self.assertEqual(calls, [(1, 3, "a.txt"), (2, 5, "b.txt")])

    def test_cancel_raises_and_stops_early(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(5):
                (root / f"f{i}.txt").write_text("x", encoding="utf-8")
            seen = []
            with self.assertRaises(ScanCancelled):
                scan_directory(root, progress=lambda n, b, p: seen.append(n), cancel=lambda: len(seen) >= 2)
            self.assertEqual(len(seen), 2)


class TestEstimate(unittest.TestCase):
    def test_counts_match_what_a_scan_would_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root)
            for defaults in (True, False):
                est = estimate_directory(root, use_default_ignores=defaults)
                self.assertEqual(est["files"], len(_paths(root, use_default_ignores=defaults)))
                self.assertTrue(est["complete"])
            est = estimate_directory(root, use_default_ignores=True)
            self.assertIn("node_modules", est["default_skipped"])
            self.assertIn("__pycache__", est["default_skipped"])
            self.assertEqual(est["bytes"], 1 + 1 + len("print(1)"))

    def test_small_folder_has_no_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("x", encoding="utf-8")
            self.assertEqual(assess_estimate(estimate_directory(root))["level"], "ok")

    def test_file_count_warning_suggests_the_heavy_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_repo(root, node_files=30)
            with mock.patch.dict(os.environ, {"SENTINEL_WARN_FILES": "10"}):
                a = assess_estimate(estimate_directory(root, use_default_ignores=False))
            self.assertEqual(a["level"], "warn")
            self.assertIn("node_modules/", a["suggestions"])
            self.assertEqual(a["limits"]["files"], 10)

    def test_incomplete_count_always_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.txt").write_text("x", encoding="utf-8")
            est = estimate_directory(root, max_seconds=-1)
            self.assertFalse(est["complete"])
            self.assertEqual(assess_estimate(est)["level"], "warn")

    def test_byte_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "big.bin").write_bytes(b"x" * 5000)
            with mock.patch.dict(os.environ, {"SENTINEL_WARN_BYTES": "1000"}):
                self.assertEqual(assess_estimate(estimate_directory(root))["level"], "warn")


if __name__ == "__main__":
    unittest.main()


class TestIgnoreEdit(unittest.TestCase):
    def test_adds_anchored_rules_and_scanner_honours_them(self) -> None:
        from sentinel.core.ignore_edit import add_ignore_rules

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("big data", "a[1]", "#hash", "!bang", "keep"):
                (root / name).mkdir()
                (root / name / "f.txt").write_text("x", encoding="utf-8")
            (root / "keep" / "inner").mkdir()
            (root / "keep" / "inner" / "g.txt").write_text("x", encoding="utf-8")
            (root / "other").mkdir()
            (root / "other" / "keep").mkdir()
            (root / "other" / "keep" / "h.txt").write_text("x", encoding="utf-8")
            result = add_ignore_rules(root, ["big data", "a[1]", "#hash", "!bang", "keep/inner"])
            self.assertEqual(len(result["added"]), 5)
            paths = _paths(root)
            self.assertEqual(paths, [".sentinelignore", "keep/f.txt", "other/keep/h.txt"])

    def test_keeps_existing_content_and_is_idempotent(self) -> None:
        from sentinel.core.ignore_edit import add_ignore_rules

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "d").mkdir()
            (root / ".sentinelignore").write_text("*.log", encoding="utf-8")
            add_ignore_rules(root, ["d"])
            again = add_ignore_rules(root, ["d"])
            text = (root / ".sentinelignore").read_text(encoding="utf-8")
            self.assertTrue(text.startswith("*.log\n"))
            self.assertEqual(text.count("/d/"), 1)
            self.assertEqual(again, {"added": [], "already_present": ["d"]})

    def test_rejects_unsafe_paths(self) -> None:
        from sentinel.core.ignore_edit import IgnoreEditError, add_ignore_rules

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            (Path(tmp) / "outside").mkdir()
            (root / "file.txt").write_text("x", encoding="utf-8")
            for bad in ("../outside", "", "..", "missing", "file.txt", "/"):
                with self.assertRaises(IgnoreEditError, msg=bad):
                    add_ignore_rules(root, [bad])
            self.assertFalse((root / ".sentinelignore").exists())

    def test_estimate_lists_children_of_a_subfolder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "p" / "a").mkdir(parents=True)
            (root / "p" / "b").mkdir()
            (root / "p" / "a" / "1.txt").write_text("1", encoding="utf-8")
            (root / "p" / "a" / "2.txt").write_text("22", encoding="utf-8")
            (root / "p" / "b" / "3.txt").write_text("3", encoding="utf-8")
            (root / "p" / "top.txt").write_text("t", encoding="utf-8")
            (root / "q").mkdir()
            (root / "q" / "x.txt").write_text("x", encoding="utf-8")
            est = estimate_directory(root, start_rel="p", max_dirs=200)
            self.assertEqual({d["path"]: d["files"] for d in est["top_dirs"]}, {"p/a": 2, "p/b": 1, ".": 1})
            self.assertEqual(est["files"], 4)
            top = estimate_directory(root, max_dirs=200)
            self.assertEqual({d["path"] for d in top["top_dirs"]}, {"p", "q"})
