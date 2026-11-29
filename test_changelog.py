import os
import subprocess
import tempfile
import unittest

import changelog


def git(cwd, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    return subprocess.run(["git", *args], cwd=cwd, check=True, env=env,
                          capture_output=True, text=True).stdout


class RenderTest(unittest.TestCase):
    ROWS = [("2026-10-31", 5, "Older"), ("2026-11-02", 9, "Newer"), ("2026-11-02", 7, "Same day")]

    def test_grouped_by_month_newest_first(self):
        out = changelog.render(self.ROWS)
        self.assertLess(out.index("## 2026-11"), out.index("## 2026-10"))
        self.assertLess(out.index("#9 Newer"), out.index("#7 Same day"))
        self.assertIn("- #5 Older (2026-10-31)\n", out)

    def test_deterministic(self):
        self.assertEqual(changelog.render(self.ROWS), changelog.render(list(reversed(self.ROWS))))


class HistoryTest(unittest.TestCase):
    def test_reads_merges_and_check_mode(self):
        with tempfile.TemporaryDirectory() as d:
            git(d, "init", "-q", "-b", "main")
            git(d, "commit", "-q", "--allow-empty", "-m", "root")
            git(d, "checkout", "-q", "-b", "topic")
            git(d, "commit", "-q", "--allow-empty", "-m", "work")
            git(d, "checkout", "-q", "main")
            git(d, "merge", "-q", "--no-ff", "topic", "-m",
                "Merge pull request #3 from someone/topic\n\nAdd a thing")
            git(d, "checkout", "-q", "-b", "other")
            git(d, "commit", "-q", "--allow-empty", "-m", "more")
            git(d, "checkout", "-q", "main")
            git(d, "merge", "-q", "--no-ff", "other", "-m", "Merge branch 'other'")
            rows = changelog.read_merges("main", cwd=d)
            self.assertEqual([(r[1], r[2]) for r in rows], [(3, "Add a thing")])
            out = os.path.join(d, "CHANGELOG.md")
            cwd = os.getcwd()
            os.chdir(d)
            try:
                self.assertEqual(changelog.main(["--check", "--out", out]), 1)
                self.assertEqual(changelog.main(["--out", out]), 0)
                self.assertEqual(changelog.main(["--check", "--out", out]), 0)
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
