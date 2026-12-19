"""Exercise the workflow resolver with real Git annotated/lightweight tag objects."""
from pathlib import Path
import os
import subprocess as sp
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]
section = (ROOT / ".github/workflows/release.yml").read_text().split("  verify:", 1)[0]
SCRIPT = textwrap.dedent(section.split("        run: |\n", 1)[1])


class ReleaseTagTests(unittest.TestCase):
    def test_local_tag_representation_does_not_change_remote_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def git(*args):
                return sp.check_output(["git", *args], cwd=root, text=True, stderr=sp.DEVNULL).strip()
            git("init")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "--allow-empty", "-m", "fixture")
            commit = git("rev-parse", "HEAD")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "tag", "-a", "v0.2.1", "-m", "fixture")
            annotated = git("rev-parse", "refs/tags/v0.2.1")
            self.assertNotEqual(commit, annotated)
            fake = root / "bin"
            fake.mkdir()
            gh = fake / "gh"
            gh.write_text('#!/bin/sh\n'
                          'test "$1" = api && test "$2" = repos/fixture/repo/git/ref/tags/v0.2.1 && '
                          'test "$3" = --jq && test "$4" = .object.sha || exit 1\n'
                          'printf "%s\\n" "$REMOTE_TAG"\n')
            gh.chmod(0o700)
            env = dict(os.environ, PATH=str(fake) + os.pathsep + os.environ["PATH"],
                       TAG="v0.2.1", GH_REPO="fixture/repo", GITHUB_OUTPUT=str(root / "output"),
                       GITHUB_SHA=commit)
            for local in [annotated, commit]:
                git("update-ref", "refs/tags/v0.2.1", local)
                for remote in [annotated, commit]:
                    for event in ["push", "workflow_dispatch"]:
                        output = root / "output"
                        output.write_text("")
                        result = sp.run(["bash", "-euo", "pipefail", "-c", SCRIPT], cwd=root,
                                        env=dict(env, REMOTE_TAG=remote, GITHUB_EVENT_NAME=event),
                                        capture_output=True, text=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
                        self.assertEqual(values, {"tag": "v0.2.1", "revision": commit, "object": remote})
            result = sp.run(["bash", "-euo", "pipefail", "-c", SCRIPT], cwd=root,
                            env=dict(env, TAG="../invalid", REMOTE_TAG=annotated,
                                     GITHUB_EVENT_NAME="workflow_dispatch"), capture_output=True)
            self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
