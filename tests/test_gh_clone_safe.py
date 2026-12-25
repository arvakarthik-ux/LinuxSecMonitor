from __future__ import annotations

import os
import subprocess
from pathlib import Path
from unittest.mock import patch

from src.wrapper.core import CommandWrapper

GIT = Path("/usr/bin/git")


def _source_repo(path: Path) -> None:
    path.mkdir()
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    subprocess.run([str(GIT), "init", "-q", str(path)], check=True, env=env)
    subprocess.run([str(GIT), "-C", str(path), "config", "user.name", "Fixture"], check=True, env=env)
    subprocess.run([str(GIT), "-C", str(path), "config", "user.email", "fixture@example.invalid"], check=True, env=env)
    (path / "tracked.txt").write_text("reviewable content\n", encoding="utf-8")
    subprocess.run([str(GIT), "-C", str(path), "add", "."], check=True, env=env)
    subprocess.run([str(GIT), "-C", str(path), "commit", "-qm", "fixture"], check=True, env=env)


def test_gh_clone_forwards_credential_git_options_and_safe_checkout(tmp_path):
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    _source_repo(source)
    wrapper = CommandWrapper(
        "gh",
        ["gh", "repo", "clone", str(source), "destination", "--", "-c", "credential.helper=fixture", "--depth=1"],
        cwd=tmp_path,
    )
    decision = wrapper.get_decision()
    captured: list[tuple[str, ...]] = []

    def clone(argv):
        captured.append(tuple(argv))
        subprocess.run(
            [str(GIT), "clone", "--no-checkout", str(source), str(destination)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        return 0

    with patch("src.wrapper.core.build_child_environment", return_value={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}), \
         patch.object(wrapper, "_run_command", side_effect=clone), \
         patch.object(wrapper, "_review_cloned_repository", return_value=0):
        assert wrapper._execute_gh_clone(decision) == 0

    assert captured == [(
        "gh", "repo", "clone", str(source), "destination", "--",
        "-c", "credential.helper=fixture", "--depth=1", "--no-checkout",
    )]
    assert (destination / "tracked.txt").read_text(encoding="utf-8") == "reviewable content\n"


def test_gh_clone_rejects_recursive_git_options_before_invocation(tmp_path):
    wrapper = CommandWrapper(
        "gh", ["gh", "repo", "clone", "OWNER/REPO", "destination", "--", "--recursive"],
        cwd=tmp_path,
    )
    with patch.object(wrapper, "_run_command", side_effect=AssertionError("must not clone")):
        assert wrapper._execute_gh_clone(wrapper.get_decision()) == 1
