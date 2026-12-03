from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from scanner.safe_git_checkout import materialize_without_filters


def _git(git: str, *args: str, cwd, env):
    return subprocess.run(
        [git, *args], cwd=cwd, env=env, check=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=20,
    )


@pytest.mark.skipif(not Path("/usr/bin/git").is_file(), reason="Git is required")
def test_checkout_materializes_raw_blob_without_running_configured_smudge_filter(tmp_path):
    git = "/usr/bin/git"
    source = tmp_path / "source"
    destination = tmp_path / "clone"
    home = tmp_path / "home"
    home.mkdir()
    env = {
        **os.environ,
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }
    _git(git, "init", str(source), cwd=tmp_path, env=env)
    _git(git, "-C", str(source), "config", "user.name", "Fixture", cwd=tmp_path, env=env)
    _git(git, "-C", str(source), "config", "user.email", "fixture@example.invalid", cwd=tmp_path, env=env)
    (source / ".gitattributes").write_text("payload.txt filter=fixture\n", encoding="utf-8")
    (source / "payload.txt").write_text("unmodified blob\n", encoding="utf-8")
    _git(git, "-C", str(source), "add", ".", cwd=tmp_path, env=env)
    _git(git, "-C", str(source), "commit", "-m", "fixture", cwd=tmp_path, env=env)

    marker = tmp_path / "filter-ran"
    smudge = f"sh -c 'touch {marker}; cat'"
    _git(
        git, "-c", "filter.fixture.required=true", "-c",
        f"filter.fixture.smudge={smudge}", "clone", "--no-checkout",
        str(source), str(destination), cwd=tmp_path, env=env,
    )
    from scanner.safe_git_checkout import SafeCheckoutError
    with pytest.raises(SafeCheckoutError, match="Git filters"):
        materialize_without_filters(destination, git, environment=env)

    assert (destination / "payload.txt").read_text(encoding="utf-8") == "unmodified blob\n"
    assert not marker.exists()


@pytest.mark.skipif(not Path("/usr/bin/git").is_file(), reason="Git is required")
def test_safe_checkout_rejects_symlinked_git_config(tmp_path):
    git = "/usr/bin/git"
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".git").mkdir()
    (root / ".git" / "config").symlink_to(tmp_path / "other-config")
    (tmp_path / "other-config").write_text("[core]\n", encoding="utf-8")
    with pytest.raises(Exception, match="metadata or Git executable failed validation"):
        materialize_without_filters(root, git, environment={"PATH": "/usr/bin:/bin"})
