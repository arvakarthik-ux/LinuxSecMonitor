"""Materialize a cloned Git tree without running configured filter commands.

The wrapper asks Git to clone with ``--no-checkout``. This helper then
populates the index and worktree using Git's built-in checkout machinery while
disabling system/global configuration, hooks and fsmonitor, and overriding
every configured smudge/process filter with an empty command. The repository
contents remain untrusted and are scanned before the wrapper accepts the clone.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
from pathlib import Path
from typing import Mapping

_FILTER_KEY = re.compile(r"filter\.([A-Za-z0-9._-]+)\.(?:smudge|process)\Z", re.IGNORECASE)
_MAX_CONFIG_BYTES = 1024 * 1024
_MAX_ATTRIBUTE_BYTES = 1024 * 1024
_COMMAND_TIMEOUT_SECONDS = 30
_FILTER_ATTRIBUTE = re.compile(rb"(?im)^(?!\s*#).*?(?:^|[ \t])filter(?:[ \t=]|$)")


class SafeCheckoutError(RuntimeError):
    """The clone could not be materialized without executing filters."""


def _reject_filter_attributes(repository: Path) -> None:
    """Refuse partial clones whose Git attributes require external filters."""
    candidates: list[Path] = []
    def traversal_error(_error: OSError) -> None:
        raise SafeCheckoutError("repository attribute coverage is incomplete")

    for directory, names, files in os.walk(
        repository, topdown=True, followlinks=False, onerror=traversal_error,
    ):
        names[:] = [name for name in names if name != ".git"]
        if ".gitattributes" in files:
            candidates.append(Path(directory) / ".gitattributes")
    info_attributes = repository / ".git" / "info" / "attributes"
    try:
        info_attributes.lstat()
    except FileNotFoundError:
        pass
    else:
        candidates.append(info_attributes)

    for path in candidates:
        try:
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_ATTRIBUTE_BYTES:
                raise SafeCheckoutError("Git attributes are not a bounded regular file")
            descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(descriptor, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                    raise SafeCheckoutError("Git attributes changed while being inspected")
                content = handle.read(_MAX_ATTRIBUTE_BYTES + 1)
                after = os.fstat(handle.fileno())
            if len(content) > _MAX_ATTRIBUTE_BYTES or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
                raise SafeCheckoutError("Git attributes changed or exceeded the safety limit")
            if _FILTER_ATTRIBUTE.search(content):
                raise SafeCheckoutError("repository uses Git filters; full file contents cannot be safely materialized")
        except SafeCheckoutError:
            raise
        except OSError as exc:
            raise SafeCheckoutError("Git attributes could not be inspected safely") from exc


def _safe_environment(environment: Mapping[str, str]) -> dict[str, str]:
    result = dict(environment)
    result.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
    })
    return result


def _run(
    git: str,
    repository: Path,
    args: list[str],
    *,
    environment: Mapping[str, str],
    capture: bool = False,
) -> bytes:
    command = [git, "-C", str(repository), *args]
    safe_env = _safe_environment(environment)
    safe_env["GIT_DIR"] = str(repository / ".git")
    safe_env["GIT_WORK_TREE"] = str(repository)
    try:
        process = subprocess.Popen(
            command,
            cwd=repository,
            env=safe_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            shell=False,
        )
        try:
            stdout, _stderr = process.communicate(timeout=_COMMAND_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise SafeCheckoutError("Git safe checkout command timed out")
    except OSError as exc:
        raise SafeCheckoutError("Git safe checkout command failed") from exc
    if process.returncode != 0:
        raise SafeCheckoutError("Git safe checkout command was rejected")
    return stdout if capture else b""


def materialize_without_filters(
    repository: str | Path,
    git_executable: str | Path,
    *,
    environment: Mapping[str, str],
) -> None:
    """Populate a no-checkout clone without invoking configured filters/hooks."""
    root = Path(repository)
    git = Path(git_executable)
    try:
        root_info = root.lstat()
        git_dir = root / ".git"
        git_info = git_dir.lstat()
        config = git_dir / "config"
        config_info = config.lstat()
        executable_info = git.lstat()
    except OSError as exc:
        raise SafeCheckoutError("clone runtime or repository metadata is unavailable") from exc
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or not stat.S_ISDIR(git_info.st_mode)
        or not stat.S_ISREG(config_info.st_mode)
        or stat.S_ISLNK(config_info.st_mode)
        or config_info.st_size > _MAX_CONFIG_BYTES
        or not stat.S_ISREG(executable_info.st_mode)
        or not os.access(git, os.X_OK)
    ):
        raise SafeCheckoutError("clone metadata or Git executable failed validation")

    raw_config = _run(
        str(git), root, ["config", "--local", "--null", "--list"],
        environment=environment, capture=True,
    )
    if len(raw_config) > _MAX_CONFIG_BYTES:
        raise SafeCheckoutError("clone configuration exceeds the safety limit")
    overrides: list[str] = []
    for record in raw_config.split(b"\0"):
        if not record:
            continue
        key, separator, _value = record.partition(b"\n")
        if not separator:
            raise SafeCheckoutError("clone configuration could not be parsed safely")
        try:
            normalized_key = key.decode("ascii")
        except UnicodeDecodeError as exc:
            raise SafeCheckoutError("clone configuration contains an unsupported key") from exc
        match = _FILTER_KEY.fullmatch(normalized_key)
        if match:
            driver = match.group(1)
            # Git's config parser has accepted this key, and the strict driver
            # token prevents an unexpected config option from being injected.
            overrides.extend((
                "-c", f"filter.{driver}.smudge=",
                "-c", f"filter.{driver}.process=",
                "-c", f"filter.{driver}.required=false",
            ))
        elif normalized_key.lower().startswith("filter.") and normalized_key.lower().endswith((".smudge", ".process")):
            raise SafeCheckoutError("clone configuration contains an unsupported filter name")

    common = [
        "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "core.attributesFile=/dev/null",
        *overrides,
    ]
    _run(str(git), root, [*common, "read-tree", "HEAD"], environment=environment)
    _run(
        str(git), root,
        [*common, "checkout-index", "--all", "--force"],
        environment=environment,
    )
    _reject_filter_attributes(root)
