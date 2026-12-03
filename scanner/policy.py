"""Root-controlled headless policy for exact-content pre-approval.

Policy hashes may authorize only a complete, clean assessment when no real
terminal exists. They never override malware detections, scanner failures,
or incomplete coverage.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

DEFAULT_POLICY_PATH = Path("/etc/linuxsecmonitor/policy.json")
MAX_POLICY_BYTES = 64 * 1024
_HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")


class PolicyError(ValueError):
    """Policy is malformed or is not protected against ordinary-user edits."""


@dataclass(frozen=True)
class HeadlessPolicy:
    mode: str = "fail-closed"
    auto_allow_hashes: frozenset[str] = frozenset()
    json_output: bool = True
    configured: bool = False

    def approves(
        self,
        content_hash: str,
        *,
        coverage_complete: bool,
        malware_detected: bool,
        scanner_error: bool,
    ) -> bool:
        """Pre-approve an exact hash only after a complete clean assessment."""
        return (
            self.configured
            and self.mode == "fail-closed"
            and coverage_complete is True
            and malware_detected is False
            and scanner_error is False
            and isinstance(content_hash, str)
            and content_hash in self.auto_allow_hashes
        )


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyError("policy contains a duplicate JSON key")
        result[key] = value
    return result


def load_policy(
    path: str | Path = DEFAULT_POLICY_PATH,
    *,
    require_root_owned: bool = True,
) -> HeadlessPolicy:
    """Read strict bounded policy; missing policy means interactive-only."""
    candidate = Path(path)
    try:
        info = candidate.lstat()
    except FileNotFoundError:
        return HeadlessPolicy()
    except OSError as exc:
        raise PolicyError("policy file cannot be inspected") from exc
    if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise PolicyError("policy path must be a regular non-symlink file")
    if info.st_size <= 0 or info.st_size > MAX_POLICY_BYTES:
        raise PolicyError("policy file is empty or exceeds the size limit")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PolicyError("policy file is writable by group or other users")
    if require_root_owned and info.st_uid != 0:
        raise PolicyError("policy file must be root-owned")
    if require_root_owned:
        for parent in (candidate.parent, *candidate.parent.parents):
            try:
                parent_info = parent.stat()
            except OSError as exc:
                raise PolicyError("policy parent directory cannot be inspected") from exc
            if (
                not stat.S_ISDIR(parent_info.st_mode)
                or parent_info.st_uid != 0
                or parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            ):
                raise PolicyError("policy parent directories must be root-owned and protected")
    try:
        descriptor = os.open(
            candidate,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if (info.st_dev, info.st_ino) != (opened.st_dev, opened.st_ino):
                raise PolicyError("policy changed before it could be opened")
            raw = handle.read(MAX_POLICY_BYTES + 1)
            after = os.fstat(handle.fileno())
        if len(raw) > MAX_POLICY_BYTES:
            raise PolicyError("policy file exceeds the size limit")
    except PolicyError:
        raise
    except OSError as exc:
        raise PolicyError("policy file cannot be read") from exc
    if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
    ):
        raise PolicyError("policy changed while it was being read")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except PolicyError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise PolicyError("policy is not valid bounded UTF-8 JSON") from exc
    if not isinstance(document, dict) or set(document) - {"mode", "auto_allow_hashes", "json_output"}:
        raise PolicyError("policy must be an object with only supported fields")
    mode = document.get("mode", "fail-closed")
    hashes = document.get("auto_allow_hashes", [])
    json_output = document.get("json_output", True)
    if mode != "fail-closed":
        raise PolicyError("only fail-closed policy mode is supported")
    if not isinstance(hashes, list) or len(hashes) > 10_000:
        raise PolicyError("auto_allow_hashes must be a bounded array")
    if any(not isinstance(value, str) or not _HASH.fullmatch(value) for value in hashes):
        raise PolicyError("every auto-allow entry must be a lowercase sha256 digest")
    if len(set(hashes)) != len(hashes):
        raise PolicyError("auto_allow_hashes contains duplicate hashes")
    if not isinstance(json_output, bool):
        raise PolicyError("json_output must be a boolean")
    return HeadlessPolicy(mode, frozenset(hashes), json_output, True)


def hash_token(digest: str) -> str:
    """Convert a bare SHA-256 hexadecimal digest to the policy token format."""
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("digest must be 64 lowercase hexadecimal characters")
    return f"sha256:{digest}"
