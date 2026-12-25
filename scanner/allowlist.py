"""Root-owned hash allowlist storage and auditable administrative updates.

The allowlist records reviewed exceptions. It does not suppress confirmed
ClamAV detections or override incomplete scans.
"""

from __future__ import annotations

import json
import os
import re
import pwd
import stat
import shlex
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_ALLOWLIST = Path("/etc/linuxsecmonitor/allowlist.json")
DEFAULT_AUDIT_LOG = Path("/var/log/linuxsecmonitor/allowlist.log")
_HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")
MAX_ALLOWLIST_BYTES = 64 * 1024


class AllowlistError(ValueError):
    pass


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise AllowlistError("allowlist contains a duplicate JSON key")
        result[key] = value
    return result


def load_hashes(
    allowlist_path: str | Path = DEFAULT_ALLOWLIST,
    *,
    require_root_owned: bool = True,
) -> frozenset[str]:
    """Load protected hashes for read-only scan decisions.

    Missing storage means no entries. Corrupt, oversized, writable, or
    untrusted storage raises instead of silently granting an exception.
    """
    target = Path(allowlist_path)
    try:
        info = target.lstat()
    except FileNotFoundError:
        return frozenset()
    except OSError as exc:
        raise AllowlistError("allowlist cannot be inspected safely") from exc
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_size <= 0
        or info.st_size > MAX_ALLOWLIST_BYTES
        or info.st_mode & 0o022
        or (require_root_owned and info.st_uid != 0)
    ):
        raise AllowlistError("allowlist must be a bounded, protected regular file")
    if require_root_owned:
        for parent in (target.parent, *target.parent.parents):
            try:
                parent_info = parent.lstat()
            except OSError as exc:
                raise AllowlistError("allowlist parent directory cannot be inspected") from exc
            if (
                not stat.S_ISDIR(parent_info.st_mode)
                or parent_info.st_uid != 0
                or parent_info.st_mode & 0o022
            ):
                raise AllowlistError("allowlist parent directories must be root-owned and protected")
    try:
        descriptor = os.open(
            target,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
        )
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if (
                (opened.st_dev, opened.st_ino, opened.st_uid, stat.S_IMODE(opened.st_mode))
                != (info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode))
            ):
                raise AllowlistError("allowlist changed before it could be opened")
            raw = handle.read(MAX_ALLOWLIST_BYTES + 1)
            after = os.fstat(handle.fileno())
    except AllowlistError:
        raise
    except OSError as exc:
        raise AllowlistError("allowlist cannot be read safely") from exc
    if len(raw) > MAX_ALLOWLIST_BYTES or (
        info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns
    ) != (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
    ):
        raise AllowlistError("allowlist changed while being read or exceeds its size limit")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_pairs)
    except AllowlistError:
        raise
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise AllowlistError("allowlist is not valid bounded UTF-8 JSON") from exc
    if not isinstance(document, dict) or set(document) != {"hashes", "paths", "reasons"}:
        raise AllowlistError("allowlist format is invalid")
    hashes, paths, reasons = document["hashes"], document["paths"], document["reasons"]
    if (
        not isinstance(hashes, list)
        or len(hashes) > 10_000
        or any(not isinstance(value, str) or not _HASH.fullmatch(value) for value in hashes)
        or not isinstance(paths, list)
        or any(not isinstance(value, str) for value in paths)
        or not isinstance(reasons, list)
        or len(hashes) != len(reasons)
        or any(not isinstance(value, str) or not value.strip() for value in reasons)
    ):
        raise AllowlistError("allowlist entries are malformed or inconsistent")
    # Duplicate hashes grant no extra authority; collapse them safely.
    return frozenset(hashes)


def contains_hash(digest: str, *, allowlist_path: str | Path = DEFAULT_ALLOWLIST) -> bool:
    """Return whether a validated digest is present in protected storage."""
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        return False
    return digest in load_hashes(allowlist_path)


def remember_command(digest: str) -> str:
    """Build the separate administrator command for a reviewed content hash."""
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        raise AllowlistError("hash is not a valid SHA-256 allowlist token")
    return (
        "sudo linuxsecmonitor allowlist add "
        f"{digest} --reason {shlex.quote('reviewed LinuxSecMonitor heuristic finding')}"
    )


def add_hash(
    digest: str,
    reason: str,
    *,
    allowlist_path: str | Path = DEFAULT_ALLOWLIST,
    audit_path: str | Path = DEFAULT_AUDIT_LOG,
    uid: int | None = None,
) -> None:
    """Add one validated hash and append its audit record atomically."""
    actual_uid = os.geteuid() if uid is None else uid
    if actual_uid != 0:
        raise AllowlistError("allowlist changes require root privileges")
    if not isinstance(digest, str) or not _HASH.fullmatch(digest):
        raise AllowlistError("hash must be sha256 followed by 64 lowercase hexadecimal characters")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 500:
        raise AllowlistError("a short non-empty reason is required")
    if any(ord(char) < 32 or ord(char) == 127 for char in reason):
        raise AllowlistError("reason contains terminal control characters")

    target = Path(allowlist_path)
    audit = Path(audit_path)
    for parent in (target.parent, audit.parent):
        # Check every path component without following symlinks. The normal
        # absolute defaults live below root-controlled directories, and a
        # symlinked parent would otherwise redirect a privileged write.
        for component in (parent, *parent.parents):
            try:
                info = component.lstat()
            except OSError as exc:
                raise AllowlistError("allowlist and audit directories must be root-owned and protected") from exc
            if (
                not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
                or info.st_mode & 0o022
            ):
                raise AllowlistError("allowlist and audit directories must be root-owned and protected")
    hashes: list[str] = []
    paths: list[str] = []
    reasons: list[str] = []
    try:
        info = target.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise AllowlistError("allowlist must be a protected root-owned regular file")
        descriptor = os.open(target, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        with os.fdopen(descriptor, "rb") as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise AllowlistError("allowlist changed before it could be read")
            raw_bytes = handle.read(65537)
            after = os.fstat(handle.fileno())
        if len(raw_bytes) > 65536 or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
            raise AllowlistError("allowlist changed or exceeds the size limit")
        current = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(current, dict) or set(current) != {"hashes", "paths", "reasons"}:
            raise AllowlistError("allowlist format is invalid")
        hashes = current["hashes"]
        paths = current["paths"]
        reasons = current["reasons"]
        if not isinstance(hashes, list) or not isinstance(reasons, list) or not isinstance(paths, list):
            raise AllowlistError("allowlist fields are invalid")
        if len(hashes) != len(reasons) or any(not isinstance(item, str) or not _HASH.fullmatch(item) for item in hashes):
            raise AllowlistError("allowlist entries are inconsistent")
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise AllowlistError("allowlist could not be read safely") from exc

    if digest not in hashes:
        hashes.append(digest)
        reasons.append(reason.strip())
    document = {"hashes": hashes, "paths": paths, "reasons": reasons}

    # Open and validate the audit log before changing the active allowlist.
    # The append is a write-ahead audit event: if the subsequent atomic JSON
    # replacement fails, the record documents a requested exception without
    # granting it. The reverse order could grant a hash with no audit trail.
    try:
        audit_info = audit.lstat()
        if (
            not stat.S_ISREG(audit_info.st_mode) or audit_info.st_uid != 0
            or audit_info.st_mode & 0o077
        ):
            raise AllowlistError("audit log must be a protected root-owned regular file")
    except FileNotFoundError:
        audit_info = None
    try:
        audit_flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        audit_flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        audit_fd = os.open(audit, audit_flags, 0o600)
        opened_audit = os.fstat(audit_fd)
        if (
            not stat.S_ISREG(opened_audit.st_mode) or opened_audit.st_uid != 0
            or opened_audit.st_mode & 0o077
            or (audit_info is not None and (opened_audit.st_dev, opened_audit.st_ino) != (audit_info.st_dev, audit_info.st_ino))
        ):
            os.close(audit_fd)
            raise AllowlistError("audit log changed or is not a protected root-owned regular file")
        stamp = datetime.now(timezone.utc).isoformat()
        actor = os.environ.get("SUDO_USER", "")
        if not actor or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", actor):
            actor = pwd.getpwuid(os.getuid()).pw_name
        record = json.dumps({
            "who": actor, "when": stamp, "hash": digest,
            "reason": reason.strip(), "action": "allowlist_add_requested",
        }) + "\n"
        with os.fdopen(audit_fd, "a", encoding="utf-8") as handle:
            handle.write(record)
            handle.flush()
            os.fsync(handle.fileno())
    except AllowlistError:
        raise
    except (OSError, UnicodeError) as exc:
        raise AllowlistError("allowlist audit log could not be safely updated") from exc

    temp_fd, temp_name = tempfile.mkstemp(prefix=".allowlist-", dir=target.parent)
    try:
        # Scanner processes run as ordinary users (including _apt) and need
        # read-only access; root ownership and the protected parent directory
        # prevent them from changing this file.
        os.fchmod(temp_fd, 0o644)
        with os.fdopen(temp_fd, "w", encoding="utf-8") as handle:
            json.dump(document, handle, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
        directory_fd = os.open(target.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except OSError as exc:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise AllowlistError("allowlist update failed") from exc
