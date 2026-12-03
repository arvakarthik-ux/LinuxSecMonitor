"""Owner-isolated, content-addressed cache for complete package scans."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from typing import Callable

DEFAULT_CACHE_DIR = Path("/var/cache/linuxsecmonitor")
DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60
MAX_ENTRY_BYTES = 2 * 1024 * 1024
_SHA = re.compile(r"[0-9a-f]{64}\Z")


class ContentCacheError(OSError):
    pass


class ContentScanCache:
    """Cache complete ClamAV package assessments in per-UID subdirectories.

    The shared parent must be root-owned mode 1777. Sticky-bit semantics let
    each service account create only its own private mode-0700 namespace.
    Cache content is never authoritative without a matching content and engine
    key and is revalidated by the APT hook before use.
    """

    def __init__(
        self,
        base_dir: str | Path = DEFAULT_CACHE_DIR,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        uid: int | None = None,
        clock: Callable[[], float] = time.time,
        require_root_owned: bool = True,
    ) -> None:
        self.base = Path(base_dir)
        self.uid = os.geteuid() if uid is None else uid
        self.ttl = ttl_seconds
        self.clock = clock
        if ttl_seconds <= 0:
            raise ValueError("cache TTL must be positive")
        try:
            base_info = self.base.lstat()
        except OSError as exc:
            raise ContentCacheError("cache parent is unavailable") from exc
        owner = 0 if require_root_owned else self.uid
        if (
            not stat.S_ISDIR(base_info.st_mode)
            or stat.S_ISLNK(base_info.st_mode)
            or base_info.st_uid != owner
            or stat.S_IMODE(base_info.st_mode) != 0o1777
        ):
            raise ContentCacheError("cache parent must be a protected sticky root-owned directory")
        self.owner_dir = self.base / str(self.uid)
        try:
            self.owner_dir.mkdir(mode=0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ContentCacheError("owner cache directory cannot be created") from exc
        owner_info = self.owner_dir.lstat()
        if (
            not stat.S_ISDIR(owner_info.st_mode)
            or stat.S_ISLNK(owner_info.st_mode)
            or owner_info.st_uid != self.uid
            or stat.S_IMODE(owner_info.st_mode) != 0o700
        ):
            raise ContentCacheError("owner cache directory has unsafe ownership or mode")

    def _entry_path(self, digest: str, engine_key: str) -> Path:
        if not _SHA.fullmatch(digest) or not _SHA.fullmatch(engine_key):
            raise ValueError("cache keys must be lowercase SHA-256 digests")
        return self.owner_dir / f"{digest}-{engine_key}.json"

    def get(self, digest: str, engine_key: str) -> dict[str, object] | None:
        result = self._get_result(digest, engine_key)
        if result is None or result.get("status") not in {"detected", "no_detection"}:
            return None
        return result

    def get_complete_report(self, digest: str, engine_key: str) -> dict[str, object] | None:
        """Return a complete repository report bound to its content digest."""
        result = self._get_result(digest, engine_key)
        if (
            result is None
            or result.get("coverage_complete") is not True
            or result.get("repository_content_hash") != digest
            or result.get("repository_changed_during_scan") is True
            or not isinstance(result.get("scanner_status"), dict)
        ):
            return None
        return result

    def _get_result(self, digest: str, engine_key: str) -> dict[str, object] | None:
        path = self._entry_path(digest, engine_key)
        try:
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or stat.S_ISLNK(info.st_mode)
                or info.st_uid != self.uid
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_size <= 0
                or info.st_size > MAX_ENTRY_BYTES
            ):
                return None
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
            with os.fdopen(descriptor, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    return None
                raw = handle.read(MAX_ENTRY_BYTES + 1)
                after = os.fstat(handle.fileno())
            if len(raw) > MAX_ENTRY_BYTES or (after.st_dev, after.st_ino, after.st_mtime_ns) != (info.st_dev, info.st_ino, info.st_mtime_ns):
                return None
            entry = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError, RecursionError):
            return None
        if not isinstance(entry, dict) or set(entry) != {"digest", "engine_key", "created", "result"}:
            return None
        created = entry.get("created")
        result = entry.get("result")
        if (
            entry.get("digest") != digest
            or entry.get("engine_key") != engine_key
            or type(created) not in {int, float}
            or created > self.clock() + 60
            or self.clock() - created > self.ttl
            or not isinstance(result, dict)
            or result.get("coverage_complete") is not True
            or result.get("error")
        ):
            return None
        return result

    def set(self, digest: str, engine_key: str, result: dict[str, object]) -> None:
        if (
            result.get("coverage_complete") is not True
            or result.get("status") not in {"detected", "no_detection"}
            or result.get("error")
        ):
            return
        self._set_result(digest, engine_key, result)

    def set_complete_report(
        self, digest: str, engine_key: str, result: dict[str, object],
    ) -> None:
        """Store only a complete report whose embedded hash matches its key."""
        if (
            result.get("coverage_complete") is not True
            or result.get("repository_content_hash") != digest
            or result.get("repository_changed_during_scan") is True
            or not isinstance(result.get("scanner_status"), dict)
            or result.get("error")
        ):
            return
        self._set_result(digest, engine_key, result)

    def _set_result(
        self, digest: str, engine_key: str, result: dict[str, object],
    ) -> None:
        path = self._entry_path(digest, engine_key)
        payload = json.dumps({
            "digest": digest,
            "engine_key": engine_key,
            "created": self.clock(),
            "result": result,
        }, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(payload) > MAX_ENTRY_BYTES:
            return
        descriptor, name = tempfile.mkstemp(prefix=".scan-", dir=self.owner_dir)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, path)
            directory_fd = os.open(self.owner_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            try:
                os.unlink(name)
            except OSError:
                pass
            raise ContentCacheError("scan cache entry could not be written") from exc

    def health(self) -> dict[str, object]:
        try:
            info = self.owner_dir.lstat()
            entries = sum(1 for item in self.owner_dir.iterdir() if item.is_file() and not item.is_symlink())
            return {"status": "healthy", "owner_uid": self.uid, "entries": entries, "mode": stat.S_IMODE(info.st_mode)}
        except OSError:
            return {"status": "error", "owner_uid": self.uid, "entries": None}


def inspect_cache_health(
    base_dir: str | Path = DEFAULT_CACHE_DIR, *, uid: int | None = None,
) -> dict[str, object]:
    """Inspect cache ownership and modes without creating or changing files."""
    actual_uid = os.geteuid() if uid is None else uid
    base = Path(base_dir)
    try:
        base_info = base.lstat()
    except FileNotFoundError:
        return {"status": "missing", "entries": None}
    except OSError:
        return {"status": "error", "entries": None}
    if (
        not stat.S_ISDIR(base_info.st_mode)
        or stat.S_ISLNK(base_info.st_mode)
        or base_info.st_uid != 0
        or stat.S_IMODE(base_info.st_mode) != 0o1777
    ):
        return {"status": "unsafe", "entries": None}
    owner_dir = base / str(actual_uid)
    try:
        owner_info = owner_dir.lstat()
    except FileNotFoundError:
        return {"status": "not_initialized", "owner_uid": actual_uid, "entries": 0}
    except OSError:
        return {"status": "error", "owner_uid": actual_uid, "entries": None}
    if (
        not stat.S_ISDIR(owner_info.st_mode)
        or stat.S_ISLNK(owner_info.st_mode)
        or owner_info.st_uid != actual_uid
        or stat.S_IMODE(owner_info.st_mode) != 0o700
    ):
        return {"status": "unsafe", "owner_uid": actual_uid, "entries": None}
    try:
        count = 0
        for entry in owner_dir.iterdir():
            info = entry.lstat()
            if stat.S_ISREG(info.st_mode) and info.st_uid == actual_uid and stat.S_IMODE(info.st_mode) == 0o600:
                count += 1
        return {"status": "healthy", "owner_uid": actual_uid, "entries": count, "mode": 0o700}
    except OSError:
        return {"status": "error", "owner_uid": actual_uid, "entries": None}
