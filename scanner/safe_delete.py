"""Conservative operation-scoped recursive deletion on Linux."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class TreeIdentity:
    device: int
    inode: int
    parent_device: int
    parent_inode: int
    mount_id: int


def _mount_id(fd: int) -> int:
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
            for line in stream:
                if line.startswith("mnt_id:"):
                    return int(line.split(":", 1)[1].strip())
    except (OSError, ValueError):
        pass
    raise OSError("cannot verify mount boundary")


def capture_tree_identity(path: str | Path) -> TreeIdentity:
    """Capture a real directory and its parent identity for later deletion."""
    target = Path(path)
    if not target.is_absolute() or target == Path("/") or target.name in {"", ".", ".."}:
        raise OSError("deletion target is not a safe absolute child path")
    parent = target.parent.stat(follow_symlinks=False)
    info = target.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise OSError("deletion target is not a real directory")
    if info.st_dev != parent.st_dev:
        raise OSError("deletion target is a mount point")
    parent_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise OSError("deletion target changed during identity capture")
            return TreeIdentity(
                info.st_dev, info.st_ino, parent.st_dev, parent.st_ino, _mount_id(fd),
            )
        finally:
            os.close(fd)
    finally:
        os.close(parent_fd)


def _remove_contents(fd: int, identity: TreeIdentity) -> None:
    for name in os.listdir(fd):
        if name in {".", ".."} or "/" in name or "\x00" in name:
            raise OSError("directory entry name is invalid")
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                opened = os.fstat(child)
                if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                    raise OSError("directory entry changed during deletion")
                if opened.st_dev != identity.device or _mount_id(child) != identity.mount_id:
                    raise OSError("deletion would cross a filesystem mount")
                _remove_contents(child, identity)
            finally:
                os.close(child)
            current = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
                raise OSError("directory entry was replaced during deletion")
            os.rmdir(name, dir_fd=fd)
        else:
            os.unlink(name, dir_fd=fd)


def _validate_contents(fd: int, identity: TreeIdentity) -> None:
    """Preflight the whole tree before the first irreversible unlink."""
    for name in os.listdir(fd):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode):
            continue
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            opened = os.fstat(child)
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise OSError("directory entry changed during deletion preflight")
            if opened.st_dev != identity.device or _mount_id(child) != identity.mount_id:
                raise OSError("deletion would cross a filesystem mount")
            _validate_contents(child, identity)
        finally:
            os.close(child)


def safe_remove_tree(path: str | Path, expected: TreeIdentity) -> bool:
    """Delete a captured directory tree without following links or mounts."""
    target = Path(path)
    try:
        parent = target.parent.stat(follow_symlinks=False)
        if (parent.st_dev, parent.st_ino) != (expected.parent_device, expected.parent_inode):
            return False
        parent_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            parent_opened = os.fstat(parent_fd)
            if (parent_opened.st_dev, parent_opened.st_ino) != (expected.parent_device, expected.parent_inode):
                return False
            root_fd = os.open(target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                root = os.fstat(root_fd)
                if (root.st_dev, root.st_ino) != (expected.device, expected.inode):
                    return False
                if root.st_dev != parent_opened.st_dev or _mount_id(root_fd) != expected.mount_id:
                    return False
                _validate_contents(root_fd, expected)
                _remove_contents(root_fd, expected)
            finally:
                os.close(root_fd)
            current = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            if (current.st_dev, current.st_ino) != (expected.device, expected.inode):
                return False
            os.rmdir(target.name, dir_fd=parent_fd)
            return True
        finally:
            os.close(parent_fd)
    except OSError:
        return False


def tree_manifest(path: str | Path, expected: TreeIdentity, *, limit: int = 10_000) -> list[str]:
    """List every absolute entry that the captured tree removal would unlink."""
    target = Path(path)
    entries: list[str] = []
    parent_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parent_info = os.fstat(parent_fd)
        if (parent_info.st_dev, parent_info.st_ino) != (expected.parent_device, expected.parent_inode):
            raise OSError("destination parent changed")
        root_fd = os.open(target.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
        try:
            root_info = os.fstat(root_fd)
            if (root_info.st_dev, root_info.st_ino) != (expected.device, expected.inode) or _mount_id(root_fd) != expected.mount_id:
                raise OSError("destination identity changed")
            entries.append(str(target))

            def visit(fd: int, parent: Path) -> None:
                for name in os.listdir(fd):
                    info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    child_path = parent / name
                    entries.append(str(child_path))
                    if len(entries) > limit:
                        raise OSError("deletion path list exceeds the safe display limit")
                    if stat.S_ISDIR(info.st_mode):
                        child_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                        try:
                            opened = os.fstat(child_fd)
                            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                                raise OSError("directory changed while listing deletion paths")
                            if opened.st_dev != expected.device or _mount_id(child_fd) != expected.mount_id:
                                raise OSError("deletion path crosses a mount")
                            visit(child_fd, child_path)
                        finally:
                            os.close(child_fd)

            visit(root_fd, target)
        finally:
            os.close(root_fd)
    finally:
        os.close(parent_fd)
    return entries
