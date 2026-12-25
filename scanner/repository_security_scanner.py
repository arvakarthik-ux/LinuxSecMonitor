"""Bounded static review of repository files without executing their contents.

Findings are heuristic review leads, not malware or safety verdicts. The
scanner reads regular files through no-follow directory descriptors on POSIX,
skips Git internals except the default local hooks directory, and never invokes
Git, a shell, a build tool, or a package manager.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILES = 50_000
MAX_DIRECTORIES = 10_000
MAX_DIRECTORY_ENTRIES = 20_000
MAX_DIRECTORY_DEPTH = 128
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SCAN_SECONDS = 20.0
READ_CHUNK_BYTES = 64 * 1024
MAX_GIT_CONFIG_BYTES = 1024 * 1024
MAX_SKIPPED_ENTRY_DETAILS = 100

_PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
_TOKEN_PATTERNS = (
    ("github-token-like-value", re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{25,})\b")),
    ("aws-access-key-id-like-value", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("slack-token-like-value", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
)
_RISKY_COMMAND_PATTERNS = (
    # Remote code execution via download and pipe to shell
    ("download-piped-to-shell", re.compile(rb"(?im)\b(?:curl|wget)\b[^\r\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b")),
    # Encoded command decoding (base64, powershell encodedcommand)
    # base64 decode must appear in a command position (start of line or after pipe/semicolon/ampersand)
    ("encoded-command-decoding", re.compile(rb"(?im)(?:^|[|;&])\s*base64\s+(?:--decode|-d)\b")),
    # Shell evaluation (eval, exec with shell)
    ("shell-evaluation", re.compile(rb"(?im)(?:\beval\s+\$\(|\beval\s+\"\$\(|\bexec\s*\(\s*['\"](?:sh|bash)\b)")),
    # Python dynamic execution (eval, exec, compile)
    ("python-dynamic-execution", re.compile(rb"(?im)(?:\beval\s*\(|\bexec\s*\(|(?<!re\.)\bcompile\s*\()[^)]*[\"'][^\"']*[\"'][^)]*\)")),
    # Nested shell execution (bash -c, sh -c, /bin/sh -c)
    ("nested-shell-execution", re.compile(rb"(?im)\b(?:ba|z|k|da)?sh\s+-c\s+")),
    # Remote execution via curl/wget with direct interpreter execution
    ("remote-code-execution", re.compile(rb"(?im)\b(?:curl|wget)\b[^\r\n]*\|\s*(?:python[23]?|perl|ruby|php|node|deno|bash|sh|zsh|fish)\b")),
    # Persistence: cron/crontab modifications
    ("persistence-cron", re.compile(rb"(?im)(?:crontab\s+(?:-e|-l|-r)|echo\s+[^|]*\|\s+crontab\s+-|\b(?:/etc/cron(?:\.d|daily|hourly|weekly|monthly)/|/var/spool/cron/))")),
    # Persistence: systemd service/timer creation
    ("persistence-systemd", re.compile(rb"(?im)(?:systemctl\s+(?:enable|start|daemon-reload)|/etc/systemd/system/|/lib/systemd/system/|\.service\s+\[Service\]|\.timer\s+\[Timer\])")),
    # Persistence: shell profile modifications
    ("persistence-shell-profile", re.compile(rb"(?im)(?:echo\s+[^|]*\|\s*tee\s+-a\s+(?:~?/?(?:\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile)|\$\{HOME\}/(?:\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile)))")),
    # Persistence: SSH authorized_keys modifications
    ("persistence-ssh-keys", re.compile(rb"(?im)(?:echo\s+[^|]*\|\s*tee\s+-a\s+(?:~?/?\.ssh/authorized_keys|\$\{HOME\}/\.ssh/authorized_keys)|ssh-copy-id)")),
    # Credential theft: SSH private keys
    ("credential-theft-ssh-keys", re.compile(rb"(?im)(?:cat|cp|scp|rsync)\b[^\r\n]*(?:~?/?\.ssh/(?:id_(?:rsa|dsa|ecdsa|ed25519)|known_hosts))")),
    # Credential theft: browser credentials
    ("credential-theft-browser", re.compile(rb"(?im)(?:sqlite3|cat|cp)\b[^\r\n]*(?:~?/?(?:\.mozilla|google-chrome|chromium|firefox|brave)/[^/]*(?:logins|signons|key4)\.db|Login\s*Data|Web\s*Data)")),
    # Credential theft: environment tokens/secrets
    ("credential-theft-env-secrets", re.compile(rb"(?im)\b(?:echo|printf|cat|env)\b[^\r\n]*(?:AWS|GITHUB|GITLAB|DOCKER|NPM|PYPI|HEROKU|AZURE|GCLOUD|KUBECONFIG|SSH|JWT|TOKEN|SECRET|PASSWORD|API_KEY)\b")),
    # Destructive behavior: recursive deletion
    ("destructive-recursive-deletion", re.compile(rb"(?im)\brm\s+-(?:r|R)(?:f|F)?\s+/")),
    # Destructive behavior: disk/device overwrite. Require command position and
    # a device target so prose and package names are not treated as execution.
    ("destructive-disk-overwrite", re.compile(
        rb"(?im)(?:^|[|;&]\s*|\$\(\s*|\(\s*)(?:sudo\s+)?(?:command\s+)?"
        rb"(?:/(?:usr/)?(?:s?bin)/)?(?:dd\s+(?:if|of)=/(?:dev|proc)/[^\s;|&]+|"
        rb"(?:mkfs(?:\.[A-Za-z0-9_-]+)?|fdisk|parted|shred|wipefs)\b"
        rb"[^\r\n;|&]{0,120}/dev/[^\s;|&]+)"
    )),
    # Obfuscation: base64 decode piped to a shell/interpreter for execution.
    # The interpreter must be the *target* of the decode pipeline; bare
    # interpreter names (python, node, ...) must not match on their own.
    ("obfuscation-base64-exec", re.compile(
        rb"(?im)base64\s+(?:--decode|-d)\s*\|\s*(?:python[23]?|perl|ruby|php|node|(?:ba|z|k|da)?sh)"
    )),
    # Obfuscation: encoded payloads (hex, octal, escaped)
    ("obfuscation-encoded-payload", re.compile(rb"(?im)(?:\\\\x[0-9a-f]{2}|\\\\u[0-9a-f]{4}|\\\\o[0-7]{3}){4,}")),
    # Supply-chain: suspicious install hooks (pip, npm, cargo, etc.)
    ("supply-chain-install-hooks", re.compile(rb"(?im)(?:pip\s+install|npm\s+install|yarn\s+add|cargo\s+add|composer\s+require|go\s+get)\b[^\r\n]*@")),
    # Supply-chain: remote dependency execution
    ("supply-chain-remote-dep", re.compile(rb"(?im)(?:git\+|https?://|ssh://)\S+(?:#|@)")),
    # Privileged commands: sudo with sensitive operations
    ("privileged-sensitive-command", re.compile(rb"(?im)(?:sudo\s+(?:cp|mv|chmod|chown|chgrp|mount|umount|iptables|ufw|firewall-cmd|systemctl|service|passwd|useradd|usermod|groupadd|groupmod))")),
)
_LIFECYCLE_KEYS = ("preinstall", "install", "postinstall", "prepare")
_EXECUTION_FILES = {"setup.py", "makefile", "dockerfile", "build.rs"}
_GIT_HOOK_NAMES = {
    "applypatch-msg", "commit-msg", "fsmonitor-watchman", "post-applypatch",
    "post-checkout", "post-commit", "post-merge", "post-receive",
    "post-rewrite", "post-update", "pre-applypatch", "pre-commit",
    "pre-merge-commit", "pre-push", "pre-rebase", "pre-receive",
    "prepare-commit-msg", "push-to-checkout", "reference-transaction", "update",
}
_PYTHON_CACHE_DIRECTORIES = {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
_PYTHON_BYTECODE_SUFFIXES = {".pyc", ".pyo"}
_URL_DEPENDENCY = re.compile(rb"(?im)^\s*(?:-e\s+|--editable\s+|[A-Za-z0-9_.-]+\s*@\s*)?(?:git\+|https?://|ssh://)\S+")


@dataclass(frozen=True)
class RepositorySecurityFinding:
    """One heuristic that a reviewer should inspect in context."""

    rule_id: str
    severity: str
    path: str
    evidence: str
    explanation: str
    line_number: int | None = None
    file_sha256: str | None = None
    start_byte: int | None = None
    end_byte: int | None = None
    start_line: int | None = None
    end_line: int | None = None
    context: str = "repository-file"

    def to_dict(self) -> dict[str, object]:
        result: dict[str, object] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "evidence": self.evidence,
            "explanation": self.explanation,
            "context": self.context,
        }
        if self.line_number is not None:
            result["line_number"] = self.line_number
        if self.file_sha256 is not None:
            result["file_sha256"] = self.file_sha256
        if self.start_byte is not None:
            result["start_byte"] = self.start_byte
        if self.end_byte is not None:
            result["end_byte"] = self.end_byte
        if self.start_line is not None:
            result["start_line"] = self.start_line
        if self.end_line is not None:
            result["end_line"] = self.end_line
        return result


@dataclass
class RepositorySecurityAssessment:
    """Result of bounded repository content review."""

    status: str
    repository_path: str
    files_inspected: int = 0
    bytes_inspected: int = 0
    findings: list[RepositorySecurityFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    coverage_complete: bool = False
    note: str = (
        "Static heuristics identify review leads only. They do not prove a repository "
        "malicious or safe; repository code was not executed."
    )
    include_generated: bool = False
    generated_paths_excluded: int = 0
    entries_skipped: int = 0
    skipped_entry_details: list[dict[str, str]] = field(default_factory=list)
    skipped_entry_details_omitted: int = 0

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "repository_path": self.repository_path,
            "files_inspected": self.files_inspected,
            "bytes_inspected": self.bytes_inspected,
            "findings": [finding.to_dict() for finding in self.findings],
            "errors": list(self.errors),
            "limitations": list(self.limitations),
            "coverage_complete": self.coverage_complete,
            "note": self.note,
            "include_generated": self.include_generated,
            "generated_paths_excluded": self.generated_paths_excluded,
            "entries_skipped": self.entries_skipped,
            "skipped_entry_details": [dict(item) for item in self.skipped_entry_details],
            "skipped_entry_details_omitted": self.skipped_entry_details_omitted,
        }


def _supports_safe_walk() -> bool:
    return (
        os.name == "posix"
        and hasattr(os, "O_NOFOLLOW")
        and hasattr(os, "O_DIRECTORY")
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.scandir in os.supports_fd
    )


def _same_file_metadata(before: os.stat_result, after: os.stat_result) -> bool:
    """Return whether two file snapshots describe unchanged relevant metadata.

    Comparing mode and ownership explicitly catches changes such as ``chmod``
    even on filesystems where two rapid updates can share a ctime timestamp.
    """
    return (
        before.st_dev == after.st_dev
        and before.st_ino == after.st_ino
        and before.st_mode == after.st_mode
        and before.st_uid == after.st_uid
        and before.st_gid == after.st_gid
        and before.st_size == after.st_size
        and getattr(before, "st_mtime_ns", None) == getattr(after, "st_mtime_ns", None)
        and getattr(before, "st_ctime_ns", None) == getattr(after, "st_ctime_ns", None)
    )


def _add_once(items: list[str], message: str) -> None:
    """Add a coverage limitation once even when many excluded paths match."""
    if message not in items:
        items.append(message)


def _line_number(data: bytes, offset: int) -> int:
    """Return a one-based source line for a byte offset."""
    return data.count(b"\n", 0, offset) + 1


def _is_shell_script(path: str, data: bytes) -> bool:
    """Identify likely shell scripts without treating other file types as shell."""
    if Path(path).suffix.casefold() in {".sh", ".bash", ".zsh", ".ksh"}:
        return True

    first_line = data.splitlines()[0] if data.splitlines() else b""
    if not first_line.startswith(b"#!"):
        return False

    # Support direct interpreters (#!/bin/bash) and env-based shebangs
    # (#!/usr/bin/env bash) without classifying arbitrary text files as shell.
    return re.search(
        rb"(?:^|[/\s])(?:ba|z|k|da)?sh(?:\s|$)",
        first_line.lower(),
    ) is not None


def _mask_shell_comment_only_lines(path: str, data: bytes) -> bytes:
    """Mask comment-only lines in likely shell scripts, preserving line numbers.

    This deliberately does not attempt to parse inline comments, quotes,
    here-documents, or shell syntax. It only avoids treating a whole line whose
    first non-whitespace byte is ``#`` as a command.
    """
    if not _is_shell_script(path, data):
        return data

    masked_lines: list[bytes] = []
    for line in data.splitlines(keepends=True):
        has_newline = line.endswith(b"\n")
        body = line[:-1] if has_newline else line
        if body.endswith(b"\r"):
            body_without_cr = body[:-1]
            cr = b"\r"
        else:
            body_without_cr = body
            cr = b""

        if body_without_cr.lstrip().startswith(b"#"):
            # Keep byte length and newline positions stable for source offsets.
            masked = b" " * len(body_without_cr) + cr
            if has_newline:
                masked += b"\n"
            masked_lines.append(masked)
        else:
            masked_lines.append(line)

    return b"".join(masked_lines)


def _is_generated_python_cache(path: str, is_directory: bool) -> bool:
    """Identify Python bytecode and common Python tool-cache directories."""
    name = path.rsplit("/", 1)[-1].casefold()
    if is_directory:
        return name in _PYTHON_CACHE_DIRECTORIES
    return Path(name).suffix in _PYTHON_BYTECODE_SUFFIXES


def _git_hook_config_state(data: bytes) -> tuple[bool, bool, bool]:
    """Return local custom-hook-path, include, and malformed-config flags.

    This intentionally parses only enough Git config syntax to recognize the
    settings that can redirect hook lookup. It never resolves includes or
    expands paths; those cases are surfaced as coverage limitations.
    """
    hooks_path, has_include, malformed, _worktree_setting = _git_hook_config_details(data)
    return hooks_path, has_include, malformed


def _git_hook_config_details(data: bytes) -> tuple[bool, bool, bool, bool]:
    """Return relevant config flags, including worktree-config activation."""
    hooks_path, has_include, malformed, worktree_config, _categories = (
        _git_hook_config_analysis(data)
    )
    return hooks_path, has_include, malformed, worktree_config


def _git_hook_config_analysis(
    data: bytes,
) -> tuple[bool, bool, bool, bool, tuple[str, ...]]:
    """Parse supported config constructs and classify unsupported syntax safely."""
    section: bytes | None = None
    custom_hooks_path = False
    has_include = False
    malformed = False
    worktree_config_setting = False
    syntax_categories: set[str] = set()
    section_pattern = re.compile(rb'^\[\s*([A-Za-z][A-Za-z0-9.-]*)\s*\]$')
    subsection_pattern = re.compile(
        rb'^\[\s*([A-Za-z][A-Za-z0-9.-]*)\s+"(?:[^"\\\r\n\x00]|\\[^\r\n\x00])*"\s*\]$'
    )
    include_if_pattern = re.compile(
        rb'^\[\s*includeIf\s+"[^"\\\r\n]*"\s*\]$', re.IGNORECASE,
    )
    for raw_line in data.splitlines():
        line = raw_line.strip()
        if not line or line.startswith((b"#", b";")):
            continue
        if line.startswith(b"["):
            include_match = include_if_pattern.fullmatch(line)
            match = section_pattern.fullmatch(line)
            subsection_match = subsection_pattern.fullmatch(line)
            if include_match is not None:
                section = b"includeif"
                has_include = True
            elif subsection_match is not None:
                section = subsection_match.group(1).lower()
                if section == b"includeif":
                    has_include = True
            elif match is None:
                malformed = True
                syntax_categories.add("unsupported_section_form")
                section = None
            else:
                section = match.group(1).lower()
            continue
        if section is None:
            malformed = True
            syntax_categories.add("unsupported_key_form")
            continue
        key, separator, value = line.partition(b"=")
        key = key.strip().lower()
        if not re.fullmatch(rb"[a-z][a-z0-9-]*", key):
            malformed = True
            syntax_categories.add("unsupported_key_form")
            continue
        if separator:
            value_categories: set[str] = set()
            if b'"' in value:
                value_categories.add("unsupported_value_quoting")
            if b"\\" in value:
                value_categories.add("unsupported_value_escape")
            if b"#" in value or b";" in value:
                value_categories.add("unsupported_comment_form")
            syntax_categories.update(value_categories)
        if separator and value_categories:
            # These constructs require fuller Git-config parsing; do not claim
            # coverage when the parser cannot resolve them.
            malformed = True
        if section == b"core" and key == b"hookspath":
            custom_hooks_path = True
        elif separator and section in {b"include", b"includeif"} and key == b"path":
            has_include = True
        elif section == b"extensions" and key == b"worktreeconfig":
            # Even false or malformed values are treated conservatively: the
            # corresponding worktree source must be established separately.
            worktree_config_setting = True
        elif not separator:
            # Other Git boolean keys can be valueless.
            continue
    return (
        custom_hooks_path, has_include, malformed, worktree_config_setting,
        tuple(sorted(syntax_categories)),
    )


def _trusted_root_owned(info: os.stat_result) -> bool:
    """Require trusted system configuration entries to be root-owned and non-writable."""
    return info.st_uid == 0 and stat.S_IMODE(info.st_mode) & 0o022 == 0


def _read_bounded_config_file(
    path: Path, *, require_root_owned: bool = False,
) -> bytes | None:
    """Read one regular config file through no-follow directory descriptors."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise OSError("configuration path is not a safe absolute path")

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        directory_flags |= os.O_CLOEXEC
    directory_fd = os.open("/", directory_flags)
    try:
        for component in path.parts[1:-1]:
            try:
                before = os.stat(component, dir_fd=directory_fd, follow_symlinks=False)
            except FileNotFoundError:
                return None
            if not stat.S_ISDIR(before.st_mode):
                raise OSError("configuration parent is not a real directory")
            if require_root_owned and not _trusted_root_owned(before):
                raise OSError("configuration parent is not trusted")
            next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
            opened = os.fstat(next_fd)
            if (before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino):
                os.close(next_fd)
                raise OSError("configuration parent changed during open")
            os.close(directory_fd)
            directory_fd = next_fd

        name = path.parts[-1]
        try:
            before_file = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(before_file.st_mode) or before_file.st_size > MAX_GIT_CONFIG_BYTES:
            raise OSError("configuration file is not a bounded regular file")
        if require_root_owned and not _trusted_root_owned(before_file):
            raise OSError("configuration file is not trusted")

        file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) \
            | getattr(os, "O_NONBLOCK", 0)
        file_fd = os.open(name, file_flags, dir_fd=directory_fd)
        try:
            opened_file = os.fstat(file_fd)
            chunks: list[bytes] = []
            size = 0
            while size <= MAX_GIT_CONFIG_BYTES:
                chunk = os.read(file_fd, min(READ_CHUNK_BYTES, MAX_GIT_CONFIG_BYTES + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            after_file = os.fstat(file_fd)
            named_file = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            if (
                size > MAX_GIT_CONFIG_BYTES
                or not _same_file_metadata(before_file, opened_file)
                or not _same_file_metadata(opened_file, after_file)
                or not _same_file_metadata(opened_file, named_file)
            ):
                raise OSError("configuration file changed or exceeded its limit")
            return b"".join(chunks)
        finally:
            os.close(file_fd)
    finally:
        os.close(directory_fd)


def _os_release_symlink_target(
    link_target: str, link_info: os.stat_result | None = None,
) -> Path:
    """Resolve only the documented Kali/Debian /etc/os-release link target."""
    if (
        link_target != "../usr/lib/os-release"
        or (link_info is not None and (
            not stat.S_ISLNK(link_info.st_mode) or link_info.st_uid != 0
        ))
    ):
        raise OSError("unsupported os-release symlink target")
    return Path("/usr/lib/os-release")


def _read_bounded_os_release() -> bytes | None:
    """Read os-release as a trusted regular file or its one fixed system link."""
    etc_fd = os.open(
        "/etc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        etc_info = os.fstat(etc_fd)
        if not _trusted_root_owned(etc_info):
            raise OSError("system configuration directory is not trusted")
        try:
            before = os.stat("os-release", dir_fd=etc_fd, follow_symlinks=False)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(before.st_mode):
            target = _os_release_symlink_target(
                os.readlink("os-release", dir_fd=etc_fd), before,
            )
            contents = _read_bounded_config_file(target, require_root_owned=True)
            after = os.stat("os-release", dir_fd=etc_fd, follow_symlinks=False)
            if (
                not _same_file_metadata(before, after)
                or os.readlink("os-release", dir_fd=etc_fd) != "../usr/lib/os-release"
            ):
                raise OSError("os-release symlink changed during read")
            return contents
        if not stat.S_ISREG(before.st_mode):
            raise OSError("os-release is not a regular file")
        return _read_bounded_config_file(
            Path("/etc/os-release"), require_root_owned=True,
        )
    finally:
        os.close(etc_fd)


def _scan_default_git_hooks(repository: Path) -> tuple[bool, str | None, list[dict[str, object]]]:
    """Review only the original repository's default hooks directory safely."""
    if not _supports_safe_walk():
        return False, None, []

    root_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    hasher = hashlib.sha256()
    findings: list[RepositorySecurityFinding] = []
    seen: set[tuple[str, str, int | None]] = set()
    started = time.monotonic()
    files_seen = directories_seen = bytes_seen = 0

    try:
        root_stat = repository.lstat()
        if not stat.S_ISDIR(root_stat.st_mode) or stat.S_ISLNK(root_stat.st_mode):
            return False, None, []
        root_fd = os.open(repository, root_flags)
    except OSError:
        return False, None, []

    try:
        opened_root = os.fstat(root_fd)
        if (opened_root.st_dev, opened_root.st_ino) != (root_stat.st_dev, root_stat.st_ino):
            return False, None, []
        try:
            git_stat = os.stat(".git", dir_fd=root_fd, follow_symlinks=False)
        except OSError:
            return False, None, []
        if not stat.S_ISDIR(git_stat.st_mode):
            return False, None, []
        git_fd = os.open(".git", directory_flags, dir_fd=root_fd)
        try:
            opened_git = os.fstat(git_fd)
            if (opened_git.st_dev, opened_git.st_ino) != (git_stat.st_dev, git_stat.st_ino):
                return False, None, []
            try:
                hooks_stat = os.stat("hooks", dir_fd=git_fd, follow_symlinks=False)
            except FileNotFoundError:
                try:
                    os.stat("hooks", dir_fd=git_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                except OSError:
                    return False, None, []
                else:
                    return False, None, []
                hasher.update(b"default-hooks-absent\0")
                return True, hasher.hexdigest(), []
            except OSError:
                return False, None, []
            if not stat.S_ISDIR(hooks_stat.st_mode):
                return False, None, []
            hooks_fd = os.open("hooks", directory_flags, dir_fd=git_fd)
            try:
                opened_hooks = os.fstat(hooks_fd)
                if (opened_hooks.st_dev, opened_hooks.st_ino) != (hooks_stat.st_dev, hooks_stat.st_ino):
                    return False, None, []

                def walk(directory_fd: int, relative: tuple[str, ...], depth: int) -> bool:
                    nonlocal files_seen, directories_seen, bytes_seen
                    if depth > MAX_DIRECTORY_DEPTH or time.monotonic() - started > MAX_SCAN_SECONDS:
                        return False
                    try:
                        before = os.fstat(directory_fd)
                        names = sorted(os.listdir(directory_fd))
                    except OSError:
                        return False
                    if len(names) > MAX_DIRECTORY_ENTRIES:
                        return False
                    directory_path = ".git/hooks/" + "/".join(relative)
                    hasher.update(b"directory\0" + directory_path.encode("utf-8", "surrogateescape") + b"\0")
                    hasher.update(str(before.st_mode & 0o7777).encode("ascii") + b"\0")
                    for name in names:
                        if time.monotonic() - started > MAX_SCAN_SECONDS:
                            return False
                        rel_parts = (*relative, name)
                        rel_path = ".git/hooks/" + "/".join(rel_parts)
                        try:
                            entry_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                        except OSError:
                            return False
                        hasher.update(rel_path.encode("utf-8", "surrogateescape") + b"\0")
                        hasher.update(str(entry_stat.st_mode & 0o7777).encode("ascii") + b"\0")
                        if stat.S_ISDIR(entry_stat.st_mode):
                            directories_seen += 1
                            if directories_seen > MAX_DIRECTORIES:
                                return False
                            child_fd = os.open(name, directory_flags, dir_fd=directory_fd)
                            try:
                                opened = os.fstat(child_fd)
                                if (opened.st_dev, opened.st_ino) != (entry_stat.st_dev, entry_stat.st_ino):
                                    return False
                                if not walk(child_fd, rel_parts, depth + 1):
                                    return False
                                after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                                if (after.st_dev, after.st_ino) != (opened.st_dev, opened.st_ino):
                                    return False
                            finally:
                                os.close(child_fd)
                            continue
                        files_seen += 1
                        if files_seen > MAX_FILES or not stat.S_ISREG(entry_stat.st_mode):
                            return False
                        if entry_stat.st_size < 0 or entry_stat.st_size > MAX_FILE_BYTES:
                            return False
                        if bytes_seen + entry_stat.st_size > MAX_TOTAL_BYTES:
                            return False
                        descriptor = os.open(name, file_flags, dir_fd=directory_fd)
                        try:
                            opened = os.fstat(descriptor)
                            chunks: list[bytes] = []
                            size = 0
                            while size <= MAX_FILE_BYTES:
                                chunk = os.read(descriptor, min(READ_CHUNK_BYTES, MAX_FILE_BYTES + 1 - size))
                                if not chunk:
                                    break
                                chunks.append(chunk)
                                size += len(chunk)
                            data = b"".join(chunks)
                            after = os.fstat(descriptor)
                            named = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                            if (
                                size > MAX_FILE_BYTES
                                or not _same_file_metadata(entry_stat, opened)
                                or not _same_file_metadata(opened, after)
                                or not _same_file_metadata(opened, named)
                            ):
                                return False
                            bytes_seen += size
                            hasher.update(data)
                            parse_error = _analyze_file(rel_path, data, findings, seen)
                            if parse_error:
                                return False
                            if (
                                Path(name).name in _GIT_HOOK_NAMES
                                and bool(opened.st_mode & 0o111)
                            ):
                                _finding(
                                    findings, seen, "active-git-hook", "medium", rel_path,
                                    "Executable file uses a standard Git hook name",
                                    "Git may execute this hook during matching operations. Review it before using Git with this repository; the scanner did not execute it.",
                                    file_sha256=hashlib.sha256(data).hexdigest(),
                                )
                        finally:
                            os.close(descriptor)
                    after_directory = os.fstat(directory_fd)
                    return _same_file_metadata(before, after_directory)

                hasher.update(b"default-hooks-present\0")
                if not walk(hooks_fd, (), 0):
                    return False, None, []
                after_hooks = os.fstat(hooks_fd)
                named_hooks = os.stat("hooks", dir_fd=git_fd, follow_symlinks=False)
                if not _same_file_metadata(opened_hooks, after_hooks) or not _same_file_metadata(opened_hooks, named_hooks):
                    return False, None, []
            finally:
                os.close(hooks_fd)
        finally:
            os.close(git_fd)
    except OSError:
        return False, None, []
    finally:
        os.close(root_fd)

    findings.sort(key=lambda item: (item.path, item.rule_id, item.line_number or 0))
    return True, hasher.hexdigest(), [item.to_dict() for item in findings]


def _system_git_config_path() -> Path | None:
    """Return the system Git config path only for identified supported distros."""
    if sys.platform != "linux":
        return None
    try:
        release_data = _read_bounded_os_release()
        if release_data is None:
            return None
        release_text = release_data.decode("utf-8")
    except Exception:
        return None

    distro_id: str | None = None
    for raw_line in release_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("ID="):
            if distro_id is not None:
                return None
            value = line[3:]
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                value = value[1:-1]
            if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
                return None
            distro_id = value.casefold()
        elif line.startswith("ID") and (len(line) == 2 or line[2].isspace()):
            # Do not accept ambiguous or malformed spellings of the ID field.
            return None

    if distro_id not in {"debian", "ubuntu", "kali"}:
        return None
    return Path("/etc/gitconfig")


def _assess_git_hook_config_coverage_with_reason_impl(
    repository: str | Path,
    *,
    argv: tuple[str, ...] | list[str] = (),
    environ: dict[str, str] | None = None,
    config_reader=None,
    hook_scanner=None,
) -> tuple[str, list[dict[str, object]], str | None, str, list[dict[str, str]]]:
    """Conservatively assess whether effective Git hook config was covered.

    ``complete`` is returned only when local, system, and global config
    sources were safely established and parsed, with no includes, worktree
    config, custom hooksPath, or relevant Git environment overrides.
    """
    reader = config_reader or _read_bounded_config_file
    scanner = hook_scanner or _scan_default_git_hooks
    environment = os.environ if environ is None else environ
    environment_snapshot = {
        key: value for key, value in environment.items()
        if key.startswith("GIT_CONFIG") or key in {"HOME", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE"}
    }

    def unavailable(
        reason: str, diagnostics: list[dict[str, str]] | None = None,
    ) -> tuple[str, list[dict[str, object]], str | None, str, list[dict[str, str]]]:
        return "unavailable", [], None, reason, diagnostics or []

    def incomplete(reason: str) -> tuple[str, list[dict[str, object]], str | None, str, list[dict[str, str]]]:
        return "incomplete", [], None, reason, []

    # Do not interpret a missing /etc/gitconfig as proof of absent system
    # configuration unless the host is an identified supported distro.
    if _system_git_config_path() is None:
        return unavailable("host_config_unavailable")

    command_config = _git_command_config_override(argv)
    if command_config == "unavailable":
        return unavailable("git_command_config_unavailable")
    if command_config == "incomplete":
        return incomplete("git_command_config_unresolved")

    unsupported_environment = {
        "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_DIR",
        "GIT_COMMON_DIR", "GIT_WORK_TREE",
    }
    if any(key in environment for key in unsupported_environment) or any(
        key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")) for key in environment
    ):
        return unavailable("git_environment_override")

    no_system = environment.get("GIT_CONFIG_NOSYSTEM", "").strip().lower()
    if no_system not in {"", "0", "false", "no", "off", "1", "true", "yes", "on"}:
        return unavailable("git_config_nosystem_invalid")

    try:
        root = Path(repository).expanduser().resolve(strict=False)
        local_config = reader(root / ".git" / "config")
        if local_config is None:
            return unavailable("local_config_unavailable")

        local_path = root / ".git" / "config"
        source_snapshots = [("repository-local", local_path, local_config)]
        if no_system not in {"1", "true", "yes", "on"}:
            system_path = _system_git_config_path()
            if system_path is None:
                return unavailable("system_config_unavailable")
            system_config = reader(system_path)
            source_snapshots.append(("system", system_path, system_config))

        home_value = environment.get("HOME") or str(Path.home())
        home = Path(home_value)
        if not home.is_absolute():
            return unavailable("git_home_unavailable")
        xdg_value = environment.get("XDG_CONFIG_HOME")
        xdg = Path(xdg_value) if xdg_value else home / ".config"
        if not xdg.is_absolute():
            return unavailable("git_xdg_config_unavailable")
        global_paths = (
            ("global-home", home / ".gitconfig"),
            ("global-xdg", xdg / "git" / "config"),
        )
        for label, global_path in global_paths:
            global_config = reader(global_path)
            source_snapshots.append((label, global_path, global_config))

        has_unresolved_source = False
        source_labels = {
            "repository-local": "local",
            "system": "system",
            "global-home": "home-global",
            "global-xdg": "XDG-global",
        }
        syntax_diagnostics: list[dict[str, str]] = []
        for source_name, _source_path, config_data in source_snapshots:
            if config_data is None:
                continue
            (hooks_path, has_include, malformed, worktree_config,
             syntax_categories) = _git_hook_config_analysis(config_data)
            if malformed:
                categories = syntax_categories or ("unsupported_syntax_unknown",)
                for category in categories:
                    syntax_diagnostics.append({
                        "source": source_labels[source_name],
                        "outcome": "unsupported_syntax",
                        "syntax_category": category,
                    })
            if worktree_config:
                syntax_diagnostics.append({
                    "source": source_labels[source_name],
                    "outcome": "worktree_config_present",
                    "syntax_category": "worktree_config_setting",
                })
            if hooks_path or has_include:
                has_unresolved_source = True
        if syntax_diagnostics:
            return unavailable("config_syntax_unsupported", syntax_diagnostics)
        if has_unresolved_source:
            return incomplete("hook_config_redirect_unresolved")

        # Review default hooks on the original repository; the normal scan
        # snapshot excludes .git and cannot prove that this directory was read.
        hooks_reviewed, hook_fingerprint, hook_findings = scanner(root)
        if hooks_reviewed is not True or not isinstance(hook_fingerprint, str):
            return incomplete("default_hook_review_incomplete")
        if any(reader(path) != contents for _label, path, contents in source_snapshots):
            return incomplete("config_changed_during_assessment")
        current_relevant_environment = {
            key: value for key, value in environment.items()
            if key.startswith("GIT_CONFIG") or key in {"HOME", "XDG_CONFIG_HOME", "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE"}
        }
        if current_relevant_environment != environment_snapshot:
            return incomplete("environment_changed_during_assessment")
        fingerprint = hashlib.sha256()
        for label, config_path, config_data in source_snapshots:
            fingerprint.update(label.encode("utf-8", "surrogateescape") + b"\0")
            fingerprint.update(str(config_path).encode("utf-8", "surrogateescape") + b"\0")
            if config_data is None:
                fingerprint.update(b"absent\0")
            else:
                fingerprint.update(b"present\0" + config_data + b"\0")
        fingerprint.update(hook_fingerprint.encode("ascii"))
        return "complete", hook_findings, fingerprint.hexdigest(), "complete", []
    except Exception:
        return unavailable("assessment_error")


def assess_git_hook_config_coverage(
    repository: str | Path,
    *,
    argv: tuple[str, ...] | list[str] = (),
    environ: dict[str, str] | None = None,
    config_reader=None,
    hook_scanner=None,
) -> tuple[str, list[dict[str, object]], str | None]:
    """Compatibility result for callers that need coverage but not its code."""
    status, findings, fingerprint, _reason_code, _diagnostics = assess_git_hook_config_coverage_with_reason(
        repository, argv=argv, environ=environ,
        config_reader=config_reader, hook_scanner=hook_scanner,
    )
    return status, findings, fingerprint


def assess_git_hook_config_coverage_with_reason(
    repository: str | Path,
    *,
    argv: tuple[str, ...] | list[str] = (),
    environ: dict[str, str] | None = None,
    config_reader=None,
    hook_scanner=None,
) -> tuple[str, list[dict[str, object]], str | None, str, list[dict[str, str]]]:
    """Return coverage plus its fixed, privacy-safe reason code."""
    return _assess_git_hook_config_coverage_with_reason_impl(
        repository, argv=argv, environ=environ,
        config_reader=config_reader, hook_scanner=hook_scanner,
    )


def _git_command_config_override(argv: tuple[str, ...] | list[str]) -> str:
    """Classify leading Git config options without executing Git."""
    args = list(argv)
    if not args or Path(args[0]).name.casefold() != "git":
        return "none"

    index = 1
    flags_without_values = {
        "--no-pager", "--paginate", "--no-replace-objects", "--literal-pathspecs",
        "--no-optional-locks", "--no-lazy-fetch", "--no-advice", "--bare", "-p", "-P",
    }
    repository_overrides = {"-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix"}
    while index < len(args):
        token = args[index]
        if token == "--":
            return "none"
        if token in {"-c", "--config-env"}:
            if index + 1 >= len(args):
                return "unavailable"
            argument = args[index + 1]
            if token == "-c":
                key, separator, _value = argument.partition("=")
            else:
                key, separator, variable = argument.partition("=")
                if not separator or not variable:
                    return "unavailable"
            if not separator or not key:
                return "unavailable"
            return "incomplete"
        if token.startswith("--config-env="):
            assignment = token[len("--config-env="):]
            key, separator, variable = assignment.partition("=")
            if not separator or not key or not variable:
                return "unavailable"
            return "incomplete"
        if token.startswith("-c") and token != "-c":
            assignment = token[2:]
            key, separator, _value = assignment.partition("=")
            if not separator or not key:
                return "unavailable"
            return "incomplete"
        if token in repository_overrides or any(
            token.startswith(option + "=") for option in repository_overrides if option.startswith("--")
        ) or (token.startswith("-C") and token != "-C"):
            return "unavailable"
        if token in flags_without_values:
            index += 1
            continue
        if token.startswith("-"):
            # Unknown leading Git options can alter config/repository
            # selection. Stop before they are misclassified as commands.
            return "unavailable"
        break
    return "none"


def _finding(
    findings: list[RepositorySecurityFinding],
    seen: set[tuple[str, str, int | None]],
    rule_id: str,
    severity: str,
    path: str,
    evidence: str,
    explanation: str,
    line_number: int | None = None,
    *,
    file_sha256: str | None = None,
    match_span: tuple[int, int] | None = None,
    match_lines: tuple[int, int] | None = None,
) -> None:
    key = (rule_id, path, line_number)
    if key not in seen:
        seen.add(key)
        start_byte = end_byte = start_line = end_line = None
        if match_span is not None:
            start_byte, end_byte = match_span
            if start_byte < 0 or end_byte < start_byte:
                start_byte = end_byte = None
            elif match_lines is not None:
                start_line, end_line = match_lines
        if start_line is None and line_number is not None:
            start_line = end_line = line_number
        findings.append(RepositorySecurityFinding(
            rule_id, severity, path, evidence, explanation, line_number,
            file_sha256, start_byte, end_byte, start_line, end_line,
            _finding_context(path),
        ))


def _finding_context(path: str) -> str:
    """Classify the file location without changing the finding's severity."""
    parts = tuple(part.lower() for part in Path(path).parts)
    name = parts[-1] if parts else ""
    is_test_file = (
        name.startswith("test_")
        or name.startswith("test.")
        or ".test." in name
        or ".spec." in name
        or re.search(r"_test(?:\.[^.]+)?$", name) is not None
        or re.search(r"_spec(?:\.[^.]+)?$", name) is not None
    )
    if any(
        part in {"test", "tests", "fixture", "fixtures", "__tests__", "__fixtures__"}
        for part in parts[:-1]
    ) or is_test_file:
        return "test-or-fixture"
    if (
        any(part in {"doc", "docs", "documentation"} for part in parts[:-1])
        or name == "readme"
        or name.startswith("readme.")
        or Path(name).suffix.lower() in {".md", ".markdown", ".rst"}
    ):
        return "documentation"
    return "repository-file"


def _analyze_file(
    path: str,
    data: bytes,
    findings: list[RepositorySecurityFinding],
    seen: set[tuple[str, str, str]],
) -> str | None:
    """Add review findings for one bounded file; return parse error if any."""
    file_sha256 = hashlib.sha256(data).hexdigest()

    def record(
        rule_id: str,
        severity: str,
        evidence: str,
        explanation: str,
        line_number: int | None = None,
        match_span: tuple[int, int] | None = None,
    ) -> None:
        match_lines = None
        if match_span is not None:
            start, end = match_span
            match_lines = (
                _line_number(data, start),
                _line_number(data, max(start, end - 1)),
            )
        _finding(
            findings, seen, rule_id, severity, path, evidence, explanation,
            line_number, file_sha256=file_sha256, match_span=match_span,
            match_lines=match_lines,
        )

    private_key_match = _PRIVATE_KEY.search(data)
    if private_key_match:
        record("private-key-material", "high",
                 "private-key header found; key material redacted",
                 "A private-key marker appears in this file. Verify whether it is a test fixture or exposed credential and rotate real secrets.",
                 _line_number(data, private_key_match.start()), private_key_match.span())
    for label, pattern in _TOKEN_PATTERNS:
        token_match = pattern.search(data)
        if token_match:
            record("token-like-value", "high",
                     f"{label}; matched value redacted",
                     "A token-shaped value was found. The value is intentionally omitted from the report; verify and rotate it if genuine.",
                     _line_number(data, token_match.start()), token_match.span())

    url_match = _URL_DEPENDENCY.search(data)
    if url_match and Path(path).name.lower() in {
        "requirements.txt", "pyproject.toml", "pipfile", "cargo.toml", "go.mod",
    }:
        record("external-dependency-source", "medium",
                 "direct URL, VCS, or editable dependency reference found",
                 "Review the source, pinning, and integrity of dependencies fetched directly from URLs or version-control systems.",
                 _line_number(data, url_match.start()), url_match.span())

    command_data = _mask_shell_comment_only_lines(path, data)
    for rule_id, pattern in _RISKY_COMMAND_PATTERNS:
        for command_match in pattern.finditer(command_data):
            record(rule_id, "high",
                     f"static rule matched: {rule_id}",
                     "This command pattern can download or execute code, alter privileges, or make destructive changes. Review the exact context before running the repository.",
                     _line_number(command_data, command_match.start()), command_match.span())

    filename = Path(path).name.lower()
    if filename == "package.json":
        try:
            manifest = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            record("malformed-package-manifest", "medium",
                     "package.json could not be parsed",
                     "The manifest is malformed or not UTF-8; lifecycle configuration could not be reviewed.")
            return f"Could not parse {path}: {type(exc).__name__}"
        if not isinstance(manifest, dict):
            record("malformed-package-manifest", "medium",
                     "package.json top-level value is not an object",
                     "The manifest structure is invalid; lifecycle configuration could not be reviewed.")
            return f"Could not review {path}: top-level JSON value is not an object"

        scripts = manifest.get("scripts")
        if "scripts" in manifest and not isinstance(scripts, dict):
            record("malformed-package-manifest", "medium",
                     "package.json scripts value is not an object",
                     "Lifecycle configuration has an invalid structure and could not be reviewed.")
            return f"Could not review {path}: scripts value is not an object"
        if isinstance(scripts, dict):
            if any(not isinstance(script, str) for script in scripts.values()):
                record("malformed-package-manifest", "medium",
                         "package.json contains a non-string script value",
                         "One or more script values have an invalid structure; lifecycle configuration could not be fully reviewed.")
                return f"Could not review {path}: script values must be strings"
            for key in _LIFECYCLE_KEYS:
                script = scripts.get(key)
                if isinstance(script, str) and script.strip():
                    record("package-lifecycle-script", "medium",
                             f"scripts.{key} is configured; command omitted",
                             "Package-manager lifecycle scripts execute during install or build workflows. Inspect this command and its dependencies before proceeding.")

    if filename == "setup.py":
        record("python-install-script", "medium",
                 "setup.py is executable Python installation/build logic",
                 "Python packaging may execute setup.py during build or installation. Review it before installing or building the project.")
    elif filename in {"makefile", "dockerfile", "build.rs"}:
        record("build-execution-surface", "low",
                 f"{filename} can define code executed by a build workflow",
                 "Presence is not evidence of malicious behavior. Review build commands before invoking the tool.")
    elif path.startswith(".github/workflows/") and filename.endswith((".yml", ".yaml")):
        record("ci-workflow-execution-surface", "low",
                 "CI workflow can execute repository-controlled commands",
                 "Review workflow triggers, permissions, and commands before enabling CI for an untrusted repository.")

    return None


def scan_repository_security(
    repository_path: str | Path,
    *,
    include_generated: bool = False,
) -> RepositorySecurityAssessment:
    """Inspect bounded repository files using no-follow POSIX filesystem APIs.

    Regular files are considered, including ignored and untracked files,
    except Python bytecode and common cache directories excluded by default.
    Those policy exclusions do not make coverage incomplete; pass
    ``include_generated=True`` to include them. Oversized,
    unreadable, linked, changing, or over-limit entries make coverage
    incomplete rather than being treated as safe.
    """
    try:
        root = Path(repository_path).expanduser().absolute()
        display_path = str(root)
        root_info = root.lstat()
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            return RepositorySecurityAssessment("error", display_path, errors=[
                "Repository path must be a real directory, not a symlink."
            ])
    except (OSError, TypeError, ValueError) as exc:
        return RepositorySecurityAssessment("error", str(repository_path), errors=[
            f"Could not inspect repository path: {exc}"
        ])

    result = RepositorySecurityAssessment(
        "completed", display_path, include_generated=include_generated,
    )
    if include_generated:
        result.note += " Generated Python bytecode and cache directories were included in static review."
    else:
        result.note += (
            " Generated Python bytecode and common Python cache directories are excluded from static review "
            "by default; the separate ClamAV scan is not affected."
        )
    if not _supports_safe_walk():
        result.status = "unavailable"
        result.errors.append("Safe static review requires POSIX no-follow directory-descriptor support.")
        return result

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        root_fd = os.open(root, flags)
    except OSError as exc:
        result.status = "error"
        result.errors.append(f"Could not safely open repository root: {exc}")
        return result

    started = time.monotonic()
    file_count = 0
    directory_count = 0
    findings: list[RepositorySecurityFinding] = []
    seen: set[tuple[str, str, str]] = set()
    stopped = False
    skipped_paths: set[str] = set()

    def record_skipped(path: str, reason: str) -> None:
        """Count each affected path once and retain bounded reason details."""
        if path not in skipped_paths:
            skipped_paths.add(path)
            result.entries_skipped += 1
        if any(item["path"] == path and item["reason"] == reason
               for item in result.skipped_entry_details):
            return
        if len(result.skipped_entry_details) >= MAX_SKIPPED_ENTRY_DETAILS:
            result.skipped_entry_details_omitted += 1
            return
        result.skipped_entry_details.append({"path": path, "reason": reason})

    def walk(directory_fd: int, parents: tuple[str, ...]) -> None:
        nonlocal file_count, directory_count, stopped
        try:
            before_directory = os.fstat(directory_fd)
            # Bound memory before sorting. A malicious repository can contain
            # a directory with far more entries than the file-count limit.
            names: list[str] = []
            directory_limit_reached = False
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    if len(names) >= MAX_DIRECTORY_ENTRIES:
                        omitted_path = "/".join((*parents, entry.name))
                        record_skipped(
                            omitted_path, "directory_entry_limit",
                        )
                        result.limitations.append(
                            "Static review per-directory entry limit reached."
                        )
                        directory_limit_reached = True
                        break
                    names.append(entry.name)
            names.sort()
        except OSError as exc:
            record_skipped("/".join(parents) or ".", "directory_read_error")
            result.errors.append(f"Could not read directory {'/'.join(parents) or '.'}: {exc}")
            return
        for name in names:
            if stopped:
                return
            if name == ".git":
                if parents:
                    _add_once(
                        result.limitations,
                        "Nested Git metadata and hook configuration were skipped.",
                    )
                continue
            relative_parts = (*parents, name)
            relative_path = "/".join(relative_parts)
            if time.monotonic() - started >= MAX_SCAN_SECONDS:
                record_skipped(relative_path, "static_review_time_limit")
                result.limitations.append("Static review time limit reached.")
                stopped = True
                return
            try:
                entry_stat = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError as exc:
                record_skipped(relative_path, "entry_stat_error")
                result.errors.append(f"Could not inspect {relative_path}: {exc}")
                continue
            if stat.S_ISDIR(entry_stat.st_mode):
                if not include_generated and _is_generated_python_cache(relative_path, is_directory=True):
                    result.generated_paths_excluded += 1
                    record_skipped(relative_path, "generated_cache_excluded")
                    continue
                directory_count += 1
                if directory_count > MAX_DIRECTORIES:
                    record_skipped(relative_path, "directory_count_limit")
                    result.limitations.append("Static review directory limit reached.")
                    stopped = True
                    return
                if len(relative_parts) > MAX_DIRECTORY_DEPTH:
                    record_skipped(relative_path, "directory_depth_limit")
                    result.limitations.append("Static review directory-depth limit reached.")
                    continue
                try:
                    child_fd = os.open(name, flags, dir_fd=directory_fd)
                    child_stat = os.fstat(child_fd)
                    if (child_stat.st_dev, child_stat.st_ino) != (entry_stat.st_dev, entry_stat.st_ino):
                        os.close(child_fd)
                        record_skipped(relative_path, "directory_changed")
                        result.limitations.append("A directory changed during static review.")
                        continue
                except OSError as exc:
                    record_skipped(relative_path, "directory_open_error")
                    result.errors.append(f"Could not safely open directory {relative_path}: {exc}")
                    continue
                try:
                    walk(child_fd, relative_parts)
                finally:
                    os.close(child_fd)
                continue

            file_count += 1
            if file_count > MAX_FILES:
                record_skipped(relative_path, "file_count_limit")
                result.limitations.append("Static review file-count limit reached.")
                stopped = True
                return
            if not stat.S_ISREG(entry_stat.st_mode):
                record_skipped(
                    relative_path,
                    "symlink" if stat.S_ISLNK(entry_stat.st_mode) else "non_regular_entry",
                )
                result.limitations.append("Symlinks and non-regular entries were skipped.")
                continue
            if (
                parents == (".git", "hooks")
                and name in {f"{hook}.sample" for hook in _GIT_HOOK_NAMES}
            ):
                continue
            if not include_generated and _is_generated_python_cache(relative_path, is_directory=False):
                result.generated_paths_excluded += 1
                record_skipped(relative_path, "generated_bytecode_excluded")
                continue
            if entry_stat.st_size < 0 or entry_stat.st_size > MAX_FILE_BYTES:
                record_skipped(relative_path, "individual_file_size_limit")
                result.limitations.append("One or more files exceeded the static review per-file size limit.")
                continue
            if result.bytes_inspected + entry_stat.st_size > MAX_TOTAL_BYTES:
                record_skipped(relative_path, "total_size_limit")
                result.limitations.append("Static review total-byte limit reached.")
                stopped = True
                return
            file_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                file_fd = os.open(name, file_flags, dir_fd=directory_fd)
            except OSError as exc:
                record_skipped(relative_path, "file_open_error")
                result.errors.append(f"Could not safely open {relative_path}: {exc}")
                continue
            try:
                opened = os.fstat(file_fd)
                if not stat.S_ISREG(opened.st_mode) or not _same_file_metadata(entry_stat, opened):
                    record_skipped(relative_path, "file_changed")
                    result.limitations.append("A file changed or was replaced before static review.")
                    continue
                chunks: list[bytes] = []
                read_size = 0
                while True:
                    if time.monotonic() - started >= MAX_SCAN_SECONDS:
                        record_skipped(relative_path, "static_review_time_limit")
                        result.limitations.append("Static review time limit reached while reading a file.")
                        stopped = True
                        break
                    chunk = os.read(file_fd, min(READ_CHUNK_BYTES, MAX_FILE_BYTES - read_size + 1))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    read_size += len(chunk)
                    if read_size > MAX_FILE_BYTES or result.bytes_inspected + read_size > MAX_TOTAL_BYTES:
                        record_skipped(relative_path, "read_size_limit")
                        result.limitations.append("Static review byte limit reached while reading a file.")
                        stopped = True
                        break
                after = os.fstat(file_fd)
                current_path = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                stable = (
                    _same_file_metadata(opened, after)
                    and after.st_size == read_size
                    and (current_path.st_dev, current_path.st_ino) == (opened.st_dev, opened.st_ino)
                )
                if not stable:
                    record_skipped(relative_path, "file_changed")
                    result.limitations.append("A file changed during static review and its content was discarded.")
                    continue
                data = b"".join(chunks)
                result.files_inspected += 1
                result.bytes_inspected += len(data)
                parse_error = _analyze_file(relative_path, data, findings, seen)
                if parse_error:
                    result.errors.append(parse_error)
                if (
                    parents == (".git", "hooks")
                    and name in _GIT_HOOK_NAMES
                    and bool(opened.st_mode & 0o111)
                ):
                    _finding(
                        findings, seen, "active-git-hook", "medium", relative_path,
                        "Executable file uses a standard Git hook name",
                        "Git may execute this hook during matching Git operations. Review it before using Git with this repository; the scanner did not execute it.",
                        file_sha256=hashlib.sha256(data).hexdigest(),
                    )
            except OSError as exc:
                record_skipped(relative_path, "file_read_error")
                result.errors.append(f"Could not read {relative_path}: {exc}")
            finally:
                os.close(file_fd)

        try:
            after_directory = os.fstat(directory_fd)
            if any(
                getattr(before_directory, field_name, None) != getattr(after_directory, field_name, None)
                for field_name in ("st_mtime_ns", "st_ctime_ns")
            ):
                record_skipped("/".join(parents) or ".", "directory_changed")
                result.limitations.append(f"Directory changed during static review: {'/'.join(parents) or '.'}")
        except OSError as exc:
            record_skipped("/".join(parents) or ".", "directory_check_error")
            result.errors.append(f"Could not verify directory stability: {exc}")
        if directory_limit_reached:
            stopped = True

    try:
        opened_root = os.fstat(root_fd)
        if (opened_root.st_dev, opened_root.st_ino) != (root_info.st_dev, root_info.st_ino):
            result.status = "error"
            result.errors.append("Repository root changed before static review began.")
            return result

        # Review the default local hook directory without walking Git object
        # storage, refs, or index data. Alternate hook locations are reported
        # as a coverage limitation rather than followed outside the repository.
        git_info = None
        try:
            git_info = os.stat(".git", dir_fd=root_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        except OSError as exc:
            result.limitations.append(f"Could not inspect the repository Git metadata entry: {exc}")
        if git_info is not None:
            if not stat.S_ISDIR(git_info.st_mode):
                result.limitations.append(
                    "The .git entry is not a real directory; worktree or linked Git hook configuration was not inspected."
                )
            else:
                git_fd = None
                try:
                    git_fd = os.open(".git", flags, dir_fd=root_fd)
                    opened_git = os.fstat(git_fd)
                    if (opened_git.st_dev, opened_git.st_ino) != (git_info.st_dev, git_info.st_ino):
                        result.limitations.append("Git metadata changed before its hooks could be reviewed.")
                    else:
                        config_data: bytes | None = None
                        config_missing = False
                        try:
                            config_info = os.stat("config", dir_fd=git_fd, follow_symlinks=False)
                            if not stat.S_ISREG(config_info.st_mode) or config_info.st_size > MAX_GIT_CONFIG_BYTES:
                                result.limitations.append("Git configuration is not a bounded regular file; hook configuration could not be reviewed.")
                            else:
                                config_fd = os.open(
                                    "config", os.O_RDONLY | os.O_NOFOLLOW
                                    | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0),
                                    dir_fd=git_fd,
                                )
                                try:
                                    opened_config = os.fstat(config_fd)
                                    chunks: list[bytes] = []
                                    size = 0
                                    while size <= MAX_GIT_CONFIG_BYTES:
                                        chunk = os.read(config_fd, min(READ_CHUNK_BYTES, MAX_GIT_CONFIG_BYTES + 1 - size))
                                        if not chunk:
                                            break
                                        chunks.append(chunk)
                                        size += len(chunk)
                                    after_config = os.fstat(config_fd)
                                    current_config = os.stat("config", dir_fd=git_fd, follow_symlinks=False)
                                    if (
                                        not stat.S_ISREG(opened_config.st_mode)
                                        or not _same_file_metadata(config_info, opened_config)
                                        or size > MAX_GIT_CONFIG_BYTES
                                        or not _same_file_metadata(opened_config, after_config)
                                        or not _same_file_metadata(opened_config, current_config)
                                    ):
                                        result.limitations.append("Git configuration changed or exceeded its review limit.")
                                    else:
                                        config_data = b"".join(chunks)
                                finally:
                                    os.close(config_fd)
                        except FileNotFoundError:
                            config_missing = True
                        except OSError as exc:
                            result.limitations.append(f"Could not safely review Git configuration: {exc}")

                        if config_data is not None:
                            custom_hooks_path, has_external_config, malformed_config = (
                                _git_hook_config_state(config_data)
                            )
                            if custom_hooks_path:
                                result.limitations.append("A custom core.hooksPath is configured; that alternate hook location was not inspected.")
                            if has_external_config:
                                result.limitations.append("Git configuration includes are not resolved and may change the active hook path.")
                            if malformed_config:
                                result.limitations.append("Git configuration contains malformed or unsupported syntax; effective hook settings could not be fully reviewed.")
                            if config_missing:
                                result.note += " The local Git configuration is missing; effective hook settings could not be fully reviewed."

                        # System/global configuration and Git configuration
                        # environment overrides can also redirect hook lookup.
                        # Do not invoke Git or resolve untrusted include paths.
                        result.note += " System, global, and environment Git configuration is not resolved; alternate hook locations may be active."

                        hooks_info = None
                        try:
                            hooks_info = os.stat("hooks", dir_fd=git_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        if hooks_info is not None:
                            if not stat.S_ISDIR(hooks_info.st_mode):
                                result.limitations.append("The default Git hooks entry is not a real directory and was not followed.")
                            else:
                                hooks_fd = os.open("hooks", flags, dir_fd=git_fd)
                                try:
                                    opened_hooks = os.fstat(hooks_fd)
                                    if (opened_hooks.st_dev, opened_hooks.st_ino) != (hooks_info.st_dev, hooks_info.st_ino):
                                        result.limitations.append("The default Git hooks directory changed before review.")
                                    else:
                                        walk(hooks_fd, (".git", "hooks"))
                                finally:
                                    os.close(hooks_fd)
                except OSError as exc:
                    result.limitations.append(f"Could not safely inspect the default Git hooks: {exc}")
                finally:
                    if git_fd is not None:
                        os.close(git_fd)
        walk(root_fd, ())
    finally:
        os.close(root_fd)

    result.findings = sorted(findings, key=lambda item: (item.path, item.rule_id, item.evidence))
    result.errors = list(dict.fromkeys(result.errors))
    result.limitations = list(dict.fromkeys(result.limitations))
    result.skipped_entry_details.sort(key=lambda item: (item["path"], item["reason"]))
    if result.errors or result.limitations:
        result.status = "incomplete"
    elif result.findings:
        result.status = "requires_review"
        result.coverage_complete = True
    else:
        result.status = "completed"
        result.coverage_complete = True
    return result
