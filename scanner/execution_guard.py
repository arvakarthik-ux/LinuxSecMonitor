"""User-mediated repository review before starting an explicit command.

This is a convenience gate, not a sandbox or an interception mechanism. A
caller can still run the command directly or change repository contents after
review, so this module must never describe its scan as a safety guarantee.
"""

from __future__ import annotations

import os
import select
import subprocess
import sys
from pathlib import Path
from typing import BinaryIO, Callable, Sequence, TextIO

from .child_environment import build_child_environment
from .repository_malware_scanner import scan_repository_malware
from .repository_scanner import scan_repository
from .repository_security_scanner import scan_repository_security


# Internal CLI entry points can request lazy terminal acquisition. Public
# approval APIs use ``None`` to mean no terminal was supplied and fail closed.
AUTO_TERMINAL = object()


def open_controlling_terminal() -> BinaryIO | None:
    """Open /dev/tty only for an explicit interactive approval flow."""
    try:
        terminal = open("/dev/tty", "r+b", buffering=0)
    except (OSError, ValueError):
        return None
    try:
        if not os.isatty(terminal.fileno()):
            terminal.close()
            return None
    except (AttributeError, OSError, ValueError):
        try:
            terminal.close()
        except OSError:
            pass
        return None
    return terminal


def review_repository_for_execution(
    repository: str | Path,
    *,
    include_generated: bool = False,
    inventory_scanner: Callable = scan_repository,
    malware_scanner: Callable = scan_repository_malware,
    security_scanner: Callable = scan_repository_security,
) -> dict[str, object]:
    """Run the repository assessments and return a fail-closed review report."""
    def stage(name: str, operation: Callable) -> dict[str, object]:
        try:
            result = operation().to_dict()
            if isinstance(result, dict):
                return result
            raise TypeError("assessment serialization was not an object")
        except Exception as exc:
            # Preserve the failure category without serializing arbitrary
            # exception text that could contain paths or sensitive values.
            return {
                "status": "error",
                "coverage_complete": False,
                "errors": [f"{name} failed ({type(exc).__name__})."],
            }

    inventory = stage("Repository inventory", lambda: inventory_scanner(repository))
    malware = stage("Repository malware scan", lambda: malware_scanner(repository))
    security = stage(
        "Repository static review",
        lambda: security_scanner(repository, include_generated=include_generated),
    )

    coverage_complete = (
        inventory.get("coverage_complete") is True
        and malware.get("coverage_complete") is True
        and malware.get("status") in {"no_detection", "detected"}
        and security.get("coverage_complete") is True
        and security.get("status") in {"completed", "requires_review"}
    )
    findings_present = bool(malware.get("detections")) or bool(security.get("findings"))
    if not coverage_complete:
        review_status = "blocked_incomplete"
    elif malware.get("status") == "detected":
        review_status = "blocked_detection"
    elif findings_present:
        review_status = "review_required"
    else:
        review_status = "review_complete"

    return {
        "review_status": review_status,
        "coverage_complete": coverage_complete,
        "command_status": "not_started",
        "command_returncode": None,
        "inventory": inventory,
        "malware_assessment": malware,
        "repository_security_assessment": security,
        "limitations": [
            "This review is advisory and does not sandbox the command.",
            "Repository contents may change after scanning; concurrent writers are not controlled.",
            "Commands run directly can bypass this wrapper.",
        ],
    }


def confirm_execution(
    terminal: TextIO | BinaryIO | None = None,
    *,
    prompt: str | None = None,
) -> bool:
    """Require an exact interactive RUN confirmation; fail closed without a TTY.

    When ``prompt`` is provided it replaces the default prompt verbatim (the
    caller owns the wording, e.g. the post-clone snapshot acknowledgement);
    every other behavior is unchanged: timeout, EOF, interrupt, and anything
    other than the exact token ``RUN`` fail closed. When ``prompt`` is None
    the default prompt text is used exactly as before.
    """
    is_binary = False
    try:
        if terminal is None:
            return False
        if hasattr(terminal, "mode") and "b" in getattr(terminal, "mode", ""):
            is_binary = True

        prompt_text = (
            "Review complete. Type exactly RUN to start the command: "
            if prompt is None
            else prompt
        )
        if is_binary:
            terminal.write(prompt_text.encode("utf-8"))
        else:
            terminal.write(prompt_text)
        terminal.flush()

        try:
            descriptor = terminal.fileno()
        except (AttributeError, OSError, ValueError):
            descriptor = None
        if descriptor is not None:
            try:
                readable, _, _ = select.select([descriptor], [], [], 300)
            except (OSError, ValueError):
                return False
            if not readable:
                return False

        if is_binary:
            line = terminal.readline()
            if not line:
                return False
            answer = line.decode("utf-8", errors="replace")
        else:
            answer = terminal.readline()
        return answer.removesuffix("\n").removesuffix("\r") == "RUN"
    except (OSError, EOFError, KeyboardInterrupt):
        return False


def run_reviewed_command(
    report: dict[str, object],
    repository: str | Path,
    command: Sequence[str],
    *,
    terminal: TextIO | BinaryIO | None = None,
    runner: Callable = subprocess.run,
    json_output: bool = False,
) -> int:
    """Prompt and run an argv command only after complete repository review."""
    if not command or any(not isinstance(item, str) or not item for item in command):
        report["command_status"] = "invalid_command"
        return 1
    if report.get("coverage_complete") is not True:
        report["command_status"] = "blocked_incomplete"
        return 1
    if report.get("review_status") == "blocked_detection":
        report["command_status"] = "blocked_detection"
        return 1
    if not confirm_execution(terminal):
        report["command_status"] = "cancelled"
        return 3

    try:
        # Resolve the repository once so the child's cwd and the PWD in its
        # policy-built environment describe the same verified directory.
        resolved_repository = os.fspath(
            Path(repository).expanduser().resolve(strict=True)
        )
        # Explicit allowlist environment: the reviewed command must never
        # inherit the full parent environment (see scanner.child_environment).
        child_env = build_child_environment(cwd=resolved_repository)
        output_streams = (
            {"stdout": sys.stderr, "stderr": sys.stderr}
            if json_output else {}
        )
        completed = runner(
            list(command),
            cwd=resolved_repository,
            check=False,
            shell=False,
            env=child_env,
            **output_streams,
        )
    except (OSError, RuntimeError, ValueError) as exc:
        # Do not serialize exception strings: they can contain a command path
        # or other user-supplied data. The detailed cause is available locally.
        report["command_status"] = "error"
        report["command_error_type"] = type(exc).__name__
        return 1

    returncode = completed.returncode
    report["command_returncode"] = returncode
    report["command_status"] = "completed" if returncode == 0 else "failed"
    if returncode is None:
        return 1
    if returncode < 0:
        return min(255, 128 + abs(returncode))
    return min(255, returncode)
