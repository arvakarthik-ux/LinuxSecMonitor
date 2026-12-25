"""Shared fail-closed terminal review controls for Git and APT operations.

The menu is deliberately small. Approval tokens remain operation-specific and
are requested by the caller only after the user selects CONTINUE.
"""

from __future__ import annotations

import os
import json
import select
import termios
import time
import tty
from dataclasses import dataclass
from typing import BinaryIO, Callable, TextIO


@dataclass(frozen=True)
class ReviewDecision:
    action: str
    reason: str | None = None
    remember: bool = False


def _read_confirmation_line(fd: int, deadline: float) -> str:
    """Read one bounded terminal line without letting optional input hang."""
    value = bytearray()
    oversized = False
    while time.monotonic() < deadline:
        try:
            ready, _, _ = select.select([fd], [], [], min(0.25, deadline - time.monotonic()))
        except (OSError, ValueError):
            return ""
        if not ready:
            continue
        try:
            character = os.read(fd, 1)
        except OSError:
            return ""
        if not character:
            return ""
        if character in (b"\n", b"\r"):
            if oversized:
                return ""
            try:
                return value.decode("ascii")
            except UnicodeError:
                return ""
        if len(value) < 64:
            value.extend(character)
        else:
            oversized = True
    return ""


def interactive_review(
    *,
    operation: str,
    target: str,
    report: str,
    continue_enabled: bool,
    blocked_reason: str | None = None,
    terminal: TextIO | BinaryIO | None = None,
    delete: Callable[[], bool] | None = None,
    delete_preview: list[str] | None = None,
    remember_hashes: list[str] | None = None,
    timeout: float = 300.0,
) -> ReviewDecision:
    """Render the common review menu and fail closed without a TTY.

    A supplied delete callback must independently validate its deletion scope.
    This module only asks for explicit confirmation before calling it.
    """
    if terminal is None:
        return ReviewDecision("blocked", "interactive terminal unavailable")
    try:
        fd = terminal.fileno()
        if not os.isatty(fd):
            return ReviewDecision("blocked", "interactive terminal unavailable")
        old = termios.tcgetattr(fd)
    except (AttributeError, OSError, ValueError, termios.error):
        return ReviewDecision("blocked", "interactive terminal unavailable")

    def write(value: str) -> None:
        try:
            terminal.write(value.encode("utf-8"))
        except TypeError:
            terminal.write(value)  # type: ignore[arg-type]
        terminal.flush()

    def read_key(deadline: float) -> str | None:
        while time.monotonic() < deadline:
            try:
                ready, _, _ = select.select([fd], [], [], min(0.25, deadline - time.monotonic()))
            except (OSError, ValueError):
                return None
            if not ready:
                continue
            try:
                value = os.read(fd, 1)
            except OSError:
                return None
            if not value:
                return None
            if value == b"\x03":
                return "interrupt"
            if value in (b"\r", b"\n"):
                return "enter"
            if value == b"\x1b":
                try:
                    ready, _, _ = select.select([fd], [], [], 0.1)
                    if not ready:
                        return "other"
                    first = os.read(fd, 1)
                    if first != b"[":
                        return "other"
                    ready, _, _ = select.select([fd], [], [], 0.1)
                    if not ready:
                        return "other"
                    tail = os.read(fd, 1)
                except OSError:
                    return None
                return {b"A": "up", b"B": "down"}.get(tail, "other")
            return value.decode("ascii", errors="ignore").lower()
        return None

    try:
        tty.setraw(fd)
        write("\nLinuxSecMonitor\n")
        write(f"Operation: {operation}\nTarget: {target}\n\n{report}\n")
        options = ["CONTINUE", "STOP", "DELETE CLONED REPOSITORY"]
        selected = 0
        deadline = time.monotonic() + max(0.1, timeout)
        while True:
            write("\n")
            for index, label in enumerate(options):
                marker = ">" if selected == index else " "
                suffix = " (disabled)" if index == 0 and not continue_enabled else ""
                write(f"{marker} {label}{suffix}\n")
            if not continue_enabled and blocked_reason:
                write(f"CONTINUE unavailable: {blocked_reason}\n")
            key = read_key(deadline)
            if key is None or key == "interrupt":
                return ReviewDecision("blocked", "timeout, EOF, interrupt, or terminal disconnect")
            if key == "up":
                selected = max(0, selected - 1)
            elif key == "down":
                selected = min(len(options) - 1, selected + 1)
            elif key == "enter":
                if selected == 0:
                    if not continue_enabled:
                        continue
                    remember = False
                    if remember_hashes:
                        try:
                            termios.tcsetattr(fd, termios.TCSADRAIN, old)
                            write("\nRemember this decision? Type REMEMBER to request allowlisting these exact hashes, or press Enter to skip: ")
                            remember = _read_confirmation_line(fd, deadline) == "REMEMBER"
                        except (EOFError, OSError, KeyboardInterrupt, termios.error, AttributeError):
                            remember = False
                        finally:
                            tty.setraw(fd)
                    return ReviewDecision("continue", remember=remember)
                if selected == 1:
                    return ReviewDecision("stop", "user stopped")
                if delete is None:
                    write("No operation-scoped deletion can be guaranteed; nothing was deleted.\n")
                    return ReviewDecision("stop", "safe deletion unavailable")
                if not delete_preview:
                    write("The exact deletion path list is unavailable; deletion is refused.\n")
                    return ReviewDecision("stop", "deletion path list unavailable")
                write("Exact absolute paths eligible for deletion:\n")
                for item in delete_preview:
                    write("  " + json.dumps(item, ensure_ascii=True) + "\n")
                write("Confirm deletion by typing DELETE, then press Enter: ")
                # Leave raw mode for canonical confirmation input.
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
                try:
                    answer = terminal.readline()
                    if isinstance(answer, bytes):
                        answer = answer.decode("utf-8", errors="replace")
                    answer = answer.removesuffix("\n").removesuffix("\r")
                except (EOFError, OSError, KeyboardInterrupt, UnicodeError):
                    answer = ""
                finally:
                    tty.setraw(fd)
                if answer != "DELETE":
                    write("Deletion cancelled. The operation remains stopped.\n")
                    return ReviewDecision("stop", "deletion not confirmed")
                try:
                    deleted = delete()
                except (OSError, RuntimeError, ValueError):
                    deleted = False
                if not deleted:
                    write("Deletion was refused because its safety could not be verified.\n")
                    return ReviewDecision("stop", "safe deletion validation failed")
                write("Operation-scoped files deleted. The operation remains stopped.\n")
                return ReviewDecision("stop", "files deleted")
    except (OSError, EOFError, KeyboardInterrupt, termios.error, ValueError):
        return ReviewDecision("blocked", "terminal disconnected or review input failed")
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        except (OSError, termios.error):
            pass
