"""Shared fail-closed terminal review controls for Git and APT operations.

The menu is deliberately small. Approval tokens remain operation-specific and
are requested by the caller only after the user selects CONTINUE.
"""

from __future__ import annotations

import fcntl
import os
import select
import struct
import termios
import textwrap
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

    raw_mode = False

    def write(value: str) -> None:
        # OPOST is disabled in raw mode. Emit CRLF explicitly so each row
        # starts at column zero on terminals that otherwise keep the column.
        if raw_mode:
            value = value.replace("\r\n", "\n").replace("\n", "\r\n")
        try:
            terminal.write(value.encode("utf-8"))
        except TypeError:
            terminal.write(value)  # type: ignore[arg-type]
        terminal.flush()

    def terminal_size() -> tuple[int, int]:
        try:
            rows, columns, _, _ = struct.unpack(
                "HHHH", fcntl.ioctl(fd, termios.TIOCGWINSZ, b"\0" * 8)
            )
            if rows == 0 or columns == 0:
                return 24, 80
            return max(1, rows), max(20, columns)
        except (OSError, AttributeError, struct.error):
            return 24, 80

    def read_key(deadline: float, previous_size: tuple[int, int]) -> tuple[str | None, tuple[int, int]]:
        while time.monotonic() < deadline:
            current_size = terminal_size()
            if current_size != previous_size:
                return "resize", current_size
            try:
                ready, _, _ = select.select([fd], [], [], min(0.1, deadline - time.monotonic()))
            except (OSError, ValueError):
                return None, previous_size
            if not ready:
                continue
            try:
                value = os.read(fd, 1)
            except OSError:
                return None, previous_size
            if not value:
                return None, previous_size
            if value == b"\x03":
                return "interrupt", previous_size
            if value in (b"\r", b"\n"):
                return "enter", previous_size
            if value == b"\x1b":
                try:
                    ready, _, _ = select.select([fd], [], [], 0.2)
                    if not ready:
                        return "other", previous_size
                    first = os.read(fd, 1)
                    if first not in (b"[", b"O"):
                        return "other", previous_size
                    # Consume bounded CSI modifier bytes, then interpret the
                    # final arrow byte. This handles xterm and application mode.
                    tail = b""
                    for _ in range(8):
                        ready, _, _ = select.select([fd], [], [], 0.1)
                        if not ready:
                            break
                        tail = os.read(fd, 1)
                        if tail in (b"A", b"B") or (tail and tail[0] >= 0x40):
                            break
                except OSError:
                    return None, previous_size
                return {b"A": "up", b"B": "down"}.get(tail, "other"), previous_size
            return value.decode("ascii", errors="ignore").lower(), previous_size
        return None, previous_size

    try:
        tty.setraw(fd)
        raw_mode = True
        rows, columns = terminal_size()
        write(f"\r\nLinuxSecMonitor — {operation}\r\nTarget: {target}\r\n\r\n{report}\r\n")
        options = ["CONTINUE", "STOP", "DELETE CLONED REPOSITORY"]
        selected = 0
        deadline = time.monotonic() + max(0.1, timeout)
        previous_menu_rows = 0
        while True:
            if previous_menu_rows:
                write(f"\x1b[{previous_menu_rows}A")
            menu = []
            for index, label in enumerate(options):
                marker = ">" if selected == index else " "
                suffix = " (disabled)" if index == 0 and not continue_enabled else ""
                menu.append(f"{marker} {label}{suffix}")
            menu.append(
                f"CONTINUE unavailable: {blocked_reason}"
                if not continue_enabled and blocked_reason
                else "Use Up/Down arrows, Enter to select, Ctrl+C to cancel."
            )
            # Keep the final terminal cell unused: writing into it can trigger
            # an implicit wrap on terminals with delayed auto-wrap semantics.
            width = max(1, columns - 1)
            rendered = []
            for line in menu:
                wrapped = textwrap.wrap(
                    line, width=width, break_long_words=True,
                    break_on_hyphens=False, replace_whitespace=True,
                )
                rendered.extend(wrapped or [""])
            current_menu_rows = len(rendered)
            for line in rendered:
                write("\x1b[2K" + line + "\r\n")
            # Clear rows left by a menu that became shorter after resize, then
            # return the cursor to the end of the newly rendered menu.
            leftover_rows = max(0, previous_menu_rows - current_menu_rows)
            for _ in range(leftover_rows):
                write("\x1b[2K\r\n")
            if leftover_rows:
                write(f"\x1b[{leftover_rows}A")
            previous_menu_rows = current_menu_rows
            key, new_size = read_key(deadline, (rows, columns))
            if key == "resize":
                rows, columns = new_size
                continue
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
                            raw_mode = False
                            write("\nRemember this decision? Type REMEMBER to request allowlisting these exact hashes, or press Enter to skip: ")
                            remember = _read_confirmation_line(fd, deadline) == "REMEMBER"
                        except (EOFError, OSError, KeyboardInterrupt, termios.error, AttributeError):
                            remember = False
                        finally:
                            tty.setraw(fd)
                            raw_mode = True
                    return ReviewDecision("continue", remember=remember)
                if selected == 1:
                    return ReviewDecision("stop", "user stopped")
                if delete is None:
                    write("No operation-scoped deletion can be guaranteed; nothing was deleted.\n")
                    return ReviewDecision("stop", "safe deletion unavailable")
                if not delete_preview:
                    write("The exact deletion path list is unavailable; deletion is refused.\n")
                    return ReviewDecision("stop", "deletion path list unavailable")
                write(
                    "Permanent deletion summary:\n"
                    f"Repository: {delete_preview[0]}\n"
                    f"Files and directories eligible for deletion: {len(delete_preview)}\n"
                    "WARNING: This permanently deletes the repository and its contents.\n"
                    "Type DELETE to confirm. "
                )
                # Leave raw mode for canonical confirmation input.
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
                raw_mode = False
                try:
                    answer = terminal.readline()
                    if isinstance(answer, bytes):
                        answer = answer.decode("utf-8", errors="replace")
                    answer = answer.removesuffix("\n").removesuffix("\r")
                except (EOFError, OSError, KeyboardInterrupt, UnicodeError):
                    answer = ""
                finally:
                    tty.setraw(fd)
                    raw_mode = True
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
