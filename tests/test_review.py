from __future__ import annotations

import os
import pty
import fcntl
import re
import select
import struct
import threading
import time
import termios

from scanner.review import interactive_review


def _visible_screen(output: str) -> list[str]:
    """Apply the small ANSI subset used by the review UI."""
    screen = [""]
    row = column = 0
    index = 0
    while index < len(output):
        if output.startswith("\x1b[", index):
            match = re.match(r"\x1b\[([0-9]*)([A-K])", output[index:])
            if match:
                amount = int(match.group(1) or "1")
                command = match.group(2)
                if command == "A":
                    row = max(0, row - amount)
                elif command == "K":
                    while len(screen) <= row:
                        screen.append("")
                    screen[row] = ""
                    column = 0
                index += len(match.group(0))
                continue
        if output.startswith("\r\n", index):
            column = 0
            row += 1
            while len(screen) <= row:
                screen.append("")
            index += 2
            continue
        if output[index] == "\r":
            column = 0
            index += 1
            continue
        while len(screen[row]) < column:
            screen[row] += " "
        screen[row] = screen[row][:column] + output[index] + screen[row][column + 1:]
        column += 1
        index += 1
    return screen


def _run_with_keys(
    keys: bytes, *, enabled: bool = True, delete=None,
    remember_hashes=None, delete_preview=None, timeout: float = 2,
):
    master, slave = pty.openpty()
    terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    def send():
        time.sleep(0.05)
        if isinstance(keys, tuple):
            os.write(master, keys[0])
            time.sleep(0.1)
            os.write(master, keys[1])
        else:
            os.write(master, keys)

    worker = threading.Thread(target=send)
    worker.start()
    try:
        result = interactive_review(
            operation="APT install", target="demo 1 amd64", report="Coverage: complete",
            continue_enabled=enabled, blocked_reason="test block" if not enabled else None,
            terminal=terminal, timeout=timeout, delete=delete,
            delete_preview=(
                delete_preview if delete_preview is not None
                else (["/tmp/clone", "/tmp/clone/file"] if delete else None)
            ),
            remember_hashes=remember_hashes,
        )
        worker.join(2)
        captured = bytearray()
        while select.select([master], [], [], 0)[0]:
            captured.extend(os.read(master, 65536))
        return result, termios.tcgetattr(slave), original, captured.decode("utf-8", "replace")
    finally:
        terminal.close()
        os.close(master)


def test_menu_uses_arrow_navigation_and_restores_terminal():
    result, restored, original, output = _run_with_keys(b"\x1b[B\x1b[A\r")
    assert result.action == "continue"
    assert restored == original
    assert "> CONTINUE" in output


def test_menu_displays_three_separate_choices():
    result, _, _, output = _run_with_keys(b"\r")
    assert result.action == "continue"
    visible = _visible_screen(output)
    assert any(line.startswith("> CONTINUE") for line in visible)
    assert any(line.startswith("  STOP") for line in visible)
    assert any(line.startswith("  DELETE CLONED REPOSITORY") for line in visible)
    assert output.count("Coverage: complete") == 1


def test_long_blocked_reason_is_wrapped_without_losing_characters():
    reason = "repository inspection is incomplete (security=incomplete_coverage)"
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 40, 0, 0))
    terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    def send():
        time.sleep(0.05)
        os.write(master, b"\x1b[B\r")

    worker = threading.Thread(target=send)
    worker.start()
    try:
        result = interactive_review(
            operation="Git clone", target="repo", report="incomplete",
            continue_enabled=False, blocked_reason=reason, terminal=terminal,
            timeout=2,
        )
        worker.join(2)
        captured = bytearray()
        while select.select([master], [], [], 0)[0]:
            captured.extend(os.read(master, 65536))
        output = captured.decode("utf-8", "replace")
        plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", output)
        visible = " ".join(plain.replace("\r\n", " ").split())
        assert result.action == "stop"
        assert reason in visible
        assert "coverage)" in visible
        assert "CONTINUE (disabled)" in visible
        assert termios.tcgetattr(slave) == original
    finally:
        terminal.close()
        os.close(master)


def test_resize_recalculates_wrapped_menu_in_both_directions():
    reason = "repository inspection is incomplete (security=incomplete_coverage)"
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 40, 0, 0))
    terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    def send_after_resize():
        time.sleep(0.08)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        time.sleep(0.08)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 40, 0, 0))
        time.sleep(0.08)
        os.write(master, b"\x1b[B\r")

    worker = threading.Thread(target=send_after_resize)
    worker.start()
    try:
        result = interactive_review(
            operation="Git clone", target="repo", report="incomplete",
            continue_enabled=False, blocked_reason=reason, terminal=terminal,
            timeout=2,
        )
        worker.join(2)
        captured = bytearray()
        while select.select([master], [], [], 0)[0]:
            captured.extend(os.read(master, 65536))
        output = captured.decode("utf-8", "replace")
        visible = _visible_screen(output)
        assert result.action == "stop"
        plain = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", output)
        screen_text = " ".join(plain.replace("\r\n", " ").split())
        assert reason in screen_text
        assert "coverage)" in screen_text
        assert sum("CONTINUE unavailable:" in line for line in visible) == 1
        assert sum("coverage)" in line for line in visible) == 1
        assert "\x1b[6A" in output
        assert "\x1b[4A" in output
        assert termios.tcgetattr(slave) == original
    finally:
        terminal.close()
        os.close(master)


def test_menu_redraw_keeps_exactly_one_menu_and_selection():
    result, _, _, output = _run_with_keys(b"\x1b[B\r")
    assert result.action == "stop"
    visible = _visible_screen(output)
    assert sum(line.startswith("> CONTINUE") for line in visible) == 0
    assert sum(line.startswith("  CONTINUE") for line in visible) == 1
    assert sum(line.startswith("> STOP") for line in visible) == 1
    assert sum(line.startswith("  DELETE CLONED REPOSITORY") for line in visible) == 1
    assert "\r\n" in output


def test_resize_redraws_menu_and_restores_terminal():
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    def send_after_resize():
        time.sleep(0.08)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 60, 0, 0))
        time.sleep(0.08)
        os.write(master, b"\x1b[B\r")

    worker = threading.Thread(target=send_after_resize)
    worker.start()
    try:
        result = interactive_review(
            operation="Git clone", target="repo", report="Coverage: complete",
            continue_enabled=True, terminal=terminal, timeout=2,
        )
        worker.join(2)
        assert result.action == "stop"
        assert "\x1b[4A" in os.read(master, 65536).decode("utf-8", "replace")
        assert termios.tcgetattr(slave) == original
    finally:
        terminal.close()
        os.close(master)


def test_ctrl_c_cancels_and_restores_terminal():
    result, restored, original, _ = _run_with_keys(b"\x03")
    assert result.action == "blocked"
    assert restored == original


def test_menu_exposes_nested_remember_confirmation():
    master, slave = pty.openpty()
    terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    def send():
        time.sleep(0.05)
        os.write(master, b"\r")
        # Wait for the exact nested prompt so scheduler delays cannot make
        # the confirmation arrive while the menu is still in raw mode.
        observed = bytearray()
        deadline = time.monotonic() + 1
        while b"Type REMEMBER" not in observed and time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.05)
            if ready:
                observed.extend(os.read(master, 256))
        os.write(master, b"REMEMBER\n")

    worker = threading.Thread(target=send)
    worker.start()
    try:
        result = interactive_review(
            operation="Git clone", target="repo", report="heuristic review lead",
            continue_enabled=True, terminal=terminal,
            remember_hashes=["sha256:" + "a" * 64], timeout=2,
        )
        worker.join(2)
        assert result.action == "continue"
        assert result.remember is True
        assert termios.tcgetattr(slave) == original
    finally:
        terminal.close()
        os.close(master)


def test_nested_remember_prompt_obeys_the_menu_deadline():
    result, restored, original, _ = _run_with_keys(
        (b"\r", b""), remember_hashes=["sha256:" + "a" * 64],
        timeout=0.25,
    )
    assert result.action == "continue"
    assert result.remember is False
    assert restored == original


def test_disabled_continue_cannot_be_selected():
    result, restored, original, output = _run_with_keys(b"\r\x1b[B\r", enabled=False)
    assert result.action == "stop"
    assert restored == original
    assert "CONTINUE (disabled)" in output


def test_non_tty_fails_closed():
    from io import StringIO

    result = interactive_review(
        operation="Git clone", target="repo", report="incomplete",
        continue_enabled=False, terminal=StringIO(),
    )
    assert result.action == "blocked"
    assert result.reason == "interactive terminal unavailable"


def test_terminal_eof_fails_closed():
    master, slave = pty.openpty()
    terminal = os.fdopen(slave, "r+b", buffering=0)

    def disconnect():
        time.sleep(0.05)
        os.close(master)

    worker = threading.Thread(target=disconnect)
    worker.start()
    try:
        result = interactive_review(
            operation="APT install", target="demo", report="complete scan",
            continue_enabled=True, terminal=terminal, timeout=1,
        )
        assert result.action == "blocked"
        assert result.reason == "timeout, EOF, interrupt, or terminal disconnect"
    finally:
        worker.join(1)
        terminal.close()


def test_delete_requires_exact_confirmation():
    deleted = []
    result, _, _, _ = _run_with_keys(
        (b"\x1b[B\x1b[B\r", b"NO\n"),
        delete=lambda: deleted.append(True) or True,
    )
    assert result.action == "stop"
    assert deleted == []


def test_delete_calls_validated_operation_callback_after_confirmation():
    deleted = []
    result, _, _, _ = _run_with_keys(
        (b"\x1b[B\x1b[B\r", b"DELETE\n"),
        delete=lambda: deleted.append(True) or True,
    )
    assert result.action == "stop"
    assert deleted == [True]


def test_delete_confirmation_shows_compact_summary_without_listing_paths():
    deleted = []
    result, _, _, output = _run_with_keys(
        (b"\x1b[B\x1b[B\r", b"no\n"),
        delete=lambda: deleted.append(True) or True,
        delete_preview=["/tmp/reviewed-clone", "/tmp/reviewed-clone/a", "/tmp/reviewed-clone/nested"],
    )
    assert result.reason == "deletion not confirmed"
    assert "Repository: /tmp/reviewed-clone" in output
    assert "Files and directories eligible for deletion: 3" in output
    assert "WARNING: This permanently deletes the repository and its contents." in output
    assert "Type DELETE to confirm." in output
    assert "/tmp/reviewed-clone/a" not in output
    assert "/tmp/reviewed-clone/nested" not in output
    assert deleted == []


def test_deletion_callback_failure_refuses_deletion():
    def fail_delete():
        raise OSError("identity changed")

    result, _, _, _ = _run_with_keys(
        (b"\x1b[B\x1b[B\r", b"DELETE\n"), delete=fail_delete,
    )
    assert result.action == "stop"
    assert result.reason == "safe deletion validation failed"


def test_stop_preserves_clone_and_does_not_call_delete(tmp_path):
    import shutil

    clone = tmp_path / "clone"
    clone.mkdir()
    marker = clone / "README"
    marker.write_text("disposable clone\n", encoding="utf-8")

    result, _, _, _ = _run_with_keys(
        b"\x1b[B\r", delete=lambda: shutil.rmtree(clone) is None,
    )

    assert result.action == "stop"
    assert marker.read_text(encoding="utf-8") == "disposable clone\n"


def test_delete_callback_removes_only_its_operation_owned_clone(tmp_path):
    from scanner.safe_delete import capture_tree_identity, safe_remove_tree, tree_manifest

    clone = tmp_path / "clone"
    clone.mkdir()
    (clone / "README").write_text("operation-owned\n", encoding="utf-8")
    sibling = tmp_path / "keep.txt"
    sibling.write_text("outside clone\n", encoding="utf-8")
    identity = capture_tree_identity(clone)
    manifest = tree_manifest(clone, identity)

    def remove_owned_clone():
        return tree_manifest(clone, identity) == manifest and safe_remove_tree(clone, identity)

    result, _, _, _ = _run_with_keys(
        (b"\x1b[B\x1b[B\r", b"DELETE\n"),
        delete=remove_owned_clone,
    )

    assert result.action == "stop"
    assert not clone.exists()
    assert sibling.read_text(encoding="utf-8") == "outside clone\n"


def test_terminal_write_failure_returns_blocked_and_restores_settings():
    master, slave = pty.openpty()
    raw_terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    class DisconnectedTerminal:
        def fileno(self):
            return raw_terminal.fileno()

        def write(self, _value):
            raise OSError("terminal disconnected")

        def flush(self):
            pass

    try:
        result = interactive_review(
            operation="Git clone", target="repo", report="scan complete",
            continue_enabled=True, terminal=DisconnectedTerminal(), timeout=1,
        )
        assert result.action == "blocked"
        assert termios.tcgetattr(slave) == original
    finally:
        raw_terminal.close()
        os.close(master)
