from __future__ import annotations

import os
import pty
import select
import threading
import time
import termios

from scanner.review import interactive_review


def _run_with_keys(
    keys: bytes, *, enabled: bool = True, delete=None,
    remember_hashes=None, timeout: float = 2,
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
            delete_preview=["/tmp/clone", "/tmp/clone/file"] if delete else None,
            remember_hashes=remember_hashes,
        )
        worker.join(2)
        return result, termios.tcgetattr(slave), original
    finally:
        terminal.close()
        os.close(master)


def test_menu_uses_arrow_navigation_and_restores_terminal():
    result, restored, original = _run_with_keys(b"\x1b[B\r")
    assert result.action == "continue"
    assert restored == original


def test_menu_exposes_nested_remember_confirmation_without_adding_a_third_choice():
    master, slave = pty.openpty()
    terminal = os.fdopen(slave, "r+b", buffering=0)
    original = termios.tcgetattr(slave)

    def send():
        time.sleep(0.05)
        os.write(master, b"\x1b[B\r")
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
    result, restored, original = _run_with_keys(
        (b"\x1b[B\r", b""), remember_hashes=["sha256:" + "a" * 64],
        timeout=0.25,
    )
    assert result.action == "continue"
    assert result.remember is False
    assert restored == original


def test_disabled_continue_cannot_be_selected():
    result, restored, original = _run_with_keys(b"\x1b[B\r\x1b[A\r", enabled=False)
    assert result.action == "stop"
    assert restored == original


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


def test_stop_delete_requires_confirmation():
    deleted = []
    result, _, _ = _run_with_keys((b"\r", b"NO\n"), delete=lambda: deleted.append(True) or True)
    assert result.action == "stop"
    assert deleted == []


def test_stop_delete_calls_validated_operation_callback_after_confirmation():
    deleted = []
    result, _, _ = _run_with_keys((b"\r", b"DELETE\n"), delete=lambda: deleted.append(True) or True)
    assert result.action == "stop"
    assert deleted == [True]


def test_deletion_callback_failure_refuses_deletion():
    def fail_delete():
        raise OSError("identity changed")

    result, _, _ = _run_with_keys((b"\r", b"DELETE\n"), delete=fail_delete)
    assert result.action == "stop"
    assert result.reason == "safe deletion validation failed"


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
