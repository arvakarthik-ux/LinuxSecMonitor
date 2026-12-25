from __future__ import annotations

from pathlib import Path

from scanner.safe_delete import capture_tree_identity, safe_remove_tree, tree_manifest


def test_safe_remove_tree_removes_only_captured_directory(tmp_path):
    root = tmp_path / "clone"
    root.mkdir()
    (root / "nested").mkdir()
    (root / "nested" / "tracked.txt").write_text("clone content")
    outside = tmp_path / "outside.txt"
    outside.write_text("keep")
    (root / "outside-link").symlink_to(outside)
    identity = capture_tree_identity(root)
    manifest = tree_manifest(root, identity)
    assert str(root) in manifest
    assert str(root / "nested" / "tracked.txt") in manifest
    assert str(outside) not in manifest

    assert safe_remove_tree(root, identity) is True
    assert not root.exists()
    assert outside.read_text() == "keep"


def test_safe_remove_tree_refuses_replaced_destination(tmp_path):
    root = tmp_path / "clone"
    root.mkdir()
    identity = capture_tree_identity(root)
    root.rename(tmp_path / "old-clone")
    root.mkdir()
    (root / "unrelated.txt").write_text("keep")

    assert safe_remove_tree(root, identity) is False
    assert (root / "unrelated.txt").exists()
