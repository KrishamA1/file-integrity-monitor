import hashlib
import os

import pytest

from fim.core import compare, hash_file, scan


def test_hash_matches_hashlib(tmp_path):
    f = tmp_path / "a.bin"
    data = os.urandom(3 * 1024 * 1024 + 7)  # bigger than one read chunk
    f.write_bytes(data)
    assert hash_file(f) == hashlib.sha256(data).hexdigest()


def test_scan_records_every_file_with_relative_paths(site):
    snap = scan(site)
    assert sorted(snap) == ["css/style.css", "index.html", "login.php"]
    assert snap["index.html"]["sha256"] == hashlib.sha256(b"<h1>Welcome</h1>").hexdigest()
    assert snap["index.html"]["size"] == 16


def test_excludes(site):
    (site / "cache.tmp").write_text("x")
    (site / "logs").mkdir()
    (site / "logs" / "access.log").write_text("x")
    snap = scan(site, excludes=["*.tmp", "logs"])
    assert "cache.tmp" not in snap and "logs/access.log" not in snap


def test_detects_added_removed_modified(site):
    before = scan(site)
    (site / "login.php").write_text("<?php check_password(); send_to_attacker(); ?>")
    (site / "css" / "style.css").unlink()
    (site / "shell.php").write_text("<?php system($_GET['c']); ?>")
    ch = compare(before, scan(site))
    assert ch.added == ["shell.php"]
    assert ch.removed == ["css/style.css"]
    assert [m["path"] for m in ch.modified] == ["login.php"]
    assert ch.total == 3


def test_same_size_change_is_still_caught(site):
    before = scan(site)
    (site / "index.html").write_text("<h1>Welc0me</h1>")  # one character, same size
    ch = compare(before, scan(site))
    assert [m["path"] for m in ch.modified] == ["index.html"]


def test_timestamp_only_change_is_not_a_change(site):
    before = scan(site)
    os.utime(site / "index.html", (1_000_000, 1_000_000))
    assert compare(before, scan(site)).total == 0


def test_no_changes(site):
    assert compare(scan(site), scan(site)).total == 0


def test_symlinks_are_recorded_not_followed(site, tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("outside the monitored folder")
    try:
        os.symlink(secret, site / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs extra rights on this system")
    snap = scan(site)
    assert snap["link.txt"]["type"] == "symlink"
    assert "sha256" not in snap["link.txt"]
