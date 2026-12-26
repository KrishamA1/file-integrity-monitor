"""Scanning folders, hashing files and comparing snapshots.

A "snapshot" is a dictionary: relative path -> facts about the file
(SHA-256 hash, size, last-modified time, permissions). Comparing two
snapshots tells us exactly what changed.

Why SHA-256? Changing even one bit of a file changes its SHA-256 hash
completely, and nobody can create a different file with the same hash.
So if the hash is the same, the content is the same.
"""

import fnmatch
import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

CHUNK = 1024 * 1024  # read files 1 MB at a time, so huge files do not fill memory

DEFAULT_EXCLUDES = ["*.tmp", "*.swp", "~$*", ".DS_Store", "Thumbs.db", "__pycache__", ".git"]


def hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _excluded(rel_path, patterns):
    parts = Path(rel_path).parts
    return any(fnmatch.fnmatch(rel_path, p) or any(fnmatch.fnmatch(part, p) for part in parts)
               for p in patterns)


def scan(root, excludes=(), skip=()):
    """Snapshot every file under `root`.

    Symbolic links are recorded (with their target) but never followed, so a
    link cannot trick the scanner into reading files outside the folder.
    Files that cannot be read are recorded with an error instead of crashing.
    """
    root = Path(root).resolve()
    skip = {Path(s).resolve() for s in skip}
    snapshot = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root)
        dirnames[:] = sorted(d for d in dirnames if not _excluded(str(rel_dir / d).replace("\\", "/"), excludes))
        for name in sorted(filenames):
            full = Path(dirpath) / name
            rel = str(rel_dir / name).replace("\\", "/").removeprefix("./")
            if full.resolve() in skip or _excluded(rel, excludes):
                continue
            snapshot[rel] = describe(full)
        for d in list(dirnames):  # symlinked folders: record, do not enter
            full = Path(dirpath) / d
            if full.is_symlink():
                dirnames.remove(d)
                snapshot[str(rel_dir / d).replace("\\", "/").removeprefix("./")] = describe(full)
    return snapshot


def describe(path):
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return {"type": "symlink", "target": os.readlink(path), "mode": oct(st.st_mode & 0o7777)}
        return {"type": "file", "sha256": hash_file(path), "size": st.st_size,
                "mtime": round(st.st_mtime, 3), "mode": oct(st.st_mode & 0o7777)}
    except OSError as exc:
        return {"type": "error", "error": exc.strerror or str(exc)}


@dataclass
class Changes:
    added: list = field(default_factory=list)
    removed: list = field(default_factory=list)
    modified: list = field(default_factory=list)      # content changed (hash differs)
    permissions: list = field(default_factory=list)   # same content, different permissions
    errors: list = field(default_factory=list)        # could not be read now

    @property
    def total(self):
        return len(self.added) + len(self.removed) + len(self.modified) + len(self.permissions)

    def to_dict(self):
        return {"added": self.added, "removed": self.removed, "modified": self.modified,
                "permissions": self.permissions, "errors": self.errors, "total": self.total}


def compare(old, new):
    ch = Changes()
    for path in sorted(new.keys() - old.keys()):
        ch.added.append(path)
    for path in sorted(old.keys() - new.keys()):
        ch.removed.append(path)
    for path in sorted(old.keys() & new.keys()):
        a, b = old[path], new[path]
        if b.get("type") == "error":
            ch.errors.append({"path": path, "error": b["error"]})
        elif a.get("type") != b.get("type") or a.get("sha256") != b.get("sha256") \
                or a.get("target") != b.get("target"):
            ch.modified.append({"path": path, "old_sha256": a.get("sha256"), "new_sha256": b.get("sha256"),
                                "old_size": a.get("size"), "new_size": b.get("size")})
        elif a.get("mode") != b.get("mode"):
            ch.permissions.append({"path": path, "old_mode": a.get("mode"), "new_mode": b.get("mode")})
    return ch
