"""Command-line interface.

  fim init   FOLDER     record the baseline (known good state)
  fim check  FOLDER     compare the folder with the baseline
  fim watch  FOLDER     keep checking every few seconds and raise alerts
  fim accept FOLDER     accept the current state as the new baseline
  fim keygen            print a new random signing key
"""

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

from . import baseline as bl
from .core import DEFAULT_EXCLUDES, compare, scan

OK, CHANGED, ERROR, TAMPERED = 0, 1, 2, 3
COLOURS = {"added": "\033[92m", "removed": "\033[91m", "modified": "\033[93m", "permissions": "\033[96m"}
RESET = "\033[0m"


def _paint(kind, text, colour):
    return f"{COLOURS[kind]}{text}{RESET}" if colour else text


def format_changes(changes, colour=True):
    if changes.total == 0 and not changes.errors:
        return "✓ No changes. Every file matches the baseline."
    lines = [f"! {changes.total} change(s) detected:"]
    for p in changes.added:
        lines.append(_paint("added", f"  [ADDED]     {p}", colour))
    for p in changes.removed:
        lines.append(_paint("removed", f"  [DELETED]   {p}", colour))
    for m in changes.modified:
        size = ""
        if m["old_size"] is not None and m["new_size"] is not None:
            size = f"  ({m['old_size']:,} → {m['new_size']:,} bytes)"
        lines.append(_paint("modified", f"  [MODIFIED]  {m['path']}{size}", colour))
    for m in changes.permissions:
        lines.append(_paint("permissions", f"  [PERMS]     {m['path']}  ({m['old_mode']} → {m['new_mode']})", colour))
    for e in changes.errors:
        lines.append(f"  [UNREADABLE] {e['path']}  ({e['error']})")
    return "\n".join(lines)


def default_baseline(folder):
    """Keep the baseline NEXT TO the folder, not inside it."""
    folder = Path(folder).resolve()
    return folder.parent / f".fim-baseline-{folder.name}.json"


def _alert(alert_log, changes, folder):
    record = {"time": datetime.now().isoformat(timespec="seconds"), "folder": str(folder), **changes.to_dict()}
    if alert_log:
        with open(alert_log, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(prog="fim", description="File Integrity Monitor: detect added, "
                                     "changed and deleted files using SHA-256 hashes.")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("folder", help="folder to monitor")
        p.add_argument("--baseline", help="baseline file (default: next to the folder)")
        p.add_argument("--key-file", help="file holding the signing key (or set FIM_KEY)")
        p.add_argument("--no-colour", action="store_true")

    p_init = sub.add_parser("init", help="record the baseline (known good state)")
    common(p_init)
    p_init.add_argument("--exclude", action="append", default=[], metavar="PATTERN",
                        help="ignore files matching PATTERN (repeatable), e.g. --exclude '*.log'")
    p_init.add_argument("--no-default-excludes", action="store_true",
                        help=f"also watch temp files ({', '.join(DEFAULT_EXCLUDES)})")
    p_check = sub.add_parser("check", help="compare the folder with the baseline")
    common(p_check)
    p_check.add_argument("--json", action="store_true", help="print the result as JSON")
    p_watch = sub.add_parser("watch", help="check repeatedly and alert on changes")
    common(p_watch)
    p_watch.add_argument("--interval", type=float, default=10, help="seconds between checks (default 10)")
    p_watch.add_argument("--alert-log", help="append alerts as JSON lines to this file")
    p_watch.add_argument("--max-cycles", type=int, help=argparse.SUPPRESS)  # used by tests
    p_accept = sub.add_parser("accept", help="accept the current state as the new baseline")
    common(p_accept)
    sub.add_parser("keygen", help="print a new random signing key")
    args = parser.parse_args(argv)

    if args.command == "keygen":
        print(bl.new_key())
        return OK

    folder = Path(args.folder)
    if not folder.is_dir():
        print(f"error: folder not found: {folder}", file=sys.stderr)
        return ERROR
    baseline_path = Path(args.baseline) if args.baseline else default_baseline(folder)
    key = bl.load_key(args.key_file)
    colour = not args.no_colour and sys.stdout.isatty()

    if args.command == "init":
        excludes = args.exclude + ([] if args.no_default_excludes else DEFAULT_EXCLUDES)
        files = scan(folder, excludes, skip=[baseline_path])
        bl.save(baseline_path, folder, files, excludes, key)
        print(f"Baseline created: {len(files):,} files recorded in {baseline_path}")
        print("Signed with HMAC-SHA256." if key else
              "Not signed. Tip: set FIM_KEY (see 'fim keygen') so tampering with the baseline is detected.")
        return OK

    try:
        base = bl.load(baseline_path, key)
    except bl.TamperedError as exc:
        print(f"ALERT: {exc}", file=sys.stderr)
        return TAMPERED
    except bl.BaselineError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return ERROR
    excludes = base.get("excludes", DEFAULT_EXCLUDES)

    if args.command == "accept":
        files = scan(folder, excludes, skip=[baseline_path])
        changes = compare(base["files"], files)
        bl.save(baseline_path, folder, files, excludes, key)
        print(format_changes(changes, colour))
        print(f"Baseline updated: {len(files):,} files.")
        return OK

    if args.command == "check":
        changes = compare(base["files"], scan(folder, excludes, skip=[baseline_path]))
        if args.json:
            print(json.dumps(changes.to_dict(), indent=2))
        else:
            print(f"Checked {folder} against baseline from {base['created']}")
            print(format_changes(changes, colour))
        return CHANGED if changes.total else OK

    # watch
    print(f"Watching {folder.resolve()} every {args.interval:g}s. Press Ctrl+C to stop.")
    previous = base["files"]
    cycles = 0
    try:
        while True:
            current = scan(folder, excludes, skip=[baseline_path])
            changes = compare(previous, current)
            if changes.total:
                print(f"\n[{datetime.now():%Y-%m-%d %H:%M:%S}] ALERT")
                print(format_changes(changes, colour))
                _alert(args.alert_log, changes, folder.resolve())
            previous = current
            cycles += 1
            if args.max_cycles and cycles >= args.max_cycles:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\nStopped.")
    since = compare(base["files"], previous)
    print(f"Summary: {since.total} difference(s) from the baseline.")
    return CHANGED if since.total else OK
