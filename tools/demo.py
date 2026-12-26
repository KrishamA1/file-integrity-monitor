"""A two-minute demo: protect a small website, attack it, and catch the attacker.

Everything happens in a temporary folder that is deleted afterwards.

Usage:  python tools/demo.py
"""

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fim.cli import default_baseline, main  # noqa: E402


def step(text):
    print(f"\n\033[1m=== {text}\033[0m" if sys.stdout.isatty() else f"\n=== {text}")


def run(*args):
    print(f"$ fim {' '.join(args)}")
    code = main([*args, "--no-colour"])
    print(f"(exit code {code})")
    return code


with tempfile.TemporaryDirectory() as tmp:
    site = Path(tmp) / "website"
    (site / "css").mkdir(parents=True)
    (site / "index.html").write_text("<h1>Welcome to Apana Ltd</h1>")
    (site / "login.php").write_text("<?php if (check_password($u, $p)) { start_session($u); } ?>")
    (site / "css" / "style.css").write_text("body { font-family: sans-serif; }")
    os.environ["FIM_KEY"] = "demo-key-keep-this-secret-in-real-life"

    step("1. Record the known-good state of the website (signed with a secret key)")
    run("init", str(site))

    step("2. Nothing has changed yet")
    run("check", str(site))

    step("3. An attacker breaks in: steals logins, plants a web shell, deletes the CSS")
    (site / "login.php").write_text("<?php if (check_password($u, $p)) { start_session($u); } "
                                    "file_put_contents('/tmp/.x', \"$u:$p\\n\", FILE_APPEND); ?>")
    (site / "shell.php").write_text("<?php system($_GET['cmd']); ?>")
    (site / "css" / "style.css").unlink()
    print("(files changed behind the scenes)")

    step("4. The integrity check catches every change")
    run("check", str(site))

    step("5. The attacker tries to cover their tracks by editing the baseline")
    path = default_baseline(site)
    doc = json.loads(path.read_text())
    doc["baseline"]["files"]["shell.php"] = {"type": "file", "sha256": "f" * 64, "size": 31, "mode": "0o666"}
    path.write_text(json.dumps(doc))
    print("(baseline edited behind the scenes)")

    step("6. The signature no longer matches, so the edit is exposed")
    run("check", str(site))
    path.unlink()
