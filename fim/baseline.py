"""Saving and loading the baseline (the "known good" snapshot).

Weak spot of every integrity monitor: an attacker who changes your files
could also edit the baseline so the change looks normal. To stop that, the
baseline can be signed with HMAC-SHA256 using a secret key that the
attacker does not have. If the baseline is edited, the signature no longer
matches and the check refuses to trust it.

The key comes from the FIM_KEY environment variable or a key file. Keep it
somewhere the monitored machine's attacker cannot read (for example a
password manager, or a different account).
"""

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime
from pathlib import Path

from . import __version__

FORMAT = 1


class BaselineError(Exception):
    pass


class TamperedError(BaselineError):
    """The baseline's signature does not match: it was edited or the key is wrong."""


def _canonical(data):
    # Same input must always give the same bytes, so the signature is stable.
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(data, key):
    return hmac.new(key, _canonical(data), hashlib.sha256).hexdigest()


def load_key(key_file=None):
    if key_file:
        return Path(key_file).read_text(encoding="utf-8").strip().encode("utf-8")
    env = os.environ.get("FIM_KEY")
    return env.encode("utf-8") if env else None


def new_key():
    return secrets.token_hex(32)  # 256 random bits


def save(path, root, files, excludes, key=None):
    body = {
        "format": FORMAT,
        "tool_version": __version__,
        "root": str(Path(root).resolve()),
        "created": datetime.now().isoformat(timespec="seconds"),
        "excludes": list(excludes),
        "files": files,
    }
    document = {"baseline": body, "signature": sign(body, key) if key else None}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    return body


def load(path, key=None, require_signature=False):
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        body = document["baseline"]
        files = body["files"]
    except FileNotFoundError:
        raise BaselineError(f"No baseline found at {path}. Create one first with: fim init <folder>")
    except (json.JSONDecodeError, KeyError, TypeError) as exc:
        raise TamperedError(f"The baseline file {path} is damaged or not a baseline ({exc}).")
    if not isinstance(files, dict):
        raise TamperedError(f"The baseline file {path} is damaged.")

    signature = document.get("signature")
    if signature:
        if not key:
            raise BaselineError("This baseline is signed. Provide the key with FIM_KEY or --key-file.")
        if not hmac.compare_digest(signature, sign(body, key)):
            raise TamperedError("Baseline signature does NOT match. The baseline file has been "
                                "modified, or the wrong key was given. Do not trust it.")
    elif require_signature or key:
        raise TamperedError("The baseline is not signed, but a signature was expected. "
                            "It may have been replaced.")
    return body
