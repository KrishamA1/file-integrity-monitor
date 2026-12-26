import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture
def site(tmp_path):
    """A small folder that looks like a website: the thing being protected."""
    root = tmp_path / "website"
    (root / "css").mkdir(parents=True)
    (root / "index.html").write_text("<h1>Welcome</h1>", encoding="utf-8")
    (root / "login.php").write_text("<?php check_password(); ?>", encoding="utf-8")
    (root / "css" / "style.css").write_text("body{color:#333}", encoding="utf-8")
    return root
