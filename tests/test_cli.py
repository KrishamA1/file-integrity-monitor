import json

import pytest

from fim.cli import CHANGED, ERROR, OK, TAMPERED, default_baseline, main


def test_init_then_check_clean(site, capsys):
    assert main(["init", str(site)]) == OK
    assert default_baseline(site).exists()
    assert not any(p.name.startswith(".fim-baseline") for p in site.iterdir())  # stored outside
    assert main(["check", str(site), "--no-colour"]) == OK
    assert "No changes" in capsys.readouterr().out


def test_check_reports_changes(site, capsys):
    main(["init", str(site)])
    (site / "shell.php").write_text("<?php system($_GET['c']); ?>")
    assert main(["check", str(site), "--no-colour"]) == CHANGED
    assert "[ADDED]     shell.php" in capsys.readouterr().out


def test_json_output(site, capsys):
    main(["init", str(site)])
    (site / "index.html").write_text("defaced")
    capsys.readouterr()
    main(["check", str(site), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["modified"][0]["path"] == "index.html"


def test_accept_updates_baseline(site):
    main(["init", str(site)])
    (site / "new.html").write_text("approved change")
    assert main(["accept", str(site)]) == OK
    assert main(["check", str(site)]) == OK


def test_baseline_inside_folder_is_not_monitored(site):
    inside = site / "baseline.json"
    main(["init", str(site), "--baseline", str(inside)])
    assert main(["check", str(site), "--baseline", str(inside)]) == OK


def test_missing_baseline_and_folder(site, tmp_path):
    assert main(["check", str(site)]) == ERROR
    assert main(["check", str(tmp_path / "nope")]) == ERROR


# ------------------------------------------------------------------ tamper protection
@pytest.fixture
def key(monkeypatch):
    monkeypatch.setenv("FIM_KEY", "test-key-0123456789abcdef")


def test_signed_baseline_verifies(site, key):
    main(["init", str(site)])
    doc = json.loads(default_baseline(site).read_text())
    assert len(doc["signature"]) == 64
    assert main(["check", str(site)]) == OK


def test_attacker_editing_the_baseline_is_detected(site, key, capsys):
    main(["init", str(site)])
    (site / "shell.php").write_text("<?php system($_GET['c']); ?>")
    # The attacker adds their file to the baseline so it looks legitimate...
    path = default_baseline(site)
    doc = json.loads(path.read_text())
    doc["baseline"]["files"]["shell.php"] = {"type": "file", "sha256": "0" * 64, "size": 1, "mode": "0o644"}
    path.write_text(json.dumps(doc))
    # ...but the signature no longer matches.
    assert main(["check", str(site)]) == TAMPERED
    assert "signature does NOT match" in capsys.readouterr().err


def test_attacker_removing_the_signature_is_detected(site, key):
    main(["init", str(site)])
    path = default_baseline(site)
    doc = json.loads(path.read_text())
    doc["signature"] = None
    path.write_text(json.dumps(doc))
    assert main(["check", str(site)]) == TAMPERED


def test_wrong_key_is_rejected(site, key, monkeypatch):
    main(["init", str(site)])
    monkeypatch.setenv("FIM_KEY", "a-different-key")
    assert main(["check", str(site)]) == TAMPERED


def test_signed_baseline_needs_a_key(site, key, monkeypatch):
    main(["init", str(site)])
    monkeypatch.delenv("FIM_KEY")
    assert main(["check", str(site)]) == ERROR


def test_corrupt_baseline(site):
    main(["init", str(site)])
    default_baseline(site).write_text("{ not json")
    assert main(["check", str(site)]) == TAMPERED


def test_key_file(site, tmp_path):
    kf = tmp_path / "fim.key"
    kf.write_text("key-from-file\n")
    main(["init", str(site), "--key-file", str(kf)])
    assert main(["check", str(site), "--key-file", str(kf)]) == OK


def test_keygen(capsys):
    main(["keygen"])
    assert len(capsys.readouterr().out.strip()) == 64


# ------------------------------------------------------------------ watch mode
def test_watch_writes_alert_log(site, tmp_path, capsys):
    main(["init", str(site)])
    (site / "index.html").write_text("defaced!")
    log = tmp_path / "alerts.jsonl"
    code = main(["watch", str(site), "--interval", "0", "--max-cycles", "2",
                 "--alert-log", str(log), "--no-colour"])
    assert code == CHANGED
    alerts = [json.loads(l) for l in log.read_text().splitlines()]
    assert len(alerts) == 1                      # reported once, not every cycle
    assert alerts[0]["modified"][0]["path"] == "index.html"
