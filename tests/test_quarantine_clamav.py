"""The quarantine script finds the file in every form a ClamAV detection arrives in."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "configs/wazuh/active-response/edr-response"
pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")


def respond(tmp_path, alert):
    (tmp_path / "logs").mkdir()
    message = {"command": "add", "parameters": {"extra_args": ["quarantine"], "alert": alert}}
    subprocess.run(["sh", str(SCRIPT)], input=json.dumps(message) + "\n", text=True, check=False,
                   env=dict(os.environ, EDR_OSSEC_DIR=str(tmp_path)))
    return (tmp_path / "logs/active-responses.log").read_text()


@pytest.mark.parametrize("alert", [
    lambda f: {"data": {"url": f, "extra_data": "Win.Test.EICAR_HDB-1"}},                    # decoded
    lambda f: {"full_log": f"Sat Dec 26 20:06:10 2026 -> {f}: Win.Test.EICAR_HDB-1 FOUND"},  # clamd's own log file
    lambda f: {"full_log": f"Dec 26 20:00:09 pc1 clamd[312]: {f}: Win.Test.EICAR_HDB-1 FOUND"},  # syslog
    lambda f: {"full_log": f"{f}: Win.Test.EICAR_HDB-1 FOUND"},                              # LogTime no
], ids=["decoded", "clamd-log", "syslog", "bare"])
def test_the_file_is_quarantined(tmp_path, alert):
    bad = tmp_path / "in voice.exe"
    bad.write_text("x")
    log = respond(tmp_path, alert(str(bad)))
    assert "action=quarantine status=ok" in log and str(bad) in log
    assert not bad.exists()
    assert list((tmp_path / "quarantine").glob("*.q"))


def test_an_alert_that_names_no_file_is_a_logged_failure(tmp_path):
    assert "status=failed reason=no-file-in-alert" in respond(tmp_path, {"data": {"url": "http://example.test/x"}})
