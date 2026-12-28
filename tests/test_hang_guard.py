"""A test that hangs must end the run, also when it hangs while cleaning up."""

from pathlib import Path
import subprocess
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

INI = """
[pytest]
faulthandler_timeout = 1
faulthandler_exit_on_timeout = true
"""

HANGING_CLEANUP = """
import time
import pytest

@pytest.fixture
def hanging_cleanup():
    yield
    time.sleep(10)

def test_it(hanging_cleanup):
    assert {passes}
"""


@pytest.mark.parametrize("passes", [True, False])
def test_hanging_cleanup_ends_the_run(tmp_path: Path, passes: bool) -> None:
    ini = tmp_path / "pytest.ini"
    ini.write_text(INI, encoding="utf-8")
    test_file = tmp_path / "test_hangs.py"
    test_file.write_text(HANGING_CLEANUP.format(passes=passes), encoding="utf-8")

    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-c", str(ini), "-p", "tests.hang_guard", str(test_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )

    assert result.returncode != 0
    assert "Timeout (0:00:01)!" in result.stderr
