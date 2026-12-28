"""A test that hangs must end the run, also when it hangs while cleaning up."""

from pathlib import Path
import subprocess
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

INI = """
[pytest]
faulthandler_timeout = {limit}
faulthandler_exit_on_timeout = {exits}
"""

HANGING_CLEANUP = """
import time
import pytest

@pytest.fixture
def hanging_cleanup():
    yield
    time.sleep(4)

def test_it(hanging_cleanup):
    assert {passes}
"""


SLOW_TEST_AND_CLEANUP = """
import time
import pytest

@pytest.fixture
def slow_cleanup():
    yield
    time.sleep(3)

def test_it(slow_cleanup):
    time.sleep(3)
"""


def _run_pytest(tmp_path: Path, source: str, *, limit: int, exits: bool) -> subprocess.CompletedProcess[str]:
    ini = tmp_path / "pytest.ini"
    ini.write_text(INI.format(limit=limit, exits=str(exits).lower()), encoding="utf-8")
    test_file = tmp_path / "test_hangs.py"
    test_file.write_text(source, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-c", str(ini), "-p", "tests.hang_guard", str(test_file)],
        cwd=REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )


@pytest.mark.parametrize("exits", [True, False])
@pytest.mark.parametrize("passes", [True, False])
def test_hanging_cleanup_follows_the_time_limit(tmp_path: Path, passes: bool, exits: bool) -> None:
    result = _run_pytest(tmp_path, HANGING_CLEANUP.format(passes=passes), limit=1, exits=exits)

    assert "Timeout (0:00:01)!" in result.stderr
    # pytest prints its summary only when the run was allowed to finish.
    finished = f"1 {'passed' if passes else 'failed'}" in result.stdout
    assert finished is not exits
    assert (result.returncode == 0) is (passes and not exits)


def test_a_passing_test_shares_one_limit_with_its_cleanup(tmp_path: Path) -> None:
    result = _run_pytest(tmp_path, SLOW_TEST_AND_CLEANUP, limit=4, exits=True)

    assert "Timeout (0:00:04)!" in result.stderr
    assert "1 passed" not in result.stdout
