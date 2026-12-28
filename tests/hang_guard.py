"""Keeps pytest's time limit running while a failed test cleans up."""

from collections.abc import Generator
import faulthandler

import pytest


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_teardown(item: pytest.Item) -> Generator[None]:
    """Restart the timer, which pytest cancels as soon as a test fails."""
    plugin = item.config.pluginmanager.get_plugin("faulthandler")
    timeout = float(item.config.getini("faulthandler_timeout") or 0)
    if plugin is not None and timeout > 0:
        # pytest's own copy of stderr: the real one is captured during a test.
        stderr = item.config.stash[plugin.fault_handler_stderr_fd_key]
        exits = item.config.getini("faulthandler_exit_on_timeout")
        faulthandler.dump_traceback_later(timeout, file=stderr, exit=exits)
    return (yield)
